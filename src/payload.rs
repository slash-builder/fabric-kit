//! `QRE1` payload framing — the E1 content-encryption ciphertext format
//! (`quickring.me: docs/encryption.md` §6.1–§6.3).
//!
//! ## What this is, and isn't
//!
//! This module frames and unframes the bytes that go in `TPublish.payload`
//! / `DDeliver.payload` once a household holds a content key. It does not
//! decide *when* to call it — that is `client.rs`'s publish/subscribe path,
//! which does not call into this module yet (no caller exists for a
//! content key yet either; see `content_key.rs`). `TPublish.payload` is
//! already declared opaque bytes the hub does not interpret, so this is
//! genuinely zero envelope change (§6.4) — nothing about wiring this in
//! touches the wire schema, only what a caller puts in an existing byte
//! field.
//!
//! ## Byte layout (§6.1)
//!
//! ```text
//! offset  size   field
//!    0       4   magic          "QRE1"
//!    4       1   version        0x01
//!    5       1   suite_id       0x01 = XChaCha20-Poly1305
//!    6       2   flags          big-endian u16 (bit 0: inner payload_type present; bits 1-15 MUST be zero)
//!    8      16   key_id
//!   24       4   epoch          big-endian u32 (always 0 at E1)
//!   28      24   nonce          XChaCha20 192-bit nonce, fresh CSPRNG per frame
//!   52       N   ciphertext     AEAD output ‖ 16-byte Poly1305 tag
//! ```
//!
//! Header is 52 bytes; +16-byte tag = 68 bytes overhead per frame — the
//! doc's own corrected number (a prior estimate said ~60), and pinned by
//! [`tests::overhead_is_exactly_68_bytes`] against this module's actual
//! output rather than trusted from prose.
//!
//! ## The AAD (§6.3) — why a plain `sealing::encrypt` call cannot do this
//!
//! ```text
//! AAD = header_bytes[0..52] ‖ len16(topic) ‖ topic_utf8 ‖ len16(sender_device_id) ‖ sender_device_id_utf8
//! ```
//!
//! `header_bytes[0..52]` **includes the nonce** (offset 28..52). That means
//! the nonce must be chosen, and the header assembled, *before* the AAD can
//! be built — which is *before* the AEAD call that would otherwise pick the
//! nonce internally. [`crate::sealing::encrypt`] cannot serve this: it
//! generates its own nonce and never exposes it until after sealing, so
//! there is no way to fold that nonce into an AAD built beforehand. This
//! module therefore draws its own fresh nonce and calls
//! [`crate::sealing::encrypt_with_nonce`] — a small, explicitly-nonced
//! sibling added to `sealing.rs` alongside `encrypt` for exactly this case
//! (see that function's docs). This is a minimal, same-module composition,
//! not a new cryptographic primitive: same algorithm, same crate, the only
//! difference is who picks the nonce and when.
//!
//! Every variable-length AAD component is length-prefixed for a reason
//! that is easy to state and easy to get wrong in practice: without the
//! `len16` prefixes, `topic = "a/b"`, `sender = "c"` and `topic = "a/b/c"`,
//! `sender = ""` would serialize to the same bytes
//! (`"a/b" ‖ "c" == "a/b/c" ‖ ""`). [`tests::topic_sender_boundary_does_not_collide`]
//! proves the two configurations are not interchangeable — not merely
//! asserted, per the doc's own instruction that this "must be proven under
//! test."
//!
//! Two properties fall out and are each proven under test, not merely
//! asserted (§6.3):
//! - [`tests::a_frame_encoded_for_one_topic_fails_to_decrypt_under_another`] —
//!   a frame captured from topic A cannot be replayed onto topic B.
//! - [`tests::a_tampered_sender_device_id_at_decode_fails`] — the hub
//!   cannot lie about who sent a frame (e.g. on `DDeliver`) without
//!   breaking decryption for every recipient.
//!
//! ## `flags` and §6.5 — deliberately not implemented here
//!
//! §6.5's inner `payload_type` wrapping convention ("my default is (b),
//! wrapped... this is messaging-architect's call, not mine") has not been
//! ruled yet. [`encode_frame`] therefore always emits `flags = 0` — bit 0
//! unset, no inner-type wrapping — so this module ships only what is
//! actually specified today. The `flags` field itself, and bit 0's
//! reservation, are still part of the wire format ([`decode_frame`]
//! enforces bits 1-15 stay zero on every frame it reads, per §6.1's "a set
//! bit denies"), so nothing here blocks that convention landing later as a
//! purely additive change: a future `encode_frame_with_payload_type`-style
//! function can set bit 0 and prepend the §6.5 inner header without
//! touching this module's existing wire-compatible behavior.
//!
//! ## `key_id` and `epoch` — a judgment call on the function signature
//!
//! The task description of [`encode_frame`]'s parameters ("a `SymmetricKey`,
//! `topic`, `sender_device_id`, and the plaintext") omits `key_id`, but
//! §3.5 is normative that *every* E1 frame carries one from the first frame
//! on — there is no default to synthesize safely inside this function, so
//! it is a required parameter here. `epoch` is **not** a parameter: §3.6
//! states it is "always `0` at E1", so this module hardcodes
//! [`EPOCH_E1`] rather than accepting a value a caller could accidentally
//! get wrong before epochs exist at all; a caller needing a non-zero epoch
//! (E3) will need a signature change at that point regardless, since epoch
//! selection interacts with retention (§3.6) in ways this module does not
//! own.

use rand::RngCore;

use crate::error::FabricError;
use crate::sealing::{self, SymmetricKey};

/// §6.1's magic bytes.
pub const MAGIC: [u8; 4] = *b"QRE1";
/// §6.1's version byte.
pub const VERSION: u8 = 0x01;
/// §6.1's `suite_id = 0x01` (XChaCha20-Poly1305) — the only suite this
/// module implements.
pub const SUITE_XCHACHA20POLY1305: u8 = 0x01;
/// Bit 0 of `flags`: inner `payload_type` present (§6.5, not implemented by
/// [`encode_frame`] — see module docs).
pub const FLAG_INNER_PAYLOAD_TYPE: u16 = 0x0001;
/// Bits 1-15 of `flags`, which §6.1 requires to be zero. Any of these set
/// on a decoded frame is a deny, not an ignore.
const FLAGS_RESERVED_MASK: u16 = !FLAG_INNER_PAYLOAD_TYPE;
/// §3.6: "always `0` at E1."
const EPOCH_E1: u32 = 0;

/// Fixed header length: magic(4) + version(1) + suite_id(1) + flags(2) +
/// key_id(16) + epoch(4) + nonce(24).
const HEADER_LEN: usize = 4 + 1 + 1 + 2 + 16 + 4 + 24;
const NONCE_OFFSET: usize = 28;
const NONCE_LEN: usize = 24;

/// Encode `plaintext` as a `QRE1` frame (§6.1) under `content_key`, framed
/// for `topic`/`sender_device_id` (§6.3's AAD).
///
/// A fresh 24-byte nonce is drawn from the OS CSPRNG for every call — never
/// reused, matching §6.2's ruling that random (not counter-based) nonces
/// are the only workable scheme when multiple uncoordinated writers share
/// one content key.
///
/// `flags` is always `0` — see module docs on §6.5.
pub fn encode_frame(
    content_key: &SymmetricKey,
    key_id: [u8; 16],
    topic: &str,
    sender_device_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, FabricError> {
    let flags: u16 = 0;

    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&MAGIC);
    header.push(VERSION);
    header.push(SUITE_XCHACHA20POLY1305);
    header.extend_from_slice(&flags.to_be_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&EPOCH_E1.to_be_bytes());
    header.extend_from_slice(&nonce);
    debug_assert_eq!(header.len(), HEADER_LEN);

    let aad = frame_aad(&header, topic, sender_device_id)?;
    let ciphertext = sealing::encrypt_with_nonce(content_key, &nonce, plaintext, &aad)?;

    let mut frame = header;
    frame.extend_from_slice(&ciphertext);
    Ok(frame)
}

/// Decode a `QRE1` frame produced by [`encode_frame`] (or an equivalent
/// implementation of the same wire format).
///
/// `topic`/`sender_device_id` are supplied by the caller — for a live
/// delivery, the topic subscribed to and the `sender_device_id` the
/// envelope actually carries. This is what makes the hub-substitution
/// property hold (§6.3): if a hostile or buggy hub restamps
/// `sender_device_id` on `DDeliver`, the caller passes the (wrong) restamped
/// value here, the AAD it produces will not match what the original sender
/// authenticated, and decryption fails rather than silently trusting the
/// hub's claim.
///
/// Denies (rather than "best effort") on: wrong magic/version/suite, any
/// reserved `flags` bit set, or an AEAD failure (tampered ciphertext, wrong
/// key, or mismatched AAD — including a topic or sender that does not match
/// what the frame was actually encoded for).
pub fn decode_frame(
    frame: &[u8],
    content_key: &SymmetricKey,
    topic: &str,
    sender_device_id: &str,
) -> Result<Vec<u8>, FabricError> {
    if frame.len() < HEADER_LEN {
        return Err(FabricError::Protocol(
            "QRE1 frame is shorter than its fixed header".into(),
        ));
    }
    if frame[0..4] != MAGIC {
        return Err(FabricError::Protocol(
            "QRE1 frame has the wrong magic bytes".into(),
        ));
    }
    let version = frame[4];
    if version != VERSION {
        return Err(FabricError::Protocol(format!(
            "QRE1 frame has unrecognized version {version:#x}"
        )));
    }
    let suite_id = frame[5];
    if suite_id != SUITE_XCHACHA20POLY1305 {
        return Err(FabricError::Protocol(format!(
            "QRE1 frame has unrecognized suite_id {suite_id:#x}"
        )));
    }
    let flags = u16::from_be_bytes(frame[6..8].try_into().expect("slice of exactly 2 bytes"));
    if flags & FLAGS_RESERVED_MASK != 0 {
        // §6.1: "bits 1-15 — MUST be zero; a set bit denies." Never
        // ignored, never masked off silently.
        return Err(FabricError::Protocol(
            "QRE1 frame sets a reserved flags bit; denying rather than ignoring it".into(),
        ));
    }
    // key_id (bytes 8..24) and epoch (bytes 24..28) are part of the header
    // — and therefore part of the AAD below — but are not otherwise
    // consulted here: per §6.6, the caller already selected `content_key`
    // by `(key_id, epoch)` before calling decode_frame.

    let nonce: [u8; NONCE_LEN] = frame[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN]
        .try_into()
        .expect("slice of exactly 24 bytes");
    let header = &frame[0..HEADER_LEN];
    let aad = frame_aad(header, topic, sender_device_id)?;
    let ciphertext = &frame[HEADER_LEN..];

    sealing::decrypt(content_key, &nonce, ciphertext, &aad)
}

/// §6.3's AAD: `header ‖ len16(topic) ‖ topic_utf8 ‖ len16(sender_device_id) ‖ sender_device_id_utf8`.
///
/// `header` MUST be exactly the 52-byte `QRE1` header (bytes `0..52`) — the
/// two call sites in this module both build it that way; this function does
/// not itself validate its length beyond what `extend_from_slice` implies.
fn frame_aad(header: &[u8], topic: &str, sender_device_id: &str) -> Result<Vec<u8>, FabricError> {
    let topic_bytes = topic.as_bytes();
    let topic_len: u16 = topic_bytes
        .len()
        .try_into()
        .map_err(|_| FabricError::Protocol("topic too long to length-prefix".into()))?;
    let sender_bytes = sender_device_id.as_bytes();
    let sender_len: u16 = sender_bytes
        .len()
        .try_into()
        .map_err(|_| FabricError::Protocol("sender_device_id too long to length-prefix".into()))?;

    let mut aad = Vec::with_capacity(header.len() + 2 + topic_bytes.len() + 2 + sender_bytes.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(&topic_len.to_be_bytes());
    aad.extend_from_slice(topic_bytes);
    aad.extend_from_slice(&sender_len.to_be_bytes());
    aad.extend_from_slice(sender_bytes);
    Ok(aad)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_ID: [u8; 16] = [0x22; 16];

    #[test]
    fn round_trips_through_encode_decode() {
        let key = SymmetricKey::generate();
        let frame = encode_frame(
            &key,
            KEY_ID,
            "account/1/topic/a",
            "dev-1",
            b"hello household",
        )
        .expect("encode");
        let plaintext = decode_frame(&frame, &key, "account/1/topic/a", "dev-1").expect("decode");
        assert_eq!(plaintext, b"hello household");
    }

    #[test]
    fn overhead_is_exactly_68_bytes() {
        let key = SymmetricKey::generate();
        let plaintext = b"exactly sixteen!"; // 16 bytes, arbitrary
        let frame = encode_frame(&key, KEY_ID, "t", "s", plaintext).expect("encode");
        assert_eq!(frame.len(), plaintext.len() + 68);
        assert_eq!(HEADER_LEN, 52);
    }

    #[test]
    fn header_fields_land_at_the_documented_offsets() {
        let key = SymmetricKey::generate();
        let frame = encode_frame(&key, KEY_ID, "t", "s", b"x").expect("encode");
        assert_eq!(&frame[0..4], &MAGIC);
        assert_eq!(frame[4], VERSION);
        assert_eq!(frame[5], SUITE_XCHACHA20POLY1305);
        assert_eq!(&frame[6..8], &0u16.to_be_bytes()); // flags always 0 here
        assert_eq!(&frame[8..24], &KEY_ID);
        assert_eq!(&frame[24..28], &0u32.to_be_bytes()); // epoch always 0 at E1
    }

    // ---- the two properties §6.3 says "must be proven under test" -----

    /// A frame captured from topic A cannot be replayed onto topic B.
    #[test]
    fn a_frame_encoded_for_one_topic_fails_to_decrypt_under_another() {
        let key = SymmetricKey::generate();
        let frame =
            encode_frame(&key, KEY_ID, "account/1/topic/a", "dev-1", b"secret").expect("encode");

        let result = decode_frame(&frame, &key, "account/1/topic/b", "dev-1");
        assert!(
            result.is_err(),
            "decoding under a different topic must fail"
        );
    }

    /// The hub cannot lie about who sent a frame (e.g. a restamped
    /// `sender_device_id` on `DDeliver`) without breaking decryption.
    #[test]
    fn a_tampered_sender_device_id_at_decode_fails() {
        let key = SymmetricKey::generate();
        let frame =
            encode_frame(&key, KEY_ID, "account/1/topic/a", "dev-1", b"secret").expect("encode");

        let result = decode_frame(&frame, &key, "account/1/topic/a", "dev-EVIL");
        assert!(
            result.is_err(),
            "decoding with a substituted sender_device_id must fail"
        );
    }

    /// §6.3, verbatim: `topic="a/b"`, `sender="c"` and `topic="a/b/c"`,
    /// `sender=""` must NOT produce the same AAD — proven directly against
    /// `frame_aad`, not merely asserted from the length-prefixing argument.
    #[test]
    fn topic_sender_boundary_does_not_collide() {
        let header = [0u8; HEADER_LEN]; // identical header on both sides
        let a = frame_aad(&header, "a/b", "c").expect("aad a");
        let b = frame_aad(&header, "a/b/c", "").expect("aad b");
        assert_ne!(
            a, b,
            "topic/sender boundary must not collide once length-prefixed"
        );
    }

    /// The end-to-end consequence of the property above: a frame encoded
    /// for one (topic, sender) pair must not decode under the other,
    /// even though the raw concatenation `topic + sender` is identical.
    #[test]
    fn topic_sender_boundary_collision_is_unexploitable_end_to_end() {
        let key = SymmetricKey::generate();
        let frame = encode_frame(&key, KEY_ID, "a/b", "c", b"payload").expect("encode");

        let result = decode_frame(&frame, &key, "a/b/c", "");
        assert!(
            result.is_err(),
            "a frame encoded for topic=a/b, sender=c must not decode as topic=a/b/c, sender=\"\""
        );
    }

    // ---- other fail-closed cases ----------------------------------------

    #[test]
    fn wrong_magic_denies() {
        let key = SymmetricKey::generate();
        let mut frame = encode_frame(&key, KEY_ID, "t", "s", b"x").expect("encode");
        frame[0] ^= 0xFF;
        assert!(decode_frame(&frame, &key, "t", "s").is_err());
    }

    #[test]
    fn wrong_version_denies() {
        let key = SymmetricKey::generate();
        let mut frame = encode_frame(&key, KEY_ID, "t", "s", b"x").expect("encode");
        frame[4] = 0x02;
        assert!(decode_frame(&frame, &key, "t", "s").is_err());
    }

    #[test]
    fn wrong_suite_denies() {
        let key = SymmetricKey::generate();
        let mut frame = encode_frame(&key, KEY_ID, "t", "s", b"x").expect("encode");
        frame[5] = 0xFE;
        assert!(decode_frame(&frame, &key, "t", "s").is_err());
    }

    #[test]
    fn a_reserved_flags_bit_denies_for_the_reserved_bit_reason() {
        let key = SymmetricKey::generate();
        let mut frame = encode_frame(&key, KEY_ID, "t", "s", b"x").expect("encode");
        // Set bit 1 (reserved) without touching bit 0.
        let flags = u16::from_be_bytes([frame[6], frame[7]]) | 0x0002;
        frame[6..8].copy_from_slice(&flags.to_be_bytes());
        let err =
            decode_frame(&frame, &key, "t", "s").expect_err("a set reserved flags bit must deny");
        assert!(
            err.to_string().contains("reserved"),
            "must be denied specifically for the reserved-bit check, not merely fail AEAD: {err}"
        );
    }

    #[test]
    fn bit_zero_alone_does_not_trip_the_reserved_bit_check() {
        // Setting ANY bit of `flags` after encoding — including bit 0 —
        // still breaks decryption, because `flags` is itself inside the
        // AAD (§6.3's `header_bytes[0..52]`), so mutating it post-encode
        // invalidates the AEAD tag regardless of which bit changed. That
        // is expected and is not what this test is checking.
        //
        // What must hold is the *reason* for the failure: bit 0 (inner
        // payload_type, §6.5) is reserved for future use but MUST NOT be
        // reported as a reserved-bits violation the way bits 1-15 are —
        // proving the mask covers exactly bits 1-15, not the whole field.
        let key = SymmetricKey::generate();
        let mut frame = encode_frame(&key, KEY_ID, "t", "s", b"x").expect("encode");
        let flags = u16::from_be_bytes([frame[6], frame[7]]) | FLAG_INNER_PAYLOAD_TYPE;
        frame[6..8].copy_from_slice(&flags.to_be_bytes());
        let err = decode_frame(&frame, &key, "t", "s")
            .expect_err("mutating flags at all breaks the AEAD tag, regardless of which bit");
        assert!(
            !err.to_string().contains("reserved"),
            "bit 0 alone must not be reported as a reserved-flags-bit denial: {err}"
        );
    }

    #[test]
    fn tampered_ciphertext_denies() {
        let key = SymmetricKey::generate();
        let mut frame = encode_frame(&key, KEY_ID, "t", "s", b"hello").expect("encode");
        let last = frame.len() - 1;
        frame[last] ^= 0xFF;
        assert!(decode_frame(&frame, &key, "t", "s").is_err());
    }

    #[test]
    fn wrong_key_denies() {
        let key = SymmetricKey::generate();
        let wrong_key = SymmetricKey::generate();
        let frame = encode_frame(&key, KEY_ID, "t", "s", b"hello").expect("encode");
        assert!(decode_frame(&frame, &wrong_key, "t", "s").is_err());
    }

    #[test]
    fn truncated_frame_denies() {
        let key = SymmetricKey::generate();
        let frame = encode_frame(&key, KEY_ID, "t", "s", b"hello").expect("encode");
        let truncated = &frame[..HEADER_LEN - 1];
        assert!(decode_frame(truncated, &key, "t", "s").is_err());
    }

    #[test]
    fn nonces_are_fresh_per_call() {
        let key = SymmetricKey::generate();
        let a = encode_frame(&key, KEY_ID, "t", "s", b"same plaintext").expect("encode");
        let b = encode_frame(&key, KEY_ID, "t", "s", b"same plaintext").expect("encode");
        let nonce_a = &a[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN];
        let nonce_b = &b[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN];
        assert_ne!(nonce_a, nonce_b, "two calls must not reuse a nonce");
        // Different nonces under XChaCha20-Poly1305 must also produce
        // different ciphertext for identical plaintext.
        assert_ne!(a, b);
    }
}
