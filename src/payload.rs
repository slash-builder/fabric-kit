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
//!    6       2   flags          big-endian u16 (bit 0: inner payload_type present; bit 1: sender signature
//!                              present, see `frame_sig`; bits 2-15 MUST be zero)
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
//! ## `flags` bit 0 and §6.5 — the inner `payload_type` marker
//!
//! §6.5's inner `payload_type` wrapping convention is now ruled
//! (messaging-architect, 2026-09-06, `context/projects/quickring.md`
//! "Q3/D4"): a sealed frame's outer `payload_type` on the wire stays the
//! `qr.seal/box` sentinel (P22 — denies the hub traffic-class analysis),
//! but the plaintext the AEAD protects can itself carry a length-prefixed
//! inner marker naming what kind of thing was encrypted. [`encode_frame`]
//! is unchanged and still always emits `flags = 0` — bit 0 unset, no
//! inner-type wrapping — for callers that don't need this.
//! [`encode_frame_with_payload_type`] is the additive sibling anticipated
//! by the previous revision of this comment: it sets bit 0
//! ([`FLAG_INNER_PAYLOAD_TYPE`]) and prepends the inner header
//! (`payload_type_len (u8) ‖ payload_type_utf8 ‖ inner payload bytes`) to
//! the plaintext before sealing, so the marker rides *inside* the
//! ciphertext, not on the wire header the hub can see.
//!
//! [`decode_frame`] is unchanged: it returns the decrypted bytes as-is,
//! whatever they contain — including the raw inner header bytes if the
//! frame happens to carry one, since `decode_frame` itself has no opinion
//! about §6.5. [`decode_frame_with_payload_type`] is the paired decode
//! side: it inspects the same bit 0 this module has enforced as
//! reserved-but-unmasked since before this convention was ruled (see
//! [`tests::bit_zero_alone_does_not_trip_the_reserved_bit_check`]), and
//! when set, splits the decrypted bytes back into `(payload_type,
//! plaintext)`; when clear, it returns `(None, plaintext)` — byte-for-byte
//! the same plaintext [`decode_frame`] would have returned, which is what
//! makes a legacy (bit-0-clear) frame decode identically either way.
//! Nothing about bits 1-15 staying reserved (§6.1's "a set bit denies")
//! changes — that validation is common to both decode paths.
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
/// Bit 0 of `flags`: inner `payload_type` present (§6.5). Set by
/// [`encode_frame_with_payload_type`], never by [`encode_frame`] — see
/// module docs.
pub const FLAG_INNER_PAYLOAD_TYPE: u16 = 0x0001;
/// Bit 1 of `flags`: a sender signature (`be64(signed_at_ms) ‖ Ed25519
/// signature`) sits in front of the inner content, inside the seal. Set only
/// by [`crate::frame_sig::encode_signed_frame`]. [`decode_frame`] and
/// [`decode_frame_with_payload_type`] **still deny it** (they allow bit 0
/// only): a reader that does not verify the signature must not be handed a
/// frame whose first 72 plaintext bytes are signature material. The
/// verifying path is [`crate::frame_sig::FrameAuthenticator`].
pub const FLAG_SENDER_SIGNATURE: u16 = 0x0002;
/// §3.6: "always `0` at E1."
const EPOCH_E1: u32 = 0;

/// Fixed header length: magic(4) + version(1) + suite_id(1) + flags(2) +
/// key_id(16) + epoch(4) + nonce(24).
pub(crate) const HEADER_LEN: usize = 4 + 1 + 1 + 2 + 16 + 4 + 24;
const NONCE_OFFSET: usize = 28;
pub(crate) const NONCE_LEN: usize = 24;

/// Encode `plaintext` as a `QRE1` frame (§6.1) under `content_key`, framed
/// for `topic`/`sender_device_id` (§6.3's AAD).
///
/// A fresh 24-byte nonce is drawn from the OS CSPRNG for every call — never
/// reused, matching §6.2's ruling that random (not counter-based) nonces
/// are the only workable scheme when multiple uncoordinated writers share
/// one content key.
///
/// `flags` is always `0` — see module docs on §6.5. Use
/// [`encode_frame_with_payload_type`] when the caller has a real inner
/// `payload_type` to carry.
pub fn encode_frame(
    content_key: &SymmetricKey,
    key_id: [u8; 16],
    topic: &str,
    sender_device_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, FabricError> {
    seal_frame(content_key, key_id, topic, sender_device_id, 0, plaintext)
}

/// Encode `plaintext` as a `QRE1` frame exactly like [`encode_frame`], but
/// additionally sets `flags` bit 0 ([`FLAG_INNER_PAYLOAD_TYPE`]) and
/// prepends the §6.5 inner header — `payload_type_len (u8) ‖
/// payload_type_utf8 ‖ inner payload bytes` — to `plaintext` before it is
/// sealed. The marker therefore rides *inside* the AEAD ciphertext: the
/// wire's outer `payload_type` (a caller's separate concern, e.g.
/// `FabricClient::publish_encrypted`'s `qr.seal/box` sentinel) never
/// changes because of this.
///
/// `payload_type` must encode to at most 255 UTF-8 bytes (the inner header
/// length-prefixes it with a single `u8`); longer values are rejected
/// rather than silently truncated.
///
/// Pair with [`decode_frame_with_payload_type`] to recover
/// `(payload_type, plaintext)` on the other side.
pub fn encode_frame_with_payload_type(
    content_key: &SymmetricKey,
    key_id: [u8; 16],
    topic: &str,
    sender_device_id: &str,
    payload_type: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, FabricError> {
    let inner = join_inner_payload_type(payload_type, plaintext)?;

    seal_frame(
        content_key,
        key_id,
        topic,
        sender_device_id,
        FLAG_INNER_PAYLOAD_TYPE,
        &inner,
    )
}

/// The §6.5 inner header followed by the payload: `payload_type_len (u8) ‖
/// payload_type_utf8 ‖ plaintext`. Rejects a type over 255 UTF-8 bytes.
pub(crate) fn join_inner_payload_type(
    payload_type: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, FabricError> {
    let payload_type_bytes = payload_type.as_bytes();
    let payload_type_len: u8 = payload_type_bytes.len().try_into().map_err(|_| {
        FabricError::Protocol(
            "inner payload_type too long to length-prefix (max 255 UTF-8 bytes)".into(),
        )
    })?;

    let mut inner = Vec::with_capacity(1 + payload_type_bytes.len() + plaintext.len());
    inner.push(payload_type_len);
    inner.extend_from_slice(payload_type_bytes);
    inner.extend_from_slice(plaintext);
    Ok(inner)
}

/// Shared header-assembly and sealing path for [`encode_frame`] and
/// [`encode_frame_with_payload_type`] — the two differ only in `flags` and
/// in what they pass as `inner_plaintext` (raw plaintext vs. plaintext
/// prefixed with the §6.5 inner header).
fn seal_frame(
    content_key: &SymmetricKey,
    key_id: [u8; 16],
    topic: &str,
    sender_device_id: &str,
    flags: u16,
    inner_plaintext: &[u8],
) -> Result<Vec<u8>, FabricError> {
    seal_frame_with(content_key, key_id, topic, sender_device_id, flags, |_| {
        Ok(inner_plaintext.to_vec())
    })
}

/// [`seal_frame`] with the inner plaintext computed **from the finished
/// 52-byte header**. A sender signature (`flags` bit 1) covers the header,
/// and the header contains the nonce, so the signer has to see the header
/// before the plaintext it will seal exists; `build_inner` is that hook. For
/// the unsigned paths the closure ignores its argument and this is
/// byte-for-byte what `seal_frame` always did.
pub(crate) fn seal_frame_with(
    content_key: &SymmetricKey,
    key_id: [u8; 16],
    topic: &str,
    sender_device_id: &str,
    flags: u16,
    build_inner: impl FnOnce(&[u8]) -> Result<Vec<u8>, FabricError>,
) -> Result<Vec<u8>, FabricError> {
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

    let inner_plaintext = build_inner(&header)?;
    let aad = frame_aad(&header, topic, sender_device_id)?;
    let ciphertext = sealing::encrypt_with_nonce(content_key, &nonce, &inner_plaintext, &aad)?;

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
///
/// Returns the decrypted bytes exactly as sealed — including the raw §6.5
/// inner header, unparsed, if the frame happens to have one (`flags` bit 0
/// set). This function has no opinion about that convention; use
/// [`decode_frame_with_payload_type`] when the caller wants it split out.
///
/// **Mixed-version hazard:** a reader that calls this (or an older
/// fabric-kit, up to 0.1.30) on a frame sent with
/// `FabricClient::publish_encrypted_typed` returns the plaintext with the
/// inner header still prefixed, silently. Senders must not use the typed
/// form until every reader has moved to
/// [`decode_frame_with_payload_type`] (see the CHANGELOG).
pub fn decode_frame(
    frame: &[u8],
    content_key: &SymmetricKey,
    topic: &str,
    sender_device_id: &str,
) -> Result<Vec<u8>, FabricError> {
    let (_flags, plaintext) = decode_frame_raw(frame, content_key, topic, sender_device_id)?;
    Ok(plaintext)
}

/// The result of [`decode_frame_with_payload_type`]: the inner
/// `payload_type` token (§6.5), when the frame's `flags` bit 0 was set at
/// encode time, alongside the actual plaintext payload with the inner
/// header (if any) already stripped off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPayload {
    /// `Some` exactly when the decoded frame set `flags` bit 0
    /// ([`FLAG_INNER_PAYLOAD_TYPE`]) — i.e. it was produced by
    /// [`encode_frame_with_payload_type`], not [`encode_frame`].
    pub payload_type: Option<String>,
    /// The plaintext payload. Byte-identical to what [`decode_frame`]
    /// would return when `payload_type` is `None` (a legacy, bit-0-clear
    /// frame); with the §6.5 inner header stripped off when it is `Some`.
    pub plaintext: Vec<u8>,
}

/// Decode a `QRE1` frame and, when its `flags` bit 0
/// ([`FLAG_INNER_PAYLOAD_TYPE`]) is set, split the decrypted bytes back
/// into the §6.5 inner `payload_type` and the actual plaintext payload.
///
/// Shares every deny path with [`decode_frame`] (wrong magic/version/suite,
/// any reserved `flags` bit set, AEAD failure) — this function only adds
/// behavior for the case [`decode_frame`] is silent on: what a set bit 0
/// means. A frame with bit 0 clear decodes to `DecodedPayload {
/// payload_type: None, plaintext }`, with `plaintext` identical to what
/// [`decode_frame`] returns for the same frame — the legacy case is
/// unchanged either way.
///
/// Denies additionally when bit 0 is set but the decrypted bytes are too
/// short to contain the inner header they claim (an empty payload, or a
/// `payload_type_len` that overruns what was actually decrypted), or when
/// the claimed `payload_type` is not valid UTF-8.
pub fn decode_frame_with_payload_type(
    frame: &[u8],
    content_key: &SymmetricKey,
    topic: &str,
    sender_device_id: &str,
) -> Result<DecodedPayload, FabricError> {
    let (flags, plaintext) = decode_frame_raw(frame, content_key, topic, sender_device_id)?;
    if flags & FLAG_INNER_PAYLOAD_TYPE == 0 {
        return Ok(DecodedPayload {
            payload_type: None,
            plaintext,
        });
    }

    let (payload_type, inner_plaintext) = split_inner_payload_type(&plaintext)?;

    Ok(DecodedPayload {
        payload_type: Some(payload_type),
        plaintext: inner_plaintext,
    })
}

/// Split the §6.5 inner header — `payload_type_len (u8) ‖ payload_type_utf8 ‖
/// payload` — off decrypted bytes. Denies on an empty input, a length that
/// overruns the bytes, or a non-UTF-8 type.
pub(crate) fn split_inner_payload_type(plaintext: &[u8]) -> Result<(String, Vec<u8>), FabricError> {
    if plaintext.is_empty() {
        return Err(FabricError::Protocol(
            "QRE1 frame signals an inner payload_type (flags bit 0) but decrypted to an \
             empty payload"
                .into(),
        ));
    }
    let payload_type_len = plaintext[0] as usize;
    if plaintext.len() < 1 + payload_type_len {
        return Err(FabricError::Protocol(
            "QRE1 frame's inner payload_type length overruns the decrypted payload".into(),
        ));
    }
    let payload_type =
        String::from_utf8(plaintext[1..1 + payload_type_len].to_vec()).map_err(|_| {
            FabricError::Protocol("QRE1 frame's inner payload_type is not valid UTF-8".into())
        })?;
    Ok((payload_type, plaintext[1 + payload_type_len..].to_vec()))
}

/// Shared decode/validate path for [`decode_frame`] and
/// [`decode_frame_with_payload_type`]. Returns the validated frame's
/// `flags` alongside the decrypted bytes, exactly as sealed (no §6.5
/// interpretation here — that is each caller's own job).
fn decode_frame_raw(
    frame: &[u8],
    content_key: &SymmetricKey,
    topic: &str,
    sender_device_id: &str,
) -> Result<(u16, Vec<u8>), FabricError> {
    let opened = open_frame(
        frame,
        content_key,
        topic,
        sender_device_id,
        FLAG_INNER_PAYLOAD_TYPE,
    )?;
    Ok((opened.flags, opened.plaintext))
}

/// A frame that passed header validation and the AEAD, with the header bytes
/// the AEAD (and a sender signature) were bound to.
pub(crate) struct OpenedFrame {
    pub(crate) flags: u16,
    /// Header bytes `0..52`, exactly as received.
    pub(crate) header: [u8; HEADER_LEN],
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) plaintext: Vec<u8>,
}

/// Validate and open a frame, allowing only the `flags` bits in
/// `allowed_flags` (every other bit denies). The unsigned decode paths pass
/// [`FLAG_INNER_PAYLOAD_TYPE`]; the verifying path in
/// [`crate::frame_sig`] also passes [`FLAG_SENDER_SIGNATURE`].
pub(crate) fn open_frame(
    frame: &[u8],
    content_key: &SymmetricKey,
    topic: &str,
    sender_device_id: &str,
    allowed_flags: u16,
) -> Result<OpenedFrame, FabricError> {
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
    if flags & !allowed_flags != 0 {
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
    let header: [u8; HEADER_LEN] = frame[0..HEADER_LEN]
        .try_into()
        .expect("slice of exactly 52 bytes");
    let aad = frame_aad(&header, topic, sender_device_id)?;
    let ciphertext = &frame[HEADER_LEN..];

    let plaintext = sealing::decrypt(content_key, &nonce, ciphertext, &aad)?;
    Ok(OpenedFrame {
        flags,
        header,
        nonce,
        plaintext,
    })
}

/// §6.3's AAD: `header ‖ len16(topic) ‖ topic_utf8 ‖ len16(sender_device_id) ‖ sender_device_id_utf8`.
///
/// `header` MUST be exactly the 52-byte `QRE1` header (bytes `0..52`) — the
/// two call sites in this module both build it that way; this function does
/// not itself validate its length beyond what `extend_from_slice` implies.
pub(crate) fn frame_aad(
    header: &[u8],
    topic: &str,
    sender_device_id: &str,
) -> Result<Vec<u8>, FabricError> {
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

    // ---- §6.5 golden vectors: flags bit 0 SET and CLEAR, both directions ----

    /// Bit 0 SET: [`encode_frame_with_payload_type`] round-trips through
    /// [`decode_frame_with_payload_type`], recovering both the inner
    /// `payload_type` and the plaintext, and the wire `flags` field
    /// actually carries [`FLAG_INNER_PAYLOAD_TYPE`].
    #[test]
    fn inner_payload_type_round_trips_when_flag_bit_is_set() {
        let key = SymmetricKey::generate();
        let frame = encode_frame_with_payload_type(
            &key,
            KEY_ID,
            "account/1/topic/a",
            "dev-1",
            "qr.msg/text",
            b"hello household",
        )
        .expect("encode with payload type");

        // The wire flags field carries bit 0.
        let flags = u16::from_be_bytes([frame[6], frame[7]]);
        assert_eq!(
            flags, FLAG_INNER_PAYLOAD_TYPE,
            "encode_frame_with_payload_type must set exactly bit 0"
        );

        let decoded = decode_frame_with_payload_type(&frame, &key, "account/1/topic/a", "dev-1")
            .expect("decode with payload type");
        assert_eq!(decoded.payload_type.as_deref(), Some("qr.msg/text"));
        assert_eq!(decoded.plaintext, b"hello household");
    }

    /// Bit 0 CLEAR: an ordinary [`encode_frame`] frame decodes through
    /// [`decode_frame_with_payload_type`] with `payload_type: None` and the
    /// exact same plaintext [`decode_frame`] would return — the legacy path
    /// is unaffected by the new function existing.
    #[test]
    fn legacy_frame_decodes_with_no_inner_type_exactly_as_today() {
        let key = SymmetricKey::generate();
        let frame = encode_frame(
            &key,
            KEY_ID,
            "account/1/topic/a",
            "dev-1",
            b"hello household",
        )
        .expect("encode");

        // The wire flags field is still 0 — no behavior change to encode_frame.
        let flags = u16::from_be_bytes([frame[6], frame[7]]);
        assert_eq!(flags, 0);

        let via_decode_frame =
            decode_frame(&frame, &key, "account/1/topic/a", "dev-1").expect("decode_frame");
        let via_new_fn = decode_frame_with_payload_type(&frame, &key, "account/1/topic/a", "dev-1")
            .expect("decode_frame_with_payload_type");

        assert_eq!(via_new_fn.payload_type, None);
        assert_eq!(via_new_fn.plaintext, via_decode_frame);
        assert_eq!(via_new_fn.plaintext, b"hello household");
    }

    /// An inner `payload_type` up to 255 UTF-8 bytes is accepted; the
    /// length prefix is a single `u8`, and this pins the boundary.
    #[test]
    fn inner_payload_type_at_max_length_round_trips() {
        let key = SymmetricKey::generate();
        let payload_type = "q".repeat(255);
        let frame = encode_frame_with_payload_type(&key, KEY_ID, "t", "s", &payload_type, b"x")
            .expect("encode with max-length payload type");

        let decoded = decode_frame_with_payload_type(&frame, &key, "t", "s")
            .expect("decode with max-length payload type");
        assert_eq!(decoded.payload_type.as_deref(), Some(payload_type.as_str()));
        assert_eq!(decoded.plaintext, b"x");
    }

    /// A `payload_type` that cannot fit in the single-byte length prefix
    /// (>255 UTF-8 bytes) is rejected at encode time, not truncated.
    #[test]
    fn inner_payload_type_over_max_length_is_rejected() {
        let key = SymmetricKey::generate();
        let payload_type = "q".repeat(256);
        let result = encode_frame_with_payload_type(&key, KEY_ID, "t", "s", &payload_type, b"x");
        assert!(result.is_err());
    }

    /// [`decode_frame`] itself is unaware of §6.5: given a frame produced by
    /// [`encode_frame_with_payload_type`], it returns the decrypted bytes
    /// unparsed (inner header still attached) rather than erroring or
    /// silently stripping it — proving the two decode functions are a
    /// strict opt-in, not a hidden behavior change to the existing one.
    #[test]
    fn decode_frame_does_not_parse_the_inner_header_when_bit_is_set() {
        let key = SymmetricKey::generate();
        let frame = encode_frame_with_payload_type(&key, KEY_ID, "t", "s", "qr.msg/text", b"x")
            .expect("encode with payload type");

        let raw = decode_frame(&frame, &key, "t", "s").expect("decode_frame");
        // payload_type_len(1) ‖ "qr.msg/text"(11) ‖ "x"(1)
        assert_eq!(
            raw,
            [&[11u8], b"qr.msg/text".as_slice(), b"x".as_slice()].concat()
        );
    }
}
