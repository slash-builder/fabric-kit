//! Device fingerprints — the string a human compares during pairing.
//!
//! `protocol.md`'s own words: the fingerprint shown on the existing device
//! during APPROVE is "the user's last line of defence against a
//! hub-mediated attacker." That makes its construction a security
//! primitive, not a display detail, and it lives here — in the shared SDK —
//! rather than in each client, so Courier and the gateway cannot drift into
//! showing two different strings for the same device.
//!
//! ## Two constructions, and why both exist
//!
//! **v2 ([`device_fingerprint`])** is the one F7 requires
//! (`quickring.me: docs/encryption.md` §5.5). It covers **both** of a
//! device's public keys — the Ed25519 identity key and the X25519 sealing
//! key — so that the thing the human compares is the thing the approver's
//! signature covers. A fingerprint over only the identity key, in a world
//! where the sealing key is what a content key gets wrapped to, checks the
//! wrong half.
//!
//! ```text
//! fingerprint = SHA-256(
//!       "qr-device-fingerprint-v1" ‖ 0x00
//!     ‖ ed25519_pubkey ‖ x25519_pubkey
//! )  →  first 20 bytes, RFC 4648 base32 (uppercase, unpadded),
//!       rendered in groups of 4
//! ```
//!
//! **v1 ([`identity_only_fingerprint`])** is the legacy grouped-hex
//! rendering over the identity key alone. It is kept for exactly one
//! reason: a device that has no sealing key **cannot** have a v2
//! fingerprint computed for it. There is nothing to hash in the second
//! position, and substituting zeros would make every such device display
//! the *same* string — a fingerprint collision manufactured by the code
//! that is supposed to prevent one. So a device with no sealing key is a v1
//! pairing and is displayed as one, honestly.
//!
//! **Never pad, zero-fill, or otherwise manufacture a sealing key to force
//! a v2 fingerprint.** That is why [`device_fingerprint`] takes a
//! `&[u8; 32]` and not a slice with a length check bolted on: there is no
//! way to call it without having a real key.

use sha2::{Digest, Sha256};

/// Domain-separation context for the v2 fingerprint
/// (`encryption.md` Appendix A). Followed by a `0x00` terminator in the
/// hashed material.
pub const DEVICE_FINGERPRINT_CONTEXT: &[u8] = b"qr-device-fingerprint-v1";

/// How much of the digest is shown. 20 bytes is 160 bits, which is 32
/// base32 characters exactly — no padding, and no partial final group.
///
/// **Known spec ambiguity, recorded rather than silently resolved:**
/// `encryption.md` §5.5 says "first 20 bytes, rendered as 8 groups of 5
/// base32 characters." Those two halves disagree — 8 groups of 5 is 40
/// characters, which is 25 bytes, not 20. This implementation follows the
/// explicit byte count, because that is the security parameter, and groups
/// the resulting 32 characters into 8 groups of 4. If the intent was 200
/// bits, changing this constant to 25 is the whole change — but it alters
/// a string humans compare, so it is a decision, not a tweak.
const FINGERPRINT_BYTES: usize = 20;

/// Characters per display group.
const GROUP: usize = 4;

/// RFC 4648 base32 alphabet, uppercase. Deliberately hand-rolled rather
/// than pulling a crate: it is nine lines, it has a published test vector,
/// and a fingerprint's encoding is not somewhere to inherit a surprise.
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The **v2** fingerprint (`encryption.md` §5.5) — over both keys.
///
/// This is what MUST be shown during APPROVE for any device that has a
/// sealing key, on both screens, for the human to compare.
pub fn device_fingerprint(ed25519_pubkey: &[u8; 32], x25519_pubkey: &[u8; 32]) -> String {
    render(&device_fingerprint_bytes(ed25519_pubkey, x25519_pubkey))
}

/// The raw truncated digest behind [`device_fingerprint`], for callers that
/// need to compare fingerprints programmatically rather than render one.
/// Comparing these bytes is not a substitute for the human comparison —
/// two devices that only ever compare over the hub are comparing whatever
/// the hub told them.
pub fn device_fingerprint_bytes(
    ed25519_pubkey: &[u8; 32],
    x25519_pubkey: &[u8; 32],
) -> [u8; FINGERPRINT_BYTES] {
    let mut h = Sha256::new();
    h.update(DEVICE_FINGERPRINT_CONTEXT);
    h.update([0x00]);
    h.update(ed25519_pubkey);
    h.update(x25519_pubkey);
    let digest = h.finalize();
    let mut out = [0u8; FINGERPRINT_BYTES];
    out.copy_from_slice(&digest[..FINGERPRINT_BYTES]);
    out
}

/// The legacy **v1** rendering: grouped uppercase hex over the first 8
/// bytes of the identity key alone.
///
/// Use only for a device that has no sealing key. It says nothing about a
/// sealing key, because there isn't one — which is exactly the fact the
/// UI should be conveying about such a device.
pub fn identity_only_fingerprint(ed25519_pubkey: &[u8; 32]) -> String {
    let hex: String = ed25519_pubkey[..8]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    hex.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Render a fingerprint the way the human sees it: base32, uppercase,
/// unpadded, in groups of [`GROUP`].
fn render(bytes: &[u8]) -> String {
    let encoded = base32_encode(bytes);
    encoded
        .as_bytes()
        .chunks(GROUP)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// RFC 4648 base32, uppercase, **unpadded**. Input lengths that are a
/// multiple of 5 bytes need no padding at all; 20 bytes is such a length,
/// so no `=` ever appears in a v2 fingerprint.
fn base32_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(5) * 8);
    let mut buffer: u16 = 0;
    let mut bits: u8 = 0;
    for &byte in input {
        buffer = (buffer << 8) | byte as u16;
        bits += 8;
        while bits >= 5 {
            let idx = ((buffer >> (bits - 5)) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The conformance vector published in `quickring.me`'s protocol.md.
    /// This is not a regression test on an implementation detail — it is
    /// the published contract every binding must reproduce. If this test
    /// needs changing, the wire changed.
    #[test]
    fn matches_the_published_conformance_vector() {
        let ed = [0x01u8; 32];
        let x = [0x02u8; 32];
        assert_eq!(
            device_fingerprint(&ed, &x),
            "JMCQ VBQD JJHJ HDZI NA37 OVDU 6SW2 T4NV"
        );
    }

    #[test]
    fn base32_matches_rfc_4648_test_vectors() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn v2_fingerprint_is_exactly_eight_groups_of_four() {
        let fp = device_fingerprint(&[7u8; 32], &[9u8; 32]);
        let groups: Vec<&str> = fp.split(' ').collect();
        assert_eq!(groups.len(), 8);
        assert!(groups.iter().all(|g| g.len() == 4));
        assert!(
            !fp.contains('='),
            "20 bytes is a whole number of base32 groups -- padding would mean a bug"
        );
        assert!(fp
            .chars()
            .all(|c| c == ' ' || BASE32_ALPHABET.contains(&(c as u8))));
    }

    /// The whole point of F7 at the display layer: swapping the sealing key
    /// must change what the human is asked to compare. If it did not, the
    /// fingerprint would still be checking only half the material the
    /// approver signs.
    #[test]
    fn changing_either_key_changes_the_fingerprint() {
        let ed = [1u8; 32];
        let x = [2u8; 32];
        let base = device_fingerprint(&ed, &x);
        assert_ne!(base, device_fingerprint(&[3u8; 32], &x));
        assert_ne!(base, device_fingerprint(&ed, &[4u8; 32]));
    }

    /// Domain separation, checked rather than assumed: the fingerprint is
    /// a hash of *prefixed* material, so it can never coincide with a hash
    /// of the bare keys that some other part of the system might produce.
    #[test]
    fn fingerprint_material_is_domain_separated() {
        let ed = [1u8; 32];
        let x = [2u8; 32];
        let mut bare = Sha256::new();
        bare.update(ed);
        bare.update(x);
        let bare = bare.finalize();
        assert_ne!(&device_fingerprint_bytes(&ed, &x)[..], &bare[..20]);
    }

    /// The two constructions must never be confusable in the UI: they are
    /// different alphabets, different lengths, and different groupings.
    #[test]
    fn v1_and_v2_renderings_are_visibly_different() {
        let ed = [0xABu8; 32];
        let v1 = identity_only_fingerprint(&ed);
        let v2 = device_fingerprint(&ed, &[0xCDu8; 32]);
        assert_eq!(v1, "ABAB ABAB ABAB ABAB");
        assert_ne!(v1, v2);
        assert!(v1.len() < v2.len());
    }
}
