//! The pairing attestation — v1 and v2 (`quickring.me: docs/encryption.md`
//! §5.3, "F7").
//!
//! An attestation is the approving device's Ed25519 signature over a new
//! device's key material. It is what turns a roster from "whatever the hub
//! says" into a chain of device-signed statements, and it is the only thing
//! tying a device's keys back to a human's approve tap.
//!
//! ## Why there are two versions
//!
//! **v1** signs the bare 32-byte Ed25519 identity key — no context string,
//! no length prefix. It covers the identity key and nothing else. That was
//! survivable while `new_device_pubkey` was the only 32-byte signature
//! material in the system. It stops being survivable the moment a second
//! one exists (the X25519 sealing key), because an undomain-separated
//! signature made for one purpose can be presented as a signature for the
//! other.
//!
//! **v2** ([`attestation_material_v2`]) fixes both problems at once: it
//! covers the sealing key, and it is domain-separated and
//! length-prefixed.
//!
//! ## The rule that matters at the call site
//!
//! **A v1 attestation means no sealing-key attestation exists — absent,
//! not degraded** (`encryption.md` §5.4). A v1-attested device is not a
//! wrap target. Do not fall back to a hub-served sealing key, do not fall
//! back to plaintext, and do not "try anyway" on an attestation version
//! this code does not recognize. v1 attestations also cannot be upgraded:
//! the approver signed material that did not contain the sealing key and
//! cannot be asked to re-sign the past.
//!
//! ## v1 is verify-only (S1 ruling 10, 2026-11-26)
//!
//! Nothing in this crate produces a v1 attestation any more:
//! [`crate::client::FabricClient::pair_approve`] refuses a claim with no
//! sealing key ([`crate::FabricError::PairingFormatRetired`]), and the hub
//! rejects such a claim at CLAIM. The v1 material function and the v1 branch of
//! the roster verifier stay so that devices paired in the v1 era keep
//! verifying as roster entries (identity key only, no sealing key, not a
//! frame sender, not a wrap target). Re-pairing replaces such a device with a
//! v2 one.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::pairing::DeviceKeypair;

/// Domain-separation context for a v2 pairing attestation
/// (`encryption.md` Appendix A). 17 ASCII bytes, always followed by a
/// `0x00` terminator in the signed material.
pub const PAIR_ATTEST_V2_CONTEXT: &[u8] = b"qr-pair-attest-v2";

/// Build the v2 attestation material, byte for byte:
///
/// ```text
///   "qr-pair-attest-v2"
/// ‖ 0x00
/// ‖ len16(new_device_id) ‖ new_device_id_utf8
/// ‖ new_device_ed25519_pubkey            // 32 bytes
/// ‖ new_device_x25519_pubkey             // 32 bytes
/// ‖ be64(signed_at_ms)
/// ```
///
/// `len16` is a big-endian `u16`; `be64` is the big-endian
/// two's-complement encoding of the signed `i64`. Every variable-length
/// field is length-prefixed, so no two distinct inputs can produce the same
/// material.
///
/// The fixed-size array parameters are the point: there is no way to call
/// this with a mis-sized or absent key, so there is no code path in which a
/// caller pads one to make a signature happen.
pub fn attestation_material_v2(
    new_device_id: &str,
    new_device_ed25519_pubkey: &[u8; 32],
    new_device_x25519_pubkey: &[u8; 32],
    signed_at_ms: i64,
) -> Option<Vec<u8>> {
    let id = new_device_id.as_bytes();
    // A device id that cannot be length-prefixed unambiguously cannot be
    // attested. Real ids are 36-byte UUIDs; this is a guard, not a case.
    let id_len = u16::try_from(id.len()).ok()?;

    let mut m = Vec::with_capacity(PAIR_ATTEST_V2_CONTEXT.len() + 1 + 2 + id.len() + 32 + 32 + 8);
    m.extend_from_slice(PAIR_ATTEST_V2_CONTEXT);
    m.push(0x00);
    m.extend_from_slice(&id_len.to_be_bytes());
    m.extend_from_slice(id);
    m.extend_from_slice(new_device_ed25519_pubkey);
    m.extend_from_slice(new_device_x25519_pubkey);
    m.extend_from_slice(&signed_at_ms.to_be_bytes());
    Some(m)
}

/// Sign a v2 attestation with the **approving** device's identity key.
///
/// `signed_at_ms` is inside the signed material, so the approver chooses it
/// and sends it alongside the signature (`TPairApprove.signed_at_ms`). It
/// cannot be filled in later by the hub without invalidating the signature,
/// which is the entire reason it travels on the wire.
pub fn sign_attestation_v2(
    approver_identity: &DeviceKeypair,
    new_device_id: &str,
    new_device_ed25519_pubkey: &[u8; 32],
    new_device_x25519_pubkey: &[u8; 32],
    signed_at_ms: i64,
) -> Option<[u8; 64]> {
    let material = attestation_material_v2(
        new_device_id,
        new_device_ed25519_pubkey,
        new_device_x25519_pubkey,
        signed_at_ms,
    )?;
    Some(approver_identity.sign(&material))
}

/// Verify a v2 attestation against the approver's public key.
///
/// Returns `false` for every structural problem as well as every invalid
/// signature — a caller only ever needs "does this attestation check out",
/// and every "no" has the same consequence: the device is not a wrap
/// target.
///
/// This verifies **one link**. It says nothing about whether the approver
/// itself chains back to the household authority root; that check is the
/// caller's and is not optional.
pub fn verify_attestation_v2(
    approver_pubkey: &[u8; 32],
    signature: &[u8; 64],
    new_device_id: &str,
    new_device_ed25519_pubkey: &[u8; 32],
    new_device_x25519_pubkey: &[u8; 32],
    signed_at_ms: i64,
) -> bool {
    let Some(material) = attestation_material_v2(
        new_device_id,
        new_device_ed25519_pubkey,
        new_device_x25519_pubkey,
        signed_at_ms,
    ) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(approver_pubkey) else {
        return false;
    };
    key.verify(&material, &Signature::from_bytes(signature))
        .is_ok()
}

/// The **v1** material: the bare identity public key, with no domain
/// separation at all.
///
/// Present so that a v1 attestation already on file stays verifiable, and
/// so that the difference between the two constructions is written down in
/// code rather than remembered. **Verify-only**: nothing signs this material
/// any more (S1 ruling 10), and nothing should.
pub fn attestation_material_v1(new_device_ed25519_pubkey: &[u8; 32]) -> Vec<u8> {
    new_device_ed25519_pubkey.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The conformance vector published in `quickring.me`'s protocol.md,
    /// and pinned identically in `quickring/hub`. Two independent
    /// implementations agreeing with one published vector is what keeps
    /// them from drifting apart; a change here is a change to the wire.
    const KAT_DEVICE_ID: &str = "0191d2c8-0000-7000-8000-000000000001";
    const KAT_SIGNED_AT_MS: i64 = 1_755_300_000_000;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn v2_material_matches_the_published_conformance_vector() {
        use sha2::{Digest, Sha256};
        let m = attestation_material_v2(KAT_DEVICE_ID, &[0x01; 32], &[0x02; 32], KAT_SIGNED_AT_MS)
            .expect("well-formed");
        assert_eq!(m.len(), 128);
        assert_eq!(
            hex(&Sha256::digest(&m)),
            "0b622adde23708d5569aa4cd78e1b2ef85c19a61f9c5af3baa1596261c50f602"
        );
    }

    #[test]
    fn v2_material_layout_is_exactly_as_specified() {
        let ed = [0x01u8; 32];
        let x = [0x02u8; 32];
        let m = attestation_material_v2(KAT_DEVICE_ID, &ed, &x, KAT_SIGNED_AT_MS).unwrap();
        assert_eq!(&m[..17], b"qr-pair-attest-v2");
        assert_eq!(m[17], 0x00);
        assert_eq!(&m[18..20], &36u16.to_be_bytes());
        assert_eq!(&m[20..56], KAT_DEVICE_ID.as_bytes());
        assert_eq!(&m[56..88], &ed);
        assert_eq!(&m[88..120], &x);
        assert_eq!(&m[120..128], &KAT_SIGNED_AT_MS.to_be_bytes());
    }

    #[test]
    fn v2_is_never_confusable_with_v1_material() {
        let ed = [0x01u8; 32];
        let v1 = attestation_material_v1(&ed);
        let v2 = attestation_material_v2("d", &ed, &[0x02; 32], 1).unwrap();
        assert_eq!(v1, ed.to_vec());
        assert_ne!(v1, v2);
        assert!(v2.starts_with(PAIR_ATTEST_V2_CONTEXT));
    }

    #[test]
    fn sign_then_verify_round_trips() {
        let approver = DeviceKeypair::generate();
        let ed = [0x11u8; 32];
        let x = [0x22u8; 32];
        let sig = sign_attestation_v2(&approver, KAT_DEVICE_ID, &ed, &x, KAT_SIGNED_AT_MS).unwrap();
        assert!(verify_attestation_v2(
            &approver.public_key_bytes(),
            &sig,
            KAT_DEVICE_ID,
            &ed,
            &x,
            KAT_SIGNED_AT_MS
        ));
    }

    /// The substitution F7 exists to prevent: an attacker swaps the sealing
    /// key, everything else stays identical, and the approver's signature
    /// must stop verifying.
    #[test]
    fn a_substituted_sealing_key_fails_verification() {
        let approver = DeviceKeypair::generate();
        let ed = [0x11u8; 32];
        let x = [0x22u8; 32];
        let sig = sign_attestation_v2(&approver, KAT_DEVICE_ID, &ed, &x, KAT_SIGNED_AT_MS).unwrap();
        assert!(!verify_attestation_v2(
            &approver.public_key_bytes(),
            &sig,
            KAT_DEVICE_ID,
            &ed,
            &[0xFF; 32], // attacker-chosen sealing key
            KAT_SIGNED_AT_MS
        ));
    }

    #[test]
    fn every_covered_field_is_actually_covered() {
        let approver = DeviceKeypair::generate();
        let ed = [0x11u8; 32];
        let x = [0x22u8; 32];
        let sig = sign_attestation_v2(&approver, KAT_DEVICE_ID, &ed, &x, KAT_SIGNED_AT_MS).unwrap();
        let pk = approver.public_key_bytes();

        // device id
        assert!(!verify_attestation_v2(
            &pk,
            &sig,
            "some-other-device",
            &ed,
            &x,
            KAT_SIGNED_AT_MS
        ));
        // identity key
        assert!(!verify_attestation_v2(
            &pk,
            &sig,
            KAT_DEVICE_ID,
            &[0x33; 32],
            &x,
            KAT_SIGNED_AT_MS
        ));
        // timestamp
        assert!(!verify_attestation_v2(
            &pk,
            &sig,
            KAT_DEVICE_ID,
            &ed,
            &x,
            KAT_SIGNED_AT_MS + 1
        ));
        // a different approver
        let other = DeviceKeypair::generate();
        assert!(!verify_attestation_v2(
            &other.public_key_bytes(),
            &sig,
            KAT_DEVICE_ID,
            &ed,
            &x,
            KAT_SIGNED_AT_MS
        ));
    }

    #[test]
    fn length_prefix_prevents_a_device_id_collision() {
        let ed = [0x11u8; 32];
        let x = [0x22u8; 32];
        assert_ne!(
            attestation_material_v2("ab", &ed, &x, 1).unwrap(),
            attestation_material_v2("a", &ed, &x, 1).unwrap()
        );
    }
}
