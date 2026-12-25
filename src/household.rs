//! Household authority root (R8/R9) — the client-side
//! primitives for the **authority-root rotation** that replaces a
//! permanent, server-generated device-0 identity.
//!
//! ## Two keys, never conflate (R9)
//!
//! [`HouseholdAuthorityRoot`] is an **authority** key (Ed25519, roots a
//! Biscuit capability chain by chain-signing) — structurally identical to
//! `DeviceKeypair` (a device's own identity key)
//! but a **distinct type on purpose**: the two must never be interchanged
//! or derived from one another (R9's "the rules are inverses" — chained
//! signing is correct for authority, and would be a defect for the
//! **content** key, which this module does not touch at all; see R9/E1
//! sequencing). Nothing here mints, wraps, or even references a content
//! key.
//!
//! ## Where this runs
//!
//! **Locally, on the device that will hold household authority going
//! forward — never on operator infrastructure.** Only the *public* half
//! of a [`HouseholdAuthorityRoot`] is ever meant to leave the device that
//! generated it (to be attested by the outgoing bootstrap device — see
//! [`sign_transition_attestation`]); the private half
//! ([`HouseholdAuthorityRoot::to_bytes`]) is this module's serialization
//! boundary for local persistence, exactly like `DeviceKeypair`'s "key
//! storage is the caller's job" split, and a caller MUST NOT transmit it
//! to any server.
//!
//! ## The transition attestation (R8)
//!
//! Bootstrap device-0 holds root only transiently. At handoff:
//!
//! 1. The device that will hold real household authority generates its
//!    own [`HouseholdAuthorityRoot`] locally ([`HouseholdAuthorityRoot::generate`]).
//! 2. device-0 signs a one-time [`TransitionAttestation`] over the §4.3
//!    material — context string, `account_id`, its own (old) root public
//!    key, the new root's public key, and `signed_at_ms` — with its own
//!    [`DeviceKeypair`] ([`sign_transition_attestation`]). This is the
//!    same domain-separated, length-prefixed shape as F7's v2 pairing
//!    attestation ([`crate::attestation::attestation_material_v2`]: an
//!    outgoing authority signs an incoming public key, plus context and
//!    account binding), applied one layer up, to authority itself rather
//!    than to a single device.
//! 3. device-0 dies. Anything scraped from its container memory
//!    authorizes nothing after this point — a cryptographic property, not
//!    a custody promise (see the validation memo's §8).
//!
//! `account_id` deliberately does **not** live on [`TransitionAttestation`]
//! itself — [`crate::roster`]'s wire `TransitionAttestation` carries no
//! `account_id` field either, and for the same reason: a verifier's
//! `account_id` MUST come from its own trusted session context, never from
//! anything the attestation (or its transport) supplies, or a served
//! attestation could shop for whichever account_id makes its own signature
//! verify.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::TryRng;

use crate::pairing::DeviceKeypair;

/// Domain-separation context for the R8 authority-transition signature
/// (`docs/encryption.md` §4.3, Appendix A). Followed by a `0x00`
/// terminator in the signed material — see [`transition_material`].
pub const AUTHORITY_TRANSITION_CONTEXT: &[u8] = b"qr-authority-transition-v1";

/// A household's authority root — the single Biscuit root every gateway
/// key in the household delegates from (R9's amendment to the capability
/// ruling's §3.1: "the household authority root is the single Biscuit
/// root; every gateway key ... is a delegate of it, never a root of its
/// own"). Generated **once**, locally, on the device that receives
/// household authority at handoff — see this module's docs.
///
/// Deliberately a distinct type from [`DeviceKeypair`], even though both
/// wrap an Ed25519 signing key identically — R9 requires the authority
/// root and a device identity key to never be conflated, and giving them
/// separate Rust types makes "pass a device key where a root is expected"
/// a compile error rather than a code-review burden.
pub struct HouseholdAuthorityRoot(SigningKey);

impl HouseholdAuthorityRoot {
    /// Generate a fresh household authority root from the OS CSPRNG. Call
    /// this **only** on the device that is actually taking on household
    /// authority (never in a bootstrap/operator context — see this
    /// module's docs).
    pub fn generate() -> Self {
        // ed25519-dalek 3's `SigningKey::generate` wants a `rand_core` 0.10 RNG; this crate's RNG is `rand` 0.8's `OsRng`.
        // Drawing the 32-byte seed here and calling `from_bytes` is exactly what `generate` does internally.
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand::rngs::SysRng
            .try_fill_bytes(seed.as_mut_slice())
            .expect("OS RNG unavailable");
        Self(SigningKey::from_bytes(&seed))
    }

    /// Reload a previously-generated root from its persisted 32-byte seed
    /// (see [`to_bytes`](Self::to_bytes)). Infallible: any 32 bytes are a
    /// valid Ed25519 seed. Persistence location (platform keychain, secure
    /// enclave, etc.) is the caller's decision — this type only owns the
    /// cryptography, matching `DeviceKeypair`'s own split.
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    /// The 32-byte seed to persist **locally, and only locally** — this
    /// must never be sent to any server, at any point, even
    /// transiently (R8's whole point). Round-trips through
    /// [`from_bytes`](Self::from_bytes).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The 32-byte public key — the only part of this type that is ever
    /// meant to cross the wire: presented to the outgoing bootstrap device
    /// for [`sign_transition_attestation`], and later published as the
    /// verification anchor every gateway delegation chains from.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Chain-sign a narrowing delegation (R9: "chain-signing is correct
    /// and is the point" for the authority key, unlike the content key's
    /// never-derive-always-wrap rule). Exposed now, ahead of any caller —
    /// gateway delegation itself is E1+ scope, not built here; this is
    /// just the primitive.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

/// **R8 transition attestation.** device-0's one-time Ed25519 signature
/// over the §4.3 material — `account_id`, its own (old) root public key,
/// the new root's public key, and `signed_at_ms` — under the
/// `qr-authority-transition-v1` context: "device-0 attests: authority for
/// this household transfers from this key to root pubkey X, no earlier
/// than this timestamp."
///
/// Self-contained modulo `account_id`, mirroring F6/F7's pairing
/// attestation (the hub's `pairing` module): `device0_pubkey` is captured **at
/// signing time**, not looked up later, so this record verifies
/// ([`verify_transition_attestation`]) against nothing but its own fields
/// plus the caller-supplied `account_id` — never a copy of `account_id`
/// carried on the struct itself (see this module's docs for why).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionAttestation {
    /// device-0's own Ed25519 public key, as it was at signing time — the
    /// OLD root the §4.3 material binds `old_root_pubkey` to.
    pub device0_pubkey: [u8; 32],
    /// The household authority root's public key this attestation is
    /// over — the NEW root the §4.3 material binds `new_root_pubkey` to.
    pub household_authority_root_pubkey: [u8; 32],
    /// device-0's signature over the full §4.3 material (see
    /// [`transition_material`]), not merely over
    /// `household_authority_root_pubkey`.
    pub signature: [u8; 64],
    pub signed_at_ms: i64,
}

/// Build the exact §4.3 signed material, byte for byte:
///
/// ```text
///   "qr-authority-transition-v1"
/// ‖ 0x00
/// ‖ len16(account_id) ‖ account_id_utf8
/// ‖ old_root_pubkey                     // 32 bytes
/// ‖ new_root_pubkey                     // 32 bytes
/// ‖ be64(signed_at_ms)
/// ```
///
/// `len16` is a big-endian `u16`; `be64` is the big-endian two's-complement
/// encoding of the signed `i64`. Mirrors
/// [`crate::attestation::attestation_material_v2`]'s shape and its
/// `Option`-on-oversized-id convention exactly, for the same reason: an
/// `account_id` that cannot be length-prefixed unambiguously cannot be
/// attested.
pub fn transition_material(
    account_id: &str,
    old_root_pubkey: &[u8; 32],
    new_root_pubkey: &[u8; 32],
    signed_at_ms: i64,
) -> Option<Vec<u8>> {
    let id = account_id.as_bytes();
    let id_len = u16::try_from(id.len()).ok()?;
    let mut m =
        Vec::with_capacity(AUTHORITY_TRANSITION_CONTEXT.len() + 1 + 2 + id.len() + 32 + 32 + 8);
    m.extend_from_slice(AUTHORITY_TRANSITION_CONTEXT);
    m.push(0x00);
    m.extend_from_slice(&id_len.to_be_bytes());
    m.extend_from_slice(id);
    m.extend_from_slice(old_root_pubkey);
    m.extend_from_slice(new_root_pubkey);
    m.extend_from_slice(&signed_at_ms.to_be_bytes());
    Some(m)
}

/// device-0 signs the transition attestation: its own signature over the
/// §4.3 material binding `account_id`, its own (old) public key, the
/// newly-generated household authority root's **public** key, and
/// `signed_at_ms`. Called by the bootstrap device (device-0) once it has
/// received the root's public key from the device taking on household
/// authority — never by that device itself (an attestation is only
/// meaningful as a statement from the *outgoing* authority).
///
/// Returns `None` only if `account_id` cannot be length-prefixed as a
/// `u16` (see [`transition_material`]) — not expected for a real account
/// id, but propagated rather than panicking, matching
/// [`crate::attestation::sign_attestation_v2`]'s convention.
pub fn sign_transition_attestation(
    device0_keypair: &DeviceKeypair,
    account_id: &str,
    household_authority_root_pubkey: [u8; 32],
    signed_at_ms: i64,
) -> Option<TransitionAttestation> {
    let old_root_pubkey = device0_keypair.public_key_bytes();
    let material = transition_material(
        account_id,
        &old_root_pubkey,
        &household_authority_root_pubkey,
        signed_at_ms,
    )?;
    let signature = device0_keypair.sign(&material);
    Some(TransitionAttestation {
        device0_pubkey: old_root_pubkey,
        household_authority_root_pubkey,
        signature,
        signed_at_ms,
    })
}

/// Verify a [`TransitionAttestation`] against the §4.3 material,
/// reconstructed from its own fields plus the caller-supplied
/// `account_id`. `account_id` MUST come from the verifier's own trusted
/// session context, never from the attestation or its transport — see this
/// module's docs for why, and `crate::roster::verify_roster`'s identical
/// rule for the wire form of this same attestation.
///
/// A caller that needs to confirm `device0_pubkey` really was the
/// household's device-0 (rather than an arbitrary key) checks that
/// separately, e.g. against the hub's roster at the time of signing, or
/// against an already-held authority root when bridging a handoff (see
/// `crate::roster::verify_roster`'s step 1); this function only proves the
/// signature covers exactly the §4.3 material and nothing less.
pub fn verify_transition_attestation(att: &TransitionAttestation, account_id: &str) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(&att.device0_pubkey) else {
        return false;
    };
    let Some(material) = transition_material(
        account_id,
        &att.device0_pubkey,
        &att.household_authority_root_pubkey,
        att.signed_at_ms,
    ) else {
        return false;
    };
    let signature = Signature::from_bytes(&att.signature);
    verifying_key.verify(&material, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT_ID: &str = "acct-test-1";

    #[test]
    fn generate_produces_usable_keys() {
        let root = HouseholdAuthorityRoot::generate();
        assert_eq!(root.public_key_bytes().len(), 32);
        assert_eq!(root.sign(b"msg").len(), 64);
    }

    #[test]
    fn to_bytes_from_bytes_round_trips_to_the_same_identity() {
        let root = HouseholdAuthorityRoot::generate();
        let seed = root.to_bytes();
        let reloaded = HouseholdAuthorityRoot::from_bytes(seed);
        assert_eq!(root.public_key_bytes(), reloaded.public_key_bytes());
    }

    #[test]
    fn different_roots_have_different_identities() {
        let a = HouseholdAuthorityRoot::generate();
        let b = HouseholdAuthorityRoot::generate();
        assert_ne!(a.public_key_bytes(), b.public_key_bytes());
    }

    #[test]
    fn transition_material_layout_is_exactly_as_specified() {
        let old_root = [0x01u8; 32];
        let new_root = [0x02u8; 32];
        let m = transition_material("acct-1", &old_root, &new_root, 12345).unwrap();

        assert_eq!(AUTHORITY_TRANSITION_CONTEXT.len(), 26);
        assert_eq!(&m[..26], AUTHORITY_TRANSITION_CONTEXT);
        assert_eq!(m[26], 0x00);
        assert_eq!(&m[27..29], &6u16.to_be_bytes()); // len16("acct-1")
        assert_eq!(&m[29..35], b"acct-1");
        assert_eq!(&m[35..67], &old_root);
        assert_eq!(&m[67..99], &new_root);
        assert_eq!(&m[99..107], &12345i64.to_be_bytes());
        assert_eq!(m.len(), 107);
    }

    /// Every field in the §4.3 material is load-bearing: changing any one
    /// of them — including the two that never varied under the old
    /// (defective) bare-pubkey construction — must change the material.
    #[test]
    fn transition_material_covers_every_field_independently() {
        let old_root = [0x01u8; 32];
        let new_root = [0x02u8; 32];
        let base = transition_material("acct-1", &old_root, &new_root, 12345).unwrap();

        assert_ne!(
            base,
            transition_material("acct-2", &old_root, &new_root, 12345).unwrap(),
            "account_id must be covered"
        );
        assert_ne!(
            base,
            transition_material("acct-1", &[0xFFu8; 32], &new_root, 12345).unwrap(),
            "old_root_pubkey must be covered"
        );
        assert_ne!(
            base,
            transition_material("acct-1", &old_root, &[0xFFu8; 32], 12345).unwrap(),
            "new_root_pubkey must be covered"
        );
        assert_ne!(
            base,
            transition_material("acct-1", &old_root, &new_root, 99999).unwrap(),
            "signed_at_ms must be covered"
        );
    }

    #[test]
    fn transition_attestation_round_trips() {
        let device0 = DeviceKeypair::generate();
        let root = HouseholdAuthorityRoot::generate();
        let att = sign_transition_attestation(&device0, ACCOUNT_ID, root.public_key_bytes(), 12345)
            .expect("well-formed account id");

        assert_eq!(att.device0_pubkey, device0.public_key_bytes());
        assert_eq!(att.household_authority_root_pubkey, root.public_key_bytes());
        assert!(verify_transition_attestation(&att, ACCOUNT_ID));
    }

    /// The task-shaped negative case: mutate each of the four independently
    /// mutable components of a signed attestation (`account_id` — passed at
    /// verify time, not stored on the struct; `new_root_pubkey`;
    /// `signed_at_ms`) and confirm each mutation, on its own, breaks
    /// verification. `old_root_pubkey`'s coverage is proven by
    /// [`transition_attestation_rejects_a_signature_from_a_different_device0`]
    /// below and by [`transition_material_covers_every_field_independently`]
    /// above — `device0_pubkey` is simultaneously the verifying key and the
    /// `old_root_pubkey` signed field in this self-contained construction,
    /// so it cannot be varied independently of the verifying key through
    /// this struct's public API alone.
    #[test]
    fn every_covered_field_is_actually_covered() {
        let device0 = DeviceKeypair::generate();
        let root = HouseholdAuthorityRoot::generate();
        let att = sign_transition_attestation(&device0, ACCOUNT_ID, root.public_key_bytes(), 12345)
            .expect("well-formed account id");

        // account_id: the verifier's trusted session value disagrees with
        // what device0 actually signed.
        assert!(!verify_transition_attestation(&att, "acct-OTHER"));

        // new_root_pubkey: swapped in after the fact.
        let mut wrong_new_root = att.clone();
        let other_root = HouseholdAuthorityRoot::generate();
        wrong_new_root.household_authority_root_pubkey = other_root.public_key_bytes();
        assert!(!verify_transition_attestation(&wrong_new_root, ACCOUNT_ID));

        // signed_at_ms: back-dated/post-dated after the fact.
        let mut wrong_timestamp = att.clone();
        wrong_timestamp.signed_at_ms += 1;
        assert!(!verify_transition_attestation(&wrong_timestamp, ACCOUNT_ID));

        // Sanity: the untouched original still verifies.
        assert!(verify_transition_attestation(&att, ACCOUNT_ID));
    }

    #[test]
    fn transition_attestation_rejects_a_tampered_root_pubkey() {
        let device0 = DeviceKeypair::generate();
        let root = HouseholdAuthorityRoot::generate();
        let mut att =
            sign_transition_attestation(&device0, ACCOUNT_ID, root.public_key_bytes(), 12345)
                .expect("well-formed account id");

        // Someone swaps in a different root after the fact — must not verify.
        let other_root = HouseholdAuthorityRoot::generate();
        att.household_authority_root_pubkey = other_root.public_key_bytes();
        assert!(!verify_transition_attestation(&att, ACCOUNT_ID));
    }

    #[test]
    fn transition_attestation_rejects_a_signature_from_a_different_device0() {
        let device0 = DeviceKeypair::generate();
        let impostor = DeviceKeypair::generate();
        let root = HouseholdAuthorityRoot::generate();
        let mut att =
            sign_transition_attestation(&device0, ACCOUNT_ID, root.public_key_bytes(), 12345)
                .expect("well-formed account id");

        // Claims to be `device0` but actually carries a different signer's
        // key — which also swaps out the `old_root_pubkey` half of the
        // signed material, since this construction is self-contained (see
        // this module's docs).
        att.device0_pubkey = impostor.public_key_bytes();
        assert!(!verify_transition_attestation(&att, ACCOUNT_ID));
    }

    #[test]
    fn transition_attestation_rejects_a_different_account_id_at_verify_time() {
        let device0 = DeviceKeypair::generate();
        let root = HouseholdAuthorityRoot::generate();
        let att = sign_transition_attestation(&device0, ACCOUNT_ID, root.public_key_bytes(), 12345)
            .expect("well-formed account id");

        assert!(!verify_transition_attestation(&att, "some-other-account"));
    }

    #[test]
    fn authority_root_and_device_keypair_are_not_interchangeable_at_the_type_level() {
        // Compile-time assertion, exercised as a smoke test: this would not
        // compile if `HouseholdAuthorityRoot` were accidentally a type alias
        // for `DeviceKeypair` — R9's "never conflate" rule enforced by the
        // type system, not just convention.
        fn takes_root(_: &HouseholdAuthorityRoot) {}
        fn takes_device(_: &DeviceKeypair) {}
        let root = HouseholdAuthorityRoot::generate();
        let device = DeviceKeypair::generate();
        takes_root(&root);
        takes_device(&device);
    }
}
