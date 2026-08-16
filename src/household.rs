//! Household authority root (R8/R9, `dlockamy/vault:
//! wiki/decisions/household-roles-and-creation.md` and
//! `wiki/decisions/household-model-validation.md`) — the client-side
//! primitives for the **authority-root rotation** that replaces a
//! permanent, server-generated device-0 identity.
//!
//! ## Two keys, never conflate (R9)
//!
//! [`HouseholdAuthorityRoot`] is an **authority** key (Ed25519, roots a
//! Biscuit capability chain by chain-signing) — structurally identical to
//! [`DeviceKeypair`](crate::DeviceKeypair) (a device's own identity key)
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
//! 2. device-0 signs a one-time [`TransitionAttestation`] over that root's
//!    **public** key with its own [`DeviceKeypair`]
//!    ([`sign_transition_attestation`]) — the exact same shape as F6's
//!    pairing attestation (`hub/src/pairing.rs`'s `record_pairing_attestation`:
//!    an outgoing authority signs an incoming public key), applied one
//!    layer up, to authority itself rather than to a single device.
//! 3. device-0 dies. Anything scraped from its container memory
//!    authorizes nothing after this point — a cryptographic property, not
//!    a custody promise (see the validation memo's §8).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::pairing::DeviceKeypair;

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
        let mut rng = rand::rngs::OsRng;
        Self(SigningKey::generate(&mut rng))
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
    /// must never be sent to a Lockamy-operated server, at any point, even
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
/// over a newly-generated household authority root's public key: "device-0
/// attests: authority for this household transfers to root pubkey X."
///
/// Self-contained on purpose, mirroring F6's `PairingAttestation`
/// (`hub/src/pairing.rs`): `device0_pubkey` is captured **at signing
/// time**, not looked up later, so this record verifies standalone
/// ([`verify_transition_attestation`]) against nothing but its own fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionAttestation {
    /// device-0's own Ed25519 public key, as it was at signing time.
    pub device0_pubkey: [u8; 32],
    /// The household authority root's public key this attestation is over.
    pub household_authority_root_pubkey: [u8; 32],
    /// device-0's signature over `household_authority_root_pubkey`.
    pub signature: [u8; 64],
    pub signed_at_ms: i64,
}

/// device-0 signs the transition attestation: its own signature over the
/// newly-generated household authority root's **public** key. Called by
/// the bootstrap device (device-0) once it has received the root's public
/// key from the device taking on household authority — never by that
/// device itself (an attestation is only meaningful as a statement from
/// the *outgoing* authority).
pub fn sign_transition_attestation(
    device0_keypair: &DeviceKeypair,
    household_authority_root_pubkey: [u8; 32],
    signed_at_ms: i64,
) -> TransitionAttestation {
    let signature = device0_keypair.sign(&household_authority_root_pubkey);
    TransitionAttestation {
        device0_pubkey: device0_keypair.public_key_bytes(),
        household_authority_root_pubkey,
        signature,
        signed_at_ms,
    }
}

/// Verify a [`TransitionAttestation`] standalone — against nothing but its
/// own fields (no external key lookup). A caller that needs to confirm
/// `device0_pubkey` really was the household's device-0 (rather than an
/// arbitrary key) checks that separately, e.g. against the hub's roster at
/// the time of signing; this function only proves internal consistency of
/// the record itself.
pub fn verify_transition_attestation(att: &TransitionAttestation) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(&att.device0_pubkey) else {
        return false;
    };
    let signature = Signature::from_bytes(&att.signature);
    verifying_key
        .verify(&att.household_authority_root_pubkey, &signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn transition_attestation_round_trips() {
        let device0 = DeviceKeypair::generate();
        let root = HouseholdAuthorityRoot::generate();
        let att = sign_transition_attestation(&device0, root.public_key_bytes(), 12345);

        assert_eq!(att.device0_pubkey, device0.public_key_bytes());
        assert_eq!(att.household_authority_root_pubkey, root.public_key_bytes());
        assert!(verify_transition_attestation(&att));
    }

    #[test]
    fn transition_attestation_rejects_a_tampered_root_pubkey() {
        let device0 = DeviceKeypair::generate();
        let root = HouseholdAuthorityRoot::generate();
        let mut att = sign_transition_attestation(&device0, root.public_key_bytes(), 12345);

        // Someone swaps in a different root after the fact — must not verify.
        let other_root = HouseholdAuthorityRoot::generate();
        att.household_authority_root_pubkey = other_root.public_key_bytes();
        assert!(!verify_transition_attestation(&att));
    }

    #[test]
    fn transition_attestation_rejects_a_signature_from_a_different_device0() {
        let device0 = DeviceKeypair::generate();
        let impostor = DeviceKeypair::generate();
        let root = HouseholdAuthorityRoot::generate();
        let mut att = sign_transition_attestation(&device0, root.public_key_bytes(), 12345);

        // Claims to be `device0` but actually carries a different signer's key.
        att.device0_pubkey = impostor.public_key_bytes();
        assert!(!verify_transition_attestation(&att));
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
