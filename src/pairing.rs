//! Pairing-token primitives (QR-48-50): a device's Ed25519 identity keypair
//! and the signature it produces for `TPair(APPROVE)`.
//!
//! The wire flow itself (`TPair`/`RPair`/`DPairClaim`/`DPairResult`) lives
//! in `client.rs`, alongside `publish`/`subscribe` — this module stays the
//! crypto primitive, matching this file's original scope note ("generate,
//! parse, validate"). See `client.rs`'s `pair_initiate`/`pair_approve`/
//! `pair_claim` for the actual network calls that use this type.
//!
//! ## Algorithm
//!
//! Ed25519, matching `quickring/hub`'s own implementation choice
//! (`hub/src/pairing.rs`) — protocol.md itself pins no algorithm
//! ("signature over `new_device_pubkey` by an existing-device signing
//! key"), so this has to agree with whatever the hub actually verifies
//! against, not just be internally self-consistent.
//!
//! ## Key storage is the caller's job
//!
//! This type owns the cryptography only. Where the 32-byte seed actually
//! lives at rest — Keychain on macOS/iOS, Android Keystore, or a plain file
//! for a headless agent — is a platform/application decision this
//! brand-neutral SDK has no business making.
//! [`to_bytes`](DeviceKeypair::to_bytes)/[`from_bytes`](DeviceKeypair::from_bytes)
//! are the serialization boundary for that.

use ed25519_dalek::{Signer, SigningKey};

/// protocol.md: "The pair session expires after 60 seconds."
pub const PAIRING_SESSION_TTL_SECONDS: u64 = 60;

/// A device's Ed25519 identity keypair — the trust anchor pairing
/// establishes. Every device needs exactly one, generated once (at first
/// pairing, in either role):
/// - **New device** (`TPair(CLAIM)`): generates one and presents the public
///   half as `new_device_pubkey`. The hub registers it as this device's
///   permanent trust anchor once an existing device approves.
/// - **Existing device** (`TPair(APPROVE)`): needs its *own* keypair — from
///   when it was itself paired — on hand to sign the claimed device's
///   pubkey. A device that has never itself completed a pairing (e.g. a
///   `StaticCreds` dev/test account) has nothing to sign with; see
///   `hub/src/pairing.rs`'s docs on the device-0/bootstrap gap for why
///   that's a real, not-yet-closed precondition, not a bug here.
pub struct DeviceKeypair(SigningKey);

impl DeviceKeypair {
    /// Generate a fresh keypair from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut rng = rand::rngs::OsRng;
        Self(SigningKey::generate(&mut rng))
    }

    /// Reload a previously-generated keypair from its persisted 32-byte
    /// seed (see [`to_bytes`](Self::to_bytes)). Infallible: any 32 bytes
    /// are a valid Ed25519 seed.
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    /// The 32-byte seed to persist. Round-trips through
    /// [`from_bytes`](Self::from_bytes).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The 32-byte public key — sent as `TPair(CLAIM).new_device_pubkey`,
    /// or displayed as a fingerprint for the human-verification step
    /// `TPair(APPROVE)` exists to protect.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Sign `message` (in practice, always the claimed device's pubkey
    /// bytes — see `client.rs::pair_approve`) with this device's own key,
    /// for `TPair(APPROVE).signature`.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_produces_usable_keys() {
        let kp = DeviceKeypair::generate();
        assert_eq!(kp.public_key_bytes().len(), 32);
        assert_eq!(kp.sign(b"msg").len(), 64);
    }

    #[test]
    fn to_bytes_from_bytes_round_trips_to_the_same_identity() {
        let kp = DeviceKeypair::generate();
        let seed = kp.to_bytes();
        let reloaded = DeviceKeypair::from_bytes(seed);
        assert_eq!(kp.public_key_bytes(), reloaded.public_key_bytes());
        // Same key must produce the same signature for the same message
        // (Ed25519 is deterministic — no randomness in signing itself).
        assert_eq!(kp.sign(b"msg"), reloaded.sign(b"msg"));
    }

    #[test]
    fn different_keypairs_have_different_identities() {
        let a = DeviceKeypair::generate();
        let b = DeviceKeypair::generate();
        assert_ne!(a.public_key_bytes(), b.public_key_bytes());
    }
}
