//! Sealing-key cryptographic primitives: X25519 (via real RFC 9180 HPKE)
//! keypairs, Ed25519 cross-signing between a device's identity key and its
//! sealing key, and AEAD content encryption.
//!
//! ## Scope
//!
//! [`cross_sign_sealing_key`]/[`verify_sealing_key_cross_signature`] are now
//! wired to a live caller: `client.rs`'s `pair_claim_over` mints a
//! [`SealingKeypair`] and calls [`cross_sign_sealing_key`] at `TPair(CLAIM)`
//! time, and `roster.rs`'s verifier calls
//! [`verify_sealing_key_cross_signature`] when reading a served roster
//! entry. The rest of this module — [`wrap_key`]/[`unwrap_key`],
//! [`encrypt`]/[`decrypt`] — remains primitives serving
//! [`crate::content_key`] (`ContentKeyGrant`, §5.7-§5.8) and
//! [`crate::payload`] (the `QRE1` ciphertext frame, §6.1-§6.3), both in
//! `docs/encryption.md` (<https://github.com/slash-builder/hearth>). `SealedBlob` (§7.2) has
//! no implementation yet.
//!
//! the hub's pairing module already reserves storage for the *result*
//! this module's [`cross_sign_sealing_key`] produces —
//! `device_sealing_key_key` / `set_device_sealing_key` — declared and
//! persistable, populated by nobody. This module is what will eventually
//! populate it; it does not touch hub's storage code.
//!
//! ## Why a separate keypair, not a converted one
//!
//! `docs/encryption.md` §3.2 (restating the capability-model ruling as the
//! authoritative home): "do *not* seal by converting the Ed25519 identity
//! key to X25519 ... One extra 32-byte key is cheaper than the argument."
//! [`SealingKeypair`] is that separate key; [`cross_sign_sealing_key`] /
//! [`verify_sealing_key_cross_signature`] are the binding (§3.2's
//! `qr-sealing-binding-v1` construction, Appendix A).
//!
//! ## Algorithm choices — normative, from `docs/encryption.md`
//!
//! - **Real RFC 9180 HPKE, `mode_base`** for key wrapping ([`wrap_key`] /
//!   [`unwrap_key`]): DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 /
//!   ChaCha20-Poly1305 (§5.7's `hpke_suite = 0x01`), via the `hpke` crate
//!   (rust-hpke — pure Rust, no backend selection, no system dependency).
//!   Deliberately **not** a hand-rolled ECDH+HKDF construction, and
//!   deliberately **not** `x25519-dalek` directly — "two paths to one key
//!   type is how you get two encodings" (§5.9). `mode_base` rather than
//!   `mode_auth`: sender authentication is layered on top with an explicit
//!   Ed25519 signature by the caller (see §5.7's reasoning — an
//!   auditable, transferable artifact, and it speaks in terms of the
//!   *identity* key like every other trust decision in this system, rather
//!   than the sealing key). This module's [`wrap_key`]/[`unwrap_key`] are
//!   the HPKE primitive only; producing/verifying that signature over a
//!   concrete grant record is the wire-integration layer's job.
//! - **XChaCha20-Poly1305** for content encryption ([`encrypt`] /
//!   [`decrypt`]) — a 192-bit random nonce, not the 96-bit IETF variant.
//!   §6.2's ruling: multiple devices publish under one content key with no
//!   coordination point, so nonces must be random rather than
//!   counter-based, and a 96-bit random nonce collides around 2^32 frames
//!   under one key — reachable in practice. XChaCha20-Poly1305's 192-bit
//!   nonce removes the problem by construction. (The HPKE wrap layer
//!   correctly uses standard IETF ChaCha20-Poly1305 internally — every HPKE
//!   seal is single-shot with a fresh ephemeral key, so nonce reuse cannot
//!   happen there; different constraint, different answer, deliberately.)
//! - **No key derivation anywhere in this module.** §3.3's rule: a content
//!   key is always CSPRNG, never derived. This crate does not depend on
//!   `hkdf` or `sha2` directly for that reason (HPKE needs HKDF-SHA256
//!   internally; that lives inside the `hpke` crate, not here) — see
//!   `Cargo.toml`.
//!
//! ## Key storage is the caller's job
//!
//! Same rule as [`crate::pairing::DeviceKeypair`]: this module owns the
//! cryptography only. Where a [`SealingKeypair`]'s seed or a
//! [`SymmetricKey`] lives at rest is a platform/application decision this
//! brand-neutral SDK does not make (`docs/encryption.md` §3.5: platform
//! secure storage, never `shared_preferences`, never an environment
//! variable). [`SealingKeypair::to_bytes`]/[`SealingKeypair::from_bytes`]
//! and [`SymmetricKey::to_bytes`]/[`SymmetricKey::from_bytes`] are the
//! serialization boundary.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hpke::kem::X25519HkdfSha256;
use hpke::{
    single_shot_open, single_shot_seal, Deserializable, Kem as KemTrait, OpModeR, OpModeS,
    Serializable,
};
use rand::TryRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::FabricError;
use crate::pairing::DeviceKeypair;

/// The KEM this module's HPKE usage is fixed to: DHKEM(X25519, HKDF-SHA256)
/// — `docs/encryption.md` §5.7's `hpke_suite = 0x01`.
type SealingKem = X25519HkdfSha256;
/// The HPKE KDF for that suite — HKDF-SHA256. (Internal to `hpke`; this
/// crate does not depend on `hkdf`/`sha2` directly, see module docs.)
type SealingKdf = hpke::kdf::HkdfSha256;
/// The HPKE AEAD for that suite — standard IETF ChaCha20-Poly1305 (distinct
/// from the content layer's XChaCha20-Poly1305; see module docs on why the
/// two are different on purpose).
type SealingAead = hpke::aead::ChaCha20Poly1305;

/// Domain-separation context string for the sealing-key binding signature
/// (`docs/encryption.md` §3.2, Appendix A `qr-sealing-binding-v1`). Followed
/// by a `0x00` terminator in the signed material — see
/// [`sealing_binding_message`].
const SEALING_BINDING_CONTEXT: &[u8] = b"qr-sealing-binding-v1";

/// A device's X25519 sealing keypair — distinct from its Ed25519 identity
/// key ([`DeviceKeypair`]). See this module's docs for why the two are never
/// the same key. Minted and serialized exclusively through `hpke`'s own
/// `Kem` API (`docs/encryption.md` §5.9: "two paths to one key type is how
/// you get two encodings").
pub struct SealingKeypair(<SealingKem as KemTrait>::PrivateKey);

impl SealingKeypair {
    /// Generate a fresh keypair from the OS CSPRNG.
    pub fn generate() -> Self {
        let (private_key, _public_key) = SealingKem::gen_keypair();
        Self(private_key)
    }

    /// Reload a previously-generated keypair from its persisted 32-byte
    /// seed (see [`to_bytes`](Self::to_bytes)). Infallible: any 32 bytes are
    /// a valid X25519 private-key encoding for this KEM.
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        let private_key = <SealingKem as KemTrait>::PrivateKey::from_bytes(&seed)
            .expect("32 bytes is always a valid X25519 private key encoding");
        Self(private_key)
    }

    /// The 32-byte seed to persist. Round-trips through
    /// [`from_bytes`](Self::from_bytes).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes().into()
    }

    /// The 32-byte public key — the value [`cross_sign_sealing_key`] signs,
    /// and what gets registered as the hub's `pairing` module's
    /// `device_sealing_key_key` once the integration design lands.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        SealingKem::sk_to_pk(&self.0).to_bytes().into()
    }
}

/// Sign `sealing_public_key` with a device's own Ed25519 identity key,
/// binding it to that identity — `docs/encryption.md` §3.2's
/// `qr-sealing-binding-v1` construction (Appendix A), **as corrected** by
/// the 2026-08-18 security sign-off (§4): the signed material is
/// `identity_public_key ‖ sealing_public_key ‖ created_at_ms`, and
/// deliberately does **not** include `device_id`.
///
/// `device_id` was removed, not merely renamed: the claiming device does
/// not have one at `TPair(CLAIM)` time (the hub mints it in response to
/// this very message — see the hub's `pairing` module's `SealingClaim::from_wire`
/// docs), so a binding that covered it could never be produced at keygen.
/// The only property this self-binding needs to provide is *co-possession*
/// — proof that one principal holds both keys — which is a statement about
/// the two keys alone. The `device_id` ↔ keys linkage instead lives on the
/// *approver's* v2 pairing attestation ([`crate::attestation::
/// attestation_material_v2`]), which does cover it.
///
/// Domain-separated on purpose: the existing F6 pairing attestation signs a
/// bare 32-byte pubkey with no context string, which the doc calls out as a
/// cross-protocol hazard the moment a second 32-byte signature material
/// exists in the system — this is that second material, so it does not
/// repeat the omission. No length prefix is needed: both covered fields are
/// fixed-size (32 bytes each), so no two distinct `(identity, sealing)`
/// pairs can produce the same message.
///
/// The counterpart a verifier checks with is
/// [`verify_sealing_key_cross_signature`].
pub fn cross_sign_sealing_key(
    identity: &DeviceKeypair,
    sealing_public_key: &[u8; 32],
    created_at_ms: i64,
) -> [u8; 64] {
    let message = sealing_binding_message(
        &identity.public_key_bytes(),
        sealing_public_key,
        created_at_ms,
    );
    identity.sign(&message)
}

/// Verify a cross-signature produced by [`cross_sign_sealing_key`]. Rejects
/// a tampered `sealing_public_key`, a tampered `created_at_ms`, or a
/// signature from any key other than `identity_public_key`.
pub fn verify_sealing_key_cross_signature(
    identity_public_key: &[u8; 32],
    sealing_public_key: &[u8; 32],
    created_at_ms: i64,
    signature: &[u8; 64],
) -> Result<(), FabricError> {
    let verifying_key = VerifyingKey::from_bytes(identity_public_key)
        .map_err(|e| FabricError::Protocol(format!("invalid identity public key: {e}")))?;
    let signature = Signature::from_bytes(signature);
    let message = sealing_binding_message(identity_public_key, sealing_public_key, created_at_ms);
    verifying_key.verify(&message, &signature).map_err(|_| {
        FabricError::Protocol(
            "sealing key cross-signature does not verify against the given identity key".into(),
        )
    })
}

/// Build the exact `qr-sealing-binding-v1` signed material:
/// `context ‖ 0x00 ‖ identity_public_key ‖ sealing_public_key ‖ be64(created_at_ms)`.
fn sealing_binding_message(
    identity_public_key: &[u8; 32],
    sealing_public_key: &[u8; 32],
    created_at_ms: i64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(SEALING_BINDING_CONTEXT.len() + 1 + 32 + 32 + 8);
    message.extend_from_slice(SEALING_BINDING_CONTEXT);
    message.push(0x00);
    message.extend_from_slice(identity_public_key);
    message.extend_from_slice(sealing_public_key);
    message.extend_from_slice(&created_at_ms.to_be_bytes());
    message
}

/// A random 256-bit symmetric key — the unit [`encrypt`]/[`decrypt`] and
/// [`wrap_key`]/[`unwrap_key`] operate on (e.g. a household content key, or
/// any other secret wrapped per-recipient). Zeroized on drop
/// (`docs/encryption.md` §5.9: "`zeroize` on every key type").
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey(pub [u8; 32]);

impl SymmetricKey {
    /// Generate a fresh key from the OS CSPRNG. Always a fresh CSPRNG draw,
    /// **never** derived from any other key (§3.3's "never derive, always
    /// wrap" rule — this constructor is the only one that exists for a
    /// reason).
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut bytes)
            .expect("OS RNG unavailable");
        Self(bytes)
    }

    /// Wrap 32 already-generated bytes as a key (e.g. after
    /// [`unwrap_key`]).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw 32 bytes, for wherever the caller ends up storing/using them.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Constant-time equality (`docs/encryption.md` §5.9: "`subtle` for
    /// constant-time comparison of ... any tag-adjacent value" — key
    /// material is the sharpest case of that). A caller comparing a
    /// recovered key against one it already holds (e.g. §5.8's split-brain
    /// check) MUST use this, not `==`.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

/// The nonce and ciphertext produced by [`encrypt`].
pub struct SealedContent {
    /// XChaCha20-Poly1305's 192-bit nonce (24 bytes) — see module docs on
    /// why this is XChaCha, not the 96-bit IETF variant.
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// AEAD-encrypt `plaintext` under `key` with XChaCha20-Poly1305,
/// authenticating (but not encrypting) `aad`. A fresh random 24-byte nonce
/// is generated per call.
pub fn encrypt(
    key: &SymmetricKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<SealedContent, FabricError> {
    let nonce_bytes = random_xnonce();
    let ciphertext = encrypt_with_nonce(key, &nonce_bytes, plaintext, aad)?;
    Ok(SealedContent {
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// AEAD-encrypt `plaintext` under `key` with XChaCha20-Poly1305 and a
/// **caller-supplied** nonce, authenticating `aad`.
///
/// [`encrypt`] is the right choice for almost every caller — prefer it.
/// This variant exists for wire formats whose AAD construction is defined
/// to include the nonce value itself (`hearth: docs/encryption.md`
/// §6.3's `QRE1` frame: `AAD = header_bytes[0..52] ‖ …`, and the header
/// contains the nonce at bytes 28..52). That ordering means the nonce must
/// be chosen — and the header built — *before* the AAD can be assembled,
/// which is *before* the AEAD call that would otherwise generate the nonce
/// internally. [`encrypt`] cannot serve that caller because it never
/// exposes the nonce it picked until after sealing.
///
/// **Freshness is entirely the caller's responsibility here.** A nonce MUST
/// be drawn fresh from a CSPRNG for every call, exactly as [`encrypt`] does
/// internally — reusing a nonce under XChaCha20-Poly1305 is exactly as
/// unsafe here as it would be anywhere else in this module. This function
/// does not generate or validate the nonce; it only uses the one given.
pub fn encrypt_with_nonce(
    key: &SymmetricKey,
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, FabricError> {
    let cipher = XChaCha20Poly1305::new_from_slice(&key.0)
        .map_err(|_| FabricError::Protocol("invalid symmetric key length".into()))?;
    cipher
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| FabricError::Protocol("AEAD encryption failed".into()))
}

/// Decrypt a [`SealedContent`] produced by [`encrypt`]. Fails (rather than
/// returning garbage) for a tampered ciphertext, the wrong key, or `aad`
/// that does not match what was passed to [`encrypt`].
pub fn decrypt(
    key: &SymmetricKey,
    nonce: &[u8; 24],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, FabricError> {
    let cipher = XChaCha20Poly1305::new_from_slice(&key.0)
        .map_err(|_| FabricError::Protocol("invalid symmetric key length".into()))?;
    cipher
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            FabricError::Protocol(
                "AEAD decryption failed (tampered ciphertext, wrong key, or wrong AAD)".into(),
            )
        })
}

/// A symmetric key wrapped for one recipient via HPKE `mode_base` — the
/// output of [`wrap_key`], the input to [`unwrap_key`]. `enc` is the HPKE
/// encapsulated (ephemeral) key every recipient needs to decapsulate the
/// shared secret; it is not secret itself (`docs/encryption.md` §5.7's
/// `enc` field).
pub struct WrappedKey {
    pub enc: [u8; 32],
    pub ciphertext: Vec<u8>,
}

/// Wrap `key_to_protect` to `recipient_public_key` via real RFC 9180 HPKE,
/// `mode_base`. `info` and `aad` are caller-supplied context binding (e.g.
/// `docs/encryption.md` §5.7's `qr-contentkey-v1` construction, binding the
/// wrap to a specific key id, epoch, and recipient) — this primitive does
/// not hardcode a wire-format-specific `info`/`aad`, that is the
/// integration layer's job.
///
/// `mode_base` does not authenticate the sender — HPKE mints a fresh
/// ephemeral keypair internally per call (`enc` in the returned
/// [`WrappedKey`]). Sender authentication, where needed, is an explicit
/// Ed25519 signature over the resulting grant record, layered on top by the
/// caller (see module docs on why `mode_base` + signature was chosen over
/// `mode_auth`).
pub fn wrap_key(
    recipient_public_key: &[u8; 32],
    key_to_protect: &SymmetricKey,
    info: &[u8],
    aad: &[u8],
) -> Result<WrappedKey, FabricError> {
    let recipient_public_key =
        <SealingKem as KemTrait>::PublicKey::from_bytes(recipient_public_key).map_err(|e| {
            FabricError::Protocol(format!("invalid recipient sealing public key: {e}"))
        })?;

    let (encapped_key, ciphertext) = single_shot_seal::<SealingAead, SealingKdf, SealingKem>(
        &OpModeS::Base,
        &recipient_public_key,
        info,
        &key_to_protect.0,
        aad,
    )
    .map_err(|_| FabricError::Protocol("HPKE seal failed".into()))?;

    Ok(WrappedKey {
        enc: encapped_key.to_bytes().into(),
        ciphertext,
    })
}

/// Unwrap a [`WrappedKey`] produced by [`wrap_key`], using
/// `recipient_private_key` (must be the private half of the
/// `recipient_public_key` [`wrap_key`] was called with) and the same
/// `info`/`aad` used to produce it. Fails for the wrong recipient key,
/// mismatched `info`/`aad`, or a tampered blob.
pub fn unwrap_key(
    recipient_private_key: &SealingKeypair,
    wrapped: &WrappedKey,
    info: &[u8],
    aad: &[u8],
) -> Result<SymmetricKey, FabricError> {
    let encapped_key = <SealingKem as KemTrait>::EncappedKey::from_bytes(&wrapped.enc)
        .map_err(|e| FabricError::Protocol(format!("invalid encapsulated key: {e}")))?;

    let plaintext = single_shot_open::<SealingAead, SealingKdf, SealingKem>(
        &OpModeR::Base,
        &recipient_private_key.0,
        &encapped_key,
        info,
        &wrapped.ciphertext,
        aad,
    )
    .map_err(|_| {
        FabricError::Protocol(
            "HPKE open failed (wrong recipient key, mismatched info/aad, or tampered blob)".into(),
        )
    })?;

    let bytes: [u8; 32] = plaintext
        .try_into()
        .map_err(|_| FabricError::Protocol("unwrapped key has unexpected length".into()))?;
    Ok(SymmetricKey(bytes))
}

fn random_xnonce() -> [u8; 24] {
    let mut nonce = [0u8; 24];
    rand::rngs::SysRng
        .try_fill_bytes(&mut nonce)
        .expect("OS RNG unavailable");
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_produces_usable_keys() {
        let kp = SealingKeypair::generate();
        assert_eq!(kp.public_key_bytes().len(), 32);
    }

    #[test]
    fn to_bytes_from_bytes_round_trips_to_the_same_key() {
        let kp = SealingKeypair::generate();
        let seed = kp.to_bytes();
        let reloaded = SealingKeypair::from_bytes(seed);
        assert_eq!(kp.public_key_bytes(), reloaded.public_key_bytes());
    }

    #[test]
    fn different_keypairs_have_different_public_keys() {
        let a = SealingKeypair::generate();
        let b = SealingKeypair::generate();
        assert_ne!(a.public_key_bytes(), b.public_key_bytes());
    }

    #[test]
    fn cross_signature_verifies() {
        let identity = DeviceKeypair::generate();
        let sealing = SealingKeypair::generate();
        let sealing_pk = sealing.public_key_bytes();

        let sig = cross_sign_sealing_key(&identity, &sealing_pk, 1_755_300_000_000);

        verify_sealing_key_cross_signature(
            &identity.public_key_bytes(),
            &sealing_pk,
            1_755_300_000_000,
            &sig,
        )
        .expect("cross-signature must verify against the signing identity");
    }

    #[test]
    fn cross_signature_rejects_tampered_sealing_pubkey() {
        let identity = DeviceKeypair::generate();
        let sealing = SealingKeypair::generate();
        let sig = cross_sign_sealing_key(&identity, &sealing.public_key_bytes(), 1);

        let mut tampered = sealing.public_key_bytes();
        tampered[0] ^= 0xFF;

        verify_sealing_key_cross_signature(&identity.public_key_bytes(), &tampered, 1, &sig)
            .expect_err("a tampered sealing public key must not verify");
    }

    #[test]
    fn cross_signature_rejects_tampered_created_at_ms() {
        let identity = DeviceKeypair::generate();
        let sealing = SealingKeypair::generate();
        let sealing_pk = sealing.public_key_bytes();
        let sig = cross_sign_sealing_key(&identity, &sealing_pk, 1);

        verify_sealing_key_cross_signature(&identity.public_key_bytes(), &sealing_pk, 2, &sig)
            .expect_err("a signature bound to a different created_at_ms must not verify");
    }

    #[test]
    fn cross_signature_rejects_wrong_signer() {
        let identity = DeviceKeypair::generate();
        let impostor = DeviceKeypair::generate();
        let sealing = SealingKeypair::generate();
        let sealing_pk = sealing.public_key_bytes();

        let sig = cross_sign_sealing_key(&identity, &sealing_pk, 1);

        verify_sealing_key_cross_signature(&impostor.public_key_bytes(), &sealing_pk, 1, &sig)
            .expect_err("a signature from a different identity key must not verify");
    }

    #[test]
    fn aead_round_trips() {
        let key = SymmetricKey::generate();
        let sealed = encrypt(&key, b"hello sealed world", b"context").expect("encrypt");
        assert_eq!(sealed.nonce.len(), 24);
        let plaintext =
            decrypt(&key, &sealed.nonce, &sealed.ciphertext, b"context").expect("decrypt");
        assert_eq!(plaintext, b"hello sealed world");
    }

    #[test]
    fn aead_rejects_tampered_ciphertext() {
        let key = SymmetricKey::generate();
        let mut sealed = encrypt(&key, b"hello sealed world", b"context").expect("encrypt");
        let last = sealed.ciphertext.len() - 1;
        sealed.ciphertext[last] ^= 0xFF;

        decrypt(&key, &sealed.nonce, &sealed.ciphertext, b"context")
            .expect_err("a tampered ciphertext must not decrypt");
    }

    #[test]
    fn aead_rejects_wrong_key() {
        let key = SymmetricKey::generate();
        let wrong_key = SymmetricKey::generate();
        let sealed = encrypt(&key, b"hello sealed world", b"context").expect("encrypt");

        decrypt(&wrong_key, &sealed.nonce, &sealed.ciphertext, b"context")
            .expect_err("decryption under the wrong key must fail");
    }

    #[test]
    fn encrypt_with_nonce_round_trips_through_decrypt() {
        let key = SymmetricKey::generate();
        let nonce = [0x42u8; 24];
        let ciphertext =
            encrypt_with_nonce(&key, &nonce, b"a caller-chosen nonce", b"aad").expect("encrypt");
        let plaintext = decrypt(&key, &nonce, &ciphertext, b"aad").expect("decrypt");
        assert_eq!(plaintext, b"a caller-chosen nonce");
    }

    #[test]
    fn encrypt_with_nonce_is_deterministic_for_the_same_inputs() {
        // Not itself a security property (nonce reuse is the caller's to
        // avoid, per this function's docs) — a correctness check that the
        // function does not draw any hidden randomness of its own.
        let key = SymmetricKey::generate();
        let nonce = [0x07u8; 24];
        let a = encrypt_with_nonce(&key, &nonce, b"same every time", b"aad").expect("encrypt");
        let b = encrypt_with_nonce(&key, &nonce, b"same every time", b"aad").expect("encrypt");
        assert_eq!(a, b);
    }

    #[test]
    fn aead_rejects_wrong_aad() {
        let key = SymmetricKey::generate();
        let sealed = encrypt(&key, b"hello sealed world", b"context").expect("encrypt");

        decrypt(
            &key,
            &sealed.nonce,
            &sealed.ciphertext,
            b"different-context",
        )
        .expect_err("decryption with mismatched AAD must fail");
    }

    #[test]
    fn wrap_unwrap_round_trips_between_independent_keypairs() {
        let recipient = SealingKeypair::generate();
        let content_key = SymmetricKey::generate();

        let wrapped =
            wrap_key(&recipient.public_key_bytes(), &content_key, b"info", b"aad").expect("wrap");
        let unwrapped = unwrap_key(&recipient, &wrapped, b"info", b"aad").expect("unwrap");

        assert!(content_key.ct_eq(&unwrapped));
    }

    #[test]
    fn unwrap_fails_for_the_wrong_recipient_key() {
        let recipient = SealingKeypair::generate();
        let wrong_recipient = SealingKeypair::generate();
        let content_key = SymmetricKey::generate();

        let wrapped =
            wrap_key(&recipient.public_key_bytes(), &content_key, b"info", b"aad").expect("wrap");

        let result = unwrap_key(&wrong_recipient, &wrapped, b"info", b"aad");
        assert!(
            result.is_err(),
            "a different recipient key must not be able to unwrap"
        );
    }

    #[test]
    fn unwrap_fails_for_mismatched_info() {
        let recipient = SealingKeypair::generate();
        let content_key = SymmetricKey::generate();

        let wrapped =
            wrap_key(&recipient.public_key_bytes(), &content_key, b"info", b"aad").expect("wrap");

        let result = unwrap_key(&recipient, &wrapped, b"different-info", b"aad");
        assert!(
            result.is_err(),
            "unwrapping with a different HPKE info string must not succeed"
        );
    }

    #[test]
    fn unwrap_fails_for_mismatched_aad() {
        let recipient = SealingKeypair::generate();
        let content_key = SymmetricKey::generate();

        let wrapped =
            wrap_key(&recipient.public_key_bytes(), &content_key, b"info", b"aad").expect("wrap");

        let result = unwrap_key(&recipient, &wrapped, b"info", b"different-aad");
        assert!(
            result.is_err(),
            "unwrapping with different AAD must not succeed"
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Wire-compatibility pins for the HPKE suite (RFC 9180, DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 /
    // ChaCha20-Poly1305, mode_base). Added with the `hpke` 0.12 -> 0.15 upgrade, whose wire format must not change.
    // The vectors below were produced or checked by `hpke` 0.12.0 as well (a scratch program on the old crate
    // reproduced the RFC vector and the fixture byte for byte, opened this crate's new output and had its own
    // output opened by 0.15), so a pass here means old and new seal and open each other's messages.
    // -----------------------------------------------------------------------------------------------------------------

    use hpke::rand_core::{TryCryptoRng, TryRng};

    /// An RNG that hands out exactly the bytes it was given: it pins the ephemeral key of one seal. HPKE's X25519
    /// encapsulation draws a single 32-byte IKM, then derives the ephemeral keypair from it (RFC 9180 7.1.3).
    struct FixedRng<'a>(&'a [u8]);

    impl TryRng for FixedRng<'_> {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!("HPKE X25519 encap draws only a 32-byte IKM")
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!("HPKE X25519 encap draws only a 32-byte IKM")
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            assert!(dest.len() <= self.0.len(), "RNG asked for too many bytes");
            let (head, rest) = self.0.split_at(dest.len());
            dest.copy_from_slice(head);
            self.0 = rest;
            Ok(())
        }
    }
    impl TryCryptoRng for FixedRng<'_> {}

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    // RFC 9180 appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, mode_base, sequence 0.
    const RFC_INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const RFC_IKM_E: &str = "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b";
    const RFC_PK_EM: &str = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";
    const RFC_PK_RM: &str = "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a";
    const RFC_SK_RM: &str = "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb";
    const RFC_PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
    const RFC_AAD: &str = "436f756e742d30";
    const RFC_CT: &str =
        "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28";

    #[test]
    fn hpke_rfc9180_a2_1_seal_reproduces_the_published_enc_and_ciphertext() {
        let pk = <SealingKem as KemTrait>::PublicKey::from_bytes(&h(RFC_PK_RM)).unwrap();
        let ikm = h(RFC_IKM_E);
        let (enc, ct) = hpke::single_shot_seal_with_rng::<SealingAead, SealingKdf, SealingKem>(
            &OpModeS::Base,
            &pk,
            &h(RFC_INFO),
            &h(RFC_PT),
            &h(RFC_AAD),
            &mut FixedRng(&ikm),
        )
        .unwrap();
        assert_eq!(hex::encode(enc.to_bytes()), RFC_PK_EM);
        assert_eq!(hex::encode(ct), RFC_CT);
    }

    #[test]
    fn hpke_rfc9180_a2_1_open_decrypts_the_published_ciphertext() {
        let kp = SealingKeypair::from_bytes(h(RFC_SK_RM).try_into().unwrap());
        assert_eq!(kp.public_key_bytes().to_vec(), h(RFC_PK_RM));
        let enc = <SealingKem as KemTrait>::EncappedKey::from_bytes(&h(RFC_PK_EM)).unwrap();
        let pt = single_shot_open::<SealingAead, SealingKdf, SealingKem>(
            &OpModeR::Base,
            &kp.0,
            &enc,
            &h(RFC_INFO),
            &h(RFC_CT),
            &h(RFC_AAD),
        )
        .unwrap();
        assert_eq!(hex::encode(pt), RFC_PT);
    }

    // A fabric-kit-shaped message: recipient seed `[7; 32]`, `info = b"info"`, `aad = b"aad"`, plaintext `[0x5a; 32]`.
    const FIXTURE_RECIPIENT_PK: &str =
        "13be4feaeaf204c7fd3358fc9c00721881d174278128227ec674f37f7fe97b6d";
    // Sealed by `hpke` 0.12.0 with ephemeral IKM `[0x42; 32]` (deterministic, so 0.15 must reproduce it exactly).
    const FIXTURE_012_ENC: &str =
        "ae3bf1cd87c2d2ed25af4a1a239eed04a990f00e7403e4c8065927de010fd17a";
    const FIXTURE_012_CT: &str = "9445ed3364f632b912a00fcc65e550fb1413080947730de1558e324b031d2d54e81ce991b5c5337fee33f26505ffc75c";
    // Sealed by `hpke` 0.12.0 with its own OS RNG (a real, non-deterministic message).
    const OLD_RANDOM_ENC: &str = "8bcc9a3f5693006d3ba9933f5f5a70e0180d80d98d103b9421b676ee8d284d6f";
    const OLD_RANDOM_CT: &str = "1511ed443866b33e8edc7b54cc90b0f543cdfb8541ef0751dc383984c5e56e2bf61360f942590bf8e31e69936ab9bccd";

    fn fixture_recipient() -> SealingKeypair {
        SealingKeypair::from_bytes([7u8; 32])
    }

    #[test]
    fn a_wrapped_key_sealed_by_hpke_0_12_still_unwraps() {
        let recipient = fixture_recipient();
        assert_eq!(
            recipient.public_key_bytes().to_vec(),
            h(FIXTURE_RECIPIENT_PK)
        );
        for (enc, ct) in [
            (FIXTURE_012_ENC, FIXTURE_012_CT),
            (OLD_RANDOM_ENC, OLD_RANDOM_CT),
        ] {
            let wrapped = WrappedKey {
                enc: h(enc).try_into().unwrap(),
                ciphertext: h(ct),
            };
            let key =
                unwrap_key(&recipient, &wrapped, b"info", b"aad").expect("0.12 message opens");
            assert_eq!(key.to_bytes(), [0x5a; 32]);
        }
    }

    #[test]
    fn sealing_with_the_same_ephemeral_key_reproduces_the_hpke_0_12_bytes() {
        let pk = <SealingKem as KemTrait>::PublicKey::from_bytes(&h(FIXTURE_RECIPIENT_PK)).unwrap();
        let (enc, ct) = hpke::single_shot_seal_with_rng::<SealingAead, SealingKdf, SealingKem>(
            &OpModeS::Base,
            &pk,
            b"info",
            &[0x5a; 32],
            b"aad",
            &mut FixedRng(&[0x42; 32]),
        )
        .unwrap();
        assert_eq!(hex::encode(enc.to_bytes()), FIXTURE_012_ENC);
        assert_eq!(hex::encode(ct), FIXTURE_012_CT);
    }
}
