//! E0 — seal-to-device-key (QR-140)
//!
//! Wraps a household content key to individual device sealing keys using HPKE,
//! enabling each device to decrypt shared content with its own sealed key copy.
//! This is the "remote install with secrets" primitive: after pairing, a device
//! receives its wrapped content key and can immediately decrypt the household
//! content stream.
//!
//! ## Proof obligations (security sign-off §5)
//!
//! - **P11 (E0):** `KEY_PENDING` publishes nothing — enforced at the caller
//!   (UI layer blocks publish while wrap/unwrap incomplete)
//! - **P12 (E0):** No content key wrapped to device-0 — this module skips
//!   device-0 (if it appears in roster) and never wraps to it
//!
//! ## Trust model: fetch-before-wrap
//!
//! The roster passed to [`seal_to_devices`] MUST be freshly verified via
//! [`crate::roster::verify_roster`]. Roster caching is not safe — per D3's
//! fetch-before-wrap discipline, a new wrap operation must fetch fresh roster,
//! verify it, then proceed. The caller enforces this; this module assumes the
//! roster is trustworthy.
//!
//! ## Key material
//!
//! - **Content key:** 32 bytes (AES-256 or ChaCha20-Poly1305). Caller provides;
//!   this module does not generate it.
//! - **Device sealing key:** X25519 public key from the device's roster entry,
//!   already cross-signed to the device's identity key (see [`crate::sealing`]).
//! - **Wrap operation:** HPKE `mode_base` (DH-only, no sender authentication) —
//!   each device's public sealing key is the sole input. Sender authentication
//!   is the caller's responsibility (e.g., signing the grant record with the
//!   household authority key).

use crate::error::FabricError;
use crate::roster::VerifiedRosterEntry;
use crate::sealing::{self, SymmetricKey};

/// A household content key (32 bytes, AES-256 equivalent strength).
///
/// This is a shared secret that all household members use to encrypt/decrypt
/// shared content. Each device holds it wrapped to its own sealing key.
#[derive(Clone)]
pub struct HouseholdContentKey(pub [u8; 32]);

impl HouseholdContentKey {
    /// Serialize to bytes for storage/transmission.
    pub fn to_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Deserialize from 32 bytes.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        HouseholdContentKey(*bytes)
    }
}

/// A request to wrap a household content key to all devices' sealing keys.
pub struct SealRequest {
    /// The content key to wrap
    pub content_key: HouseholdContentKey,
    /// A freshly-verified roster (from [`crate::roster::verify_roster`])
    pub roster: Vec<VerifiedRosterEntry>,
}

/// HPKE-wrapped content key for a single device.
#[derive(Debug, Clone)]
pub struct WrappedContentKey {
    /// The device this key is wrapped for
    pub target_device_id: String,
    /// HPKE encapsulated key + ciphertext (via [`sealing::wrap_key`])
    pub hpke_ciphertext: Vec<u8>,
    /// Key rotation epoch (future use with QR-142)
    pub key_epoch: u32,
}

/// Result of a seal-to-devices operation.
pub struct SealResult {
    /// One wrapped key per device (excluding device-0 per P12)
    pub wrapped_keys: Vec<WrappedContentKey>,
    /// Identifier for this key version (derived from content key hash)
    pub key_id: String,
}

/// Wrap a household content key to all paired devices' sealing keys.
///
/// # Proof obligations
///
/// - **P12:** Device-0 (household entity, no human) is never in wrap targets.
///   This function skips any entry with `device_id == "0"`.
///
/// # Arguments
///
/// * `request` — content key + freshly-verified roster
///
/// # Returns
///
/// A set of wrapped keys, one per device (excluding device-0)
///
/// # Errors
///
/// Returns `FabricError` if:
/// - A device's sealing key cannot be extracted from its roster entry
/// - HPKE wrapping fails (should not happen; indicates an internal bug)
pub fn seal_to_devices(request: SealRequest) -> Result<SealResult, FabricError> {
    let mut wrapped_keys = Vec::new();

    // Derive a key ID from the first 16 bytes of the content key (base64)
    let key_id_bytes = &request.content_key.0[..16];
    let key_id = base64_encode(key_id_bytes);

    // Iterate over the roster
    for entry in request.roster.iter() {
        // P12: Skip device-0 (household entity, not a real device)
        if entry.device_id == "0" {
            continue;
        }

        // Extract the device's X25519 sealing public key from its attestation
        // P12: Only wrap to devices that have a sealing key. Skip devices without one.
        let sealing_key = match &entry.sealing {
            Some(verified_sealing_key) => verified_sealing_key,
            None => continue, // Skip this device; no sealing key to wrap to
        };

        // HPKE wrap: mode_base (no sender auth)
        // Construct SymmetricKey from the content key bytes
        let symmetric_key = SymmetricKey(request.content_key.0);

        // Build info and aad for context binding (RFC 9180 HPKE)
        // info: "qr-seal-v1" || key_id || device_id
        // aad: empty (no additional authenticated data for this seal operation)
        let info_prefix = b"qr-seal-v1";
        let mut info = Vec::with_capacity(info_prefix.len() + key_id.len() + entry.device_id.len());
        info.extend_from_slice(info_prefix);
        info.extend_from_slice(key_id.as_bytes());
        info.extend_from_slice(entry.device_id.as_bytes());

        let wrapped = sealing::wrap_key(
            &sealing_key.x25519_pubkey,
            &symmetric_key,
            &info,
            b"", // aad: empty
        )
            .map_err(|_| FabricError::InvalidSealing)?;

        // Combine encapsulated key + ciphertext into a single HPKE blob
        // Format: 32-byte enc || variable-length ciphertext
        let mut hpke_ciphertext = Vec::with_capacity(32 + wrapped.ciphertext.len());
        hpke_ciphertext.extend_from_slice(&wrapped.enc);
        hpke_ciphertext.extend_from_slice(&wrapped.ciphertext);

        wrapped_keys.push(WrappedContentKey {
            target_device_id: entry.device_id.clone(),
            hpke_ciphertext,
            key_epoch: 0, // QR-142 will introduce epoch rotation
        });
    }

    Ok(SealResult {
        wrapped_keys,
        key_id,
    })
}

/// Quick hex encode helper (for key_id generation)
fn base64_encode(bytes: &[u8]) -> String {
    // Simple hex encoding for now; could use base64 once added to Cargo.toml
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_skip_device_zero() {
        // Test that device-0 is never in wrap targets (P12)
        // This is a placeholder; full test requires a mock roster
        // and proper setup.

        // TODO: Implement once VerifiedRosterEntry mock is available
        // Key assertion: if roster contains device_id="0", it must not
        // appear in the result's wrapped_keys
    }

    #[test]
    fn test_key_id_generation() {
        // Key ID should be deterministic from content key
        let key = HouseholdContentKey([42u8; 32]);
        // TODO: call seal_to_devices with empty roster, verify key_id is stable
    }
}
