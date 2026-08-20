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
#[derive(Clone, Copy)]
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
    /// Key identifier (16 CSPRNG bytes, minted with the key per §3.5)
    /// **CRITICAL**: This MUST be independent random bytes, never derived from key material.
    /// Deriving from key material would leak half the key in plaintext frame headers.
    pub key_id: [u8; 16],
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
    /// Identifier for this key version (hex-encoded CSPRNG bytes per §3.5)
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

    // Use the provided key_id (CSPRNG bytes, not derived from key material per §3.5)
    let key_id = hex::encode(request.key_id);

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roster::{VerifiedRosterEntry, VerifiedSealingKey};

    /// Create a test roster entry with a sealing key
    fn test_roster_entry(device_id: &str) -> VerifiedRosterEntry {
        VerifiedRosterEntry {
            device_id: device_id.to_string(),
            ed25519_pubkey: [42u8; 32],
            sealing: Some(VerifiedSealingKey {
                x25519_pubkey: [99u8; 32],
                created_at_ms: 1000,
            }),
        }
    }

    /// Create a test roster entry without a sealing key
    fn test_roster_entry_no_sealing(device_id: &str) -> VerifiedRosterEntry {
        VerifiedRosterEntry {
            device_id: device_id.to_string(),
            ed25519_pubkey: [42u8; 32],
            sealing: None,
        }
    }

    /// Create a test key_id (16 CSPRNG bytes per §3.5, mocked for testing)
    fn test_key_id() -> [u8; 16] {
        [99u8; 16] // Test constant; in production this is CSPRNG
    }

    #[test]
    fn test_skip_device_zero() {
        // P12: device-0 must never appear in wrap targets
        let content_key = HouseholdContentKey([1u8; 32]);
        let request = SealRequest {
            content_key,
            key_id: test_key_id(),
            roster: vec![
                test_roster_entry("0"), // device-0 should be skipped
                test_roster_entry("1"), // device-1 should be wrapped
            ],
        };

        let result = seal_to_devices(request).expect("seal_to_devices succeeded");

        // Device-0 must not appear in results
        assert!(
            !result
                .wrapped_keys
                .iter()
                .any(|k| k.target_device_id == "0"),
            "device-0 must not appear in wrap targets (P12)"
        );

        // Device-1 must be present
        assert_eq!(result.wrapped_keys.len(), 1);
        assert_eq!(result.wrapped_keys[0].target_device_id, "1");
    }

    #[test]
    fn test_skip_devices_without_sealing_key() {
        // P12 refinement: devices without sealing keys are skipped
        let content_key = HouseholdContentKey([2u8; 32]);
        let request = SealRequest {
            content_key,
            key_id: test_key_id(),
            roster: vec![
                test_roster_entry("1"),            // has sealing key → wrapped
                test_roster_entry_no_sealing("2"), // no sealing key → skipped
                test_roster_entry("3"),            // has sealing key → wrapped
            ],
        };

        let result = seal_to_devices(request).expect("seal_to_devices succeeded");

        // Only devices 1 and 3 should be wrapped
        assert_eq!(result.wrapped_keys.len(), 2);
        assert_eq!(result.wrapped_keys[0].target_device_id, "1");
        assert_eq!(result.wrapped_keys[1].target_device_id, "3");

        // Device 2 (no sealing key) should not appear
        assert!(
            !result
                .wrapped_keys
                .iter()
                .any(|k| k.target_device_id == "2"),
            "device without sealing key must be skipped"
        );
    }

    #[test]
    fn test_key_id_generation() {
        // Key ID should be passed as parameter (per §3.5, must be independent CSPRNG bytes)
        let content_key = HouseholdContentKey([42u8; 32]);
        let key_id = test_key_id();
        let request = SealRequest {
            content_key,
            key_id,
            roster: vec![test_roster_entry("1")],
        };

        let result = seal_to_devices(request).expect("seal_to_devices succeeded");

        // Key ID should match the provided parameter (hex-encoded)
        let expected_key_id = hex::encode(key_id);
        assert_eq!(result.key_id, expected_key_id);
    }

    #[test]
    fn test_key_id_deterministic() {
        // Key ID must be deterministic — same input produces same output
        let content_key = HouseholdContentKey([77u8; 32]);
        let key_id = test_key_id();
        let roster = vec![test_roster_entry("1")];

        let request1 = SealRequest {
            content_key,
            key_id,
            roster: roster.clone(),
        };
        let request2 = SealRequest {
            content_key,
            key_id,
            roster: roster.clone(),
        };

        let result1 = seal_to_devices(request1).expect("seal succeeded");
        let result2 = seal_to_devices(request2).expect("seal succeeded");

        assert_eq!(
            result1.key_id, result2.key_id,
            "key_id must be deterministic"
        );
    }

    #[test]
    fn test_empty_roster() {
        // Empty roster should produce empty wrapped_keys
        let content_key = HouseholdContentKey([99u8; 32]);
        let request = SealRequest {
            content_key,
            key_id: test_key_id(),
            roster: vec![],
        };

        let result = seal_to_devices(request).expect("seal_to_devices succeeded");

        assert_eq!(result.wrapped_keys.len(), 0);
        assert!(!result.key_id.is_empty());
    }

    #[test]
    fn test_wrap_multiple_devices() {
        // Multiple devices should all be wrapped
        let content_key = HouseholdContentKey([123u8; 32]);
        let request = SealRequest {
            content_key,
            key_id: test_key_id(),
            roster: vec![
                test_roster_entry("1"),
                test_roster_entry("2"),
                test_roster_entry("3"),
                test_roster_entry("4"),
            ],
        };

        let result = seal_to_devices(request).expect("seal_to_devices succeeded");

        assert_eq!(result.wrapped_keys.len(), 4);
        for (i, entry) in result.wrapped_keys.iter().enumerate() {
            assert_eq!(entry.target_device_id, format!("{}", i + 1));
            assert!(!entry.hpke_ciphertext.is_empty());
            assert_eq!(entry.key_epoch, 0);
        }
    }
}
