//! # Fabric Kit
//!
//! Brand-neutral Quickring SDK — the client-side library every
//! Quickring-aware application uses to participate in the fabric.
//!
//! Brand-neutrality is load-bearing: anything Lockamy/Thunderhead-specific
//! (Sonic Signature, Conductor patterns, capability-gate runtime) lives
//! in Score Kit, not here.
//!
//! See `AGENT.md` and `softsurve/sol/weekly/2026-05-kit-model-lock.md`.

pub mod attestation;
pub mod capability;
pub mod client;
pub mod error;
pub mod family;
pub mod fingerprint;
pub mod pairing;
pub mod proto;
pub mod scene;
pub mod topic;
pub mod transport;

pub use client::{
    ClaimAcknowledged, Delivery, DevicePresenceInfo, FabricClient, PairApproved, PairClaimNotice,
    PairClaimWaiter, PairCredentials, PairInitiated, PairOutcome, PendingPairing, PublishReceipt,
    SessionInfo, Subscription, WireDirection, WireEvent, WireTap,
};
pub use error::FabricError;
pub use fingerprint::{device_fingerprint, identity_only_fingerprint};
pub use pairing::DeviceKeypair;

/// Crate version, sourced from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_set() {
        assert!(!VERSION.is_empty());
    }
}
