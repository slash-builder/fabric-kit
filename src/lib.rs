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
pub mod household;
pub mod pairing;
pub mod proto;
pub mod roster;
pub mod scene;
pub mod sealing;
pub mod topic;
pub mod transport;

pub use client::{
    ClaimAcknowledged, Delivery, DevicePresenceInfo, FabricClient, PairApproved, PairClaimNotice,
    PairClaimWaiter, PairCredentials, PairInitiated, PairOutcome, PendingPairing, PublishReceipt,
    SessionInfo, Subscription, WireDirection, WireEvent, WireTap,
};
pub use error::FabricError;
pub use fingerprint::{device_fingerprint, identity_only_fingerprint};
// `household` is the R8/R9 authority-root-rotation primitive
// (`dlockamy/vault: wiki/decisions/household-roles-and-creation.md`).
// Not yet called from `client.rs`'s wire path — there is no wire change;
// the handoff rides the existing targeted-device-topic publish/subscribe
// (see the module's docs) — re-exported at the crate root the moment a
// caller needs it, matching `DeviceKeypair`'s own treatment.
pub use household::{
    sign_transition_attestation, verify_transition_attestation, HouseholdAuthorityRoot,
    TransitionAttestation,
};
pub use pairing::DeviceKeypair;
// D3 (`dlockamy/vault: wiki/decisions/d3-roster-read-wire-path.md`) — the
// TRoster/RRoster client verifier. Live and callable
// (`FabricClient::fetch_roster`), but nothing in this crate's own code
// calls it yet: content-key delegation (§5.6) and payload encryption
// (§6/§7) — the actual consumers of a `VerifiedRosterEntry`'s sealing key —
// are separate, not-yet-started work. Re-exported at the crate root now so
// it's ready the moment that work needs it, matching `sealing`'s own
// treatment below.
pub use roster::{RosterFetch, VerifiedRosterEntry, VerifiedSealingKey};
// `sealing` is primitives-only and not yet consumed by anything in this
// crate (see the module's docs) — re-exported at the crate root so it's
// available the moment a caller needs it, matching `DeviceKeypair`'s
// treatment above.
pub use sealing::{SealedContent, SealingKeypair, SymmetricKey, WrappedKey};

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
