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
pub mod content_key;
pub mod error;
pub mod family;
pub mod fingerprint;
pub mod household;
pub mod pairing;
pub mod payload;
pub mod proto;
pub mod roster;
pub mod scene;
pub mod seal;
pub mod sealing;
pub mod topic;
pub mod transport;

pub use client::{
    ClaimAcknowledged, Delivery, DevicePresenceInfo, FabricClient, PairApproved, PairClaimNotice,
    PairClaimWaiter, PairCredentials, PairInitiated, PairOutcome, PendingPairing, PublishReceipt,
    SessionInfo, Subscription, WireDirection, WireEvent, WireTap, PROTOCOL_VERSION,
};
// E1 (`dlockamy/vault: wiki/coordination/claude.md` — content-key
// delegation + payload encryption primitives) — `ContentKeyGrant` (§5.7,
// §5.8) and the byte-exact wrapping around `sealing::wrap_key`/
// `unwrap_key`. Not yet consumed by anything in this crate: the §5.6
// `qr.view/invoke`/`qr.view/reply` exchange that carries a grant between
// two devices needs client-side pub/sub plumbing that does not exist in
// `client.rs` yet. Re-exported at the crate root now, matching `sealing`'s
// and `roster`'s own "ready for a caller" treatment.
pub use content_key::{grant_content_key, verify_content_key_grant, ContentKeyGrant};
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
// calls it yet: content-key delegation (`content_key.rs`, §5.6-§5.8) and
// payload encryption (`payload.rs`, §6) — the actual consumers of a
// `VerifiedRosterEntry`'s sealing key — exist as primitives now but are not
// yet wired to a live `qr.view`/publish-subscribe caller (that plumbing
// doesn't exist in `client.rs` yet). Re-exported at the crate root now so
// it's ready the moment that wiring lands, matching `sealing`'s own
// treatment below.
pub use roster::{RosterFetch, VerifiedRosterEntry, VerifiedSealingKey};
// E0 (`dlockamy/vault: wiki/meta/qr-140-e0-seal-to-device-key-design.md`) —
// seal-to-device-key (QR-140) primitive for wrapping the household content key
// to each device's sealing key. Not yet consumed by the wire path (that needs
// the E1 key-distribution exchange), but the primitive is ready for a caller.
// Re-exported at the crate root, matching the pattern of other primitives.
pub use seal::{seal_to_devices, HouseholdContentKey, SealRequest, SealResult, WrappedContentKey};
// `sealing` is primitives-only and not yet consumed by anything in this
// crate (see the module's docs) — re-exported at the crate root so it's
// available the moment a caller needs it, matching `DeviceKeypair`'s
// treatment above.
pub use sealing::{encrypt_with_nonce, SealedContent, SealingKeypair, SymmetricKey, WrappedKey};
// `payload` is the §6.1-§6.3 `QRE1` content-encryption framing built on
// `sealing`'s primitives — same "ready for a caller, not yet consumed"
// status as `content_key` above (see that module's docs).
pub use payload::{decode_frame, encode_frame};

/// Crate version, sourced from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The short git commit sha this build was compiled from, when the build
/// pipeline set the `GIT_SHA` environment variable at compile time
/// (`option_env!`, not `env!` — unlike [`VERSION`], which is always present
/// via Cargo, `GIT_SHA` is only set by CI; a local `cargo build` must not
/// fail to compile just because it's unset). Mirrors [`VERSION`]'s
/// "sourced from build metadata" shape. Falls back to `"unknown"` so a
/// diagnostics surface always has a value to show rather than an empty
/// string or a build error — GIT_SHA injection itself is wired separately
/// (devops, CI).
///
/// DJ-requested, 2026-08-20 — Courier's Version/Diagnostics screen shows
/// this as the "Hearth SDK commit" row via the FRB wrapper in
/// `courier/rust/src/api/courier.rs`.
pub fn fabric_kit_git_sha() -> &'static str {
    option_env!("GIT_SHA").unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_set() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn git_sha_falls_back_to_unknown_when_unset() {
        // This crate's own test build never sets GIT_SHA, so this exercises
        // the real fallback path, not a mocked one.
        assert_eq!(fabric_kit_git_sha(), "unknown");
    }
}
