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
pub mod frame_sig;
pub mod household;
pub mod hub_tls;
pub mod key_admission;
pub mod pairing;
pub mod payload;
pub mod pin_store;
pub mod proto;
pub mod raw;
pub mod roster;
pub mod scene;
pub mod sealing;
pub mod topic;
pub mod transport;
#[cfg(feature = "webrtc")]
pub mod webrtc;

pub use client::{
    claim_fingerprint, hello_id_ok, CatchUp, ClaimAcknowledged, Delivery, DevicePresenceInfo,
    FabricClient, PairApproved, PairClaimNotice, PairClaimWaiter, PairCredentials, PairInitiated,
    PairOutcome, PendingPairing, PublishReceipt, RawFrameChannel, SessionInfo, SessionRevocation,
    SessionRevokeReason, Subscription, WireDirection, WireEvent, WireTap, HELLO_ID_MAX_LEN,
    PROTOCOL_VERSION,
};
// E0/E1 content-key delegation — `ContentKeyGrant` (§5.7, §5.8) and the
// byte-exact wrapping around `sealing::wrap_key`/`unwrap_key`. As of
// QR-228 this is E0's **live** path: `FabricClient::seal_to_devices` and
// `FabricClient::unwrap_content_key` are thin wrappers over
// `seal_content_key_to_roster` and `verify_content_key_grant`. The former
// `seal` module — which emitted an unsigned, unbound `enc ‖ ct` blob — has
// been deleted, not deprecated; see CHANGELOG.md.
//
// The §5.6 `qr.view/invoke`/`qr.view/reply` exchange that *carries* a
// grant between two devices now has its own module —
// `FabricClient::request_content_key_admission`/`reply_to_key_request`
// are the live wire-integration callers; see `key_admission`'s module
// docs for the authorization-proof shape (§5.6's "not automatic" rule)
// and what remains a caller responsibility (idempotency,
// fetch-before-wrap).
pub use content_key::{
    grant_content_key, seal_content_key_to_roster, verify_content_key_grant, ContentKeyGrant,
    GrantorAuthority, RosterSealResult, SealedContentKey,
};
pub use error::FabricError;
// §5.6 wire types/parsers — see the module's own docs for the full
// picture. `GrantAuthorization` is the enforcement point for "the reply
// MUST NOT be automatic."
pub use fingerprint::{device_fingerprint, identity_only_fingerprint};
pub use key_admission::{
    parse_key_grant_reply, parse_key_request, parse_rotation_grant, GrantAuthorization,
    KeyRequestArgs, KeyRequestSent, ParsedKeyGrantReply,
};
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
pub use hub_tls::HubTrust;
pub use pairing::{DeviceKeypair, PairPayload};
// L1 (device lifecycle): receiver key pinning (`pin_store`'s docs).
pub use pin_store::{
    first_use_rule, FilePinStorage, MemoryPinStorage, PinBook, PinCheck, PinChecked, PinFiltered,
    PinMismatch, PinState, PinStorage, PinStoreError, PinnedKeys,
};
// S1a: raw frames, the tag partition, and the strict-open error (`raw`'s docs).
pub use raw::{RawFrame, StrictOpenError};
// S1c: sender authentication inside the seal (`frame_sig`'s docs).
pub use frame_sig::{
    encode_signed_frame, AuthConfig, AuthError, AuthenticatedDelivery, ClientRoster,
    DeliveryOrigin, FrameAuthenticator, FrameSigner, RosterSource,
};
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
pub use roster::{EnrolmentPolicy, RosterFetch, VerifiedRosterEntry, VerifiedSealingKey};
// `sealing` is primitives-only and not yet consumed by anything in this
// crate (see the module's docs) — re-exported at the crate root so it's
// available the moment a caller needs it, matching `DeviceKeypair`'s
// treatment above.
pub use sealing::{encrypt_with_nonce, SealedContent, SealingKeypair, SymmetricKey, WrappedKey};
// `payload` is the §6.1-§6.3 `QRE1` content-encryption framing built on
// `sealing`'s primitives, wired into `client.rs`'s `publish_encrypted`/
// `decrypt_if_sealed`. `encode_frame_with_payload_type`/
// `decode_frame_with_payload_type`/`DecodedPayload` are the §6.5 inner
// `payload_type` marker (messaging-architect ruling, Q3/D4).
pub use payload::{
    decode_frame, decode_frame_with_payload_type, encode_frame, encode_frame_with_payload_type,
    DecodedPayload,
};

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

#[cfg(test)]
mod l1_pinning;
#[cfg(test)]
mod xr6_regressions;
