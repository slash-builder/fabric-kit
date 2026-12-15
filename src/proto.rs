//! Deprecated compatibility shim over the canonical `quickring.v1` wire
//! types, which now live in **message-kit**.
//!
//! ## What changed
//!
//! This module used to be generated at build time by a `build.rs`
//! (`protox` + `prost-build`) from a *vendored copy* of the `quickring.v1`
//! schema kept in this repo. That vendored copy was a second definition of
//! a contract that must only ever have one, and it had already drifted:
//! it still declared `TSubscribe.since_ms` (field 2) after it was retired
//! and `reserved` upstream.
//!
//! The move to message-kit deleted the vendored `.proto`, the `build.rs`, and the generated
//! module. `message-kit` owns the single canonical copy of the schema and
//! generates the types once; this crate consumes them. **One versioned wire
//! format, never two.** A message is never transcoded — crossing the box
//! boundary reframes the same bytes from an `AF_UNIX` datagram into a
//! WebSocket frame and back.
//!
//! This is *not* the planned package rename: the protobuf package is still
//! `quickring.v1`, the `WIRE_PROTOCOL` string is still `"quickring.v1"`,
//! and not one byte on the wire moved. That was verified, not assumed —
//! see `tests/golden_vectors.rs`, which pins all 35 canonical vectors and
//! passed identically before and after this change.
//!
//! ## Why this module still exists
//!
//! `pub mod proto` was public API. This crate was already consumed as
//! `fabric-kit = { version = "0.1" }`,
//! so deleting the path outright would be a silent breaking change *inside
//! a semver-compatible range* — cargo would happily resolve the new version
//! into downstream crates and break their builds with
//! no version signal. Soft transitions over hard ones: add, migrate, then
//! remove.
//!
//! These are re-exports, not definitions — there is still exactly one
//! generated copy of the schema, in message-kit. Nothing here can drift
//! from it, because there is no `.proto` in this repo to drift.
//!
//! ## Migrating
//!
//! Import from `message_kit` (or this crate's root re-exports) instead:
//!
//! | Old | New |
//! |---|---|
//! | `fabric_kit::proto::v1::Envelope` | `message_kit::Envelope` |
//! | `fabric_kit::proto::v1::envelope::Body` | `message_kit::Body` |
//! | `fabric_kit::proto::v1::TPublish` | `message_kit::messages::TPublish` |
//!
//! Prefer `message_kit::messages::*` over the generated module path: that
//! façade is hand-curated specifically so the import path survives the planned package rename,
//! when the proto package and generated Rust module both rename with zero
//! wire consequence.
//!
//! **Scheduled for removal at the planned package rename**, which is a major bump and therefore
//! the correct place to take the break.

/// The `quickring.v1` wire types.
///
/// Deprecated: re-exports of message-kit's canonical types, kept so
/// existing `fabric_kit::proto::v1::*` paths keep resolving. See the module
/// docs for the migration table.
#[deprecated(
    since = "0.2.0",
    note = "the quickring.v1 types now live in message-kit. Import \
            `message_kit::messages::*`, `message_kit::Envelope`, and \
            `message_kit::Body` instead. This shim is removed at the planned package rename."
)]
pub mod v1 {
    /// `Envelope`'s `body` oneof — `v1::envelope::Body`.
    pub use message_kit::envelope;
    /// Every `quickring.v1` payload type, via message-kit's curated façade.
    pub use message_kit::messages::*;
    pub use message_kit::Envelope;
}
