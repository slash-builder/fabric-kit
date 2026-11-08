//! Stream Kit: the QuickRing device<->gateway streaming wire shapes, defined once.
//!
//! Before this crate, each shape below existed twice: a private copy in the
//! gateway (`qr-stream-bridge`, `qr-gateway`) and a private copy in Courier
//! (`rust/src/api/stream.rs`, `stream_tunnel.rs`, `view.rs`), each carrying a
//! doc comment promising it "matches the other side field-for-field" and a
//! literal-pinning test. This crate replaces the promise with a type, and the
//! pinning tests with golden vectors (`vectors/wire-v0.json`) that both
//! repositories run against their own production code paths.
//!
//! What lives here:
//!
//! - [`tunnel`]: the framing `qr-stream-bridge::tunnel` speaks over a WebRTC
//!   data channel, as seen from both ends.
//! - [`channel`]: the data-channel labels, tunnel versions and negotiation.
//! - [`fabric`]: the envelopes and names that ride the Hearth fabric around a
//!   stream session or a remote view: [`fabric::SignalEnvelope`],
//!   [`fabric::ReplyEnvelope`], the topic builders and the `payload_type`
//!   strings.
//!
//! What does not live here, on purpose:
//!
//! - `fabric_kit::webrtc::SignalMessage` (the SDP/ICE vocabulary) and the
//!   data-channel labels. Fabric Kit already owns them and both sides already
//!   depend on it. [`fabric::SignalEnvelope::signal`] stays an opaque JSON
//!   value so `qr-gateway` never needs fabric-kit's `webrtc` feature to relay
//!   one.
//! - `qr-proto`'s op grammar (`walk`/`read`/`invoke`, `Response`). The
//!   2026-08-28 ruling keeps it gateway-local; [`fabric::ReplyEnvelope`] is
//!   generic over its `result` so it never has to name `qr_proto::Response`.
//! - Anything with I/O. This crate has two dependencies, `serde` and
//!   `serde_json`.
//!
//! # Which data channel carries the tunnel
//!
//! Both ends must hand the tunnel the same `fabric-kit` data channel: the
//! reliable `tunnel-data` one is `PeerSession::tunnel_data_channel()`, the
//! lossy `hearth-media` one `PeerSession::data_channel()`. [`channel`] defines
//! the labels, the version numbers and the negotiation that makes the two ends
//! agree, with a fallback to the lossy channel for a peer that predates it
//! (QR-276). The version rides in [`fabric::SignalEnvelope::tunnel_v`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod channel;
pub mod fabric;
pub mod tunnel;

/// The version-1 golden vectors (QR-276): the tunnel capability on the signal
/// envelope, the channel table, and the negotiation matrices. `wire-v0.json`
/// stays byte-for-byte what it was and must keep passing, which is the proof
/// that an old peer is still understood.
pub const GOLDEN_VECTORS_V1: &str = include_str!("../vectors/wire-v1.json");

/// The golden vectors both repositories must reproduce, as JSON text.
///
/// Exposed so a consumer's own test can feed its own production code path
/// (not this crate's types) and compare. See `tests/golden.rs` for the
/// reference reader of the format.
pub const GOLDEN_VECTORS: &str = include_str!("../vectors/wire-v0.json");
