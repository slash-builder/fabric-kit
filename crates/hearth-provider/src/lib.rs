//! # hearth-provider
//!
//! The Hearth provider (stage S1d of the BenixOS network-transparency plan):
//! an implementation of message-kit's [`RemoteTransport`](message_kit::RemoteTransport)
//! over a Hearth hub session, so two message-kit `Router`s on two nodes can
//! exchange T/R/D frames with **no port forwarded and no socket between the
//! nodes**. Every node dials out to the hub; the hub is the only path.
//!
//! ## What travels, and how
//!
//! * A **node address** is the destination device's topic,
//!   `account/<account>/device/<device>` ([`device_topic`]); message-kit sees it
//!   as an [`Address::Topic`](message_kit::Address::Topic). The hub delivers a
//!   publish to exactly one named device.
//! * The **message-kit frame rides inside the E1 seal**, byte for byte, as the
//!   plaintext of an `EPHEMERAL` (non-retained) sealed publish
//!   ([`fabric_kit::FabricClient::publish_encrypted_typed_no_retain`]). The hub
//!   reads only the `qr.seal/box` sentinel. No hub-session tag is shared with
//!   message-kit (S1a, `fabric_kit::raw`).
//! * The hub has no service dimension, so the **service is selected by the
//!   frame's `payload_type`** (`TPublish.payload_type` or
//!   `DDeliver.payload_type`), which is also the sealed frame's inner type.
//!   [`Routes`] maps it to a registered `EndpointId`. Replies (`R*`/`RError`)
//!   travel under the reserved inner type [`REPLY_PAYLOAD_TYPE`].
//!
//! ## What the receive path refuses, in order (all fail closed)
//!
//! Authentication is the SDK's `open_authenticated` (S1c), always on, in this
//! order: sealed; own device topic and own account; arrived live (not a retained
//! replay, not a catch-up copy); the seal opens; the signature bit is set; the
//! sender is not this node; the sender is in the **verified roster**; the
//! signature verifies under that roster key (`verify_strict`); signed within
//! 120 s and the hub's clock agrees; this `(sender, nonce)` has not been seen.
//! Then the provider adds its own checks:
//!
//! 1. the [`PeerPolicy`] admits the authenticated sender ([`DenyAll`] is the
//!    default: a provider with no policy serves no one);
//! 2. the plaintext is a message-kit envelope, the body is one a peer may
//!    send (`TPublish`, `DDeliver`, or a terminal reply: never, say, a
//!    `DSessionRevoked`), and its own `payload_type` equals the sealed inner
//!    type that selected the service;
//! 3. a `DDeliver`'s `sender_device_id` is the authenticated sender;
//! 4. a terminal reply answers a request this node sent **to that sender**.
//!
//! Only endpoints the application has bound in [`Routes`] **and**
//! `Router::expose_to_remote`d are reachable; an unbound `payload_type`, an
//! unexposed one and an unregistered one are answered identically by the router
//! (hidden equals absent).
//!
//! What authentication does not give: **identity is not authority** (the policy
//! and the router's gate decide what a verified device may do), the content key
//! is household-wide so a signature stops a device *speaking as* another, not
//! *reading* (layer A at the hub, or per-recipient sealing, closes that), and
//! the replay memory is per process (do not serve until one 120 s window has
//! passed since start if captured frames matter).
//!
//! ## Limits you inherit from the hub (the 0eee92a hub, `ratelimit.rs`)
//!
//! * one publish carries at most **64 KiB** of sealed payload, so one frame is
//!   at most [`DEFAULT_MAX_FRAME`]; there is no chunking here;
//! * **50 publishes per second and 6000 per hour per account**, shared by every
//!   device on it. A request and its reply are two publishes, so the household
//!   gets about 25 round trips a second and 3000 an hour in total.
//!
//! Linux and Android only for now: the provider registers a never-exposed
//! "null" endpoint on the `Router` (which needs `Router::register`).
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod addr;
mod policy;
mod provider;
mod routes;

pub use addr::{device_topic, parse_device_topic};
pub use policy::{AllowDevices, DenyAll, PeerPolicy, PolicyDeny, PolicyRequest};
pub use provider::{
    HearthProvider, ProviderConfig, ProviderError, Stats, StatsSnapshot, DEFAULT_MAX_FRAME,
    HUB_PUBLISH_PAYLOAD_MAX,
};
pub use routes::{Routes, RoutesError};

/// The sealed frame's inner `payload_type` for a terminal reply (`R*` or
/// `RError`). Reserved: a service cannot be bound under it.
pub const REPLY_PAYLOAD_TYPE: &str = "hearth.reply/1";
