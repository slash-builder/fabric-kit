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
//! 1. the sender is this node itself, or on another account;
//! 2. the delivery is older (or newer) than [`ProviderConfig::max_age`];
//! 3. the seal does not open **strictly** (`Subscription::open_strict`:
//!    unsealed, untyped, wrong key, wrong topic or sender all refused);
//! 4. the sender is not in the **verified roster** ([`RosterCache`]);
//! 5. the [`SenderAuth`] hook denies it ([`DenyAll`] is the default);
//! 6. the sealed frame has been seen before (replay cache);
//! 7. the plaintext is not a message-kit envelope, is not one of the bodies a
//!    peer may send (`TPublish`, `DDeliver`, or a reply), or its own
//!    `payload_type` disagrees with the sealed inner type;
//! 8. a `DDeliver` whose `sender_device_id` is not the authenticated sender;
//! 9. a terminal reply that does not answer a request this node sent **to that
//!    sender**.
//!
//! Only endpoints the application has bound in [`Routes`] **and**
//! `Router::expose_to_remote`d are reachable; an unbound `payload_type`, an
//! unexposed one and an unregistered one are answered identically by the router
//! (hidden equals absent).
//!
//! ## Sender authentication is a hook, and the signed-frame check is not here yet
//!
//! A successful strict open proves only that *some holder of the household
//! content key* sealed the frame for this topic and for the sender id the hub
//! stamped; the hub does not require device proof-of-possession. The
//! [`SenderAuth`] trait is the one place the per-device signature check plugs
//! in (see `auth.rs`, `TODO(signed-frames)`). Until it lands the only
//! implementations are [`DenyAll`] and test-only ones.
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
mod auth;
mod provider;
mod replay;
mod roster;
mod routes;

pub use addr::{device_topic, parse_device_topic};
pub use auth::{AuthDeny, AuthRequest, DenyAll, SenderAuth};
pub use provider::{
    HearthProvider, ProviderConfig, ProviderError, Stats, StatsSnapshot, DEFAULT_MAX_FRAME,
    HUB_PUBLISH_PAYLOAD_MAX,
};
pub use roster::RosterCache;
pub use routes::{Routes, RoutesError};

/// The sealed frame's inner `payload_type` for a terminal reply (`R*` or
/// `RError`). Reserved: a service cannot be bound under it.
pub const REPLY_PAYLOAD_TYPE: &str = "hearth.reply/1";
