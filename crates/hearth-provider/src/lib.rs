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
//! * The **message-kit frame rides inside the E1 seal**, byte for byte, behind
//!   an 18-byte provider header ([`envelope`]), as the plaintext of a signed
//!   `EPHEMERAL` (non-retained) sealed publish
//!   ([`fabric_kit::FabricClient::publish_signed_typed_no_retain`]). The hub
//!   reads only the `qr.seal/box` sentinel. No hub-session tag is shared with
//!   message-kit (S1a, `fabric_kit::raw`).
//! * The **provider header** is `version(1) | kind(1) | request_id(16)`. Every
//!   outbound request carries a fresh random `request_id`; a reply echoes it.
//!   It sits inside the sender's signature, so the hub cannot rewrite it, and a
//!   reply is accepted only when its tag, its sender **and** its `request_id`
//!   all match a request this process sent and has not yet seen answered. The
//!   message-kit tag alone cannot do that job: a `Router`'s remote tag counter
//!   starts at 1 for every new `Router`, so after a reconnect a stale reply
//!   from an earlier life would match the new request that reused its tag.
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
//! (The "in the verified roster" check includes **key pinning**: a device the
//! roster serves with keys other than the ones this device pinned is refused,
//! counted as `dropped_pin`, and listed by `HearthProvider::pin_mismatches`.
//! [`ProviderConfig::pins`] is required and must be a **durable**
//! `fabric_kit::PinBook` that is also the `FabricClient`'s own; an in-memory
//! book is refused at `start`, because after a restart it would trust a
//! hostile hub's substituted key on first use again.)
//! Then the provider adds its own checks:
//!
//! 1. the provider header parses, and its kind, the sealed inner type and the
//!    body agree (a reply is a terminal body under [`REPLY_PAYLOAD_TYPE`], and
//!    nothing else is);
//! 2. the plaintext is a message-kit envelope, the body is one a peer may
//!    send (`TPublish`, `DDeliver`, or a terminal reply: never, say, a
//!    `DSessionRevoked`), its own `payload_type` equals the sealed inner type
//!    that selected the service, and the `topic` it names is **this node's
//!    own** (the send side already requires the same);
//! 3. a `DDeliver`'s `sender_device_id` is the authenticated sender;
//! 4. a terminal reply answers a request this node sent **to that sender**,
//!    with that request's `request_id`;
//! 5. a request or delivery passes the **post-start gate**: the replay memory is
//!    per process, so right after a restart a frame the previous process
//!    already served could be admitted again. A request signed at or before
//!    `start + `[`ProviderConfig::serve_cutoff`] (one window, 120 s) is
//!    refused: every frame the previous process could have served is. That
//!    makes a restarted node serve accurate senders after about 2 minutes. If
//!    the wall clock steps after start, everything is refused until
//!    [`ProviderConfig::serve_holdoff`] ([`DEFAULT_SERVE_HOLDOFF`], about 4
//!    minutes) has passed;
//! 6. the [`PeerPolicy`] admits the authenticated sender ([`DenyAll`] is the
//!    default: a provider with no policy serves no one);
//! 7. the sender is under its share of the **serving** slots
//!    ([`ProviderConfig::max_in_flight_per_peer`], [`ProviderConfig::max_serving`]).
//!    Authentication has its own slots, also per peer, released as soon as a
//!    frame is classified; replies to this node's own requests never take a
//!    serving slot, so a slow handler cannot crowd out an answer.
//!
//! Only endpoints the application has bound in [`Routes`] **and**
//! `Router::expose_to_remote`d are reachable; an unbound `payload_type`, an
//! unexposed one and an unregistered one are answered identically by the router
//! (hidden equals absent).
//!
//! ## Authorisation is per device, not per operation (until stage S4)
//!
//! What authentication gives is **who sent it**. **Identity is not authority.**
//! Authorisation here is **per device**: [`AllowDevices`] admits a device to
//! **every** service this node has bound and exposed, and
//! `Router::expose_to_remote` is a single global switch per endpoint, not a
//! per-peer one. A device that is in the roster and on the allow list can call
//! any exposed service with any operation. The design's per-operation
//! allow-list (for the strip service: `Hello`, `Read`, `Records`, and nothing
//! that writes) is **not enforced in this crate**; until per-grantee typed
//! grants land (stage S4) it is the **handler's job**: a handler must refuse
//! every operation it does not mean to offer to every admitted device, and must
//! not treat "reached me" as "may do anything". Expose only read-only
//! endpoints through this provider until then.
//!
//! What authentication also does not give: the content key is household-wide so
//! a signature stops a device *speaking as* another, not *reading* (layer A at
//! the hub, or per-recipient sealing, closes that), and revocation means key
//! *removal* (the SDK's `frame_sig` docs: nothing user-facing removes a key
//! yet).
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
pub mod envelope;
mod policy;
mod provider;
mod routes;
mod serve_gate;
mod slots;

pub use addr::{device_topic, parse_device_topic};
pub use policy::{AllowDevices, DenyAll, PeerPolicy, PolicyDeny, PolicyRequest};
pub use provider::{
    HearthProvider, ProviderConfig, ProviderError, Stats, StatsSnapshot, DEFAULT_MAX_FRAME,
    DEFAULT_SERVE_HOLDOFF, HUB_PUBLISH_PAYLOAD_MAX,
};
pub use routes::{Routes, RoutesError};

/// The sealed frame's inner `payload_type` for a terminal reply (`R*` or
/// `RError`). Reserved: a service cannot be bound under it.
pub const REPLY_PAYLOAD_TYPE: &str = "hearth.reply/1";
