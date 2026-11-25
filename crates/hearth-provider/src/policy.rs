//! The admission policy hook, and where authentication happens instead.
//!
//! **Authentication is not a hook.** It is `fabric_kit`'s
//! `Subscription::open_authenticated` / `FrameAuthenticator::authenticate`
//! (S1c), called unconditionally on every delivery in `provider.rs`
//! (this is the place the signed-frame check plugs in, and it is
//! already plugged). It runs the ten receiver checks (sealed; own topic and
//! account; live, not a retained replay or catch-up copy; seal opens; signature
//! bit set; not a reflection; sender in the **verified roster**; signature
//! verifies under the roster key; +-120 s window; `(sender, nonce)` replay
//! cache) and hands the provider an `AuthenticatedDelivery` whose
//! `sender_device_id` is the device whose *signature* verified.
//!
//! What that proves is **who sent it**. It does not say **what they may do**
//! ("identity is not authority"). That is this module: a [`PeerPolicy`] is asked
//! once per authenticated request or delivery, before it is routed, and the
//! default, [`DenyAll`], admits no one. Per-grantee, typed grants checked at the
//! exporter (node contract sections 6.2 to 6.4, stage S4) are further
//! implementations of the same trait.
//!
//! Terminal replies are not subject to policy: they are accepted only when they
//! answer a request this node sent to that very device.

use std::collections::HashSet;

use async_trait::async_trait;
use fabric_kit::AuthenticatedDelivery;

/// What a policy may look at: an authenticated sender and the service it is
/// addressing.
#[derive(Debug)]
#[non_exhaustive]
pub struct PolicyRequest<'a> {
    /// The authenticated delivery. `sender.sender_device_id` is the device
    /// whose signature verified, and `sender.sender_public_key` the roster key
    /// it verified under.
    pub sender: &'a AuthenticatedDelivery,
    /// The service the frame names: the sealed inner `payload_type`.
    pub service: &'a str,
}

/// Why a policy refused. The provider drops the frame and counts it; nothing
/// about the reason goes back to the sender (a refused caller and a caller of
/// a service that does not exist see the same silence or, for a request, the
/// router's one shared "not reachable" reply on their own timeout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDeny(pub &'static str);

impl std::fmt::Display for PolicyDeny {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer denied: {}", self.0)
    }
}

impl std::error::Error for PolicyDeny {}

/// Decides whether an **authenticated** peer may call a service on this node.
/// Implementations must fail closed.
#[async_trait]
pub trait PeerPolicy: Send + Sync {
    /// `Ok(())` lets the request or delivery reach the router's own gate (which
    /// still requires the service to be bound and `expose_to_remote`d).
    async fn permit(&self, req: &PolicyRequest<'_>) -> Result<(), PolicyDeny>;
}

/// Admits no one. The default, so a provider with no policy configured serves
/// nobody.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAll;

#[async_trait]
impl PeerPolicy for DenyAll {
    async fn permit(&self, _req: &PolicyRequest<'_>) -> Result<(), PolicyDeny> {
        Err(PolicyDeny("no peer policy is configured"))
    }
}

/// Admits a fixed set of device ids, for any service. The simplest useful
/// policy; it does not look at the service name, so it is a household-level
/// "these devices may call anything I expose", not a per-service grant.
#[derive(Debug, Default, Clone)]
pub struct AllowDevices(HashSet<String>);

impl AllowDevices {
    /// The devices that may call this node.
    pub fn new<I, S>(ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(ids.into_iter().map(Into::into).collect())
    }
}

#[async_trait]
impl PeerPolicy for AllowDevices {
    async fn permit(&self, req: &PolicyRequest<'_>) -> Result<(), PolicyDeny> {
        if self.0.contains(&req.sender.sender_device_id) {
            Ok(())
        } else {
            Err(PolicyDeny("device is not on the allow list"))
        }
    }
}
