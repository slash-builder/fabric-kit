//! The sender-authentication hook.
//!
//! What the provider has established by the time it calls [`SenderAuth`]:
//! the hub-stamped `sender_device_id` is on this account, is not this node, and
//! is in the **verified roster** (so its Ed25519 identity key is known), and the
//! seal opened strictly for this topic under the household content key. That is
//! *membership*, not *authentication*: the hub does not require device
//! proof-of-possession, and the content key is household-wide, so any member
//! (or a holder of the key on a bearer-only session) can make the hub stamp a
//! sibling's id.
//!
//! The authentication step is therefore a trait, and the provider ships only
//! [`DenyAll`]. The signed-frame check (`hearth-sender-authentication-design`
//! section 3.4, steps 5, 8, 9, 10: signature bit set, `verify_strict` under the
//! roster entry's key, +-120 s freshness, nonce replay cache) is what a real
//! implementation does with [`AuthRequest::sealed`] and
//! [`AuthRequest::sender`].
//!
//! TODO(signed-frames): when `fabric-kit` lands `open_authenticated` (branch
//! `s1/signed-frames`), the receive path in `provider.rs` swaps
//! `Subscription::open_strict` for it and this trait shrinks to the policy part
//! (who may call what), or is implemented on top of it. The send side then
//! needs the signing publish too (`HearthProvider::publish_frame`).

use async_trait::async_trait;
use fabric_kit::VerifiedRosterEntry;

/// Everything an authenticator may look at, borrowed from the receive path.
#[derive(Debug)]
#[non_exhaustive]
pub struct AuthRequest<'a> {
    /// The sender's roster entry, verified against the household authority
    /// root (all of encryption.md section 5.4.5). `device_id` equals the
    /// hub-stamped `sender_device_id`; `ed25519_pubkey` is the key a signature
    /// check verifies against.
    pub sender: &'a VerifiedRosterEntry,
    /// The topic the delivery arrived on (always this node's own device topic).
    pub topic: &'a str,
    /// The hub-stamped sender account (always this node's account).
    pub sender_account_id: &'a str,
    /// The hub's message id. The hub can change it; never use it as a
    /// correlation id.
    pub message_id: &'a str,
    /// The hub's publish time, unix ms.
    pub server_time_ms: i64,
    /// The sealed QRE1 frame exactly as the hub delivered it. A signature
    /// layer's header/AAD material comes from here.
    pub sealed: &'a [u8],
    /// The sealed frame's inner `payload_type` (the service name, or
    /// [`REPLY_PAYLOAD_TYPE`](crate::REPLY_PAYLOAD_TYPE)).
    pub inner_payload_type: &'a str,
    /// The opened plaintext: one message-kit envelope.
    pub frame: &'a [u8],
}

/// Why an authenticator refused. The provider drops the frame and counts it;
/// nothing about the reason goes back to the sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthDeny(pub &'static str);

impl std::fmt::Display for AuthDeny {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sender denied: {}", self.0)
    }
}

impl std::error::Error for AuthDeny {}

/// Decides whether a roster member's frame is really from that member.
///
/// Implementations must fail closed: any doubt is an [`AuthDeny`].
#[async_trait]
pub trait SenderAuth: Send + Sync {
    /// `Ok(())` admits the frame as sent by `req.sender`.
    async fn authenticate(&self, req: &AuthRequest<'_>) -> Result<(), AuthDeny>;
}

/// Admits nothing. The default, so that a provider with no authenticator
/// configured serves no one.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAll;

#[async_trait]
impl SenderAuth for DenyAll {
    async fn authenticate(&self, _req: &AuthRequest<'_>) -> Result<(), AuthDeny> {
        Err(AuthDeny("no sender authenticator is configured"))
    }
}
