//! Error type for Fabric Kit operations.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum FabricError {
    #[error("not connected to the fabric")]
    NotConnected,

    #[error("pairing token expired or invalid")]
    InvalidPairing,

    #[error("key sealing failed or invalid")]
    InvalidSealing,

    #[error("transport: {0}")]
    Transport(String),

    #[error("request timed out")]
    Timeout,

    /// The hub answered with `RError`. `code` is the wire `ErrorCode` value.
    #[error("hub rejected the request (code {code}): {message}")]
    Hub { code: i32, message: String },

    #[error("protocol violation: {0}")]
    Protocol(String),

    /// The hub pushed `DSessionRevoked` for this session: this device's
    /// credentials are no longer valid. The connection is **not** reusable —
    /// every request on it fails with this error from the moment the push
    /// arrives, and the caller must re-pair or re-authenticate to obtain a
    /// new one. Deliberately distinct from [`FabricError::NotConnected`]:
    /// a dropped connection invites a retry, a revoked session must not.
    #[error("session revoked by the hub ({reason}) at {revoked_at_ms}")]
    SessionRevoked { reason: String, revoked_at_ms: i64 },

    #[error("not implemented: {0}")]
    NotImplemented(&'static str),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}
