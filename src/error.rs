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

    /// A pairing in the retired **v1** format was refused (S1 ruling 10,
    /// 2026-11-26). v1 is a claim with no sealing key, approved with a bare
    /// signature over the new device's identity key. This SDK no longer
    /// produces that approval ([`FabricClient::pair_approve`](crate::FabricClient::pair_approve)
    /// returns this before anything is signed or sent) and the hub no longer
    /// accepts the claim. The device being paired is running a build older
    /// than the sealing-key (F7) pairing; it must be updated, and then it
    /// pairs again. Not retryable: the same claim fails the same way.
    #[error(
        "pairing refused: the v1 pairing format is no longer supported (the claim carries \
         no sealing key). The device being paired is running an old build; update it, then \
         pair again"
    )]
    PairingFormatRetired,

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
