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

    /// `pair_approve` refused to give a new device an id this device has
    /// already pinned (S1 ruling 5, stage L1; review round 7 R1-bis). The hub
    /// minted, or a hostile hub chose, the id of a device this approver has
    /// verified before, possibly after omitting it from the roster it showed
    /// this session. Nothing was signed or sent. Not retryable with the same
    /// claim; the pairing UI should say that the hub tried to reuse an
    /// existing device's id.
    #[error(
        "pairing refused: the new device's id {device_id} belongs to a device this device has \
         already verified (pinned); the hub may be hostile"
    )]
    DeviceIdPinned { device_id: String },

    /// The device pin store could not be read or written (S1 ruling 5, stage
    /// L1). Fail closed: the operation was refused rather than carried out on
    /// unpinned trust. See [`crate::pin_store`].
    #[error("device pin store unavailable: {0}")]
    PinStore(#[from] crate::pin_store::PinStoreError),

    /// A client that was asked to sign its Hello ([`FabricClient::connect_signed`](crate::FabricClient::connect_signed),
    /// `connect_signed_over`) got **no challenge** from the hub, so it cannot
    /// prove possession of its device key. It refuses rather than carry on
    /// with the bearer token alone, which would be a downgrade the caller
    /// cannot see (review round 8 C3). Nothing was sent after the version
    /// handshake. Use [`FabricClient::connect`](crate::FabricClient::connect)
    /// for a deliberately bearer-only session.
    #[error(
        "refusing an unsigned session: the hub issued no Hello challenge, so this device cannot \
         prove possession of its key and would be authenticated by its bearer token alone"
    )]
    HelloChallengeMissing,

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
