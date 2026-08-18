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

    #[error("not implemented: {0}")]
    NotImplemented(&'static str),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}
