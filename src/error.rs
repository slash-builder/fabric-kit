//! Error type for Fabric Kit operations.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum FabricError {
    #[error("not connected to Current daemon")]
    NotConnected,

    #[error("pairing token expired or invalid")]
    InvalidPairing,

    #[error("transport: {0}")]
    Transport(String),

    #[error("not implemented: {0}")]
    NotImplemented(&'static str),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}
