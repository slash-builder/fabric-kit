//! FabricClient — connect to the local Current daemon and hold the
//! session lifecycle.
//!
//! Implementation deferred to QR-29 child stories.

use crate::FabricError;

pub struct FabricClient {
    _private: (),
}

impl FabricClient {
    /// Connect to the local Current daemon. Path defaults to the
    /// platform-conventional socket location.
    pub async fn connect() -> Result<Self, FabricError> {
        unimplemented!("QR-29 — connect to Current daemon")
    }
}
