//! Pairing-token primitives — generate, parse, validate. The 60s TTL
//! comes from the Quickring protocol spec.
//!
//! Implementation deferred to QR-29 child stories.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Default TTL for a pairing token, per the Quickring protocol spec.
pub const PAIRING_TOKEN_TTL_SECONDS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingToken {
    pub session_id: Uuid,
    pub created_unix_ms: u64,
}
