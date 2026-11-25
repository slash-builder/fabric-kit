use std::collections::HashMap;
use std::sync::RwLock;

use message_kit::EndpointId;

use crate::REPLY_PAYLOAD_TYPE;

/// Why a [`Routes::bind`] was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RoutesError {
    /// The `payload_type` is empty.
    #[error("a route needs a non-empty payload_type")]
    Empty,
    /// The `payload_type` is the provider's own reply type.
    #[error("payload_type {0:?} is reserved for terminal replies")]
    Reserved(String),
}

/// `payload_type` to local endpoint: the provider's bookkeeping (message-kit
/// wants the target alongside each inbound frame, and the hub has no service
/// dimension, so the service name rides in `payload_type`).
///
/// Binding a type does **not** make it reachable. The application must also
/// call `Router::expose_to_remote` on the endpoint; a bound-but-hidden service
/// is answered exactly like an unbound one.
#[derive(Debug, Default)]
pub struct Routes {
    map: RwLock<HashMap<String, EndpointId>>,
}

impl Routes {
    /// Route inbound frames whose `payload_type` is `payload_type` to `id`.
    /// Replaces an earlier binding of the same type.
    pub fn bind(&self, payload_type: &str, id: EndpointId) -> Result<(), RoutesError> {
        if payload_type.is_empty() {
            return Err(RoutesError::Empty);
        }
        if payload_type == REPLY_PAYLOAD_TYPE {
            return Err(RoutesError::Reserved(payload_type.to_owned()));
        }
        if let Ok(mut m) = self.map.write() {
            m.insert(payload_type.to_owned(), id);
        }
        Ok(())
    }

    /// Remove a binding. Idempotent.
    pub fn unbind(&self, payload_type: &str) {
        if let Ok(mut m) = self.map.write() {
            m.remove(payload_type);
        }
    }

    pub(crate) fn get(&self, payload_type: &str) -> Option<EndpointId> {
        self.map.read().ok()?.get(payload_type).copied()
    }
}
