//! Subscribe-time capability declarations. The *runtime* capability
//! gate lives in App Store Kit. Implementation deferred.

use serde::{Deserialize, Serialize};

/// What an SDK consumer declares it will do with a subscription.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityDeclaration {
    pub scopes: Vec<String>,
}
