use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fabric_kit::{FabricClient, FabricError, VerifiedRosterEntry};
use tokio::sync::Mutex;

/// Minimum gap between two forced re-fetches for an unknown device, so a
/// sibling spraying made-up sender ids cannot turn this node into a roster
/// request amplifier against the hub.
const MIN_REFETCH_GAP: Duration = Duration::from_secs(1);

struct State {
    entries: HashMap<String, VerifiedRosterEntry>,
    fetched_at: Option<Instant>,
}

/// A short-lived cache of the **verified** whole-account roster, used for the
/// "is the sender a roster device" check and for the key a signature check
/// needs.
///
/// Every entry has passed all seven checks of encryption.md section 5.4.5
/// (`FabricClient::fetch_roster`); a device that fails them is simply absent.
/// The cache is for *receive-side* decisions only (the design allows at most
/// 30 s of staleness there); it must never be used to choose where a content
/// key is wrapped (section 5.4.4, fetch-before-wrap).
///
/// A miss (or an expired cache) re-fetches once and then decides, which is the
/// same check on fresh data, not a relaxed one. A truncated roster never
/// proves absence: a device missing from a truncated fetch is denied.
pub struct RosterCache {
    client: Arc<FabricClient>,
    root: [u8; 32],
    ttl: Duration,
    state: Mutex<State>,
}

impl RosterCache {
    /// `authority_root` is the household authority root this device already
    /// holds and trusts (never taken from the hub). `ttl` bounds how long a
    /// removed device can still pass; the design's value is 30 s.
    pub fn new(client: Arc<FabricClient>, authority_root: [u8; 32], ttl: Duration) -> Self {
        Self {
            client,
            root: authority_root,
            ttl,
            state: Mutex::new(State {
                entries: HashMap::new(),
                fetched_at: None,
            }),
        }
    }

    /// The verified entry for `device_id`, or `None` if it is not (verifiably)
    /// on the roster. `Err` only when the hub round trip itself fails or the
    /// authority root does not match, and a caller must treat that as a denial.
    pub async fn lookup(
        &self,
        device_id: &str,
    ) -> Result<Option<VerifiedRosterEntry>, FabricError> {
        let mut st = self.state.lock().await;
        let now = Instant::now();
        let fresh = st
            .fetched_at
            .is_some_and(|t| now.duration_since(t) < self.ttl);
        if fresh {
            if let Some(e) = st.entries.get(device_id) {
                return Ok(Some(e.clone()));
            }
            // Fresh cache, unknown device: refetch once, but not in a tight loop.
            if st
                .fetched_at
                .is_some_and(|t| now.duration_since(t) < MIN_REFETCH_GAP)
            {
                return Ok(None);
            }
        }
        let fetched = self.client.fetch_roster(&[], &self.root).await?;
        st.entries = fetched.entries;
        st.fetched_at = Some(Instant::now());
        // `truncated` cannot be read as "absent means unpaired", but the only
        // safe answer for an absent device is still "not (verifiably) on it".
        Ok(st.entries.get(device_id).cloned())
    }

    /// Drop the cache so the next lookup fetches (for example after a
    /// `DSessionRevoked` for a peer, or in a test).
    pub async fn invalidate(&self) {
        let mut st = self.state.lock().await;
        st.fetched_at = None;
        st.entries.clear();
    }
}
