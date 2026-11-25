use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// A bounded memory of sealed frames already served, keyed by sender and the
/// SHA-256 of the sealed bytes (which include the 24-byte random AEAD nonce).
///
/// This is a stand-in for the design's `(sender, nonce)` cache that sits with
/// the signature check: until frames are signed there is no in-seal timestamp,
/// so the hub's `server_time_ms` bounds the window and this catches a verbatim
/// re-delivery within it. Entries live for `ttl`; the oldest go first when the
/// cache is full (a full cache then fails *open* for the evicted entries, which
/// the age bound still limits, so size it above the burst you expect).
pub(crate) struct ReplayCache {
    seen: HashSet<(String, [u8; 32])>,
    order: VecDeque<(Instant, String, [u8; 32])>,
    ttl: Duration,
    capacity: usize,
}

impl ReplayCache {
    pub(crate) fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
            ttl,
            capacity: capacity.max(1),
        }
    }

    /// Record `(sender, sealed)`. Returns `false` if it was already recorded
    /// (a replay), `true` if it is new.
    pub(crate) fn check_and_insert(&mut self, sender: &str, sealed: &[u8], now: Instant) -> bool {
        while let Some((at, _, _)) = self.order.front() {
            if now.duration_since(*at) > self.ttl || self.order.len() > self.capacity {
                if let Some((_, s, d)) = self.order.pop_front() {
                    self.seen.remove(&(s, d));
                }
            } else {
                break;
            }
        }
        let digest: [u8; 32] = Sha256::digest(sealed).into();
        let key = (sender.to_owned(), digest);
        if self.seen.contains(&key) {
            return false;
        }
        self.seen.insert(key);
        self.order.push_back((now, sender.to_owned(), digest));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_sight_is_a_replay_and_entries_expire() {
        let mut c = ReplayCache::new(Duration::from_secs(10), 100);
        let t0 = Instant::now();
        assert!(c.check_and_insert("a", b"x", t0));
        assert!(!c.check_and_insert("a", b"x", t0));
        assert!(c.check_and_insert("b", b"x", t0), "keyed by sender too");
        assert!(c.check_and_insert("a", b"y", t0));
        assert!(
            c.check_and_insert("a", b"x", t0 + Duration::from_secs(11)),
            "expired"
        );
    }

    #[test]
    fn capacity_evicts_the_oldest() {
        let mut c = ReplayCache::new(Duration::from_secs(60), 2);
        let t = Instant::now();
        for i in 0u8..5 {
            assert!(c.check_and_insert("a", &[i], t));
        }
        assert!(c.seen.len() <= 3);
        assert!(!c.check_and_insert("a", &[4], t), "newest still remembered");
    }
}
