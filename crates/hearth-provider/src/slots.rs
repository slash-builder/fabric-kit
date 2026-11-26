//! Bounded, per-peer concurrency slots (XREVIEW-6 F8).
//!
//! A single shared pool lets one peer, or a flood of replies, use up every
//! slot and starve the rest. Each pool here has a global bound **and** a
//! per-peer bound, so one peer can hold at most its own share.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// A pool of `global` slots of which one peer may hold at most `per_peer`.
#[derive(Debug)]
pub(crate) struct PeerSlots {
    global: usize,
    per_peer: usize,
    held: Mutex<Held>,
}

#[derive(Debug, Default)]
struct Held {
    total: usize,
    by_peer: HashMap<String, usize>,
}

impl PeerSlots {
    pub(crate) fn new(global: usize, per_peer: usize) -> Arc<Self> {
        Arc::new(Self {
            global: global.max(1),
            per_peer: per_peer.max(1),
            held: Mutex::new(Held::default()),
        })
    }

    /// A slot for `peer`, or `None` when the pool or that peer's share is full.
    /// The slot is returned when the guard drops.
    pub(crate) fn try_acquire(self: &Arc<Self>, peer: &str) -> Option<SlotGuard> {
        let mut h = self.held.lock().ok()?;
        if h.total >= self.global {
            return None;
        }
        let mine = h.by_peer.get(peer).copied().unwrap_or(0);
        if mine >= self.per_peer {
            return None;
        }
        h.total += 1;
        *h.by_peer.entry(peer.to_owned()).or_insert(0) += 1;
        Some(SlotGuard {
            pool: self.clone(),
            peer: peer.to_owned(),
        })
    }

    #[cfg(test)]
    fn held(&self) -> usize {
        self.held.lock().unwrap().total
    }
}

/// One held slot; released on drop.
#[derive(Debug)]
pub(crate) struct SlotGuard {
    pool: Arc<PeerSlots>,
    peer: String,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Ok(mut h) = self.pool.held.lock() {
            h.total = h.total.saturating_sub(1);
            if let Some(n) = h.by_peer.get_mut(&self.peer) {
                *n -= 1;
                if *n == 0 {
                    h.by_peer.remove(&self.peer);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_peer_cannot_hold_more_than_its_share() {
        let pool = PeerSlots::new(8, 3);
        let a: Vec<_> = (0..3).map(|_| pool.try_acquire("a").unwrap()).collect();
        assert!(pool.try_acquire("a").is_none(), "a is at its share");
        // Another peer is unaffected.
        let b = pool.try_acquire("b");
        assert!(b.is_some());
        drop(a);
        assert!(pool.try_acquire("a").is_some(), "a's slots came back");
    }

    #[test]
    fn the_global_bound_holds_across_peers() {
        let pool = PeerSlots::new(2, 2);
        let _a = pool.try_acquire("a").unwrap();
        let _b = pool.try_acquire("b").unwrap();
        assert!(pool.try_acquire("c").is_none());
        assert_eq!(pool.held(), 2);
    }

    #[test]
    fn slots_are_released_on_drop_and_the_table_does_not_grow() {
        let pool = PeerSlots::new(4, 4);
        for i in 0..100 {
            let _g = pool.try_acquire(&format!("peer-{i}")).unwrap();
        }
        assert_eq!(pool.held(), 0);
        assert!(pool.held.lock().unwrap().by_peer.is_empty());
    }
}
