//! Per-connection shared subscriptions: at most one `TSubscribe` per topic.
//!
//! ## Why this exists
//!
//! The hub counts every accepted `TSubscribe` on a connection
//! (`quickring/hub: src/ratelimit.rs`, `CONN_SUBSCRIBE_MAX_ACTIVE = 50`) and
//! never gives a slot back: `TUnsubscribe` is in the schema (envelope field
//! 22) but the hub does not handle it. [`FabricClient::subscribe`] sends a
//! `TSubscribe` on every call, so an application that subscribes per screen,
//! per poll or per request fills its connection and then gets
//! [`SUBSCRIBE_RATE_LIMITED`] (`ErrorCode` 24) for the rest of the run.
//!
//! [`FabricClient::subscribe_shared`] is the additive fix. It sends at most
//! one `TSubscribe` per topic per connection and hands every caller its own
//! local [`SharedSubscription`] (a `tokio::sync::broadcast` fan-out). A
//! session costs a fixed number of hub slots however many callers there are.
//! [`FabricClient::subscribe`] is unchanged.
//!
//! ## What is protocol and what is SDK
//!
//! Nothing here touches the wire contract. The one `TSubscribe` sent is the
//! same bytes `subscribe` sends (pinned by `tests/shared_subscribe.rs`); the
//! fan-out, the dedupe table and the cooldown are local client policy.
//!
//! ## Semantics a caller can rely on
//!
//! * **Ordering.** Every listener on a topic sees deliveries in the order the
//!   hub sent them on this connection (one pump task feeds one broadcast).
//! * **Join point.** A listener sees only deliveries that arrive after it
//!   joined. There is no replay: a subscription is forward-only and catch-up
//!   across a gap is `TCatchUp`'s job, exactly as with `subscribe`.
//! * **First caller.** The caller whose `subscribe_shared` triggers the
//!   `TSubscribe` has its receiver registered before the pump starts, so it
//!   cannot miss the first delivery. A *later* caller can miss deliveries
//!   that arrived before it called; a request/reply flow must therefore take
//!   its reply subscription *before* it publishes the request.
//! * **Slow listeners.** Each listener has [`FANOUT_CAPACITY`] deliveries of
//!   slack. One that falls further behind is told so: its next
//!   [`SharedSubscription::next`] returns `Some(Err(`[`Lagged`]`))` with the
//!   number missed, then resumes. It never ends silently short of the
//!   truth, and it never stalls the other listeners. The caller must
//!   resynchronise (`TCatchUp`) after a [`Lagged`].
//! * **Drop.** Dropping a [`SharedSubscription`] only drops that listener.
//!   Nothing is sent on the wire (there is no `TUnsubscribe` to send) and the
//!   topic stays subscribed until the connection ends. This is deliberate:
//!   it is why a poll loop that re-subscribes costs nothing.
//! * **Connection end / revocation.** When the connection ends (or the
//!   session is revoked) every listener's `next()` returns `None`, and the
//!   topic is forgotten, so a later `subscribe_shared` asks again and gets
//!   the connection's honest error ([`FabricError::NotConnected`] or
//!   [`FabricError::SessionRevoked`]). `fabric-kit` does not reconnect; a new
//!   `FabricClient` starts with an empty table.
//!
//! ## Budget and bounded memory
//!
//! The hub never gives a slot back, so every distinct topic a connection
//! subscribes to is spent for the life of the connection. This table
//! therefore keeps a local budget **below** the hub's cap:
//!
//! * At most [`SHARED_SLOT_BUDGET`] (40) distinct topics may hold, or may have
//!   consumed, a hub slot through `subscribe_shared`. The rest of the hub's 50
//!   is headroom: the two topics of the session itself (`account/<a>/broadcast`
//!   and `account/<a>/device/<d>`, which are exempt from the budget) and any
//!   plain [`FabricClient::subscribe`] use. A topic over the budget is refused
//!   locally with `FabricError::Hub { code: 24, .. }` and the hub is not asked.
//!   A refusal is not remembered, so it costs no memory.
//! * The table holds at most [`MAX_SHARED_TABLE_ENTRIES`] entries. Expired
//!   cooldown entries are dropped on the way in; if the table is still full,
//!   the cooldown entry closest to expiry is evicted (the worst effect is an
//!   earlier second ask of the hub).
//!
//! **Never call `subscribe_shared` with a topic built from remote data** (a
//! peer's device id, a name read off the wire). Each distinct string spends a
//! slot for good; the budget bounds the damage to the budget, it does not
//! make such a topic safe.
//!
//! ## Failure handling
//!
//! * [`SUBSCRIBE_RATE_LIMITED`] and a lost answer ([`FabricError::Timeout`])
//!   are remembered per topic for [`COOLDOWN`], so a polling caller does not
//!   ask the hub again every tick. A cached rejection is returned as
//!   `FabricError::Hub { code: 24, .. }` (with the hub's own message) or
//!   `FabricError::Timeout`, i.e. the same error values a plain `subscribe`
//!   would have produced.
//! * Every other error passes through unchanged and is **not** cached.
//! * The `TSubscribe` runs in a detached task that records its own result. A
//!   caller that gives up after [`SUBSCRIBE_TIMEOUT`] (or is dropped) does not
//!   cancel it, so a hub that accepts late still ends with the topic ready and
//!   no second `TSubscribe` (which would burn a second slot) is sent.
//! * That task is itself bounded: if the link has not answered after twice
//!   [`SUBSCRIBE_TIMEOUT`] the attempt is recorded as a lost answer (cooled
//!   down for [`COOLDOWN`], then asked again), and if the task dies its
//!   `Pending` entry is removed. Nothing leaves a topic failing for ever.
//!
//! ## Locking
//!
//! The slot table is a `std::sync::Mutex` that is never held across an
//! `.await`. Concurrent first callers for a topic wait for the one attempt,
//! bounded by the same timeout; other topics never wait on it. The cooldown
//! clock is `std::time::Instant` (monotonic).
//!
//! ## Mixing with `subscribe`
//!
//! `subscribe_shared("t")` and `subscribe("t")` on the same client are
//! independent hub subscriptions (two slots, and the hub delivers twice).
//! Use one style per topic.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::client::{Core, Delivery, REQUEST_TIMEOUT};
use crate::error::FabricError;

/// The hub's `SUBSCRIBE_RATE_LIMITED` `ErrorCode`
/// (`quickring/hub: proto/quickring/v1/quickring.proto`). It arrives as
/// `FabricError::Hub { code: SUBSCRIBE_RATE_LIMITED, .. }`. Pinned by a test
/// so a renumbering shows up as a failure.
pub const SUBSCRIBE_RATE_LIMITED: i32 = 24;

/// Local fan-out capacity per topic. Deliveries are drained promptly by every
/// listener; this only bounds a listener that stops reading. A burst of this
/// many unread deliveries is buffered without loss; beyond it the slowest
/// listener skips ahead (see [`SharedSubscription::next`]).
pub const FANOUT_CAPACITY: usize = 256;

/// How many distinct topics `subscribe_shared` may spend hub slots on per
/// connection. The hub allows 50; the remainder is headroom for the session's
/// own topics and plain `subscribe`. See the module docs.
pub const SHARED_SLOT_BUDGET: usize = 40;

/// Upper bound on entries in the per-connection topic table.
pub const MAX_SHARED_TABLE_ENTRIES: usize = 256;

/// How long a code-24 answer or a lost `TSubscribe` is remembered per topic.
pub const COOLDOWN: Duration = Duration::from_secs(30);

/// How long one caller waits for a `TSubscribe` answer: just above the
/// client's own 10 s request timeout so that one decides first.
pub const SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(REQUEST_TIMEOUT.as_secs() + 2);

/// A [`SharedSubscription`] fell behind and `.0` deliveries were dropped for
/// it. Not an end of stream: the next call to
/// [`SharedSubscription::next`] resumes with the oldest buffered delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lagged(pub u64);

impl std::fmt::Display for Lagged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "shared subscription lagged: {} deliveries missed",
            self.0
        )
    }
}

impl std::error::Error for Lagged {}

/// One local listener on a shared topic. See the [module docs](self).
pub struct SharedSubscription {
    topic: String,
    rx: broadcast::Receiver<Delivery>,
}

impl SharedSubscription {
    /// The topic this listener was created for.
    pub fn topic(&self) -> &str {
        &self.topic
    }

    /// Next item: a delivery, a [`Lagged`] notice, or `None` once the shared
    /// topic is gone (the connection ended or the session was revoked).
    ///
    /// A listener that falls more than [`FANOUT_CAPACITY`] deliveries behind
    /// gets `Some(Err(Lagged(n)))` once, where `n` is how many deliveries it
    /// missed, and then carries on with the oldest delivery still buffered.
    /// The caller must treat it as a gap and resynchronise (for example with
    /// `TCatchUp`); a roster, revocation or key notice that was skipped is
    /// otherwise lost without a trace.
    pub async fn next(&mut self) -> Option<Result<Delivery, Lagged>> {
        match self.rx.recv().await {
            Ok(d) => Some(Ok(d)),
            Err(broadcast::error::RecvError::Lagged(n)) => {
                tracing::warn!(
                    topic = %self.topic,
                    missed = n,
                    "shared subscription lagged; reporting the gap to the caller"
                );
                Some(Err(Lagged(n)))
            }
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }

    /// Decrypt a sealed delivery (E1); identical to
    /// [`crate::Subscription::decrypt_if_sealed`].
    pub fn decrypt_if_sealed(
        &self,
        delivery: Delivery,
        content_key: &crate::sealing::SymmetricKey,
    ) -> Result<Delivery, FabricError> {
        crate::client::decrypt_delivery_if_sealed(&self.topic, delivery, content_key)
    }
}

/// A live hub connection, as far as subscribing is concerned. Exists so the
/// dedupe logic can be tested against a fake hub with a slot cap.
#[async_trait]
pub(crate) trait Link: Send + Sync + 'static {
    /// Send one `TSubscribe`. The receiver yields deliveries until the
    /// connection ends.
    async fn subscribe(&self, topic: &str) -> Result<mpsc::Receiver<Delivery>, FabricError>;
}

/// The real connection: a `Core` (cheap clone of the channel handles).
pub(crate) struct CoreLink(pub(crate) Core);

#[async_trait]
impl Link for CoreLink {
    async fn subscribe(&self, topic: &str) -> Result<mpsc::Receiver<Delivery>, FabricError> {
        Ok(self.0.subscribe(topic).await?.into_receiver())
    }
}

#[derive(Clone)]
enum Why {
    /// The hub answered code 24 (its own message is kept).
    Full(String),
    /// No answer to the `TSubscribe` (it may or may not have been accepted).
    NoAnswer,
}

enum Slot {
    /// A `TSubscribe` is in flight since the instant; dropping the sender
    /// wakes the waiters.
    Pending(watch::Sender<()>, Instant),
    Ready(broadcast::Sender<Delivery>),
    /// Do not ask again before the instant.
    Cooling(Instant, Why),
}

impl Why {
    fn to_error(&self) -> FabricError {
        match self {
            Why::Full(message) => FabricError::Hub {
                code: SUBSCRIBE_RATE_LIMITED,
                message: message.clone(),
            },
            Why::NoAnswer => FabricError::Timeout,
        }
    }
}

/// Dropped unsettled (the task panicked or the runtime is shutting down): take
/// the `Pending` entry out so the topic is asked for again instead of
/// failing for ever.
struct Settle<L: Link> {
    topics: Arc<SharedTopics<L>>,
    topic: String,
    settled: bool,
}

impl<L: Link> Drop for Settle<L> {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        if let Ok(mut slots) = self.topics.slots.lock() {
            if matches!(slots.get(&self.topic), Some(Slot::Pending(..))) {
                slots.remove(&self.topic);
            }
        }
    }
}

/// Local limits on the table; see the module docs.
#[derive(Clone)]
pub(crate) struct Limits {
    /// Distinct topics that may hold (or may have consumed) a hub slot.
    slot_budget: usize,
    /// Hard bound on table entries.
    max_entries: usize,
    /// Topics exempt from `slot_budget`: the session's own.
    own_topics: Vec<String>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            slot_budget: SHARED_SLOT_BUDGET,
            max_entries: MAX_SHARED_TABLE_ENTRIES,
            own_topics: Vec::new(),
        }
    }
}

impl Limits {
    /// The default limits, with the session's own two topics exempt.
    pub(crate) fn for_session(account_id: &str, device_id: &str) -> Self {
        Self {
            own_topics: vec![
                format!("account/{account_id}/broadcast"),
                format!("account/{account_id}/device/{device_id}"),
            ],
            ..Self::default()
        }
    }
}

pub(crate) struct SharedTopics<L: Link> {
    link: Arc<L>,
    slots: Mutex<HashMap<String, Slot>>,
    cooldown: Duration,
    subscribe_timeout: Duration,
    limits: Limits,
}

impl<L: Link> SharedTopics<L> {
    /// The table for one connection, with the session's own topics exempt
    /// from the slot budget.
    pub(crate) fn for_session(link: Arc<L>, account_id: &str, device_id: &str) -> Arc<Self> {
        Self::with_limits(
            link,
            COOLDOWN,
            SUBSCRIBE_TIMEOUT,
            Limits::for_session(account_id, device_id),
        )
    }

    #[cfg(test)]
    pub(crate) fn new(link: Arc<L>) -> Arc<Self> {
        Self::with_config(link, COOLDOWN, SUBSCRIBE_TIMEOUT)
    }

    #[cfg(test)]
    pub(crate) fn with_config(
        link: Arc<L>,
        cooldown: Duration,
        subscribe_timeout: Duration,
    ) -> Arc<Self> {
        Self::with_limits(link, cooldown, subscribe_timeout, Limits::default())
    }

    pub(crate) fn with_limits(
        link: Arc<L>,
        cooldown: Duration,
        subscribe_timeout: Duration,
        limits: Limits,
    ) -> Arc<Self> {
        Arc::new(Self {
            link,
            slots: Mutex::new(HashMap::new()),
            cooldown,
            subscribe_timeout,
            limits,
        })
    }

    /// Make room for a new entry for `topic`, or say why not. Called with the
    /// table locked, only when `topic` has no live entry.
    fn admit(&self, slots: &mut HashMap<String, Slot>, topic: &str) -> Result<(), FabricError> {
        let now = Instant::now();
        // Expired cooldowns are dead weight.
        slots.retain(|_, slot| !matches!(slot, Slot::Cooling(until, _) if *until <= now));

        let refuse = |what: &str| FabricError::Hub {
            code: SUBSCRIBE_RATE_LIMITED,
            message: format!("{what}; not sent to the hub"),
        };

        if !self.limits.own_topics.iter().any(|t| t == topic) {
            // A `NoAnswer` entry may have consumed a slot, so it counts.
            let spent = slots
                .values()
                .filter(|slot| {
                    matches!(
                        slot,
                        Slot::Pending(..) | Slot::Ready(_) | Slot::Cooling(_, Why::NoAnswer)
                    )
                })
                .count();
            if spent >= self.limits.slot_budget {
                return Err(refuse(&format!(
                    "this connection's budget of {} shared topics is used up",
                    self.limits.slot_budget
                )));
            }
        }

        if slots.len() >= self.limits.max_entries {
            // Only a rejection we remembered can go without losing a live topic.
            let victim = slots
                .iter()
                .filter_map(|(t, slot)| match slot {
                    Slot::Cooling(until, Why::Full(_)) => Some((*until, t.clone())),
                    _ => None,
                })
                .min()
                .map(|(_, t)| t);
            match victim {
                Some(t) => {
                    slots.remove(&t);
                }
                None => return Err(refuse("the shared topic table is full")),
            }
        }
        Ok(())
    }

    /// A local receiver for `topic`, subscribing on the hub only if this
    /// connection has not already. See the module docs.
    pub(crate) async fn listen(
        self: &Arc<Self>,
        topic: &str,
    ) -> Result<SharedSubscription, FabricError> {
        loop {
            let mut waiting = {
                let mut slots = self.slots.lock().expect("slots lock");
                match slots.get(topic) {
                    Some(Slot::Ready(tx)) => return Ok(self.listener(topic, tx.subscribe())),
                    Some(Slot::Cooling(until, why)) if Instant::now() < *until => {
                        return Err(why.to_error())
                    }
                    Some(Slot::Pending(tx, started)) => {
                        // Somebody's `TSubscribe` is in flight. Wait for it, but
                        // only as long as a caller of their own would have.
                        let left = (*started + self.subscribe_timeout)
                            .saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            return Err(FabricError::Timeout);
                        }
                        Some((tx.subscribe(), left))
                    }
                    _ => {
                        self.admit(&mut slots, topic)?;
                        let (tx, _) = watch::channel(());
                        slots.insert(topic.to_string(), Slot::Pending(tx, Instant::now()));
                        None
                    }
                }
            };
            match waiting.as_mut() {
                Some((rx, left)) => {
                    if tokio::time::timeout(*left, rx.changed()).await.is_err() {
                        return Err(FabricError::Timeout);
                    }
                }
                None => return self.subscribe_once(topic).await,
            }
        }
    }

    fn listener(&self, topic: &str, rx: broadcast::Receiver<Delivery>) -> SharedSubscription {
        SharedSubscription {
            topic: topic.to_string(),
            rx,
        }
    }

    /// The caller that found the topic absent. The `TSubscribe` runs in a
    /// detached task that records its own result, so giving up here (timeout
    /// or this future being dropped) cannot lose a late answer or make the
    /// next caller send a second one.
    async fn subscribe_once(
        self: &Arc<Self>,
        topic: &str,
    ) -> Result<SharedSubscription, FabricError> {
        let (done_tx, done_rx) = oneshot::channel();
        let this = Arc::clone(self);
        let topic_owned = topic.to_string();
        tokio::spawn(async move {
            let mut guard = Settle {
                topics: Arc::clone(&this),
                topic: topic_owned.clone(),
                settled: false,
            };
            // The backstop: a link that never answers must not leave the topic
            // `Pending` for good. Its answer is still taken until then, so a
            // hub that accepts late ends with the topic ready and no second
            // `TSubscribe`; after that the attempt is a lost answer, cooled
            // down like any other and asked again later.
            let outcome = match tokio::time::timeout(
                this.subscribe_timeout * 2,
                this.link.subscribe(&topic_owned),
            )
            .await
            {
                Ok(outcome) => outcome,
                Err(_) => Err(FabricError::Timeout),
            };
            let result = this.record(&topic_owned, outcome);
            guard.settled = true;
            let _ = done_tx.send(result); // the caller may have given up
        });
        match tokio::time::timeout(self.subscribe_timeout, done_rx).await {
            Ok(Ok(result)) => result,
            // The task died without answering (runtime shutting down).
            Ok(Err(_)) => Err(FabricError::NotConnected),
            // Still in flight: the slot stays `Pending` and the task will
            // settle it. Nothing is re-sent meanwhile.
            Err(_) => Err(FabricError::Timeout),
        }
    }

    fn record(
        self: &Arc<Self>,
        topic: &str,
        outcome: Result<mpsc::Receiver<Delivery>, FabricError>,
    ) -> Result<SharedSubscription, FabricError> {
        let mut slots = self.slots.lock().expect("slots lock");
        match outcome {
            Ok(rx) => {
                let (tx, _) = broadcast::channel(FANOUT_CAPACITY);
                // The first caller's receiver exists before the pump starts.
                let first = self.listener(topic, tx.subscribe());
                self.spawn_pump(topic.to_string(), rx, tx.clone());
                slots.insert(topic.to_string(), Slot::Ready(tx));
                Ok(first)
            }
            Err(FabricError::Hub { code, message }) if code == SUBSCRIBE_RATE_LIMITED => {
                tracing::warn!(
                    topic,
                    "hub says subscriptions are full; not asking again soon"
                );
                let why = Why::Full(message);
                let err = why.to_error();
                slots.insert(
                    topic.to_string(),
                    Slot::Cooling(Instant::now() + self.cooldown, why),
                );
                Err(err)
            }
            Err(FabricError::Timeout) => {
                tracing::warn!(topic, "no answer to a subscribe; not re-sending soon");
                slots.insert(
                    topic.to_string(),
                    Slot::Cooling(Instant::now() + self.cooldown, Why::NoAnswer),
                );
                Err(FabricError::Timeout)
            }
            Err(e) => {
                slots.remove(topic);
                Err(e)
            }
        }
    }

    fn spawn_pump(
        self: &Arc<Self>,
        topic: String,
        mut rx: mpsc::Receiver<Delivery>,
        tx: broadcast::Sender<Delivery>,
    ) {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            while let Some(d) = rx.recv().await {
                let _ = tx.send(d); // no listeners right now is fine
            }
            // The connection ended: forget the topic so listeners see the end
            // (dropping `tx` closes their channel) and a later listen asks again.
            if let Some(this) = weak.upgrade() {
                let mut slots = this.slots.lock().expect("slots lock");
                if matches!(slots.get(&topic), Some(Slot::Ready(t)) if t.same_channel(&tx)) {
                    slots.remove(&topic);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

    /// A fake hub connection: counts `TSubscribe`s, enforces a per-connection
    /// cap the way the hub does, and lets a test push deliveries.
    struct FakeLink {
        cap: usize,
        subscribes: AtomicUsize,
        delay: Duration,
        hang: StdMutex<Vec<String>>,
        /// Topics whose `subscribe` panics (a bug in a link).
        panics: StdMutex<Vec<String>>,
        /// Topics in `hang` wait here; `release()` lets them (and so the hub's
        /// late answer) through.
        gate: tokio::sync::Semaphore,
        lose: StdMutex<bool>,
        other_error: StdMutex<bool>,
        senders: StdMutex<Vec<(String, mpsc::Sender<Delivery>)>>,
    }

    impl FakeLink {
        fn new(cap: usize) -> Arc<Self> {
            Self::slow(cap, Duration::ZERO)
        }
        fn slow(cap: usize, delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                cap,
                subscribes: AtomicUsize::new(0),
                delay,
                hang: StdMutex::new(Vec::new()),
                panics: StdMutex::new(Vec::new()),
                gate: tokio::sync::Semaphore::new(0),
                lose: StdMutex::new(false),
                other_error: StdMutex::new(false),
                senders: StdMutex::new(Vec::new()),
            })
        }
        fn release(&self) {
            self.gate.add_permits(1000);
        }
        fn subscribes(&self) -> usize {
            self.subscribes.load(Ordering::SeqCst)
        }
        async fn push(&self, topic: &str, id: &str) {
            let senders: Vec<_> = self
                .senders
                .lock()
                .unwrap()
                .iter()
                .filter(|(t, _)| t == topic)
                .map(|(_, s)| s.clone())
                .collect();
            for s in senders {
                s.send(delivery(topic, id)).await.unwrap();
            }
        }
        /// End every subscription, as a closed connection does.
        fn close(&self) {
            self.senders.lock().unwrap().clear();
        }
    }

    fn delivery(topic: &str, id: &str) -> Delivery {
        Delivery {
            topic: topic.to_string(),
            message_id: id.to_string(),
            sender_device_id: "d".into(),
            sender_account_id: "a".into(),
            server_time_ms: 0,
            payload: vec![],
            payload_type: None,
        }
    }

    #[async_trait]
    impl Link for FakeLink {
        async fn subscribe(&self, topic: &str) -> Result<mpsc::Receiver<Delivery>, FabricError> {
            let n = self.subscribes.fetch_add(1, Ordering::SeqCst) + 1;
            if self.panics.lock().unwrap().iter().any(|t| t == topic) {
                panic!("link bug (test)");
            }
            let hang = self.hang.lock().unwrap().iter().any(|t| t == topic);
            if hang {
                self.gate.acquire().await.unwrap().forget();
            }
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if *self.lose.lock().unwrap() {
                return Err(FabricError::Timeout);
            }
            if *self.other_error.lock().unwrap() {
                return Err(FabricError::Transport("reset".into()));
            }
            if n > self.cap {
                return Err(FabricError::Hub {
                    code: SUBSCRIBE_RATE_LIMITED,
                    message: "too many active subscriptions on this connection".into(),
                });
            }
            let (tx, rx) = mpsc::channel(8);
            self.senders.lock().unwrap().push((topic.to_string(), tx));
            Ok(rx)
        }
    }

    fn rig(cap: usize) -> (Arc<SharedTopics<FakeLink>>, Arc<FakeLink>) {
        let link = FakeLink::new(cap);
        (
            SharedTopics::with_config(
                Arc::clone(&link),
                Duration::from_millis(80),
                Duration::from_millis(150),
            ),
            link,
        )
    }

    fn is_full(e: &FabricError) -> bool {
        matches!(e, FabricError::Hub { code, .. } if *code == SUBSCRIBE_RATE_LIMITED)
    }

    // -- the leak: N opens/polls/Retries must cost one subscription ------------

    #[tokio::test]
    async fn many_listens_on_one_topic_send_one_subscribe() {
        let (topics, link) = rig(50);
        // A poll every 5 s for an hour is ~720 requests; the exact number does
        // not matter, only that it is far over the hub's 50.
        for _ in 0..200 {
            let _rx = topics.listen("account/a/device/me").await.unwrap();
        }
        assert_eq!(link.subscribes(), 1, "one TSubscribe, however many listens");
    }

    #[tokio::test]
    async fn each_topic_costs_one_subscribe() {
        let (topics, link) = rig(50);
        for _ in 0..30 {
            let _a = topics.listen("account/a/broadcast").await.unwrap();
            let _b = topics.listen("account/a/device/me").await.unwrap();
        }
        assert_eq!(link.subscribes(), 2);
    }

    #[tokio::test]
    async fn concurrent_first_listens_still_send_one_subscribe() {
        // Slow enough that the 40 callers really overlap the first attempt.
        let link = FakeLink::slow(50, Duration::from_millis(30));
        let topics = SharedTopics::new(Arc::clone(&link));
        let mut joins = Vec::new();
        for _ in 0..40 {
            let t = Arc::clone(&topics);
            joins.push(tokio::spawn(async move { t.listen("t").await.is_ok() }));
        }
        for j in joins {
            assert!(j.await.unwrap());
        }
        assert_eq!(link.subscribes(), 1);
    }

    #[tokio::test]
    async fn every_listener_gets_every_delivery() {
        let (topics, link) = rig(50);
        let mut a = topics.listen("t").await.unwrap();
        let mut b = topics.listen("t").await.unwrap();
        link.push("t", "m1").await;
        assert_eq!(a.next().await.unwrap().unwrap().message_id, "m1");
        assert_eq!(b.next().await.unwrap().unwrap().message_id, "m1");
    }

    #[tokio::test]
    async fn listeners_see_the_hubs_order() {
        let (topics, link) = rig(50);
        let mut a = topics.listen("t").await.unwrap();
        let mut b = topics.listen("t").await.unwrap();
        for i in 0..50 {
            link.push("t", &format!("m{i}")).await;
        }
        for i in 0..50 {
            assert_eq!(a.next().await.unwrap().unwrap().message_id, format!("m{i}"));
            assert_eq!(b.next().await.unwrap().unwrap().message_id, format!("m{i}"));
        }
    }

    #[tokio::test]
    async fn a_late_listener_only_sees_later_deliveries() {
        let (topics, link) = rig(50);
        let mut early = topics.listen("t").await.unwrap();
        link.push("t", "old").await;
        assert_eq!(early.next().await.unwrap().unwrap().message_id, "old");
        let mut late = topics.listen("t").await.unwrap();
        link.push("t", "new").await;
        assert_eq!(late.next().await.unwrap().unwrap().message_id, "new");
    }

    #[tokio::test]
    async fn dropping_a_listener_does_not_affect_the_others_or_resubscribe() {
        let (topics, link) = rig(50);
        let a = topics.listen("t").await.unwrap();
        let mut b = topics.listen("t").await.unwrap();
        drop(a);
        link.push("t", "m").await;
        assert_eq!(b.next().await.unwrap().unwrap().message_id, "m");
        // Even with every listener gone the topic stays subscribed: a new
        // listen reuses it and sends nothing.
        drop(b);
        let mut c = topics.listen("t").await.unwrap();
        link.push("t", "m2").await;
        assert_eq!(c.next().await.unwrap().unwrap().message_id, "m2");
        assert_eq!(link.subscribes(), 1);
    }

    // -- fan-out limits ----------------------------------------------------------------

    #[tokio::test]
    async fn a_burst_of_200_unread_deliveries_is_buffered_without_loss() {
        let (topics, link) = rig(50);
        let mut rx = topics.listen("t").await.unwrap();
        let n = 200; // a poll burst well past anything a screen produces
        for i in 0..n {
            link.push("t", &format!("m{i}")).await;
        }
        for i in 0..n {
            let d = tokio::time::timeout(Duration::from_secs(2), rx.next())
                .await
                .expect("delivery lost")
                .unwrap()
                .expect("a burst inside the buffer must not lag");
            assert_eq!(d.message_id, format!("m{i}"));
        }
    }

    #[tokio::test]
    async fn a_listener_that_lags_is_told_and_keeps_listening() {
        let (topics, link) = rig(50);
        let mut slow = topics.listen("t").await.unwrap();
        let total = FANOUT_CAPACITY * 3;
        for i in 0..total {
            link.push("t", &format!("m{i}")).await;
        }
        link.push("t", "last").await;
        // It missed most of them, is told so exactly once, does not end, and
        // still sees the newest.
        let mut lagged = 0u64;
        let mut seen = 0usize;
        loop {
            let item = tokio::time::timeout(Duration::from_secs(2), slow.next())
                .await
                .expect("lagged listener went quiet")
                .expect("lag must not end the listener");
            match item {
                Err(Lagged(n)) => lagged += n,
                Ok(d) => {
                    seen += 1;
                    if d.message_id == "last" {
                        break;
                    }
                }
            }
        }
        assert!(lagged > 0, "the gap must be reported");
        assert_eq!(
            lagged + seen as u64,
            total as u64 + 1,
            "every delivery is either seen or counted as missed"
        );
    }

    // -- code 24: one honest error, remembered, no reconnect ------------------------

    #[tokio::test]
    async fn code_24_surfaces_as_the_hubs_own_error() {
        let (topics, _link) = rig(0);
        let err = topics.listen("t").await.err().unwrap();
        assert!(is_full(&err), "{err:?}");
        match err {
            FabricError::Hub { message, .. } => {
                assert_eq!(message, "too many active subscriptions on this connection")
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn after_a_24_the_next_polls_do_not_hit_the_hub_again() {
        let (topics, link) = rig(0);
        for _ in 0..40 {
            assert!(is_full(&topics.listen("t").await.err().unwrap()));
        }
        assert_eq!(
            link.subscribes(),
            1,
            "40 polls inside the window cost one ask"
        );
    }

    #[tokio::test]
    async fn the_24_is_forgotten_after_the_cache_window() {
        let (topics, link) = rig(0);
        let _ = topics.listen("t").await;
        tokio::time::sleep(Duration::from_millis(120)).await; // > 80 ms
        let _ = topics.listen("t").await;
        assert_eq!(link.subscribes(), 2, "asks again once the window is over");
    }

    #[tokio::test]
    async fn a_24_on_one_topic_does_not_break_topics_already_subscribed() {
        let (topics, link) = rig(1);
        let mut ok = topics.listen("have").await.unwrap();
        assert!(topics.listen("new").await.is_err()); // 24
        let _again = topics.listen("have").await.unwrap();
        link.push("have", "m").await;
        assert_eq!(ok.next().await.unwrap().unwrap().message_id, "m");
        assert_eq!(link.subscribes(), 2);
    }

    #[tokio::test]
    async fn other_errors_pass_through_and_are_not_cached() {
        let (topics, link) = rig(50);
        *link.other_error.lock().unwrap() = true;
        let e = topics.listen("t").await.err().unwrap();
        assert!(matches!(e, FabricError::Transport(_)));
        *link.other_error.lock().unwrap() = false;
        assert!(topics.listen("t").await.is_ok(), "not remembered as failed");
    }

    #[tokio::test]
    async fn a_revoked_session_is_passed_through_untouched() {
        struct Revoked;
        #[async_trait]
        impl Link for Revoked {
            async fn subscribe(&self, _t: &str) -> Result<mpsc::Receiver<Delivery>, FabricError> {
                Err(FabricError::SessionRevoked {
                    reason: "revoked".into(),
                    revoked_at_ms: 1,
                })
            }
        }
        let topics = SharedTopics::new(Arc::new(Revoked));
        let e = topics.listen("t").await.err().unwrap();
        assert!(matches!(e, FabricError::SessionRevoked { .. }));
    }

    // -- bounded waits, no lock across I/O -------------------------------------------------

    #[tokio::test]
    async fn a_hung_subscribe_times_out() {
        let (topics, link) = rig(50);
        link.hang.lock().unwrap().push("stuck".into());
        let e = tokio::time::timeout(Duration::from_secs(2), topics.listen("stuck"))
            .await
            .expect("listen did not give up on a hung subscribe")
            .err()
            .unwrap();
        assert!(matches!(e, FabricError::Timeout));
    }

    #[tokio::test]
    async fn a_hung_subscribe_blocks_nobody_else() {
        let (topics, link) = rig(50);
        let _have = topics.listen("have").await.unwrap();
        link.hang.lock().unwrap().push("stuck".into());
        let t = Arc::clone(&topics);
        let stuck = tokio::spawn(async move { t.listen("stuck").await.is_err() });
        tokio::time::sleep(Duration::from_millis(20)).await; // it is mid-subscribe
                                                             // A cached topic and a brand-new healthy topic both answer at once.
        tokio::time::timeout(Duration::from_millis(100), topics.listen("have"))
            .await
            .expect("cached listen blocked behind a stuck subscribe")
            .unwrap();
        tokio::time::timeout(Duration::from_millis(100), topics.listen("other"))
            .await
            .expect("new topic blocked behind a stuck subscribe")
            .unwrap();
        assert!(stuck.await.unwrap());
    }

    #[tokio::test]
    async fn a_cancelled_first_listen_does_not_wedge_the_topic() {
        let (topics, link) = rig(50);
        link.hang.lock().unwrap().push("t".into());
        let t = Arc::clone(&topics);
        let first = tokio::spawn(async move { t.listen("t").await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        first.abort(); // the caller goes away; the TSubscribe is already sent
        let _ = first.await;
        link.release(); // the hub answers
        let ready = async {
            loop {
                if topics.listen("t").await.is_ok() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(2), ready)
            .await
            .expect("topic stuck pending after its caller was cancelled");
        assert_eq!(link.subscribes(), 1, "settled by the first attempt");
    }

    /// The hub accepts the subscribe but answers after the caller's timeout:
    /// the topic must end up usable without a second `TSubscribe` (which would
    /// burn a second hub slot for the same topic).
    #[tokio::test]
    async fn a_late_answer_is_recorded_and_nothing_is_resent() {
        let (topics, link) = rig(50);
        link.hang.lock().unwrap().push("t".into());
        let first = tokio::time::timeout(Duration::from_secs(2), topics.listen("t"))
            .await
            .expect("listen hung past its own timeout")
            .err()
            .unwrap();
        assert!(matches!(first, FabricError::Timeout));
        // Eight more polls while the answer is still outstanding: none may send
        // another TSubscribe.
        for _ in 0..8 {
            let e = tokio::time::timeout(Duration::from_secs(2), topics.listen("t"))
                .await
                .expect("poll hung")
                .err()
                .unwrap();
            assert!(matches!(e, FabricError::Timeout));
        }
        assert_eq!(link.subscribes(), 1, "9 polls, one TSubscribe");
        // The answer arrives late; the topic is now ready and shared.
        link.release();
        let ready = async {
            loop {
                if topics.listen("t").await.is_ok() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(2), ready)
            .await
            .expect("late answer never recorded");
        for _ in 0..20 {
            assert!(topics.listen("t").await.is_ok());
        }
        assert_eq!(link.subscribes(), 1, "still exactly one slot for the topic");
    }

    /// An answer lost for good (the client's own timeout) is remembered like a
    /// 24, so polling does not re-send every tick.
    #[tokio::test]
    async fn a_lost_answer_is_not_resent_inside_the_window() {
        let (topics, link) = rig(50);
        *link.lose.lock().unwrap() = true;
        for _ in 0..20 {
            let e = topics.listen("t").await.err().unwrap();
            assert!(matches!(e, FabricError::Timeout));
        }
        assert_eq!(link.subscribes(), 1);
        tokio::time::sleep(Duration::from_millis(120)).await; // > 80 ms window
        *link.lose.lock().unwrap() = false;
        assert!(
            topics.listen("t").await.is_ok(),
            "asks again after the window"
        );
        assert_eq!(link.subscribes(), 2);
    }

    // -- the connection ending ---------------------------------------------------------

    #[tokio::test]
    async fn a_closed_connection_ends_listeners() {
        let (topics, link) = rig(50);
        let mut rx = topics.listen("t").await.unwrap();
        link.close();
        let ended = tokio::time::timeout(Duration::from_secs(2), rx.next())
            .await
            .expect("listener never saw the connection end");
        assert!(ended.is_none(), "listeners see the end, as before");
    }

    #[tokio::test]
    async fn after_the_connection_ends_the_topic_is_asked_for_again() {
        let (topics, link) = rig(50);
        let mut rx = topics.listen("t").await.unwrap();
        link.close();
        assert!(rx.next().await.is_none());
        // Forgotten, so the next listen sends a fresh TSubscribe (on a real
        // client that fails with the connection's own error).
        assert!(topics.listen("t").await.is_ok());
        assert_eq!(link.subscribes(), 2);
    }

    #[test]
    fn code_24_is_the_hubs_subscribe_rate_limited() {
        // hub/proto/quickring/v1/quickring.proto: SUBSCRIBE_RATE_LIMITED = 24;
        assert_eq!(SUBSCRIBE_RATE_LIMITED, 24);
    }

    /// Security review 15, F1. A slow listener used to lose deliveries with
    /// only a log line, so a caller could not tell it missed (say) a
    /// revocation notice. It is now told, with the count.
    #[tokio::test]
    async fn a_lagging_listener_is_told_it_missed_deliveries() {
        let (t, link) = rig(50);
        let mut sub = t.listen("account/a/broadcast").await.unwrap();
        for i in 0..300 {
            link.push("account/a/broadcast", &i.to_string()).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let first = sub.next().await.unwrap();
        let missed = match first {
            Err(Lagged(n)) => n,
            Ok(d) => panic!(
                "SILENT LOSS: first delivery seen is {} (no error surfaced)",
                d.message_id
            ),
        };
        assert_eq!(
            missed,
            300 - FANOUT_CAPACITY as u64,
            "the gap is counted exactly"
        );
        // Then it resumes at the oldest delivery still buffered, in order.
        let next = sub.next().await.unwrap().unwrap();
        assert_eq!(next.message_id, missed.to_string());
    }

    // -- budget and bounded memory (security review 15, F2) --------------------------

    /// A rig whose table knows which topics are the session's own.
    fn rig_own(cap: usize, own: &[&str]) -> (Arc<SharedTopics<FakeLink>>, Arc<FakeLink>) {
        let link = FakeLink::new(cap);
        let limits = Limits {
            own_topics: own.iter().map(|t| t.to_string()).collect(),
            ..Limits::default()
        };
        (
            SharedTopics::with_limits(
                Arc::clone(&link),
                Duration::from_millis(80),
                Duration::from_millis(150),
                limits,
            ),
            link,
        )
    }

    /// 50 distinct junk topics (say, names taken from remote data) used to
    /// spend every hub slot for good, after which the real topic failed with
    /// code 24 and dropping the junk listeners freed nothing. The budget
    /// stops the junk short of the cap and the session's own topic is exempt.
    #[tokio::test]
    async fn distinct_junk_topics_do_not_lock_out_the_real_one() {
        let (t, link) = rig_own(50, &["account/a/broadcast"]);
        for i in 0..50 {
            drop(t.listen(&format!("account/a/device/junk{i}")).await);
        }
        assert_eq!(
            link.subscribes(),
            SHARED_SLOT_BUDGET,
            "junk stops at the budget"
        );
        let r = t.listen("account/a/broadcast").await;
        assert!(r.is_ok(), "LOCKED OUT: {:?}", r.err());
    }

    /// The slot table used to keep one `Cooling` entry per refused topic for
    /// ever; 5000 distinct refused topics left 5000 entries.
    #[tokio::test]
    async fn the_slot_table_is_bounded() {
        let (t, _link) = rig(0);
        for i in 0..5000 {
            let _ = t.listen(&format!("account/a/device/x{i}")).await;
        }
        let n = t.slots.lock().unwrap().len();
        assert!(
            n <= MAX_SHARED_TABLE_ENTRIES,
            "UNBOUNDED: {n} slot entries kept for refused topics"
        );
    }

    #[tokio::test]
    async fn a_topic_over_the_budget_is_refused_locally_and_not_remembered() {
        let (t, link) = rig(50);
        for i in 0..SHARED_SLOT_BUDGET {
            t.listen(&format!("t/{i}")).await.unwrap();
        }
        let entries = t.slots.lock().unwrap().len();
        for _ in 0..20 {
            let err = t.listen("t/over").await.err().expect("over budget");
            assert!(is_full(&err), "{err:?}");
        }
        assert_eq!(
            link.subscribes(),
            SHARED_SLOT_BUDGET,
            "the hub was never asked"
        );
        assert_eq!(
            t.slots.lock().unwrap().len(),
            entries,
            "a local refusal costs no memory"
        );
        // Topics already held are unaffected.
        assert!(t.listen("t/0").await.is_ok());
    }

    #[tokio::test]
    async fn the_sessions_own_topics_are_exempt_from_the_budget() {
        let (t, link) = rig_own(50, &["account/a/broadcast", "account/a/device/me"]);
        for i in 0..SHARED_SLOT_BUDGET {
            t.listen(&format!("t/{i}")).await.unwrap();
        }
        assert!(t.listen("t/over").await.is_err());
        assert!(t.listen("account/a/broadcast").await.is_ok());
        assert!(t.listen("account/a/device/me").await.is_ok());
        assert_eq!(link.subscribes(), SHARED_SLOT_BUDGET + 2);
    }

    #[tokio::test]
    async fn expired_cooldown_entries_are_dropped_when_the_table_is_touched() {
        let (t, _link) = rig(0);
        for i in 0..10 {
            assert!(t.listen(&format!("t/{i}")).await.is_err());
        }
        assert_eq!(t.slots.lock().unwrap().len(), 10);
        tokio::time::sleep(Duration::from_millis(120)).await; // cooldown is 80 ms
        let _ = t.listen("t/new").await;
        assert_eq!(
            t.slots.lock().unwrap().len(),
            1,
            "only the fresh entry remains"
        );
    }

    #[tokio::test]
    async fn a_full_table_evicts_a_remembered_rejection_not_a_live_topic() {
        let link = FakeLink::new(1); // hub: first topic ok, the rest code 24
        let t = SharedTopics::with_limits(
            Arc::clone(&link),
            Duration::from_secs(60),
            Duration::from_millis(150),
            Limits {
                max_entries: 4,
                ..Limits::default()
            },
        );
        let live = t.listen("t/live").await.unwrap();
        for i in 0..10 {
            assert!(t.listen(&format!("t/refused{i}")).await.is_err());
        }
        assert!(t.slots.lock().unwrap().len() <= 4);
        drop(live);
        assert!(t.listen("t/live").await.is_ok(), "the live topic was kept");
        assert_eq!(link.subscribes(), 11, "t/live was never re-sent");
    }

    // -- a subscribe that never answers cannot wedge the topic (security review 15, F3) --

    /// A link that never answers left the topic `Pending` for good: once the
    /// caller's timeout had passed, every later `listen` failed at once and
    /// never asked again.
    #[tokio::test]
    async fn a_hung_subscribe_does_not_wedge_the_topic() {
        let (t, link) = rig(50);
        link.hang.lock().unwrap().push("account/a/broadcast".into());
        let _ = t.listen("account/a/broadcast").await; // times out (150 ms)
        tokio::time::sleep(Duration::from_millis(300)).await;
        let before = link.subscribes();
        let r = t.listen("account/a/broadcast").await;
        assert!(
            r.is_ok() || link.subscribes() > before,
            "WEDGED: {:?}, no new TSubscribe sent",
            r.err()
        );
    }

    /// The same, with the hub healthy again: the topic recovers, once.
    #[tokio::test]
    async fn a_topic_recovers_after_a_hung_subscribe_is_given_up() {
        let (t, link) = rig(50);
        link.hang.lock().unwrap().push("t".into());
        assert!(matches!(
            t.listen("t").await.err(),
            Some(FabricError::Timeout)
        ));
        link.hang.lock().unwrap().clear();
        // Backstop (300 ms) plus cooldown (80 ms), with slack.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(t.listen("t").await.is_ok(), "the topic never recovered");
        assert_eq!(link.subscribes(), 2, "one hung attempt, one fresh ask");
    }

    /// A task that dies without answering must not leave `Pending` behind.
    #[tokio::test]
    async fn a_panicking_subscribe_does_not_wedge_the_topic() {
        let (t, link) = rig(50);
        link.panics.lock().unwrap().push("t".into());
        assert!(t.listen("t").await.is_err());
        link.panics.lock().unwrap().clear();
        assert!(t.listen("t").await.is_ok(), "Pending was left behind");
    }
}
