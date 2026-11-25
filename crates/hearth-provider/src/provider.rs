use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use fabric_kit::sealing::SymmetricKey;
use fabric_kit::{Delivery, FabricClient, FabricError, Subscription};
use message_kit::messages::DSessionRevoked;
use message_kit::{
    decode, encode, Address, Body, Endpoint, EndpointId, Envelope, ErrorCode, Handler, InboundSink,
    Kind, MessageError, Origin, RError, RemoteTransport, Router, MAX_ENVELOPE_BYTES,
};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::addr::{device_topic, parse_device_topic};
use crate::auth::{AuthRequest, SenderAuth};
use crate::replay::ReplayCache;
use crate::roster::RosterCache;
use crate::routes::Routes;
use crate::REPLY_PAYLOAD_TYPE;

/// The hub refuses a publish whose payload exceeds 64 KiB
/// (`ratelimit::MAX_PUBLISH_PAYLOAD_BYTES`, "use out-of-band transfer
/// instead"), and that is the sealed payload, not the envelope. It is far below
/// the 1 MiB `max_envelope_size` the hub negotiates at `RVersion`, so the
/// negotiated size says nothing useful here.
pub const HUB_PUBLISH_PAYLOAD_MAX: usize = 64 * 1024;

/// Room the seal takes out of that cap: the 52-byte QRE1 header, the 16-byte
/// AEAD tag, the one-byte inner-type length and an inner type of up to 255
/// bytes come to at most 324. A frame this much under the cap fits sealed.
const SEAL_OVERHEAD_BUDGET: usize = 512;

/// The default largest message-kit frame one hub publish can carry.
pub const DEFAULT_MAX_FRAME: usize = HUB_PUBLISH_PAYLOAD_MAX - SEAL_OVERHEAD_BUDGET;

/// What can go wrong starting a provider.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProviderError {
    /// The hub session refused something (subscribe, ...).
    #[error("fabric: {0}")]
    Fabric(#[from] FabricError),
    /// The router refused something (most likely `Router::register`, which is
    /// Linux and Android only).
    #[error("message-kit: {0}")]
    Message(#[from] MessageError),
}

/// Tunables and key material for one provider. Build with [`ProviderConfig::new`]
/// and adjust the public fields.
#[non_exhaustive]
pub struct ProviderConfig {
    /// The household E1 content key this node unwrapped from its own grant.
    pub content_key: SymmetricKey,
    /// Its `key_id`.
    pub key_id: [u8; 16],
    /// The household authority root this node already holds and trusts; the
    /// roster check verifies against it, never against the hub's word.
    pub authority_root: [u8; 32],
    /// How long a verified roster is reused. Design value: 30 s.
    pub roster_ttl: Duration,
    /// Oldest (and furthest-in-the-future) `server_time_ms` a delivery may
    /// have, measured against this node's clock. Design value: 120 s. A node
    /// whose clock is further off than this serves nobody (fail closed).
    ///
    /// This also stands in for the missing `retained` flag: `fabric_kit::Delivery`
    /// drops it, so a retained last-value replayed at subscribe time cannot be
    /// told from a live one, but its `server_time_ms` is the original publish
    /// time and falls outside the window.
    pub max_age: Duration,
    /// How long this node waits for the reply to a request it sent before it
    /// answers the caller with an `RError` itself. `Messenger::request` has a
    /// fixed 30 s timeout, and an ephemeral request to an offline device is
    /// simply lost (the hub keeps nothing), so this is the offline-peer signal.
    pub request_timeout: Duration,
    /// Inbound frames being processed at once; beyond this they are dropped.
    pub max_in_flight: usize,
    /// Sealed frames remembered for replay detection.
    pub replay_capacity: usize,
    /// Largest message-kit frame (the whole envelope, not the application
    /// payload) this node will send or answer with. Defaults to
    /// [`DEFAULT_MAX_FRAME`]; never raise it above the hub's own publish cap.
    /// A bigger frame is refused locally with `EnvelopeTooLarge` and a reply
    /// that does not fit becomes an `RError`. There is no chunking: larger
    /// transfers need an out-of-band path (or a chunking layer above this one).
    pub max_frame: usize,
}

impl ProviderConfig {
    /// Defaults per the sender-authentication design: 30 s roster, 120 s
    /// window, 20 s request timeout, 64 in flight, 8192 remembered frames.
    pub fn new(content_key: SymmetricKey, key_id: [u8; 16], authority_root: [u8; 32]) -> Self {
        Self {
            content_key,
            key_id,
            authority_root,
            roster_ttl: Duration::from_secs(30),
            max_age: Duration::from_secs(120),
            request_timeout: Duration::from_secs(20),
            max_in_flight: 64,
            replay_capacity: 8192,
            max_frame: DEFAULT_MAX_FRAME,
        }
    }
}

/// Counters, for operators and tests. Every drop reason has its own.
#[derive(Debug, Default)]
pub struct Stats {
    frames_published: AtomicU64,
    deliveries_in: AtomicU64,
    requests_served: AtomicU64,
    replies_sent: AtomicU64,
    replies_accepted: AtomicU64,
    dropped_own_or_foreign: AtomicU64,
    dropped_stale: AtomicU64,
    dropped_seal: AtomicU64,
    dropped_not_in_roster: AtomicU64,
    dropped_auth: AtomicU64,
    dropped_replay: AtomicU64,
    dropped_malformed: AtomicU64,
    dropped_spoofed_sender: AtomicU64,
    dropped_unsolicited_reply: AtomicU64,
    dropped_busy: AtomicU64,
    synthesized_errors: AtomicU64,
}

/// A point-in-time copy of [`Stats`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatsSnapshot {
    /// Frames this node published to a peer (requests, deliveries and replies).
    pub frames_published: u64,
    /// Deliveries that arrived on this node's device topic.
    pub deliveries_in: u64,
    /// Inbound requests and deliveries handed to the router.
    pub requests_served: u64,
    /// Replies this node published for a request it served.
    pub replies_sent: u64,
    /// Replies from peers handed to the router.
    pub replies_accepted: u64,
    /// Sender is this node, or on another account.
    pub dropped_own_or_foreign: u64,
    /// Outside the `max_age` window.
    pub dropped_stale: u64,
    /// Not sealed, untyped, or did not open (wrong key, topic or sender).
    pub dropped_seal: u64,
    /// Sender not in the verified roster (or the roster could not be read).
    pub dropped_not_in_roster: u64,
    /// The [`SenderAuth`] hook denied it.
    pub dropped_auth: u64,
    /// The same sealed frame, again.
    pub dropped_replay: u64,
    /// Not an envelope, not an allowed body, or inner type and frame disagree.
    pub dropped_malformed: u64,
    /// A `DDeliver` claiming a different sender than the authenticated one.
    pub dropped_spoofed_sender: u64,
    /// A reply to nothing this node sent to that peer.
    pub dropped_unsolicited_reply: u64,
    /// Over `max_in_flight`.
    pub dropped_busy: u64,
    /// `RError`s this node fabricated for a local caller (timeout, link down).
    pub synthesized_errors: u64,
}

impl Stats {
    fn snapshot(&self) -> StatsSnapshot {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        StatsSnapshot {
            frames_published: g(&self.frames_published),
            deliveries_in: g(&self.deliveries_in),
            requests_served: g(&self.requests_served),
            replies_sent: g(&self.replies_sent),
            replies_accepted: g(&self.replies_accepted),
            dropped_own_or_foreign: g(&self.dropped_own_or_foreign),
            dropped_stale: g(&self.dropped_stale),
            dropped_seal: g(&self.dropped_seal),
            dropped_not_in_roster: g(&self.dropped_not_in_roster),
            dropped_auth: g(&self.dropped_auth),
            dropped_replay: g(&self.dropped_replay),
            dropped_malformed: g(&self.dropped_malformed),
            dropped_spoofed_sender: g(&self.dropped_spoofed_sender),
            dropped_unsolicited_reply: g(&self.dropped_unsolicited_reply),
            dropped_busy: g(&self.dropped_busy),
            synthesized_errors: g(&self.synthesized_errors),
        }
    }
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// A request this node sent and is waiting on.
struct PendingReq {
    /// The device it was addressed to; only this device may answer it.
    peer: String,
    deadline: Instant,
}

/// The handler behind the never-exposed endpoint. Unbound and unexposed
/// services are aimed at it, so the router's own gate produces the one shared
/// "not reachable" reply for all of them. It is never actually run.
struct NullHandler;

#[async_trait]
impl Handler for NullHandler {
    async fn handle(&self, _envelope: Envelope, _origin: Origin) -> Option<Body> {
        None
    }
}

struct Inner {
    client: Arc<FabricClient>,
    account: String,
    device: String,
    own_topic: String,
    key: SymmetricKey,
    key_id: [u8; 16],
    roster: RosterCache,
    auth: Arc<dyn SenderAuth>,
    routes: Arc<Routes>,
    sink: InboundSink,
    /// Registered, never exposed. Target for replies and for anything unroutable.
    null_target: EndpointId,
    _null_endpoint: Endpoint,
    up: AtomicBool,
    pending: Mutex<HashMap<u32, PendingReq>>,
    replay: Mutex<ReplayCache>,
    stats: Stats,
    inflight: Arc<Semaphore>,
    max_frame: usize,
    max_age_ms: i64,
    request_timeout: Duration,
}

/// Aborts the provider's tasks and marks it not ready when the last
/// [`HearthProvider`] handle goes away.
struct TaskGuard {
    inner: Arc<Inner>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.inner.up.store(false, Ordering::SeqCst);
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// message-kit's `RemoteTransport` over one Hearth hub session: this node's
/// device identity, one subscription to its own device topic, and sealed
/// ephemeral publishes to its peers' device topics. See the crate docs.
///
/// Cheap to clone; dropping the last clone stops the provider (the router's own
/// copy of the transport then reports not-ready).
#[derive(Clone)]
pub struct HearthProvider {
    inner: Arc<Inner>,
    _guard: Arc<TaskGuard>,
}

/// Whether a delivery stamped `server_time_ms` is inside the window around
/// `now_ms`. Both directions: a stamp from the future is as suspect as an old
/// one (a node whose clock is off by more than the window serves nobody).
fn is_fresh(now_ms: i64, server_time_ms: i64, max_age_ms: i64) -> bool {
    now_ms.saturating_sub(server_time_ms).abs() <= max_age_ms
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl HearthProvider {
    /// Start a provider for `client` (a connected, ideally device-signed hub
    /// session) and install it as `router`'s single `RemoteTransport`.
    ///
    /// Subscribes to this node's own device topic, registers the never-exposed
    /// null endpoint on `router`, and spawns the receive loop, the
    /// request-timeout sweeper and a revocation watcher. `auth` decides who may
    /// call anything; pass [`DenyAll`](crate::DenyAll) to serve no one.
    ///
    /// Bind services with [`routes`](Self::routes) and expose them with
    /// `Router::expose_to_remote`; only the latter makes them reachable.
    pub async fn start(
        client: Arc<FabricClient>,
        router: &Router,
        config: ProviderConfig,
        auth: Arc<dyn SenderAuth>,
    ) -> Result<Self, ProviderError> {
        let account = client.session().account_id.clone();
        let device = client.session().device_id.clone();
        let own_topic = device_topic(&account, &device);
        let max_frame = config
            .max_frame
            .min(client.session().max_envelope_size as usize)
            .min(MAX_ENVELOPE_BYTES);

        let null_endpoint = router.register(NullHandler)?;
        let null_target = null_endpoint.id();
        let sub = client.subscribe(&own_topic).await?;

        let roster = RosterCache::new(client.clone(), config.authority_root, config.roster_ttl);
        let inner = Arc::new(Inner {
            roster,
            account,
            device,
            own_topic,
            key: config.content_key,
            key_id: config.key_id,
            auth,
            routes: Arc::new(Routes::default()),
            sink: router.remote_inbound(),
            null_target,
            _null_endpoint: null_endpoint,
            up: AtomicBool::new(true),
            pending: Mutex::new(HashMap::new()),
            replay: Mutex::new(ReplayCache::new(config.max_age * 2, config.replay_capacity)),
            stats: Stats::default(),
            inflight: Arc::new(Semaphore::new(config.max_in_flight.max(1))),
            max_frame,
            max_age_ms: i64::try_from(config.max_age.as_millis()).unwrap_or(i64::MAX),
            request_timeout: config.request_timeout,
            client,
        });

        // The router gets its transport only now that the subscription exists,
        // so `is_ready()` is true exactly when the provider can receive.
        router.set_remote_transport(inner.clone());

        let tasks = vec![
            tokio::spawn(receive_loop(inner.clone(), sub)),
            tokio::spawn(sweep_loop(inner.clone())),
            tokio::spawn(revocation_watch(inner.clone())),
        ];
        Ok(Self {
            _guard: Arc::new(TaskGuard {
                inner: inner.clone(),
                tasks,
            }),
            inner,
        })
    }

    /// This node's device id.
    pub fn device_id(&self) -> &str {
        &self.inner.device
    }

    /// This node's account id.
    pub fn account_id(&self) -> &str {
        &self.inner.account
    }

    /// The `Address` that names the node `device_id` on this account. Aim a
    /// `Router::messenger` at it.
    pub fn node_address(&self, device_id: &str) -> Address {
        Address::Topic(device_topic(&self.inner.account, device_id))
    }

    /// The `payload_type` to endpoint table. Bind a service here, then call
    /// `Router::expose_to_remote` on the endpoint.
    pub fn routes(&self) -> &Arc<Routes> {
        &self.inner.routes
    }

    /// Whether the hub session is live (the router fails remote sends fast when
    /// this is false).
    pub fn is_ready(&self) -> bool {
        self.inner.up.load(Ordering::SeqCst)
    }

    /// A copy of the counters.
    pub fn stats(&self) -> StatsSnapshot {
        self.inner.stats.snapshot()
    }

    /// The largest frame this node will send or answer with, in bytes.
    pub fn max_frame(&self) -> usize {
        self.inner.max_frame
    }

    /// The verified-roster cache, for callers that want to invalidate it.
    pub fn roster(&self) -> &RosterCache {
        &self.inner.roster
    }

    /// Stop: not ready, outstanding requests answered with an error, router
    /// death notifications fired. Idempotent. Dropping every clone also stops
    /// the tasks, without the notifications.
    pub async fn shutdown(&self) {
        go_down(&self.inner, "shutdown").await;
    }
}

#[async_trait]
impl RemoteTransport for Inner {
    async fn send(&self, addr: &Address, frame: Bytes) -> Result<(), MessageError> {
        let Address::Topic(topic) = addr else {
            return Err(MessageError::NoRoute(
                "hearth provider carries topics only".into(),
            ));
        };
        if !self.up.load(Ordering::SeqCst) {
            return Err(MessageError::NoRoute(format!(
                "{topic} (hearth provider not ready)"
            )));
        }
        // The node address: a device topic on THIS account, and not this node.
        let (acct, dev) = parse_device_topic(topic).ok_or_else(|| {
            MessageError::NoRoute(format!("{topic} is not an account/<a>/device/<d> topic"))
        })?;
        if acct != self.account || dev == self.device {
            return Err(MessageError::NoRoute(format!(
                "{topic} is this node or another account"
            )));
        }
        if frame.len() > self.max_frame {
            return Err(MessageError::EnvelopeTooLarge {
                len: frame.len(),
                max: self.max_frame,
            });
        }
        let out = inspect_outbound(&frame, topic)?;

        if let Some(tag) = out.request_tag {
            let mut p = self
                .pending
                .lock()
                .map_err(|_| MessageError::Transport("pending table poisoned".into()))?;
            if p.contains_key(&tag) {
                return Err(MessageError::TagInUse);
            }
            p.insert(
                tag,
                PendingReq {
                    peer: dev.to_owned(),
                    deadline: Instant::now() + self.request_timeout,
                },
            );
        }

        // The frame is the sealed plaintext, untouched. TODO(signed-frames):
        // the signing publish replaces this call once it lands.
        let sent = self
            .client
            .publish_encrypted_typed_no_retain(
                topic,
                &self.key,
                self.key_id,
                &out.payload_type,
                &frame,
            )
            .await;
        match sent {
            Ok(_) => {
                bump(&self.stats.frames_published);
                Ok(())
            }
            Err(e) => {
                if let Some(tag) = out.request_tag {
                    self.take_pending(tag);
                }
                if matches!(
                    e,
                    FabricError::NotConnected | FabricError::SessionRevoked { .. }
                ) {
                    self.up.store(false, Ordering::SeqCst);
                }
                Err(MessageError::Transport(e.to_string()))
            }
        }
    }

    fn is_ready(&self) -> bool {
        self.up.load(Ordering::SeqCst)
    }
}

impl Inner {
    fn take_pending(&self, tag: u32) -> Option<PendingReq> {
        self.pending.lock().ok()?.remove(&tag)
    }
}

struct Outbound {
    payload_type: String,
    /// `Some(tag)` for a `T*` request that expects a reply.
    request_tag: Option<u32>,
}

/// Read what routing needs out of an outbound frame, without changing it.
/// The provider carries `TPublish` requests and `DDeliver` deliveries only;
/// both must name the destination topic themselves ("one address per message",
/// as the LAN link requires) and carry the service in `payload_type`.
fn inspect_outbound(frame: &[u8], addr_topic: &str) -> Result<Outbound, MessageError> {
    let env = decode(frame, MAX_ENVELOPE_BYTES)?;
    let body = env
        .body
        .ok_or_else(|| MessageError::Decode("empty envelope body".into()))?;
    let (topic, payload_type, request_tag) = match &body {
        Body::TPublish(p) => (&p.topic, &p.payload_type, Some(env.tag)),
        Body::DDeliver(d) => (&d.topic, &d.payload_type, None),
        _ => {
            return Err(MessageError::NoRoute(
                "hearth provider carries TPublish requests and DDeliver deliveries only".into(),
            ))
        }
    };
    if topic != addr_topic {
        return Err(MessageError::NoRoute(
            "envelope topic does not match the requested topic".into(),
        ));
    }
    let payload_type = match payload_type {
        Some(t) if !t.is_empty() && t != REPLY_PAYLOAD_TYPE => t.clone(),
        _ => {
            return Err(MessageError::NoRoute(
                "frame names no service (payload_type missing or reserved)".into(),
            ))
        }
    };
    Ok(Outbound {
        payload_type,
        request_tag,
    })
}

/// A fabricated terminal reply, for a local caller whose answer will not come.
fn error_frame(tag: u32, code: ErrorCode, message: &str) -> Option<Bytes> {
    encode(&Envelope {
        tag,
        body: Some(Body::RError(RError {
            code: code as i32,
            message: message.to_owned(),
            details: Vec::new(),
        })),
    })
    .ok()
}

/// Resolve the router-side pending request `tag` with an `RError`.
async fn fail_request(inner: &Inner, tag: u32, message: &str) {
    if let Some(frame) = error_frame(tag, ErrorCode::TemporarilyUnavailable, message) {
        bump(&inner.stats.synthesized_errors);
        // A terminal reply is matched against the router's pending map by tag
        // alone; the target is not consulted.
        let _ = inner.sink.push(inner.null_target, frame).await;
    }
}

/// The link is gone: stop accepting sends, answer every outstanding request
/// now (rather than after the router's 30 s timeout), and fire the router's
/// death notifications through the one seam message-kit gives for that, a
/// `DSessionRevoked` push.
async fn go_down(inner: &Inner, why: &str) {
    if !inner.up.swap(false, Ordering::SeqCst) {
        return;
    }
    tracing::warn!(device = %inner.device, why, "hearth provider down");
    let tags: Vec<u32> = match inner.pending.lock() {
        Ok(mut p) => p.drain().map(|(t, _)| t).collect(),
        Err(_) => Vec::new(),
    };
    for tag in tags {
        fail_request(inner, tag, &format!("hearth link down: {why}")).await;
    }
    let revoked = Envelope {
        tag: 0,
        body: Some(Body::DSessionRevoked(DSessionRevoked {
            device_id: inner.device.clone(),
            account_id: inner.account.clone(),
            reason: 0,
            revoked_at_ms: now_ms(),
        })),
    };
    if let Ok(frame) = encode(&revoked) {
        let _ = inner.sink.push(inner.null_target, frame).await;
    }
}

async fn revocation_watch(inner: Arc<Inner>) {
    let mut rx = inner.client.watch_revocation();
    if rx.wait_for(|r| r.is_some()).await.is_ok() {
        go_down(&inner, "session revoked by the hub").await;
    }
}

/// Answer requests that have waited past `request_timeout`.
async fn sweep_loop(inner: Arc<Inner>) {
    let tick =
        (inner.request_timeout / 4).clamp(Duration::from_millis(20), Duration::from_millis(500));
    let mut interval = tokio::time::interval(tick);
    loop {
        interval.tick().await;
        let now = Instant::now();
        let expired: Vec<u32> = match inner.pending.lock() {
            Ok(mut p) => {
                let tags: Vec<u32> = p
                    .iter()
                    .filter(|(_, r)| r.deadline <= now)
                    .map(|(t, _)| *t)
                    .collect();
                for t in &tags {
                    p.remove(t);
                }
                tags
            }
            Err(_) => Vec::new(),
        };
        for tag in expired {
            fail_request(
                &inner,
                tag,
                "no reply from the peer in time (an ephemeral request to an offline device is lost)",
            )
            .await;
        }
    }
}

/// The inbound loop. Cheap checks and the strict open run here, in order, so a
/// flood of junk costs one AEAD attempt each and no task; everything that
/// awaits (roster, authenticator, the router) runs in its own task so that
/// several `push`es can be in flight at once, as the seam requires.
async fn receive_loop(inner: Arc<Inner>, mut sub: Subscription) {
    while let Some(d) = sub.next().await {
        bump(&inner.stats.deliveries_in);

        // 1. Audience and sender: this node's own topic, this account, not us.
        if d.topic != inner.own_topic
            || d.sender_account_id != inner.account
            || d.sender_device_id == inner.device
        {
            bump(&inner.stats.dropped_own_or_foreign);
            continue;
        }
        // 2. Freshness (see ProviderConfig::max_age).
        if !is_fresh(now_ms(), d.server_time_ms, inner.max_age_ms) {
            bump(&inner.stats.dropped_stale);
            continue;
        }
        // 3. Strict open: sealed, typed, and opens for this topic and sender.
        let sealed = d.payload.clone();
        let opened = match sub.open_strict(d, &inner.key) {
            Ok(o) => o,
            Err(e) => {
                tracing::debug!(error = %e, "hearth provider: strict open refused a delivery");
                bump(&inner.stats.dropped_seal);
                continue;
            }
        };
        let Ok(permit) = inner.inflight.clone().try_acquire_owned() else {
            bump(&inner.stats.dropped_busy);
            continue;
        };
        let inner2 = inner.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_opened(&inner2, opened, &sealed).await;
        });
    }
    go_down(&inner, "hub subscription ended").await;
}

/// Steps 4 onward, for one strictly-opened delivery.
async fn handle_opened(inner: &Inner, opened: Delivery, sealed: &[u8]) {
    let sender = opened.sender_device_id.clone();
    let inner_type = opened.payload_type.clone().unwrap_or_default();

    // 4. The sender is a verified roster device.
    let entry = match inner.roster.lookup(&sender).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            bump(&inner.stats.dropped_not_in_roster);
            return;
        }
        Err(e) => {
            tracing::warn!(error = %e, "hearth provider: roster unavailable; denying");
            bump(&inner.stats.dropped_not_in_roster);
            return;
        }
    };

    // 5. The authentication hook.
    let req = AuthRequest {
        sender: &entry,
        topic: &opened.topic,
        sender_account_id: &opened.sender_account_id,
        message_id: &opened.message_id,
        server_time_ms: opened.server_time_ms,
        sealed,
        inner_payload_type: &inner_type,
        frame: &opened.payload,
    };
    if let Err(deny) = inner.auth.authenticate(&req).await {
        tracing::debug!(%deny, sender = %sender, "hearth provider: authenticator denied");
        bump(&inner.stats.dropped_auth);
        return;
    }

    // 6. Replay: only an authenticated frame is remembered.
    let fresh = match inner.replay.lock() {
        Ok(mut r) => r.check_and_insert(&sender, sealed, Instant::now()),
        Err(_) => false,
    };
    if !fresh {
        bump(&inner.stats.dropped_replay);
        return;
    }

    // 7. The frame itself.
    let frame = opened.payload.as_slice();
    let Ok(env) = decode(frame, MAX_ENVELOPE_BYTES) else {
        bump(&inner.stats.dropped_malformed);
        return;
    };
    let Some(body) = env.body.as_ref() else {
        bump(&inner.stats.dropped_malformed);
        return;
    };
    if !body.kind().tag_is_valid(env.tag) {
        bump(&inner.stats.dropped_malformed);
        return;
    }

    if body.is_terminal_reply() {
        accept_reply(inner, &sender, &inner_type, env.tag, frame).await;
        return;
    }

    // From here the frame is a request or a delivery. The only bodies a peer
    // may originate are TPublish and DDeliver; in particular a DSessionRevoked
    // from a peer must never reach `push`, which treats it as "this node's
    // transport is dead".
    let (own_type, claimed_sender): (Option<&str>, Option<&str>) = match body {
        Body::TPublish(p) => (p.payload_type.as_deref(), None),
        Body::DDeliver(d) => (d.payload_type.as_deref(), Some(d.sender_device_id.as_str())),
        _ if body.kind() == Kind::Request => (None, None),
        _ => {
            bump(&inner.stats.dropped_malformed);
            return;
        }
    };
    // 8. A DDeliver must name the device that authenticated it, as the LAN link
    // requires: checked, never rewritten.
    if claimed_sender.is_some_and(|c| c != sender) {
        bump(&inner.stats.dropped_spoofed_sender);
        return;
    }
    // The gate keys on the type inside the seal; the frame must say the same.
    let routable = !inner_type.is_empty() && inner_type != REPLY_PAYLOAD_TYPE;
    if body.kind() == Kind::Request && !matches!(body, Body::TPublish(_)) {
        // A request body the provider does not carry: same answer as any
        // unreachable target, below.
    } else if !routable || own_type != Some(inner_type.as_str()) {
        bump(&inner.stats.dropped_malformed);
        return;
    }

    // Unbound, unexposed and unregistered all end at the router's gate with
    // the identical reply: unbound is aimed at the never-exposed null endpoint.
    let target = match body {
        Body::TPublish(_) | Body::DDeliver(_) => {
            inner.routes.get(&inner_type).unwrap_or(inner.null_target)
        }
        _ => inner.null_target,
    };
    bump(&inner.stats.requests_served);
    match inner.sink.push(target, Bytes::copy_from_slice(frame)).await {
        Ok(Some(reply)) => send_reply(inner, &sender, env.tag, reply).await,
        Ok(None) => {}
        Err(e) => tracing::debug!(error = %e, "hearth provider: router refused an inbound frame"),
    }
}

/// A terminal reply from `sender`: hand it to the router only if it answers a
/// request this node sent to that same device.
async fn accept_reply(inner: &Inner, sender: &str, inner_type: &str, tag: u32, frame: &[u8]) {
    let matches_pending = inner_type == REPLY_PAYLOAD_TYPE
        && match inner.pending.lock() {
            Ok(mut p) => match p.get(&tag) {
                Some(r) if r.peer == sender => {
                    p.remove(&tag);
                    true
                }
                _ => false,
            },
            Err(_) => false,
        };
    if !matches_pending {
        bump(&inner.stats.dropped_unsolicited_reply);
        return;
    }
    bump(&inner.stats.replies_accepted);
    let _ = inner
        .sink
        .push(inner.null_target, Bytes::copy_from_slice(frame))
        .await;
}

/// Send the router's terminal reply back to the device that asked.
async fn send_reply(inner: &Inner, to: &str, tag: u32, reply: Bytes) {
    let reply = if reply.len() > inner.max_frame {
        match error_frame(
            tag,
            ErrorCode::EnvelopeTooLarge,
            "reply exceeds the envelope ceiling",
        ) {
            Some(f) => f,
            None => return,
        }
    } else {
        reply
    };
    let topic = device_topic(&inner.account, to);
    match inner
        .client
        .publish_encrypted_typed_no_retain(
            &topic,
            &inner.key,
            inner.key_id,
            REPLY_PAYLOAD_TYPE,
            &reply,
        )
        .await
    {
        Ok(_) => {
            bump(&inner.stats.frames_published);
            bump(&inner.stats.replies_sent);
        }
        Err(e) => tracing::warn!(error = %e, peer = %to, "hearth provider: could not send a reply"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use message_kit::messages::{DDeliver, TPublish};

    fn tpublish(tag: u32, topic: &str, pt: Option<&str>) -> Vec<u8> {
        encode(&Envelope {
            tag,
            body: Some(Body::TPublish(TPublish {
                topic: topic.into(),
                payload: vec![1],
                client_message_id: None,
                payload_type: pt.map(Into::into),
                retention_class: 0,
                retention_key: None,
            })),
        })
        .unwrap()
        .to_vec()
    }

    #[test]
    fn outbound_needs_matching_topic_and_a_service_type() {
        let t = "account/a/device/b";
        let ok = inspect_outbound(&tpublish(3, t, Some("svc/1")), t).unwrap();
        assert_eq!(ok.payload_type, "svc/1");
        assert_eq!(ok.request_tag, Some(3));
        // wrong topic, no type, empty type, reserved type
        assert!(inspect_outbound(&tpublish(3, "account/a/device/c", Some("svc/1")), t).is_err());
        assert!(inspect_outbound(&tpublish(3, t, None), t).is_err());
        assert!(inspect_outbound(&tpublish(3, t, Some("")), t).is_err());
        assert!(inspect_outbound(&tpublish(3, t, Some(REPLY_PAYLOAD_TYPE)), t).is_err());
    }

    #[test]
    fn outbound_carries_deliveries_but_not_replies_or_other_requests() {
        let t = "account/a/device/b";
        let d = encode(&Envelope {
            tag: 0,
            body: Some(Body::DDeliver(DDeliver {
                topic: t.into(),
                payload_type: Some("svc/1".into()),
                ..Default::default()
            })),
        })
        .unwrap();
        let o = inspect_outbound(&d, t).unwrap();
        assert_eq!(o.request_tag, None);
        assert_eq!(o.payload_type, "svc/1");

        let reply = error_frame(4, ErrorCode::TemporarilyUnavailable, "x").unwrap();
        assert!(inspect_outbound(&reply, t).is_err());
        let ping = encode(&Envelope {
            tag: 1,
            body: Some(Body::TPing(Default::default())),
        })
        .unwrap();
        assert!(inspect_outbound(&ping, t).is_err());
        assert!(inspect_outbound(&[0xFF, 0xFF], t).is_err());
    }

    #[test]
    fn freshness_is_a_two_sided_window() {
        let w = 120_000;
        assert!(is_fresh(1_000_000, 1_000_000, w));
        assert!(is_fresh(1_000_000, 1_000_000 - w, w));
        assert!(!is_fresh(1_000_000, 1_000_000 - w - 1, w), "too old");
        assert!(is_fresh(1_000_000, 1_000_000 + w, w));
        assert!(
            !is_fresh(1_000_000, 1_000_000 + w + 1, w),
            "from the future"
        );
        assert!(!is_fresh(i64::MAX, i64::MIN, w), "no overflow panic");
    }

    #[test]
    fn a_fabricated_error_is_a_terminal_reply_on_the_asked_tag() {
        let f = error_frame(9, ErrorCode::TemporarilyUnavailable, "m").unwrap();
        let env = decode(&f, MAX_ENVELOPE_BYTES).unwrap();
        assert_eq!(env.tag, 9);
        assert!(env.body.unwrap().is_terminal_reply());
    }
}
