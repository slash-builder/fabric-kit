use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use fabric_kit::sealing::SymmetricKey;
use fabric_kit::{
    AuthConfig, AuthError, ClientRoster, DeliveryOrigin, DeviceKeypair, FabricClient, FabricError,
    FrameAuthenticator, PinBook, PinMismatch, PinStoreError, Subscription,
};
use message_kit::messages::DSessionRevoked;
use message_kit::{
    decode, encode, Address, Body, Endpoint, EndpointId, Envelope, ErrorCode, Handler, InboundSink,
    Kind, MessageError, Origin, RError, RemoteTransport, Router, MAX_ENVELOPE_BYTES,
};
use tokio::task::JoinHandle;

use crate::addr::{device_topic, parse_device_topic};
use crate::envelope::{self, Kind as FrameKind, RequestId};
use crate::policy::{PeerPolicy, PolicyRequest};
use crate::routes::Routes;
use crate::serve_gate::ServeGate;
use crate::slots::{PeerSlots, SlotGuard};
use crate::REPLY_PAYLOAD_TYPE;

/// The hub refuses a publish whose payload exceeds 64 KiB
/// (`ratelimit::MAX_PUBLISH_PAYLOAD_BYTES`, "use out-of-band transfer
/// instead"), and that is the sealed payload, not the envelope. It is far below
/// the 1 MiB `max_envelope_size` the hub negotiates at `RVersion`, so the
/// negotiated size says nothing useful here.
pub const HUB_PUBLISH_PAYLOAD_MAX: usize = 64 * 1024;

/// Room the seal takes out of that cap: the 52-byte QRE1 header, the 16-byte
/// AEAD tag, the one-byte inner-type length and an inner type of up to 255
/// bytes, the 72-byte S1c signature block and the 18-byte provider envelope
/// (`envelope`) come to at most 414. A frame this much under the cap fits
/// sealed.
const SEAL_OVERHEAD_BUDGET: usize = 512;

/// The longest a freshly started provider refuses requests: two freshness
/// windows plus a millisecond, on the monotonic clock. The replay memory is per
/// process, so right after a restart a frame the previous process already
/// served can be admitted once more; a frame stamped the full window ahead by a
/// fast-clocked sender stays acceptable for two windows after it was first
/// accepted (the S1c retention rule), so that is the longest a captured frame
/// can still be replayed.
///
/// This is the **fallback** and the ceiling. Normally the timestamp cutoff
/// ([`ProviderConfig::serve_cutoff`], one window) decides much sooner: see the
/// `serve_gate` module for why it is sound and when it falls back to this.
pub const DEFAULT_SERVE_HOLDOFF: Duration =
    Duration::from_millis((2 * fabric_kit::frame_sig::FRAME_SIG_WINDOW_MS + 1) as u64);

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
    /// The pin book in [`ProviderConfig::pins`] is not acceptable (XREVIEW-8 P3):
    /// either its storage does not survive a restart
    /// ([`PinStoreError::NotDurable`]), so a restarted provider would trust on
    /// first use again and a hostile hub could substitute a device's key; or it
    /// is not the book the client uses ([`PinStoreError::BookMismatch`]), so the
    /// client's roster fetches and wraps would be pinned differently from this
    /// provider's frame authentication. Install a persistent book on the client
    /// (`FabricClient::with_pin_book`) before wrapping it in an `Arc`, and pass
    /// the same `Arc` here.
    #[error("pin book: {0}")]
    PinBook(#[from] PinStoreError),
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
    /// This device's identity key: the key registered for this session's
    /// device id, which signs every frame the provider sends.
    pub identity: DeviceKeypair,
    /// The pin book for this device (L1 key pinning; XREVIEW-8 P3). **Required,
    /// with no default**: it must be durable (a persistent
    /// [`PinStorage`](fabric_kit::PinStorage), not an in-memory book, which
    /// forgets every device on restart and restores the hostile-hub
    /// substitution the pins exist to stop), and it must be the same book the
    /// `FabricClient` passed to [`HearthProvider::start`] uses
    /// (`client.pins()`), so one book covers frame authentication, roster
    /// fetches and wraps. [`HearthProvider::start`] refuses anything else.
    /// **In a container the store must be on a mounted volume**: the writable
    /// layer is lost when the container is recreated, which empties the book
    /// (the SDK logs a warning when the store is on an `overlay` filesystem).
    /// Operators should read [`HearthProvider::pin_mismatches`].
    pub pins: Arc<PinBook>,
    /// Tuning for the SDK's receiver (roster cache, refetch interval, replay
    /// memory). The 120 s freshness window is not tunable.
    pub auth: AuthConfig,
    /// How long this node waits for the reply to a request it sent before it
    /// answers the caller with an `RError` itself. `Messenger::request` has a
    /// fixed 30 s timeout, and an ephemeral request to an offline device is
    /// simply lost (the hub keeps nothing), so this is the offline-peer signal.
    pub request_timeout: Duration,
    /// Inbound frames being **authenticated** at once; beyond this they are
    /// dropped. Authentication is short (a signature check, at worst a roster
    /// fetch) and a slot is held only for it, never for a handler.
    pub max_in_flight: usize,
    /// Of `max_in_flight` and of `max_serving`, how many one peer may hold at
    /// once. A peer over its share is dropped as busy; other peers are
    /// unaffected (XREVIEW-6 F8). The peer is the hub-stamped sender while
    /// authenticating and the authenticated sender while serving.
    pub max_in_flight_per_peer: usize,
    /// Requests being **served** at once (a handler is running, or its reply is
    /// being sent). Replies to this node's own requests never use these slots.
    pub max_serving: usize,
    /// The longest to refuse requests and deliveries after
    /// [`HearthProvider::start`] (frames are dropped and counted as
    /// `dropped_holdoff`); replies to this node's own requests are accepted
    /// from the start. This is the monotonic-clock fallback and ceiling; what
    /// normally decides is `serve_cutoff`. Default [`DEFAULT_SERVE_HOLDOFF`].
    /// `Duration::ZERO` disables the whole gate (tests, or a node that accepts
    /// the replay exposure).
    pub serve_holdoff: Duration,
    /// Refuse a request or delivery whose **signed** timestamp is at or before
    /// `start + serve_cutoff` (plus a 5 s clock tolerance), for as long as the
    /// `serve_holdoff` has not passed. Every frame the previous process could
    /// have served was stamped no later than one freshness window after this
    /// process started, so one window (the default, 120 s) closes the replay
    /// gap; the node then serves accurate senders after about 2 minutes instead
    /// of about 4. If the wall clock steps after start the cutoff is not
    /// trusted and `serve_holdoff` applies in full. Do not set this below one
    /// window unless every sender's clock is known to be close.
    pub serve_cutoff: Duration,
    /// Largest message-kit frame (the whole envelope, not the application
    /// payload) this node will send or answer with. Defaults to
    /// [`DEFAULT_MAX_FRAME`]; never raise it above the hub's own publish cap.
    /// A bigger frame is refused locally with `EnvelopeTooLarge` and a reply
    /// that does not fit becomes an `RError`. There is no chunking: larger
    /// transfers need an out-of-band path (or a chunking layer above this one).
    pub max_frame: usize,
}

impl ProviderConfig {
    /// Defaults: the SDK's authenticator tuning, a 20 s request timeout, 64
    /// frames authenticating and 64 requests being served at once with 16 per
    /// peer, a [`DEFAULT_SERVE_HOLDOFF`] hold-off, [`DEFAULT_MAX_FRAME`].
    pub fn new(
        content_key: SymmetricKey,
        key_id: [u8; 16],
        authority_root: [u8; 32],
        identity: DeviceKeypair,
        pins: Arc<PinBook>,
    ) -> Self {
        Self {
            content_key,
            key_id,
            authority_root,
            identity,
            pins,
            auth: AuthConfig::default(),
            request_timeout: Duration::from_secs(20),
            max_in_flight: 64,
            max_in_flight_per_peer: 16,
            max_serving: 64,
            serve_holdoff: DEFAULT_SERVE_HOLDOFF,
            serve_cutoff: Duration::from_millis(fabric_kit::frame_sig::FRAME_SIG_WINDOW_MS as u64),
            max_frame: DEFAULT_MAX_FRAME,
        }
    }
}

/// The provider's pin-book rule (XREVIEW-8 P3): durable, and the client's own.
fn check_pin_book(client: &FabricClient, pins: &Arc<PinBook>) -> Result<(), PinStoreError> {
    if !pins.is_durable() {
        return Err(PinStoreError::NotDurable);
    }
    if !Arc::ptr_eq(pins, client.pins()) {
        return Err(PinStoreError::BookMismatch);
    }
    Ok(())
}

/// Counters, for operators and tests. Every drop reason has its own.
#[derive(Debug, Default)]
pub struct Stats {
    frames_published: AtomicU64,
    deliveries_in: AtomicU64,
    requests_served: AtomicU64,
    replies_sent: AtomicU64,
    replies_accepted: AtomicU64,
    dropped_audience: AtomicU64,
    dropped_not_live: AtomicU64,
    dropped_seal: AtomicU64,
    dropped_unsigned: AtomicU64,
    dropped_not_in_roster: AtomicU64,
    dropped_bad_signature: AtomicU64,
    dropped_stale: AtomicU64,
    dropped_replay: AtomicU64,
    dropped_policy: AtomicU64,
    dropped_malformed: AtomicU64,
    dropped_spoofed_sender: AtomicU64,
    dropped_unsolicited_reply: AtomicU64,
    dropped_busy: AtomicU64,
    dropped_holdoff: AtomicU64,
    dropped_pin: AtomicU64,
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
    /// Not this node's own topic or account, this node is the sender, or the
    /// inner `TPublish`/`DDeliver` names a topic other than this node's own.
    pub dropped_audience: u64,
    /// A retained replay or a catch-up copy, not a live frame.
    pub dropped_not_live: u64,
    /// Not sealed, did not open (wrong key, topic or sender), untyped, or a
    /// malformed signature block.
    pub dropped_seal: u64,
    /// Sealed and opened but not signed.
    pub dropped_unsigned: u64,
    /// Sender not in the verified roster (or the roster could not be read).
    pub dropped_not_in_roster: u64,
    /// The signature did not verify under the roster key.
    pub dropped_bad_signature: u64,
    /// Outside the 120 s window, or the hub's clock and this node's disagree.
    pub dropped_stale: u64,
    /// The same `(sender, nonce)` again, or the replay memory is full.
    pub dropped_replay: u64,
    /// The [`PeerPolicy`] denied an authenticated sender.
    pub dropped_policy: u64,
    /// Not an envelope, not an allowed body, a bad provider envelope, or inner
    /// type and frame disagree.
    pub dropped_malformed: u64,
    /// A `DDeliver` claiming a different sender than the authenticated one.
    pub dropped_spoofed_sender: u64,
    /// A reply to nothing this node sent to that peer.
    pub dropped_unsolicited_reply: u64,
    /// Over `max_in_flight` or `max_serving`, or over one peer's share of them.
    pub dropped_busy: u64,
    /// A request or delivery that arrived inside the post-start hold-off
    /// ([`ProviderConfig::serve_holdoff`]).
    pub dropped_holdoff: u64,
    /// A sender the verified roster serves with keys other than the ones this
    /// device pinned for it (`AuthError::PinMismatch`), or a pin store that
    /// could not be used (`AuthError::PinStore`). Non-zero means a hub is
    /// serving a different key for a known device: read
    /// [`HearthProvider::pin_mismatches`].
    pub dropped_pin: u64,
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
            dropped_audience: g(&self.dropped_audience),
            dropped_not_live: g(&self.dropped_not_live),
            dropped_seal: g(&self.dropped_seal),
            dropped_unsigned: g(&self.dropped_unsigned),
            dropped_not_in_roster: g(&self.dropped_not_in_roster),
            dropped_bad_signature: g(&self.dropped_bad_signature),
            dropped_stale: g(&self.dropped_stale),
            dropped_replay: g(&self.dropped_replay),
            dropped_policy: g(&self.dropped_policy),
            dropped_malformed: g(&self.dropped_malformed),
            dropped_spoofed_sender: g(&self.dropped_spoofed_sender),
            dropped_unsolicited_reply: g(&self.dropped_unsolicited_reply),
            dropped_busy: g(&self.dropped_busy),
            dropped_holdoff: g(&self.dropped_holdoff),
            dropped_pin: g(&self.dropped_pin),
            synthesized_errors: g(&self.synthesized_errors),
        }
    }

    /// Count a refused delivery under the step that refused it.
    fn count_auth_error(&self, e: &AuthError) {
        let c = match e {
            AuthError::WrongAudience { .. } | AuthError::Reflection => &self.dropped_audience,
            AuthError::NotLive { .. } => &self.dropped_not_live,
            AuthError::Unsigned => &self.dropped_unsigned,
            AuthError::UnknownSender { .. } | AuthError::RosterUnavailable(_) => {
                &self.dropped_not_in_roster
            }
            // A sender the roster serves with keys other than the pinned ones, or
            // a pin store that could not be used: refused, and counted apart so
            // an operator sees a hub serving a different key (XREVIEW-8 P3).
            AuthError::PinMismatch { .. } | AuthError::PinStore(_) => &self.dropped_pin,
            AuthError::BadSignature { .. } => &self.dropped_bad_signature,
            AuthError::TimestampOutsideWindow { .. } | AuthError::ClockSkew { .. } => {
                &self.dropped_stale
            }
            AuthError::Replay
            | AuthError::ReplayCacheFull
            | AuthError::SenderReplayQuota { .. } => &self.dropped_replay,
            // NotSealed, Decrypt, Malformed, NoInnerType, and anything the SDK
            // adds later: refused, and counted with the seal failures.
            _ => &self.dropped_seal,
        };
        bump(c);
    }
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// A request this node sent and is waiting on.
struct PendingReq {
    /// The device it was addressed to; only this device may answer it.
    peer: String,
    /// The id inside the signed plaintext that the reply must echo.
    request_id: RequestId,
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
    identity: DeviceKeypair,
    /// The S1c receiver: roster cache, signature check, replay memory.
    authn: FrameAuthenticator,
    policy: Arc<dyn PeerPolicy>,
    routes: Arc<Routes>,
    sink: InboundSink,
    /// Registered, never exposed. Target for replies and for anything unroutable.
    null_target: EndpointId,
    _null_endpoint: Endpoint,
    up: AtomicBool,
    pending: Mutex<HashMap<u32, PendingReq>>,
    stats: Stats,
    /// Frames being authenticated, per hub-stamped sender.
    auth_slots: Arc<PeerSlots>,
    /// Requests being served, per authenticated sender. Replies never use it.
    serve_slots: Arc<PeerSlots>,
    /// The post-start gate: refuses requests and deliveries a previous process
    /// could have served (`serve_gate`).
    gate: ServeGate,
    max_frame: usize,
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
    /// request-timeout sweeper and a revocation watcher. Every inbound frame is
    /// authenticated by the SDK's signed-frame check; `policy` then decides
    /// which authenticated devices may call anything (pass
    /// [`DenyAll`](crate::DenyAll) to serve no one).
    ///
    /// Bind services with [`routes`](Self::routes) and expose them with
    /// `Router::expose_to_remote`; only the latter makes them reachable.
    pub async fn start(
        client: Arc<FabricClient>,
        router: &Router,
        config: ProviderConfig,
        policy: Arc<dyn PeerPolicy>,
    ) -> Result<Self, ProviderError> {
        // XREVIEW-8 P3: refuse to start on a pin book that would restore the
        // hostile-hub key substitution after a restart, or that is not the
        // client's own (one book, or the client's wraps and approvals are pinned
        // differently from this provider's frames). Nothing has been
        // subscribed or registered yet.
        check_pin_book(&client, &config.pins)?;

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

        let authn = FrameAuthenticator::new(
            account.clone(),
            device.clone(),
            Box::new(ClientRoster::new(client.clone(), config.authority_root)),
        )
        .with_pins(config.pins.clone())?
        .with_config(config.auth);
        let inner = Arc::new(Inner {
            authn,
            account,
            device,
            own_topic,
            key: config.content_key,
            key_id: config.key_id,
            identity: config.identity,
            policy,
            routes: Arc::new(Routes::default()),
            sink: router.remote_inbound(),
            null_target,
            _null_endpoint: null_endpoint,
            up: AtomicBool::new(true),
            pending: Mutex::new(HashMap::new()),
            stats: Stats::default(),
            auth_slots: PeerSlots::new(config.max_in_flight, config.max_in_flight_per_peer),
            serve_slots: PeerSlots::new(config.max_serving, config.max_in_flight_per_peer),
            gate: ServeGate::new(
                config.serve_holdoff,
                config.serve_cutoff,
                now_ms(),
                Instant::now(),
            ),
            max_frame,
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

    /// The distinct pin mismatches seen so far (a roster that served a device
    /// with keys other than its pinned ones), at most the 256 most recent, for
    /// an operator or a UI. Draining them is [`PinBook::take_mismatches`] on
    /// `config.pins`.
    pub fn pin_mismatches(&self) -> Vec<PinMismatch> {
        self.inner.authn.pins().mismatches()
    }

    /// A copy of the counters.
    pub fn stats(&self) -> StatsSnapshot {
        self.inner.stats.snapshot()
    }

    /// The largest frame this node will send or answer with, in bytes.
    pub fn max_frame(&self) -> usize {
        self.inner.max_frame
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
        // A fresh id per request, inside the signed plaintext, that the reply
        // must echo (XREVIEW-6 F3).
        let request_id = envelope::new_request_id();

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
                    request_id,
                    deadline: Instant::now() + self.request_timeout,
                },
            );
        }

        // The sealed plaintext is the provider envelope around the frame, which
        // is untouched; the seal carries this device's signature (S1c): sealed,
        // signed, EPHEMERAL.
        let plaintext = envelope::wrap(FrameKind::Request, &request_id, &frame);
        let sent = self
            .client
            .publish_signed_typed_no_retain(
                topic,
                &self.key,
                self.key_id,
                &self.identity,
                &out.payload_type,
                &plaintext,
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

/// The inbound loop. Every delivery goes to its own task, because
/// authentication can await (a roster refetch) and the router's `push` must be
/// able to have several calls in flight at once, as the seam requires.
///
/// Concurrency is bounded in two stages (XREVIEW-6 F8), each globally and per
/// peer, so one peer cannot starve the rest and a reply to this node's own
/// request cannot be crowded out by requests being served:
///
/// 1. **authenticating**: a slot per frame, keyed by the hub-stamped sender,
///    held only while the frame is authenticated and classified;
/// 2. **serving**: a slot per request, keyed by the authenticated sender, held
///    while the handler runs and the reply is sent. Replies never take one.
///
/// Beyond a bound a delivery is dropped, not queued.
async fn receive_loop(inner: Arc<Inner>, mut sub: Subscription) {
    // `next_with_origin`, not `next`: whether a delivery is live or a retained
    // replay is a fact `Delivery` does not carry, and authentication refuses
    // anything that is not live (step 3).
    while let Some((d, origin)) = sub.next_with_origin().await {
        bump(&inner.stats.deliveries_in);
        let Some(slot) = inner.auth_slots.try_acquire(&d.sender_device_id) else {
            bump(&inner.stats.dropped_busy);
            continue;
        };
        let inner2 = inner.clone();
        tokio::spawn(async move {
            handle_delivery(&inner2, d, origin, slot).await;
        });
    }
    go_down(&inner, "hub subscription ended").await;
}

/// One delivery: authenticate, classify, then (for a request) apply policy and
/// route. `auth_slot` is released as soon as the delivery is classified, before
/// any handler runs.
async fn handle_delivery(
    inner: &Inner,
    d: fabric_kit::Delivery,
    origin: DeliveryOrigin,
    auth_slot: SlotGuard,
) {
    // AUTHENTICATION. This is the SDK's `Subscription::open_authenticated`
    // (it forwards to this call; the subscription is owned by the receive loop,
    // and `authenticate` needs only its topic). Ten checks, each failing
    // closed: sealed, own topic and account, live, seal opens, signed, not a
    // reflection, the timestamp window, sender in the VERIFIED roster with a
    // v2 attestation, signature verifies under the roster key, `(sender,
    // nonce)` not seen. A refusal is silent to the sender; here it is counted
    // and logged.
    let authed = match inner
        .authn
        .authenticate(d, origin, &inner.own_topic, &inner.key)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!(error = %e, "hearth provider: delivery refused");
            inner.stats.count_auth_error(&e);
            return;
        }
    };
    // The id whose SIGNATURE verified, not merely the id the hub stamped.
    let sender = authed.sender_device_id.clone();
    let inner_type = authed.delivery.payload_type.clone().unwrap_or_default();

    // The provider envelope (version, kind, request id), then the frame.
    let Some((kind, request_id, frame)) = envelope::unwrap(&authed.delivery.payload) else {
        bump(&inner.stats.dropped_malformed);
        return;
    };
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

    // The envelope kind, the sealed inner type and the body must agree: a reply
    // is a terminal body under the reserved type, and nothing else is.
    let is_reply_type = inner_type == REPLY_PAYLOAD_TYPE;
    if (kind == FrameKind::Reply) != is_reply_type
        || (kind == FrameKind::Reply) != body.is_terminal_reply()
    {
        bump(&inner.stats.dropped_malformed);
        return;
    }
    if kind == FrameKind::Reply {
        drop(auth_slot);
        accept_reply(inner, &sender, &request_id, env.tag, frame).await;
        return;
    }

    // From here the frame is a request or a delivery. The only bodies a peer
    // may originate are TPublish and DDeliver; in particular a DSessionRevoked
    // from a peer must never reach `push`, which treats it as "this node's
    // transport is dead".
    let (own_type, claimed_sender, named_topic): (Option<&str>, Option<&str>, Option<&str>) =
        match body {
            Body::TPublish(p) => (p.payload_type.as_deref(), None, Some(p.topic.as_str())),
            Body::DDeliver(d) => (
                d.payload_type.as_deref(),
                Some(d.sender_device_id.as_str()),
                Some(d.topic.as_str()),
            ),
            _ if body.kind() == Kind::Request => (None, None, None),
            _ => {
                bump(&inner.stats.dropped_malformed);
                return;
            }
        };
    // The inner topic is the destination the sender named; it must be this
    // node. The sealed frame is already bound to this node's topic by the AAD
    // and the signature, but a handler that reads `TPublish.topic` must not be
    // told something else (XREVIEW-6 F10).
    if named_topic.is_some_and(|t| t != inner.own_topic) {
        bump(&inner.stats.dropped_audience);
        return;
    }
    // A DDeliver must name the device that authenticated it, as the LAN link
    // requires: checked, never rewritten.
    if claimed_sender.is_some_and(|c| c != sender) {
        bump(&inner.stats.dropped_spoofed_sender);
        return;
    }
    // The gate keys on the type inside the seal; the frame must say the same.
    if body.kind() == Kind::Request && !matches!(body, Body::TPublish(_)) {
        // A request body the provider does not carry: same answer as any
        // unreachable target, below.
    } else if inner_type.is_empty() || own_type != Some(inner_type.as_str()) {
        bump(&inner.stats.dropped_malformed);
        return;
    }

    // POST-START GATE. The replay memory is per process; for a while after
    // start a frame the previous process served could be admitted again
    // (XREVIEW-6 F3). A request signed at or before start + one window is
    // refused (every frame the previous process could have served is), and all
    // requests are while the wall clock cannot be trusted (XREVIEW-7 R5). Its
    // nonce is already recorded.
    if inner
        .gate
        .refuses(now_ms(), Instant::now(), authed.signed_at_ms)
    {
        bump(&inner.stats.dropped_holdoff);
        return;
    }

    // POLICY: identity is not authority. The authenticated sender may be asked
    // to call this service only if the policy says so (deny by default).
    let req = PolicyRequest {
        sender: &authed,
        service: &inner_type,
    };
    if let Err(deny) = inner.policy.permit(&req).await {
        tracing::debug!(%deny, sender = %sender, "hearth provider: policy denied");
        bump(&inner.stats.dropped_policy);
        return;
    }

    // SERVING SLOT, per authenticated peer. Authentication is done: release its
    // slot and take a serving one, so a slow handler holds only the latter.
    drop(auth_slot);
    let Some(_serving) = inner.serve_slots.try_acquire(&sender) else {
        bump(&inner.stats.dropped_busy);
        return;
    };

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
        Ok(Some(reply)) => send_reply(inner, &sender, &request_id, env.tag, reply).await,
        Ok(None) => {}
        Err(e) => tracing::debug!(error = %e, "hearth provider: router refused an inbound frame"),
    }
}

/// A terminal reply from `sender`: hand it to the router only if it answers a
/// request this node sent to that same device **and** echoes that request's id
/// (which travels inside the signed plaintext). The request is then spent.
async fn accept_reply(inner: &Inner, sender: &str, request_id: &RequestId, tag: u32, frame: &[u8]) {
    let matches_pending = match inner.pending.lock() {
        Ok(mut p) => match p.get(&tag) {
            Some(r) if r.peer == sender && r.request_id == *request_id => {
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
async fn send_reply(inner: &Inner, to: &str, request_id: &RequestId, tag: u32, reply: Bytes) {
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
    // The reply echoes the request's id inside the signed plaintext.
    let plaintext = envelope::wrap(FrameKind::Reply, request_id, &reply);
    match inner
        .client
        .publish_signed_typed_no_retain(
            &topic,
            &inner.key,
            inner.key_id,
            &inner.identity,
            REPLY_PAYLOAD_TYPE,
            &plaintext,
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
    fn a_fabricated_error_is_a_terminal_reply_on_the_asked_tag() {
        let f = error_frame(9, ErrorCode::TemporarilyUnavailable, "m").unwrap();
        let env = decode(&f, MAX_ENVELOPE_BYTES).unwrap();
        assert_eq!(env.tag, 9);
        assert!(env.body.unwrap().is_terminal_reply());
    }
}

/// XREVIEW-8 P3: the provider requires a durable pin book that is the client's
/// own. Driven through `HearthProvider::start` against a mock hub that only
/// completes the handshake: every refusal happens before anything is subscribed
/// or registered, so nothing else of the hub is needed.
#[cfg(test)]
mod pin_book_tests {
    use super::*;
    use crate::DenyAll;
    use fabric_kit::{FilePinStorage, MemoryPinStorage, PinStorage, PROTOCOL_VERSION};
    use message_kit::messages as v1;
    use tokio::sync::mpsc;

    const ACCT: &str = "acct-1";

    struct Tx(mpsc::Sender<Vec<u8>>);
    #[async_trait]
    impl fabric_kit::transport::TransportTx for Tx {
        async fn send(&mut self, f: Vec<u8>) -> Result<(), FabricError> {
            self.0.send(f).await.map_err(|_| FabricError::NotConnected)
        }
    }
    struct Rx(mpsc::Receiver<Vec<u8>>);
    #[async_trait]
    impl fabric_kit::transport::TransportRx for Rx {
        async fn recv(&mut self) -> Option<Result<Vec<u8>, FabricError>> {
            self.0.recv().await.map(Ok)
        }
    }

    /// A client over a mock hub that answers the handshake and nothing else.
    async fn client() -> FabricClient {
        let (c_tx, mut hub_rx) = mpsc::channel::<Vec<u8>>(32);
        let (hub_tx, c_rx) = mpsc::channel::<Vec<u8>>(32);
        tokio::spawn(async move {
            while let Some(f) = hub_rx.recv().await {
                let env = decode(f.as_slice(), MAX_ENVELOPE_BYTES).unwrap();
                let reply = match env.body.unwrap() {
                    Body::TVersion(_) => Some(Body::RVersion(v1::RVersion {
                        version: PROTOCOL_VERSION.into(),
                        max_envelope_size: 1 << 20,
                        hello_challenge: Vec::new(),
                        server_version: "mock".into(),
                    })),
                    Body::THello(_) => Some(Body::RHello(v1::RHello {
                        session_id: "s".into(),
                        account_id: ACCT.into(),
                        server_time_ms: 1,
                        ..Default::default()
                    })),
                    _ => None,
                };
                if let Some(b) = reply {
                    let bytes = encode(&Envelope {
                        tag: env.tag,
                        body: Some(b),
                    })
                    .unwrap()
                    .to_vec();
                    let _ = hub_tx.send(bytes).await;
                }
            }
        });
        FabricClient::connect_over(Box::new(Tx(c_tx)), Box::new(Rx(c_rx)), "tok", "dev-p")
            .await
            .unwrap()
    }

    /// A storage that reports itself durable (it stands for a file or keychain).
    struct Durable(MemoryPinStorage);
    impl PinStorage for Durable {
        fn is_durable(&self) -> bool {
            true
        }
        fn load(&self) -> Result<Option<Vec<u8>>, PinStoreError> {
            self.0.load()
        }
        fn update(
            &self,
            f: &mut dyn FnMut(Option<Vec<u8>>) -> Result<Option<Vec<u8>>, PinStoreError>,
        ) -> Result<(), PinStoreError> {
            self.0.update(f)
        }
    }

    fn config(pins: Arc<PinBook>) -> ProviderConfig {
        ProviderConfig::new(
            SymmetricKey::from_bytes([9; 32]),
            [1; 16],
            [2; 32],
            DeviceKeypair::generate(),
            pins,
        )
    }

    async fn start(client: Arc<FabricClient>, pins: Arc<PinBook>) -> Result<(), ProviderError> {
        HearthProvider::start(client, &Router::new(), config(pins), Arc::new(DenyAll))
            .await
            .map(|_| ())
    }

    #[tokio::test]
    async fn an_in_memory_book_is_refused() {
        // The default book, and the explicit opt-in: neither survives a restart,
        // and the provider has no opt-in (it is a receiver, not an approver).
        for book in [
            Arc::new(PinBook::in_memory(ACCT)),
            Arc::new(PinBook::in_memory_unsafe_for_approvals(ACCT)),
            Arc::new(PinBook::open(ACCT, Box::new(MemoryPinStorage::new())).unwrap()),
        ] {
            let c = client().await.with_pin_book(book.clone()).unwrap();
            let res = start(Arc::new(c), book).await;
            assert!(
                matches!(res, Err(ProviderError::PinBook(PinStoreError::NotDurable))),
                "{res:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_durable_book_that_is_not_the_clients_is_refused() {
        let ordering_trap =
            Arc::new(PinBook::open(ACCT, Box::new(Durable(MemoryPinStorage::new()))).unwrap());
        // The client is left on its default book; the config carries a durable one.
        let c = Arc::new(client().await);
        let res = start(c, ordering_trap).await;
        assert!(
            matches!(
                res,
                Err(ProviderError::PinBook(PinStoreError::BookMismatch))
            ),
            "{res:?}"
        );
    }

    #[tokio::test]
    async fn a_durable_book_that_is_the_clients_is_accepted() {
        let dir = std::env::temp_dir().join(format!("hp-pins-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let book = Arc::new(
            PinBook::open(
                ACCT,
                Box::new(
                    FilePinStorage::new(dir.join("pins.bin")).unsafe_allow_volatile_filesystem(),
                ),
            )
            .unwrap(),
        );
        assert!(book.is_durable());
        let c = Arc::new(client().await.with_pin_book(book.clone()).unwrap());
        // The mock hub does not answer the subscribe, so `start` gets past the
        // pin-book rule and then waits on the hub: that is "accepted".
        let res = tokio::time::timeout(Duration::from_millis(300), start(c, book)).await;
        match res {
            Err(_elapsed) => {}
            Ok(Err(ProviderError::PinBook(e))) => panic!("rejected a good book: {e}"),
            Ok(_) => {}
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `PinMismatch` and `PinStore` are counted apart from the seal failures, so
    /// an operator can see a hub serving a different key.
    #[test]
    fn pin_refusals_are_counted_under_their_own_counter() {
        let stats = Stats::default();
        stats.count_auth_error(&AuthError::PinMismatch {
            sender_device_id: "dev-a".into(),
        });
        stats.count_auth_error(&AuthError::PinStore(PinStoreError::NotDurable));
        let snap = stats.snapshot();
        assert_eq!(snap.dropped_pin, 2);
        assert_eq!(snap.dropped_seal, 0);
    }
}
