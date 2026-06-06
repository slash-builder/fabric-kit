//! FabricClient — the SDK protocol core (QR-7).
//!
//! Hides the wire protocol behind a clean client API: `connect()` performs the
//! Version/Hello handshake; `publish()`/`subscribe()` are tag-correlated
//! request futures that resolve on the matching R-message and fail on RError;
//! deliveries arrive on per-subscription streams. Consumers never see tags or
//! envelopes. A heartbeat `TPing` fires every 30s.
//!
//! Reconnect-with-backoff is deliberately not in this slice (tracked on QR-7);
//! when the connection drops, pending requests fail with `NotConnected` and
//! subscription streams end.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::Message as _;
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::error::FabricError;
use crate::proto::v1;
use crate::transport::{self, TransportRx, TransportTx};

/// The protocol version this client speaks.
pub const PROTOCOL_VERSION: &str = "quickring.v1";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Session facts returned by the hub at Hello.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub session_id: String,
    pub account_id: String,
    pub server_time_ms: i64,
    /// The account's other devices, from the RHello presence digest.
    pub devices: Vec<DevicePresenceInfo>,
}

#[derive(Debug, Clone)]
pub struct DevicePresenceInfo {
    pub device_id: String,
    pub online: bool,
    pub last_seen_ms: i64,
}

/// A message delivered on a subscribed topic.
#[derive(Debug, Clone)]
pub struct Delivery {
    pub topic: String,
    pub message_id: String,
    pub sender_device_id: String,
    pub sender_account_id: String,
    pub server_time_ms: i64,
    pub payload: Vec<u8>,
    pub payload_type: Option<String>,
}

/// The hub's acknowledgement of a publish.
#[derive(Debug, Clone)]
pub struct PublishReceipt {
    pub message_id: String,
    pub server_time_ms: i64,
}

/// A live subscription: a stream of [`Delivery`]s. The stream ends when the
/// connection closes.
pub struct Subscription {
    pub subscription_id: String,
    pub topic: String,
    rx: mpsc::Receiver<Delivery>,
}

impl Subscription {
    pub async fn next(&mut self) -> Option<Delivery> {
        self.rx.recv().await
    }
}

/// Direction of a wire event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireDirection {
    Outbound,
    Inbound,
}

/// Metadata about one envelope crossing the wire (the QR-9 debug tap).
/// Diagnostics only — type name, tag, timestamp; never payload bytes.
#[derive(Debug, Clone)]
pub struct WireEvent {
    /// Monotonic per-connection sequence number (starts at 1).
    pub seq: u64,
    pub direction: WireDirection,
    /// Wire type name, e.g. "TPublish", "RHello", "DDeliver".
    pub kind: &'static str,
    pub tag: u32,
    pub time_ms: i64,
}

/// How many of the connection's earliest events are kept for replay so a tap
/// attached after `connect()` still sees the handshake.
const WIRE_BACKLOG_CAP: usize = 64;

/// A live stream of [`WireEvent`]s. Replays the connection's earliest events
/// (the handshake) first, then follows live traffic. Ends when the connection
/// closes. A slow consumer may drop intermediate events (it is a debug tap).
pub struct WireTap {
    backlog: VecDeque<WireEvent>,
    last_replayed_seq: u64,
    rx: broadcast::Receiver<WireEvent>,
}

impl WireTap {
    pub async fn next(&mut self) -> Option<WireEvent> {
        if let Some(event) = self.backlog.pop_front() {
            self.last_replayed_seq = event.seq;
            return Some(event);
        }
        loop {
            match self.rx.recv().await {
                Ok(event) if event.seq <= self.last_replayed_seq => continue, // replayed
                Ok(event) => return Some(event),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

type ReplyTx = oneshot::Sender<Result<v1::envelope::Body, FabricError>>;

struct Shared {
    /// Outstanding request tags → reply channels.
    pending: Mutex<HashMap<u32, ReplyTx>>,
    /// Subscribes in flight: tag → the delivery channel to register on RSubscribe.
    pending_subs: Mutex<HashMap<u32, mpsc::Sender<Delivery>>>,
    /// Live subscriptions: subscription_id → delivery channel.
    subs: Mutex<HashMap<String, mpsc::Sender<Delivery>>>,
    /// Wire-tap (QR-9): sequence counter, handshake backlog, live broadcast.
    wire_seq: AtomicU64,
    wire_backlog: Mutex<Vec<WireEvent>>,
    wire_tx: broadcast::Sender<WireEvent>,
}

impl Shared {
    fn new() -> Self {
        let (wire_tx, _) = broadcast::channel(256);
        Self {
            pending: Mutex::new(HashMap::new()),
            pending_subs: Mutex::new(HashMap::new()),
            subs: Mutex::new(HashMap::new()),
            wire_seq: AtomicU64::new(1),
            wire_backlog: Mutex::new(Vec::new()),
            wire_tx,
        }
    }

    /// Record one envelope crossing the wire: into the early-events backlog
    /// (bounded) and out to live taps.
    fn emit_wire(&self, direction: WireDirection, envelope: &v1::Envelope) {
        let event = {
            // Seq is allocated under the backlog lock so the backlog stays
            // strictly ordered and replay-dedupe by seq is sound.
            let mut backlog = self.wire_backlog.lock().expect("wire backlog lock");
            let event = WireEvent {
                seq: self.wire_seq.fetch_add(1, Ordering::Relaxed),
                direction,
                kind: body_kind(&envelope.body),
                tag: envelope.tag,
                time_ms: now_ms(),
            };
            if backlog.len() < WIRE_BACKLOG_CAP {
                backlog.push(event.clone());
            }
            event
        };
        let _ = self.wire_tx.send(event);
    }
}

#[derive(Clone)]
struct Core {
    out_tx: mpsc::Sender<v1::Envelope>,
    shared: Arc<Shared>,
    next_tag: Arc<AtomicU32>,
}

impl Core {
    fn alloc_tag(&self) -> u32 {
        loop {
            let tag = self.next_tag.fetch_add(1, Ordering::Relaxed);
            if tag != 0 {
                return tag; // tag 0 is reserved for D-messages
            }
        }
    }

    async fn request(&self, body: v1::envelope::Body) -> Result<v1::envelope::Body, FabricError> {
        self.request_tagged(self.alloc_tag(), body).await
    }

    async fn request_tagged(
        &self,
        tag: u32,
        body: v1::envelope::Body,
    ) -> Result<v1::envelope::Body, FabricError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.shared
            .pending
            .lock()
            .expect("pending lock")
            .insert(tag, reply_tx);

        let env = v1::Envelope {
            tag,
            body: Some(body),
        };
        if self.out_tx.send(env).await.is_err() {
            self.shared
                .pending
                .lock()
                .expect("pending lock")
                .remove(&tag);
            return Err(FabricError::NotConnected);
        }

        match tokio::time::timeout(REQUEST_TIMEOUT, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(FabricError::NotConnected), // read task ended
            Err(_) => {
                self.shared
                    .pending
                    .lock()
                    .expect("pending lock")
                    .remove(&tag);
                Err(FabricError::Timeout)
            }
        }
    }
}

/// The fabric client. Dropping it closes the connection.
pub struct FabricClient {
    core: Core,
    session: SessionInfo,
}

impl FabricClient {
    /// Connect to a hub over WebSocket (e.g. `ws://127.0.0.1:8080/v1`) and
    /// complete the Version/Hello handshake.
    pub async fn connect(
        url: &str,
        bearer_token: &str,
        device_id: &str,
    ) -> Result<Self, FabricError> {
        let (tx, rx) = transport::ws_connect(url).await?;
        Self::connect_over(tx, rx, bearer_token, device_id).await
    }

    /// Connect over any transport pair — the local-daemon transport later, and
    /// in-memory mocks in tests.
    pub async fn connect_over(
        tx_half: Box<dyn TransportTx>,
        rx_half: Box<dyn TransportRx>,
        bearer_token: &str,
        device_id: &str,
    ) -> Result<Self, FabricError> {
        let (out_tx, mut out_rx) = mpsc::channel::<v1::Envelope>(32);
        let shared = Arc::new(Shared::new());

        // Write task — the single writer for this connection.
        let mut tx_half = tx_half;
        let write_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            while let Some(env) = out_rx.recv().await {
                write_shared.emit_wire(WireDirection::Outbound, &env);
                if tx_half.send(env.encode_to_vec()).await.is_err() {
                    break;
                }
            }
        });

        // Read task — correlates replies and routes deliveries.
        let mut rx_half = rx_half;
        let read_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            while let Some(frame) = rx_half.recv().await {
                let bytes = match frame {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!(error = %e, "transport error");
                        break;
                    }
                };
                match v1::Envelope::decode(bytes.as_slice()) {
                    Ok(env) => {
                        read_shared.emit_wire(WireDirection::Inbound, &env);
                        dispatch(env, &read_shared).await
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "malformed envelope from hub");
                        break;
                    }
                }
            }
            // Connection over: fail outstanding requests, end delivery streams.
            for (_, reply) in read_shared.pending.lock().expect("pending lock").drain() {
                let _ = reply.send(Err(FabricError::NotConnected));
            }
            read_shared
                .pending_subs
                .lock()
                .expect("pending_subs lock")
                .clear();
            read_shared.subs.lock().expect("subs lock").clear();
        });

        let core = Core {
            out_tx,
            shared,
            next_tag: Arc::new(AtomicU32::new(1)),
        };

        // 1. Version negotiation.
        let body = core
            .request(v1::envelope::Body::TVersion(v1::TVersion {
                version: PROTOCOL_VERSION.to_string(),
                max_envelope_size: 0,
            }))
            .await?;
        match body {
            v1::envelope::Body::RVersion(v) if v.version == PROTOCOL_VERSION => {}
            v1::envelope::Body::RVersion(v) => {
                return Err(FabricError::Protocol(format!(
                    "hub speaks unsupported version {}",
                    v.version
                )))
            }
            other => {
                return Err(FabricError::Protocol(format!(
                    "expected RVersion, got {other:?}"
                )))
            }
        }

        // 2. Hello (authenticate + identify the device).
        let body = core
            .request(v1::envelope::Body::THello(v1::THello {
                auth: Some(v1::t_hello::Auth::BearerToken(bearer_token.to_string())),
                device_id: device_id.to_string(),
                resume_token: None,
                client_info: Some(v1::ClientInfo {
                    platform: std::env::consts::OS.to_string(),
                    sdk_name: "fabric-kit".to_string(),
                    sdk_version: crate::VERSION.to_string(),
                    app_name: String::new(),
                }),
            }))
            .await?;
        let session = match body {
            v1::envelope::Body::RHello(h) => SessionInfo {
                session_id: h.session_id,
                account_id: h.account_id,
                server_time_ms: h.server_time_ms,
                devices: h
                    .presence_digest
                    .into_iter()
                    .map(|d| DevicePresenceInfo {
                        device_id: d.device_id,
                        online: d.state == v1::PresenceState::PresenceOnline as i32,
                        last_seen_ms: d.last_seen_ms,
                    })
                    .collect(),
            },
            other => {
                return Err(FabricError::Protocol(format!(
                    "expected RHello, got {other:?}"
                )))
            }
        };

        // 3. Heartbeat: TPing every 30s; stops when the connection dies.
        let heartbeat = core.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
            interval.tick().await; // the first tick fires immediately — skip it
            loop {
                interval.tick().await;
                let ping = v1::envelope::Body::TPing(v1::TPing {
                    client_time_ms: now_ms(),
                });
                if heartbeat.request(ping).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self { core, session })
    }

    /// Facts about this session (account, other devices' presence at Hello).
    pub fn session(&self) -> &SessionInfo {
        &self.session
    }

    /// A diagnostics stream of every envelope in and out (type, tag, time —
    /// never payloads). Replays the connection's earliest events first, so a
    /// tap attached after `connect()` still sees the handshake (QR-9).
    pub fn wire_events(&self) -> WireTap {
        // Subscribe BEFORE snapshotting the backlog so nothing is missed;
        // seq-based dedupe drops the overlap.
        let rx = self.core.shared.wire_tx.subscribe();
        let backlog: VecDeque<WireEvent> = self
            .core
            .shared
            .wire_backlog
            .lock()
            .expect("wire backlog lock")
            .iter()
            .cloned()
            .collect();
        let last_replayed_seq = backlog.back().map(|e| e.seq).unwrap_or(0);
        WireTap {
            backlog,
            last_replayed_seq,
            rx,
        }
    }

    /// Publish opaque payload bytes to a topic.
    pub async fn publish(
        &self,
        topic: &str,
        payload: Vec<u8>,
        payload_type: Option<String>,
    ) -> Result<PublishReceipt, FabricError> {
        let body = self
            .core
            .request(v1::envelope::Body::TPublish(v1::TPublish {
                topic: topic.to_string(),
                payload,
                client_message_id: None,
                payload_type,
            }))
            .await?;
        match body {
            v1::envelope::Body::RPublish(r) => Ok(PublishReceipt {
                message_id: r.message_id,
                server_time_ms: r.server_time_ms,
            }),
            other => Err(FabricError::Protocol(format!(
                "expected RPublish, got {other:?}"
            ))),
        }
    }

    /// Subscribe to a topic; returns a stream of [`Delivery`]s.
    pub async fn subscribe(&self, topic: &str) -> Result<Subscription, FabricError> {
        let (delivery_tx, delivery_rx) = mpsc::channel(32);

        // Register the delivery channel under the request tag BEFORE sending,
        // so the read task can wire it up the instant RSubscribe arrives — no
        // window where an early DDeliver finds no subscription.
        let tag = self.core.alloc_tag();
        self.core
            .shared
            .pending_subs
            .lock()
            .expect("pending_subs lock")
            .insert(tag, delivery_tx);

        let result = self
            .core
            .request_tagged(
                tag,
                v1::envelope::Body::TSubscribe(v1::TSubscribe {
                    topic: topic.to_string(),
                    since_ms: None,
                }),
            )
            .await;

        match result {
            Ok(v1::envelope::Body::RSubscribe(r)) => Ok(Subscription {
                subscription_id: r.subscription_id,
                topic: r.topic,
                rx: delivery_rx,
            }),
            Ok(other) => {
                self.core
                    .shared
                    .pending_subs
                    .lock()
                    .expect("pending_subs lock")
                    .remove(&tag);
                Err(FabricError::Protocol(format!(
                    "expected RSubscribe, got {other:?}"
                )))
            }
            Err(e) => {
                self.core
                    .shared
                    .pending_subs
                    .lock()
                    .expect("pending_subs lock")
                    .remove(&tag);
                Err(e)
            }
        }
    }
}

/// Route one inbound envelope: replies to their pending request, deliveries to
/// their subscription stream.
async fn dispatch(env: v1::Envelope, shared: &Arc<Shared>) {
    use v1::envelope::Body;
    match env.body {
        Some(Body::DDeliver(d)) => {
            let tx = {
                shared
                    .subs
                    .lock()
                    .expect("subs lock")
                    .get(&d.subscription_id)
                    .cloned()
            };
            if let Some(tx) = tx {
                let delivery = Delivery {
                    topic: d.topic,
                    message_id: d.message_id,
                    sender_device_id: d.sender_device_id,
                    sender_account_id: d.sender_account_id,
                    server_time_ms: d.server_time_ms,
                    payload: d.payload,
                    payload_type: d.payload_type,
                };
                let _ = tx.send(delivery).await;
            } else {
                tracing::debug!("delivery for unknown subscription (ignored)");
            }
        }
        // v0 does not surface presence pushes or pairing pushes.
        Some(Body::DPresence(_)) | Some(Body::DPairClaim(_)) | Some(Body::DPairResult(_)) => {}
        Some(Body::RError(e)) => {
            if let Some(reply) = shared
                .pending
                .lock()
                .expect("pending lock")
                .remove(&env.tag)
            {
                let _ = reply.send(Err(FabricError::Hub {
                    code: e.code,
                    message: e.message,
                }));
            }
            shared
                .pending_subs
                .lock()
                .expect("pending_subs lock")
                .remove(&env.tag);
        }
        Some(Body::RSubscribe(r)) => {
            // Wire the delivery channel up before resolving the caller, so a
            // DDeliver in the very next frame is routable.
            if let Some(tx) = shared
                .pending_subs
                .lock()
                .expect("pending_subs lock")
                .remove(&env.tag)
            {
                shared
                    .subs
                    .lock()
                    .expect("subs lock")
                    .insert(r.subscription_id.clone(), tx);
            }
            if let Some(reply) = shared
                .pending
                .lock()
                .expect("pending lock")
                .remove(&env.tag)
            {
                let _ = reply.send(Ok(Body::RSubscribe(r)));
            }
        }
        Some(body) => {
            if let Some(reply) = shared
                .pending
                .lock()
                .expect("pending lock")
                .remove(&env.tag)
            {
                let _ = reply.send(Ok(body));
            } else {
                tracing::debug!(tag = env.tag, "reply for unknown tag (ignored)");
            }
        }
        None => tracing::warn!("envelope with empty body"),
    }
}

/// The wire type name of an envelope body (for the QR-9 tap).
fn body_kind(body: &Option<v1::envelope::Body>) -> &'static str {
    use v1::envelope::Body;
    match body {
        Some(Body::TVersion(_)) => "TVersion",
        Some(Body::RVersion(_)) => "RVersion",
        Some(Body::THello(_)) => "THello",
        Some(Body::RHello(_)) => "RHello",
        Some(Body::TPing(_)) => "TPing",
        Some(Body::RPing(_)) => "RPing",
        Some(Body::TSubscribe(_)) => "TSubscribe",
        Some(Body::RSubscribe(_)) => "RSubscribe",
        Some(Body::TUnsubscribe(_)) => "TUnsubscribe",
        Some(Body::RUnsubscribe(_)) => "RUnsubscribe",
        Some(Body::TPublish(_)) => "TPublish",
        Some(Body::RPublish(_)) => "RPublish",
        Some(Body::TCatchup(_)) => "TCatchUp",
        Some(Body::RCatchup(_)) => "RCatchUp",
        Some(Body::TPair(_)) => "TPair",
        Some(Body::RPair(_)) => "RPair",
        Some(Body::RError(_)) => "RError",
        Some(Body::DDeliver(_)) => "DDeliver",
        Some(Body::DPresence(_)) => "DPresence",
        Some(Body::DPairClaim(_)) => "DPairClaim",
        Some(Body::DPairResult(_)) => "DPairResult",
        None => "(empty)",
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use v1::envelope::Body;

    // ---- in-memory mock transport + scripted mock hub ----------------------

    struct MockTx {
        tx: mpsc::Sender<Vec<u8>>,
    }
    #[async_trait]
    impl TransportTx for MockTx {
        async fn send(&mut self, frame: Vec<u8>) -> Result<(), FabricError> {
            self.tx
                .send(frame)
                .await
                .map_err(|_| FabricError::NotConnected)
        }
    }

    struct MockRx {
        rx: mpsc::Receiver<Vec<u8>>,
    }
    #[async_trait]
    impl TransportRx for MockRx {
        async fn recv(&mut self) -> Option<Result<Vec<u8>, FabricError>> {
            self.rx.recv().await.map(Ok)
        }
    }

    fn env_of(tag: u32, body: Body) -> Vec<u8> {
        v1::Envelope {
            tag,
            body: Some(body),
        }
        .encode_to_vec()
    }

    /// Spawn a scripted hub; returns the client-side transport halves.
    /// `reorder_publishes`: buffer two TPublish requests, answer in reverse.
    fn spawn_mock_hub(reorder_publishes: bool) -> (Box<dyn TransportTx>, Box<dyn TransportRx>) {
        let (client_out_tx, mut client_out_rx) = mpsc::channel::<Vec<u8>>(32);
        let (hub_out_tx, hub_out_rx) = mpsc::channel::<Vec<u8>>(32);

        tokio::spawn(async move {
            let mut held: Vec<(u32, v1::TPublish)> = Vec::new();
            while let Some(frame) = client_out_rx.recv().await {
                let env = v1::Envelope::decode(frame.as_slice()).expect("decode");
                let tag = env.tag;
                match env.body.expect("body") {
                    Body::TVersion(_) => {
                        let r = env_of(
                            tag,
                            Body::RVersion(v1::RVersion {
                                version: PROTOCOL_VERSION.to_string(),
                                max_envelope_size: 1024 * 1024,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::THello(_) => {
                        let r = env_of(
                            tag,
                            Body::RHello(v1::RHello {
                                session_id: "sess-mock".to_string(),
                                account_id: "acct-mock".to_string(),
                                resume_token: Vec::new(),
                                presence_digest: Vec::new(),
                                server_time_ms: 1,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::TPing(p) => {
                        let r = env_of(
                            tag,
                            Body::RPing(v1::RPing {
                                server_time_ms: 1,
                                client_time_ms: p.client_time_ms,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::TSubscribe(ts) => {
                        let r = env_of(
                            tag,
                            Body::RSubscribe(v1::RSubscribe {
                                subscription_id: "sub-1".to_string(),
                                topic: ts.topic.clone(),
                                server_time_ms: 1,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                        // Push a delivery in the very next frame — exercises the
                        // race-free registration path.
                        let d = env_of(
                            0,
                            Body::DDeliver(v1::DDeliver {
                                subscription_id: "sub-1".to_string(),
                                topic: ts.topic,
                                message_id: "m-1".to_string(),
                                sender_device_id: "dev-peer".to_string(),
                                sender_account_id: "acct-mock".to_string(),
                                server_time_ms: 2,
                                payload: b"pushed".to_vec(),
                                payload_type: None,
                            }),
                        );
                        let _ = hub_out_tx.send(d).await;
                    }
                    Body::TPublish(tp) => {
                        if tp.topic.contains("unauthorized") {
                            let r = env_of(
                                tag,
                                Body::RError(v1::RError {
                                    code: v1::ErrorCode::TopicUnauthorized as i32,
                                    message: "nope".to_string(),
                                    details: Vec::new(),
                                }),
                            );
                            let _ = hub_out_tx.send(r).await;
                        } else if reorder_publishes {
                            held.push((tag, tp));
                            if held.len() == 2 {
                                // Reply in REVERSE order: correlation must
                                // still match each future to its own reply.
                                for (htag, htp) in held.drain(..).rev() {
                                    let r = env_of(
                                        htag,
                                        Body::RPublish(v1::RPublish {
                                            message_id: format!("id-{}", htp.topic),
                                            server_time_ms: 3,
                                        }),
                                    );
                                    let _ = hub_out_tx.send(r).await;
                                }
                            }
                        } else {
                            let r = env_of(
                                tag,
                                Body::RPublish(v1::RPublish {
                                    message_id: format!("id-{}", tp.topic),
                                    server_time_ms: 3,
                                }),
                            );
                            let _ = hub_out_tx.send(r).await;
                        }
                    }
                    _ => {}
                }
            }
        });

        (
            Box::new(MockTx { tx: client_out_tx }),
            Box::new(MockRx { rx: hub_out_rx }),
        )
    }

    async fn mock_client(reorder: bool) -> FabricClient {
        let (tx, rx) = spawn_mock_hub(reorder);
        FabricClient::connect_over(tx, rx, "dev-token", "dev-test")
            .await
            .expect("connect")
    }

    #[tokio::test]
    async fn handshake_and_publish_resolve() {
        let client = mock_client(false).await;
        assert_eq!(client.session().account_id, "acct-mock");

        let receipt = client
            .publish("account/acct-mock/broadcast", b"hi".to_vec(), None)
            .await
            .expect("publish");
        assert_eq!(receipt.message_id, "id-account/acct-mock/broadcast");
    }

    #[tokio::test]
    async fn publish_rejects_on_rerror() {
        let client = mock_client(false).await;
        let err = client
            .publish("account/unauthorized/broadcast", b"x".to_vec(), None)
            .await
            .expect_err("should be rejected");
        match err {
            FabricError::Hub { code, .. } => {
                assert_eq!(code, v1::ErrorCode::TopicUnauthorized as i32);
            }
            other => panic!("expected Hub error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn tag_correlation_survives_reordered_replies() {
        let client = mock_client(true).await;
        let (ra, rb) = tokio::join!(
            client.publish("account/acct-mock/a", b"1".to_vec(), None),
            client.publish("account/acct-mock/b", b"2".to_vec(), None),
        );
        // Replies arrived in reverse order; each future must still get ITS reply.
        assert_eq!(ra.expect("a").message_id, "id-account/acct-mock/a");
        assert_eq!(rb.expect("b").message_id, "id-account/acct-mock/b");
    }

    #[tokio::test]
    async fn wire_tap_sees_handshake_and_publish() {
        let client = mock_client(false).await;
        // Tap attached AFTER connect: the handshake must come from the replay.
        let mut tap = client.wire_events();

        client
            .publish("account/acct-mock/broadcast", b"x".to_vec(), None)
            .await
            .expect("publish");

        let mut seen = Vec::new();
        loop {
            let event = tokio::time::timeout(Duration::from_secs(2), tap.next())
                .await
                .expect("event in time")
                .expect("tap open");
            seen.push((event.direction, event.kind));
            if event.direction == WireDirection::Inbound && event.kind == "RPublish" {
                break;
            }
        }
        assert!(seen.contains(&(WireDirection::Outbound, "TVersion"))); // replayed
        assert!(seen.contains(&(WireDirection::Inbound, "RHello"))); // replayed
        assert!(seen.contains(&(WireDirection::Outbound, "TPublish"))); // live
    }

    #[tokio::test]
    async fn deliveries_route_to_the_subscription_stream() {
        let client = mock_client(false).await;
        let mut sub = client
            .subscribe("account/acct-mock/broadcast")
            .await
            .expect("subscribe");
        assert_eq!(sub.subscription_id, "sub-1");

        let delivery = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("delivery in time")
            .expect("stream open");
        assert_eq!(delivery.payload, b"pushed");
        assert_eq!(delivery.sender_device_id, "dev-peer");
    }
}
