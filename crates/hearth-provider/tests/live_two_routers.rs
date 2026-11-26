//! S1d: the Hearth provider, proven against a REAL `quickring/hub` over a real
//! Redis: two message-kit `Router`s on two "nodes" (two tasks, each with its own
//! device identity, hub session, content-key copy and `HearthProvider`) where a
//! client on node A calls a service endpoint registered on node B. The only
//! path between them is the hub.
//!
//! Requires `QR_HUB_URL` (default `ws://127.0.0.1:8080/v1`) and `QR_REDIS_URL`
//! (default `redis://127.0.0.1:6379`); `QR_REQUIRE_HUB` makes "unreachable" a
//! failure. The tests re-seed `acct-dev`'s device-0 root in that Redis, so point
//! them ONLY at a throwaway stack. They never touch a public hub.
//!
//! Every frame is signed and authenticated by the SDK's S1c path. The success
//! cases use `AllowDevices` as the (authorisation) policy; the provider's own
//! default, `DenyAll`, is tested too.
//!
//! The only services are read-only echoes. Nothing here writes or opens
//! anything on the machine.
#![cfg(any(target_os = "linux", target_os = "android"))]

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use fabric_kit::sealing::SymmetricKey;
use fabric_kit::{
    DeviceKeypair, FabricClient, FrameSigner, GrantorAuthority, PairCredentials, PairOutcome,
};
use hearth_provider::envelope::{self, Kind as PKind};
use hearth_provider::{
    device_topic, AllowDevices, DenyAll, HearthProvider, PeerPolicy, ProviderConfig,
    REPLY_PAYLOAD_TYPE,
};
use message_kit::messages::{self as v1, DDeliver, RCatchUp, TPublish};
use message_kit::{
    encode, Address, Body, Endpoint, EndpointId, Envelope, ErrorCode, Handler, MessageError,
    Origin, Router,
};
use tokio::sync::{mpsc, Barrier, Notify};

const KEY_BYTES: [u8; 32] = [0x5A; 32];
const KEY_ID: [u8; 16] = [0x0B; 16];

const SVC_ECHO: &str = "test.echo/1";
const SVC_HIDDEN: &str = "test.hidden/1";
const SVC_ABSENT: &str = "test.absent/1";
const SVC_GONE: &str = "test.gone/1";
const SVC_RENDEZVOUS: &str = "test.rendezvous/1";
const SVC_BLOCK: &str = "test.block/1";
const SVC_APP_ECHO: &str = "test.app-echo/1";
const SVC_APP_REPLY: &str = "test.app-reply/1";

// ---------------------------------------------------------------------------
// Stack plumbing (same shape as the SDK's live tests).
// ---------------------------------------------------------------------------

fn hub_url() -> String {
    std::env::var("QR_HUB_URL").unwrap_or_else(|_| "ws://127.0.0.1:8080/v1".to_string())
}

/// `host:port` of `QR_HUB_URL`, for the reachability probe.
fn hub_hostport() -> String {
    hub_url()
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string()
}

fn redis_url() -> String {
    std::env::var("QR_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string())
}

fn skip_or_fail(note: String) {
    if std::env::var_os("QR_REQUIRE_HUB").is_some() {
        panic!("QR_REQUIRE_HUB set but {note}");
    }
    eprintln!("SKIPPED: {note}");
}

async fn stack_available() -> bool {
    // A TCP connect, not a Hello: the hub may be running with
    // `QR_REQUIRE_DEVICE_POP=1`, which refuses an unsigned probe session
    // (XREVIEW-6 F6), and "something is listening" is all this needs to know.
    let hub = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect(hub_hostport()),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);
    if !hub {
        skip_or_fail(format!("no hub reachable at {}", hub_url()));
        return false;
    }
    let redis = match redis::Client::open(redis_url()) {
        Ok(c) => tokio::time::timeout(
            Duration::from_millis(800),
            c.get_multiplexed_async_connection(),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false),
        Err(_) => false,
    };
    if !redis {
        skip_or_fail(format!("no redis reachable at {}", redis_url()));
        return false;
    }
    true
}

/// Whether the hub under test requires a signed Hello. Set `QR_REQUIRE_DEVICE_POP=1`
/// in the test environment when the hub is started with it (XREVIEW-6 F6): the
/// bearer-only intruder and impostor are then refused at Hello (layer A), and
/// what the provider does with them is proven by the run with it off.
fn hub_requires_pop() -> bool {
    matches!(
        std::env::var("QR_REQUIRE_DEVICE_POP").as_deref(),
        Ok("1") | Ok("true") | Ok("yes") | Ok("on")
    )
}

/// A bearer-only (unsigned) connect. With the hub in required mode the hub must
/// refuse it with `AUTH_INVALID`, asserted here, and this returns `None`;
/// otherwise the hub admits it (S0 finding) and this returns the session.
async fn bearer_only(token: &str, device_id: &str) -> Option<FabricClient> {
    let attempt = FabricClient::connect(&hub_url(), token, device_id).await;
    if hub_requires_pop() {
        match attempt {
            Err(fabric_kit::FabricError::Hub { code: 2, .. }) => None,
            Err(other) => panic!("required mode must answer AUTH_INVALID, got {other:?}"),
            Ok(_) => panic!("a required-PoP hub admitted a bearer-only session as {device_id}"),
        }
    } else {
        Some(attempt.expect("the hub admits a bearer-only connect (S0 finding)"))
    }
}

/// Each test re-seeds `acct-dev`'s device-0 root (DEL + SET); serialize them.
static SERIAL: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

async fn serial_guard() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

async fn seed_device_zero_root(account: &str) -> DeviceKeypair {
    let client = redis::Client::open(redis_url()).expect("redis client");
    let mut conn = client
        .get_multiplexed_async_connection()
        .await
        .expect("redis connect");
    let _: () = redis::cmd("DEL")
        .arg(format!("qr:devicekey:{account}:device-0"))
        .query_async(&mut conn)
        .await
        .expect("del stale device-0");
    let kp = DeviceKeypair::generate();
    let _: () = redis::cmd("SET")
        .arg(format!("qr:devicekey:{account}:device-0"))
        .arg(&kp.public_key_bytes()[..])
        .query_async(&mut conn)
        .await
        .expect("seed device-0");
    // The hub's admin and pairing paths bump the key-registration generation
    // in the same write as the key (`register_device_key_if_absent`). A
    // required-PoP hub looks both up at Hello, so seed both the same way
    // (XREVIEW-6 F6).
    let _: i64 = redis::cmd("INCR")
        .arg(format!("qr:devicegen:{account}:device-0"))
        .query_async(&mut conn)
        .await
        .expect("seed device-0 generation");
    kp
}

async fn pair_claimant(
    device0: &FabricClient,
    device0_kp: &DeviceKeypair,
    label: &str,
) -> (PairCredentials, DeviceKeypair) {
    let (initiated, waiter) = device0
        .pair_initiate(&format!("s1d {label}"))
        .await
        .expect("initiate");
    let kp = DeviceKeypair::generate();
    let (_acked, pending) =
        FabricClient::pair_claim(&hub_url(), &initiated.pair_session_id, &kp, label)
            .await
            .expect("claim");
    let notice = waiter.wait(Duration::from_secs(5)).await.expect("notice");
    device0
        .pair_approve(&initiated.pair_session_id, device0_kp, &notice)
        .await
        .expect("approve");
    match pending
        .wait_for_result(Duration::from_secs(5))
        .await
        .expect("result")
    {
        PairOutcome::Approved(c) => (c, kp),
        other => panic!("expected Approved, got {other:?}"),
    }
}

/// One household member: its own signed hub session, and what it needs to run
/// a provider (the household key it unwrapped from its OWN grant).
struct Member {
    client: Arc<FabricClient>,
    /// The pin book the client uses (a file in a private temp directory, so it
    /// is durable: `HearthProvider::start` refuses an in-memory book).
    pins: Arc<fabric_kit::PinBook>,
    id: String,
    /// The device identity key's seed (`DeviceKeypair` is not `Clone`).
    identity: [u8; 32],
}

impl Member {
    fn keypair(&self) -> DeviceKeypair {
        DeviceKeypair::from_bytes(self.identity)
    }
}

struct World {
    account: String,
    root: [u8; 32],
    #[allow(dead_code)] // keeps device-0's session (and so the account) alive
    device0: FabricClient,
    members: Vec<Member>,
}

/// Device-0 pairs `n` devices, seals one household content key to all of them
/// through the verified roster, and each connects with proof-of-possession.
async fn setup(n: usize) -> World {
    let device0_kp = seed_device_zero_root("acct-dev").await;
    let root = device0_kp.public_key_bytes();
    let device0 =
        FabricClient::connect_signed(&hub_url(), "dev-token", "device-0", "acct-dev", &device0_kp)
            .await
            .expect("device-0 connects");
    let account = device0.session().account_id.clone();
    // `pair_approve` refuses the default in-memory pin book unless it is opted
    // in by name (XREVIEW-8 P3); this throwaway approver accepts the hole.
    let device0 = device0
        .with_pin_book(Arc::new(
            fabric_kit::PinBook::in_memory_unsafe_for_approvals(account.clone()),
        ))
        .expect("pin book");

    let mut paired = Vec::new();
    for i in 0..n {
        paired.push(pair_claimant(&device0, &device0_kp, &format!("node {i}")).await);
    }
    let ids: Vec<String> = paired.iter().map(|(c, _)| c.device_id.clone()).collect();
    let fetched = device0
        .fetch_roster(&ids, &root)
        .await
        .expect("fetch_roster");
    assert_eq!(
        fetched.entries.len(),
        n,
        "every paired device is in the roster"
    );
    let authority_root = fetched.effective_authority_root_pubkey;
    let entries: Vec<_> = fetched.entries.into_values().collect();
    let sealed = device0
        .seal_to_devices(
            &device0_kp,
            &SymmetricKey::from_bytes(KEY_BYTES),
            KEY_ID,
            0,
            &authority_root,
            &entries,
        )
        .expect("seal content key to the roster");

    let mut members = Vec::new();
    for (creds, kp) in paired {
        let dir = std::env::temp_dir().join(format!(
            "hp-live-pins-{}-{:x}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let pins = Arc::new(
            fabric_kit::PinBook::open(
                account.clone(),
                Box::new(
                    fabric_kit::FilePinStorage::new(dir.join("pins.bin"))
                        // a test directory under /tmp, which is tmpfs on many systems
                        .unsafe_allow_volatile_filesystem(),
                ),
            )
            .expect("open pins"),
        );
        let client = FabricClient::connect_signed(
            &hub_url(),
            &creds.bearer_token,
            &creds.device_id,
            &account,
            &kp,
        )
        .await
        .expect("paired device connects with PoP")
        .with_pin_book(pins.clone())
        .expect("pin book");
        let grant = sealed
            .sealed
            .iter()
            .find(|w| w.target_device_id == creds.device_id)
            .expect("a grant for this device");
        let key = client
            .unwrap_content_key(
                &grant.grant_bytes,
                &creds.sealing_keypair,
                Some(GrantorAuthority::AuthorityRoot(authority_root)),
                None,
            )
            .expect("unwrap own grant");
        assert_eq!(
            key.to_bytes(),
            KEY_BYTES,
            "each node holds the household key"
        );
        members.push(Member {
            id: creds.device_id.clone(),
            client: Arc::new(client),
            pins,
            identity: kp.to_bytes(),
        });
    }
    World {
        account,
        root,
        device0,
        members,
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64
}

/// The sealed plaintext of a hand-made request or delivery: the provider
/// envelope (a fresh request id) around a message-kit frame.
fn req_plaintext(frame: &[u8]) -> Vec<u8> {
    envelope::wrap(PKind::Request, &envelope::new_request_id(), frame)
}

/// The sealed plaintext of a hand-made reply echoing `id`.
fn reply_plaintext(id: &envelope::RequestId, frame: &[u8]) -> Vec<u8> {
    envelope::wrap(PKind::Reply, id, frame)
}

fn household_key() -> SymmetricKey {
    SymmetricKey::from_bytes(KEY_BYTES)
}

fn allow(ids: &[&str]) -> Arc<dyn PeerPolicy> {
    Arc::new(AllowDevices::new(ids.iter().copied()))
}

// ---------------------------------------------------------------------------
// Services (read-only echoes) and a node harness.
// ---------------------------------------------------------------------------

/// Echo service. A `TPublish` request is answered with an `RCatchUp` carrying
/// the payload (the only reply body in message-kit v0.1 that carries opaque
/// application bytes). A `DDeliver` is the app-layer flavour: the handler
/// answers by delivering to the sender's own node address.
struct Echo {
    calls: Arc<AtomicUsize>,
    saw_remote: Arc<AtomicUsize>,
    router: Router,
    account: String,
    device: String,
}

#[async_trait]
impl Handler for Echo {
    async fn handle(&self, env: Envelope, origin: Origin) -> Option<Body> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if matches!(origin, Origin::Remote) {
            self.saw_remote.fetch_add(1, Ordering::SeqCst);
        }
        match env.body? {
            Body::TPublish(p) => Some(Body::RCatchup(RCatchUp {
                deliveries: vec![DDeliver {
                    payload: p.payload,
                    payload_type: p.payload_type,
                    ..Default::default()
                }],
                has_more: false,
                server_time_ms: 0,
            })),
            Body::DDeliver(d) => {
                let to = device_topic(&self.account, &d.sender_device_id);
                let reply = Body::DDeliver(DDeliver {
                    topic: to.clone(),
                    sender_device_id: self.device.clone(),
                    payload: d.payload,
                    payload_type: Some(SVC_APP_REPLY.into()),
                    ..Default::default()
                });
                let _ = self
                    .router
                    .messenger(Address::Topic(to))
                    .deliver(reply)
                    .await;
                None
            }
            _ => None,
        }
    }
}

/// Answers once two requests are inside it at the same time. If the provider
/// serialized inbound frames, the second would never arrive and this times out.
struct Rendezvous {
    barrier: Arc<Barrier>,
}

#[async_trait]
impl Handler for Rendezvous {
    async fn handle(&self, _env: Envelope, _origin: Origin) -> Option<Body> {
        match tokio::time::timeout(Duration::from_secs(5), self.barrier.wait()).await {
            Ok(_) => Some(Body::RPublish(v1::RPublish {
                message_id: "rendezvous".into(),
                server_time_ms: 0,
            })),
            Err(_) => None,
        }
    }
}

/// Holds every request until released.
struct Block {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait]
impl Handler for Block {
    async fn handle(&self, _env: Envelope, _origin: Origin) -> Option<Body> {
        self.entered.notify_one();
        self.release.notified().await;
        Some(Body::RPublish(v1::RPublish {
            message_id: "released".into(),
            server_time_ms: 0,
        }))
    }
}

/// Collects the `DDeliver`s a node receives (the app-layer reply leg).
struct Collect(mpsc::UnboundedSender<(String, Vec<u8>)>);

#[async_trait]
impl Handler for Collect {
    async fn handle(&self, env: Envelope, _origin: Origin) -> Option<Body> {
        if let Some(Body::DDeliver(d)) = env.body {
            let _ = self.0.send((d.sender_device_id, d.payload));
        }
        None
    }
}

struct Node {
    router: Router,
    provider: HearthProvider,
    eps: Vec<Endpoint>,
    id: String,
    topic: String,
}

impl Node {
    async fn start(w: &World, idx: usize, policy: Arc<dyn PeerPolicy>, timeout: Duration) -> Node {
        Self::start_with(w, idx, policy, timeout, |_| {}).await
    }

    /// `start`, with a chance to change the provider's config. The default
    /// post-start hold-off (4 minutes) is switched off here so the suite runs
    /// at speed; the tests that are about it set it back.
    async fn start_with(
        w: &World,
        idx: usize,
        policy: Arc<dyn PeerPolicy>,
        timeout: Duration,
        tweak: impl FnOnce(&mut ProviderConfig),
    ) -> Node {
        let m = &w.members[idx];
        let router = Router::new();
        let mut cfg = ProviderConfig::new(
            household_key(),
            KEY_ID,
            w.root,
            DeviceKeypair::from_bytes(m.identity),
            m.pins.clone(),
        );
        cfg.request_timeout = timeout;
        cfg.serve_holdoff = Duration::ZERO;
        tweak(&mut cfg);
        let provider = HearthProvider::start(m.client.clone(), &router, cfg, policy)
            .await
            .expect("provider starts");
        Node {
            router,
            provider,
            eps: Vec::new(),
            id: m.id.clone(),
            topic: device_topic(&w.account, &m.id),
        }
    }

    /// Register `handler`, bind it under `payload_type`, optionally expose it.
    fn serve<H: Handler + 'static>(
        &mut self,
        payload_type: &str,
        handler: H,
        expose: bool,
    ) -> EndpointId {
        let ep = self.router.register(handler).expect("register");
        let id = ep.id();
        self.provider.routes().bind(payload_type, id).expect("bind");
        if expose {
            self.router.expose_to_remote(id);
        }
        self.eps.push(ep);
        id
    }

    fn echo(&mut self, w: &World) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let remote = Arc::new(AtomicUsize::new(0));
        self.serve(
            SVC_ECHO,
            Echo {
                calls: calls.clone(),
                saw_remote: remote.clone(),
                router: self.router.clone(),
                account: w.account.clone(),
                device: self.id.clone(),
            },
            true,
        );
        (calls, remote)
    }
}

fn t_publish(to_topic: &str, payload_type: &str, payload: &[u8]) -> Body {
    Body::TPublish(TPublish {
        topic: to_topic.into(),
        payload: payload.to_vec(),
        payload_type: Some(payload_type.into()),
        ..Default::default()
    })
}

/// The echoed bytes out of an echo reply.
fn echoed(body: &Body) -> Vec<u8> {
    match body {
        Body::RCatchup(r) => r.deliveries[0].payload.clone(),
        other => panic!("expected the echo reply, got {other:?}"),
    }
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn port_of(url: &str) -> u16 {
    url.rsplit(':')
        .next()
        .and_then(|t| t.split('/').next())
        .and_then(|p| p.parse().ok())
        .expect("port in url")
}

/// Every TCP socket this process holds: none may be listening, and every
/// established one must go to the hub or to Redis. A direct A-to-B socket (both
/// nodes live in this process, on loopback) would show up as an established
/// connection to some other port, or as a listener.
fn socket_audit(allowed_remote_ports: &[u16]) -> (usize, usize) {
    let mut mine = HashSet::new();
    for e in std::fs::read_dir("/proc/self/fd")
        .expect("fd dir")
        .flatten()
    {
        if let Ok(t) = std::fs::read_link(e.path()) {
            if let Some(s) = t.to_string_lossy().strip_prefix("socket:[") {
                mine.insert(s.trim_end_matches(']').to_string());
            }
        }
    }
    let (mut established, mut listeners) = (0, 0);
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let c: Vec<&str> = line.split_whitespace().collect();
            if c.len() < 10 || !mine.contains(c[9]) {
                continue;
            }
            let remote_port =
                u16::from_str_radix(c[2].rsplit(':').next().unwrap_or("0"), 16).unwrap_or(0);
            match c[3] {
                "0A" => listeners += 1,
                "01" => {
                    established += 1;
                    assert!(
                        allowed_remote_ports.contains(&remote_port),
                        "an established socket goes to port {remote_port}, which is neither the hub nor redis"
                    );
                }
                _ => {}
            }
        }
    }
    (established, listeners)
}

// ---------------------------------------------------------------------------
// 1. The proof: A calls B's service through the hub and nothing else.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_request_from_node_a_reaches_the_service_on_node_b_and_the_reply_comes_back() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let mut a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_secs(10)).await;
    let mut b = Node::start(&w, 1, allow(&[&a_id]), Duration::from_secs(10)).await;
    let (calls, saw_remote) = b.echo(&w);
    // A's collector for the app-layer reply leg.
    let (tx, mut rx) = mpsc::unbounded_channel();
    a.serve(SVC_APP_REPLY, Collect(tx), true);
    // B's app-layer service.
    let calls_app = Arc::new(AtomicUsize::new(0));
    b.serve(
        SVC_APP_ECHO,
        Echo {
            calls: calls_app.clone(),
            saw_remote: Arc::new(AtomicUsize::new(0)),
            router: b.router.clone(),
            account: w.account.clone(),
            device: b.id.clone(),
        },
        true,
    );

    // T/R: the router on A allocates the tag, the frame crosses the hub inside
    // the seal, B's router gates and dispatches it, the reply comes back.
    let to_b = a.provider.node_address(&b.id);
    for payload in [
        vec![0x01u8],
        b"read-only strip board".to_vec(),
        vec![0xAB; 32 * 1024],
    ] {
        let reply = a
            .router
            .messenger(to_b.clone())
            .request(t_publish(&b.topic, SVC_ECHO, &payload))
            .await
            .expect("a reply came back");
        assert_eq!(echoed(&reply), payload);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        saw_remote.load(Ordering::SeqCst),
        3,
        "the handler ran for a remote origin each time"
    );

    // D/D: the app-layer flavour (zero new envelope variants): the service
    // learns the caller from DDeliver.sender_device_id (authenticated by the
    // provider) and answers to the caller's node address.
    let call = Body::DDeliver(DDeliver {
        topic: b.topic.clone(),
        sender_device_id: a.id.clone(),
        payload: b"app-layer".to_vec(),
        payload_type: Some(SVC_APP_ECHO.into()),
        ..Default::default()
    });
    a.router
        .messenger(to_b.clone())
        .deliver(call)
        .await
        .expect("delivery sent");
    let (from, got) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("reply leg arrived")
        .expect("channel open");
    assert_eq!(from, b.id, "the reply is attributed to B");
    assert_eq!(got, b"app-layer");

    let sa = a.provider.stats();
    let sb = b.provider.stats();
    assert_eq!(sb.requests_served, 4, "3 requests + 1 delivery");
    assert_eq!(sb.replies_sent, 3);
    assert_eq!(sa.replies_accepted, 3);
    assert_eq!(sa.synthesized_errors + sb.synthesized_errors, 0);
    for s in [&sa, &sb] {
        assert_eq!(
            s.dropped_audience + s.dropped_not_live + s.dropped_seal + s.dropped_unsigned,
            0
        );
        assert_eq!(
            s.dropped_not_in_roster
                + s.dropped_bad_signature
                + s.dropped_stale
                + s.dropped_replay
                + s.dropped_policy,
            0
        );
        assert_eq!(s.dropped_malformed + s.dropped_spoofed_sender, 0);
        assert_eq!(s.dropped_unsolicited_reply + s.dropped_busy, 0);
    }

    // No forwarded port, no direct socket: this process listens on nothing and
    // talks only to the hub and Redis.
    let (established, listeners) = socket_audit(&[port_of(&hub_url()), port_of(&redis_url())]);
    assert_eq!(listeners, 0, "no listening socket anywhere in the process");
    assert!(
        established >= 4,
        "A, B, device-0 and the redis seed connection"
    );
    eprintln!("socket audit: {established} established (hub/redis only), {listeners} listening");
}

// ---------------------------------------------------------------------------
// 2. Hidden equals absent, from the far side.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_unexposed_endpoint_is_indistinguishable_from_an_unregistered_one() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_secs(10)).await;
    let mut b = Node::start(&w, 1, allow(&[&a_id]), Duration::from_secs(10)).await;
    let (calls_echo, _) = b.echo(&w);

    // Registered AND bound, but never exposed.
    let hidden_calls = Arc::new(AtomicUsize::new(0));
    b.serve(
        SVC_HIDDEN,
        Echo {
            calls: hidden_calls.clone(),
            saw_remote: Arc::new(AtomicUsize::new(0)),
            router: b.router.clone(),
            account: w.account.clone(),
            device: b.id.clone(),
        },
        false,
    );
    // Bound to an endpoint that was then dropped (unregistered).
    {
        let gone_calls = Arc::new(AtomicUsize::new(0));
        let id = b.serve(
            SVC_GONE,
            Echo {
                calls: gone_calls,
                saw_remote: Arc::new(AtomicUsize::new(0)),
                router: b.router.clone(),
                account: w.account.clone(),
                device: b.id.clone(),
            },
            true,
        );
        let pos = b.eps.iter().position(|e| e.id() == id).expect("endpoint");
        drop(b.eps.remove(pos));
    }

    let ask = |svc: &'static str| {
        let m = a.router.messenger(a.provider.node_address(&b.id));
        let body = t_publish(&b.topic, svc, b"probe");
        async move {
            m.request(body)
                .await
                .expect("a terminal reply, never a hang")
        }
    };
    let hidden = ask(SVC_HIDDEN).await;
    let absent = ask(SVC_ABSENT).await; // never bound at all
    let gone = ask(SVC_GONE).await; // bound, then unregistered
    assert!(matches!(hidden, Body::RError(_)), "{hidden:?}");
    assert_eq!(hidden, absent, "hidden and unbound answer identically");
    assert_eq!(hidden, gone, "hidden and unregistered answer identically");
    // The same holds for a request body the provider does not even carry.
    assert_eq!(
        hidden_calls.load(Ordering::SeqCst),
        0,
        "the hidden service never ran"
    );

    // Positive control: the exposed service still answers.
    let ok = ask(SVC_ECHO).await;
    assert_eq!(echoed(&ok), b"probe");
    assert_eq!(calls_echo.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// 3. A frame from a device that is not in the roster is dropped.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_frame_from_a_device_not_in_the_roster_is_dropped() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    // The policy would let the intruder through: only the roster check inside
    // authentication can be what stops it.
    let mut b = Node::start(&w, 1, allow(&[&a_id, "intruder"]), Duration::from_secs(10)).await;
    let (calls, _) = b.echo(&w);

    // A device on the account's bearer token that was never paired, holding a
    // copy of the household key: it seals AND SIGNS correctly for B's topic,
    // with a key of its own that is in nobody's roster.
    let Some(intruder) = bearer_only("dev-token", "intruder").await else {
        // Required mode: an unregistered id never gets a session (layer A).
        return;
    };
    let frame = encode(&Envelope {
        tag: 1,
        body: Some(t_publish(&b.topic, SVC_ECHO, b"let me in")),
    })
    .expect("encode");
    intruder
        .publish_signed_typed_no_retain(
            &b.topic,
            &household_key(),
            KEY_ID,
            &DeviceKeypair::generate(),
            SVC_ECHO,
            &req_plaintext(&frame),
        )
        .await
        .expect("the hub accepts it");

    let pb = b.provider.clone();
    wait_until("the intruder frame to be seen", move || {
        pb.stats().dropped_not_in_roster == 1
    })
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 0, "the service never ran");
    let s = b.provider.stats();
    assert_eq!(
        s.dropped_seal + s.dropped_unsigned + s.dropped_bad_signature,
        0,
        "it opened and was signed; the roster is what stopped it"
    );
    assert_eq!(s.requests_served, 0);

    // Positive control: the same bytes from a roster device are served.
    let a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_secs(10)).await;
    let reply = a
        .router
        .messenger(a.provider.node_address(&b.id))
        .request(t_publish(&b.topic, SVC_ECHO, b"let me in"))
        .await
        .expect("reply");
    assert_eq!(echoed(&reply), b"let me in");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let _ = &mut b;
}

// ---------------------------------------------------------------------------
// 4. Deny by default.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn with_no_authenticator_configured_a_roster_member_is_still_denied() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let b_id = w.members[1].id.clone();
    let a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_millis(1500)).await;
    let mut b = Node::start(&w, 1, Arc::new(DenyAll), Duration::from_secs(10)).await;
    let (calls, _) = b.echo(&w);

    let started = Instant::now();
    let reply = a
        .router
        .messenger(a.provider.node_address(&b.id))
        .request(t_publish(&b.topic, SVC_ECHO, b"hello"))
        .await
        .expect("the caller still gets a terminal reply");
    // Nothing on B answered; A's own provider ended the wait (offline-peer
    // timeout), well before message-kit's 30 s.
    match &reply {
        Body::RError(e) => assert_eq!(e.code, ErrorCode::TemporarilyUnavailable as i32),
        other => panic!("expected an RError, got {other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(b.provider.stats().dropped_policy, 1);
    assert_eq!(b.provider.stats().requests_served, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "the service never ran");
    assert_eq!(a.provider.stats().synthesized_errors, 1);
}

// ---------------------------------------------------------------------------
// 5. What a roster member that passes the (test) auth must still not be able to do.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_peer_cannot_kill_the_transport_spoof_a_sender_or_forge_a_reply() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(3).await;
    let ids: Vec<String> = w.members.iter().map(|m| m.id.clone()).collect();
    let all: Vec<&str> = ids.iter().map(String::as_str).collect();
    let mut a = Node::start(&w, 0, allow(&all), Duration::from_secs(10)).await;
    let mut b = Node::start(&w, 1, allow(&all), Duration::from_secs(10)).await;
    let (calls, _) = b.echo(&w);
    let c = &w.members[2];
    let c_kp = c.keypair();
    let key = household_key();

    // (a) A DSessionRevoked from a peer must not reach the router's death hook.
    let death = a.router.messenger(a.provider.node_address(&b.id)).watch();
    let revoked = encode(&Envelope {
        tag: 0,
        body: Some(Body::DSessionRevoked(v1::DSessionRevoked {
            device_id: a.id.clone(),
            account_id: w.account.clone(),
            reason: 1,
            revoked_at_ms: 1,
        })),
    })
    .expect("encode");
    c.client
        .publish_signed_typed_no_retain(
            &a.topic,
            &key,
            KEY_ID,
            &c_kp,
            SVC_ECHO,
            &req_plaintext(&revoked),
        )
        .await
        .expect("publish");

    // (b) A DDeliver that names a different sender than the one that sent it.
    let spoof = encode(&Envelope {
        tag: 0,
        body: Some(Body::DDeliver(DDeliver {
            topic: b.topic.clone(),
            sender_device_id: a.id.clone(), // C pretends to be A
            payload: b"spoof".to_vec(),
            payload_type: Some(SVC_ECHO.into()),
            ..Default::default()
        })),
    })
    .expect("encode");
    c.client
        .publish_signed_typed_no_retain(
            &b.topic,
            &key,
            KEY_ID,
            &c_kp,
            SVC_ECHO,
            &req_plaintext(&spoof),
        )
        .await
        .expect("publish");

    // (c) A reply to a request that was never sent.
    let stray = encode(&Envelope {
        tag: 77,
        body: Some(Body::RPublish(v1::RPublish::default())),
    })
    .expect("encode");
    c.client
        .publish_signed_typed_no_retain(
            &a.topic,
            &key,
            KEY_ID,
            &c_kp,
            REPLY_PAYLOAD_TYPE,
            &reply_plaintext(&envelope::new_request_id(), &stray),
        )
        .await
        .expect("publish");

    // (d) A reply to a request A really has in flight, but from the wrong device.
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    b.serve(
        SVC_BLOCK,
        Block {
            entered: entered.clone(),
            release: release.clone(),
        },
        true,
    );
    let m = a.router.messenger(a.provider.node_address(&b.id));
    let body = t_publish(&b.topic, SVC_BLOCK, b"slow");
    let call = tokio::spawn(async move { m.request(body).await });
    entered.notified().await;
    // The router's remote tag counter starts at 1 and this is A's first request.
    let forged = encode(&Envelope {
        tag: 1,
        body: Some(Body::RPublish(v1::RPublish {
            message_id: "forged-by-c".into(),
            server_time_ms: 0,
        })),
    })
    .expect("encode");
    c.client
        .publish_signed_typed_no_retain(
            &a.topic,
            &key,
            KEY_ID,
            &c_kp,
            REPLY_PAYLOAD_TYPE,
            &reply_plaintext(&envelope::new_request_id(), &forged),
        )
        .await
        .expect("publish");

    let (pa, pb) = (a.provider.clone(), b.provider.clone());
    wait_until("the hostile frames to be counted", move || {
        pa.stats().dropped_unsolicited_reply == 2 && pb.stats().dropped_spoofed_sender == 1
    })
    .await;
    assert!(
        !death.is_dead(),
        "a peer's DSessionRevoked did not kill the transport"
    );
    assert!(a.provider.is_ready());
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // The genuine reply still resolves the request, and is B's, not C's.
    release.notify_one();
    let reply = call.await.expect("join").expect("reply");
    assert_eq!(
        reply,
        Body::RPublish(v1::RPublish {
            message_id: "released".into(),
            server_time_ms: 0
        })
    );
    let _ = &mut a;
}

// ---------------------------------------------------------------------------
// 5b. Plaintext, unsigned, replayed and impersonated frames.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn plaintext_unsigned_replayed_and_impersonated_frames_are_dropped() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let a = &w.members[0];
    let a_kp = a.keypair();
    let mut b = Node::start(&w, 1, allow(&[&a_id, &b_id]), Duration::from_secs(10)).await;
    let (calls, _) = b.echo(&w);
    let key = household_key();
    let frame = encode(&Envelope {
        tag: 1,
        body: Some(t_publish(&b.topic, SVC_ECHO, b"hostile")),
    })
    .expect("encode");

    // (a) The right frame with the right service type, but NOT sealed. The hub
    // lets a roster device publish it; `decrypt_if_sealed` would pass it
    // through. Authentication must not.
    a.client
        .publish_no_retain(&b.topic, frame.to_vec(), Some(SVC_ECHO.into()))
        .await
        .expect("hub accepts");
    let pb = b.provider.clone();
    wait_until("the plaintext frame", move || pb.stats().dropped_seal == 1).await;

    // (b) Sealed under the household key by a roster device, but NOT signed:
    // household-member-level "authentication", which is exactly not enough.
    a.client
        .publish_encrypted_typed_no_retain(&b.topic, &key, KEY_ID, SVC_ECHO, &req_plaintext(&frame))
        .await
        .expect("hub accepts");
    let pb = b.provider.clone();
    wait_until("the unsigned frame", move || {
        pb.stats().dropped_unsigned == 1
    })
    .await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "nothing unauthenticated ran"
    );

    // (c) A properly signed frame is served once; the same bytes again are not.
    let signed = fabric_kit::encode_signed_frame(
        &key,
        KEY_ID,
        &b.topic,
        &FrameSigner::new(&a_id, &a_kp, now_ms()),
        Some(SVC_ECHO),
        &req_plaintext(&frame),
    )
    .expect("sign and seal");
    for _ in 0..2 {
        a.client
            .publish_no_retain(&b.topic, signed.clone(), Some("qr.seal/box".into()))
            .await
            .expect("hub accepts");
    }
    let pb = b.provider.clone();
    wait_until("the replay", move || pb.stats().dropped_replay == 1).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1, "served exactly once");
    assert_eq!(b.provider.stats().requests_served, 1);

    // (d) Impersonation (the S0 finding): a client on the account token
    // connects bearer-only under A's device id, so the hub stamps A. It has the
    // household key and signs with a key of its own. The seal opens as "from A";
    // the signature does not verify under A's roster key.
    let Some(forger) = bearer_only("dev-token", &a_id).await else {
        // Required mode: the hub refuses the impostor at Hello (layer A).
        return;
    };
    forger
        .publish_signed_typed_no_retain(
            &b.topic,
            &key,
            KEY_ID,
            &DeviceKeypair::generate(),
            SVC_ECHO,
            &req_plaintext(&frame),
        )
        .await
        .expect("hub accepts");
    let pb = b.provider.clone();
    wait_until("the impersonated frame", move || {
        pb.stats().dropped_bad_signature == 1
    })
    .await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the forger never ran a service"
    );
    let _ = &mut b;
}

// ---------------------------------------------------------------------------
// 6. Death on is_ready = false, and fast failure.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn when_the_provider_is_not_ready_remote_sends_fail_fast_and_waiters_are_answered() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_secs(10)).await;
    let mut b = Node::start(&w, 1, allow(&[&a_id]), Duration::from_secs(10)).await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    b.serve(
        SVC_BLOCK,
        Block {
            entered: entered.clone(),
            release: release.clone(),
        },
        true,
    );
    let m = a.router.messenger(a.provider.node_address(&b.id));
    let mut death = m.watch();
    assert!(!death.is_dead());

    // A request is in flight and B is holding it.
    let body = t_publish(&b.topic, SVC_BLOCK, b"slow");
    let waiter = {
        let m = a.router.messenger(a.provider.node_address(&b.id));
        tokio::spawn(async move { m.request(body).await })
    };
    entered.notified().await;

    // The link to the hub goes down.
    let t0 = Instant::now();
    a.provider.shutdown().await;
    assert!(!a.provider.is_ready());
    let reply = waiter.await.expect("join").expect("answered, not hung");
    assert!(matches!(reply, Body::RError(_)), "{reply:?}");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "answered at once, not after message-kit's 30 s"
    );
    tokio::time::timeout(Duration::from_secs(2), death.wait())
        .await
        .expect("the death notification fires");
    assert!(death.is_dead());

    // And a new send fails fast, with no round trip to the hub.
    let t1 = Instant::now();
    let err = m
        .request(t_publish(&b.topic, SVC_BLOCK, b"again"))
        .await
        .expect_err("not ready");
    assert!(matches!(err, MessageError::NoRoute(_)), "{err:?}");
    assert!(t1.elapsed() < Duration::from_millis(250));
    release.notify_one();
}

#[tokio::test]
async fn a_request_to_an_offline_device_is_answered_by_the_senders_own_timeout() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(1).await;
    let a = Node::start(&w, 0, allow(&[]), Duration::from_millis(1200)).await;
    // A device id that nobody is subscribed as: the hub accepts the ephemeral
    // publish and keeps nothing (S1a test 2), so no reply can ever come.
    let ghost = device_topic(&w.account, "no-such-device");
    let t0 = Instant::now();
    let reply = a
        .router
        .messenger(Address::Topic(ghost.clone()))
        .request(t_publish(&ghost, SVC_ECHO, b"anyone?"))
        .await
        .expect("terminal reply");
    assert!(matches!(reply, Body::RError(_)), "{reply:?}");
    let took = t0.elapsed();
    assert!(
        took >= Duration::from_millis(1000) && took < Duration::from_secs(5),
        "{took:?}"
    );
    assert_eq!(a.provider.stats().synthesized_errors, 1);
}

// ---------------------------------------------------------------------------
// 7. Several pushes in flight at once.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn several_inbound_requests_are_in_flight_at_once() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_secs(10)).await;
    let mut b = Node::start(&w, 1, allow(&[&a_id]), Duration::from_secs(10)).await;
    b.serve(
        SVC_RENDEZVOUS,
        Rendezvous {
            barrier: Arc::new(Barrier::new(2)),
        },
        true,
    );
    let mk = || {
        let m = a.router.messenger(a.provider.node_address(&b.id));
        let body = t_publish(&b.topic, SVC_RENDEZVOUS, b"x");
        async move { m.request(body).await }
    };
    // Each handler waits for the other. Serialized dispatch would deadlock.
    let (r1, r2) = tokio::join!(mk(), mk());
    for r in [r1.expect("reply"), r2.expect("reply")] {
        match r {
            Body::RPublish(p) => assert_eq!(p.message_id, "rendezvous"),
            other => panic!("the rendezvous did not complete: {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// 8. The send side refuses what is not a node address.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sends_to_anything_but_a_peer_device_topic_are_refused_before_the_hub() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let a = Node::start(&w, 0, allow(&[]), Duration::from_secs(5)).await;
    let b_topic = device_topic(&w.account, &w.members[1].id);
    let wire_before = a.provider.stats().frames_published;
    let bad: Vec<(Address, Body)> = vec![
        // not a device topic
        (
            Address::Topic(format!("account/{}/broadcast", w.account)),
            t_publish(&format!("account/{}/broadcast", w.account), SVC_ECHO, b"x"),
        ),
        // this node itself
        (
            Address::Topic(a.topic.clone()),
            t_publish(&a.topic, SVC_ECHO, b"x"),
        ),
        // another account
        (
            Address::Topic("account/other/device/x".into()),
            t_publish("account/other/device/x", SVC_ECHO, b"x"),
        ),
        // envelope topic differs from the requested one
        (
            Address::Topic(b_topic.clone()),
            t_publish("account/x/device/y", SVC_ECHO, b"x"),
        ),
        // no service named
        (
            Address::Topic(b_topic.clone()),
            Body::TPublish(TPublish {
                topic: b_topic.clone(),
                payload: vec![1],
                ..Default::default()
            }),
        ),
        // the reserved reply type cannot be a service
        (
            Address::Topic(b_topic.clone()),
            t_publish(&b_topic, REPLY_PAYLOAD_TYPE, b"x"),
        ),
        // a request body the provider does not carry
        (
            Address::Topic(b_topic.clone()),
            Body::TPing(v1::TPing::default()),
        ),
    ];
    for (addr, body) in bad {
        let err = a
            .router
            .messenger(addr.clone())
            .request(body)
            .await
            .expect_err(&format!("{addr:?} must be refused"));
        assert!(matches!(err, MessageError::NoRoute(_)), "{addr:?}: {err:?}");
    }
    assert_eq!(
        a.provider.stats().frames_published,
        wire_before,
        "nothing reached the hub"
    );
}

// ---------------------------------------------------------------------------
// 8b. The hub's 64 KiB publish cap.
// ---------------------------------------------------------------------------

/// Answers with a payload far bigger than the request.
struct Amplify;

#[async_trait]
impl Handler for Amplify {
    async fn handle(&self, _env: Envelope, _origin: Origin) -> Option<Body> {
        Some(Body::RCatchup(RCatchUp {
            deliveries: vec![DDeliver {
                payload: vec![0u8; 80 * 1024],
                ..Default::default()
            }],
            has_more: false,
            server_time_ms: 0,
        }))
    }
}

/// A `TPublish` whose whole encoded envelope is exactly `size` bytes.
fn frame_of_exactly(topic: &str, payload_type: &str, size: usize) -> Body {
    let mut n = size.saturating_sub(topic.len() + payload_type.len() + 16);
    loop {
        let body = t_publish(topic, payload_type, &vec![0x42; n]);
        let len = encode(&Envelope {
            tag: 1,
            body: Some(body.clone()),
        })
        .expect("encode")
        .len();
        match len.cmp(&size) {
            std::cmp::Ordering::Equal => return body,
            std::cmp::Ordering::Less => n += size - len,
            std::cmp::Ordering::Greater => n -= len - size,
        }
    }
}

#[tokio::test]
async fn the_hub_publish_cap_is_respected_in_both_directions() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_secs(10)).await;
    let mut b = Node::start(&w, 1, allow(&[&a_id]), Duration::from_secs(10)).await;
    let (calls, _) = b.echo(&w);
    b.serve("test.amplify/1", Amplify, true);
    let m = a.router.messenger(a.provider.node_address(&b.id));
    let max = a.provider.max_frame();
    assert_eq!(max, hearth_provider::DEFAULT_MAX_FRAME);

    // A frame of exactly the limit crosses the hub (the seal's overhead fits
    // under the hub's 64 KiB payload cap) and its echo comes back as an error
    // only if the reply no longer fits; here the reply is smaller than the
    // request (no topic field), so it fits.
    let edge = frame_of_exactly(&b.topic, SVC_ECHO, max);
    let reply = m
        .request(edge)
        .await
        .expect("a frame at the limit is carried");
    assert!(matches!(reply, Body::RCatchup(_)), "{reply:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // One byte over is refused locally and never reaches the hub.
    let before = a.provider.stats().frames_published;
    let over = frame_of_exactly(&b.topic, SVC_ECHO, max + 1);
    let err = m.request(over).await.expect_err("over the limit");
    assert!(
        matches!(err, MessageError::EnvelopeTooLarge { .. }),
        "{err:?}"
    );
    assert_eq!(a.provider.stats().frames_published, before);

    // A reply that does not fit becomes an RError on the asked tag; the caller
    // is told, rather than left to a timeout.
    let reply = m
        .request(t_publish(&b.topic, "test.amplify/1", b"x"))
        .await
        .expect("a terminal reply");
    match reply {
        Body::RError(e) => assert_eq!(e.code, ErrorCode::EnvelopeTooLarge as i32),
        other => panic!("expected RError(EnvelopeTooLarge), got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// XREVIEW-6 regressions (F3, F8, F10).
// ---------------------------------------------------------------------------

/// Counts entries and holds each request until the gate is given a permit.
struct CountBlock {
    entered: Arc<AtomicUsize>,
    gate: Arc<tokio::sync::Semaphore>,
}

#[async_trait]
impl Handler for CountBlock {
    async fn handle(&self, _env: Envelope, _origin: Origin) -> Option<Body> {
        self.entered.fetch_add(1, Ordering::SeqCst);
        self.gate.acquire().await.expect("gate open").forget();
        Some(Body::RPublish(v1::RPublish {
            message_id: "released".into(),
            server_time_ms: 0,
        }))
    }
}

/// F3 (b). A reply from the RIGHT device, signed by it, but carrying another
/// request's id (a stale reply a hostile hub redelivers after a reconnect, when
/// the Router's tag counter has started again at 1) must not answer the request
/// now in flight under the same tag. The id travels inside the signed content.
#[tokio::test]
async fn a_signed_reply_from_the_right_device_with_the_wrong_request_id_is_dropped() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_secs(10)).await;
    let mut b = Node::start(&w, 1, allow(&[&a_id]), Duration::from_secs(10)).await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    b.serve(
        SVC_BLOCK,
        Block {
            entered: entered.clone(),
            release: release.clone(),
        },
        true,
    );
    let m = a.router.messenger(a.provider.node_address(&b.id));
    let body = t_publish(&b.topic, SVC_BLOCK, b"slow");
    let call = tokio::spawn(async move { m.request(body).await });
    entered.notified().await;

    // B's own identity signs a "reply" on A's real in-flight tag 1, with the id
    // of some earlier request. Everything about it authenticates.
    let stale = encode(&Envelope {
        tag: 1,
        body: Some(Body::RPublish(v1::RPublish {
            message_id: "stale-reply-from-an-earlier-life".into(),
            server_time_ms: 0,
        })),
    })
    .expect("encode");
    let b_member = &w.members[1];
    b_member
        .client
        .publish_signed_typed_no_retain(
            &a.topic,
            &household_key(),
            KEY_ID,
            &b_member.keypair(),
            REPLY_PAYLOAD_TYPE,
            &reply_plaintext(&envelope::new_request_id(), &stale),
        )
        .await
        .expect("publish");
    let pa = a.provider.clone();
    wait_until("the stale reply to be refused", move || {
        pa.stats().dropped_unsolicited_reply == 1
    })
    .await;
    assert!(
        !call.is_finished(),
        "the stale reply must not have answered the live request"
    );
    assert_eq!(a.provider.stats().replies_accepted, 0);

    // The genuine reply still resolves it.
    release.notify_one();
    let reply = call.await.expect("join").expect("reply");
    assert_eq!(
        reply,
        Body::RPublish(v1::RPublish {
            message_id: "released".into(),
            server_time_ms: 0
        })
    );
    assert_eq!(a.provider.stats().replies_accepted, 1);
}

/// F3 (a), R5. A request captured before B restarted is re-delivered to the
/// restarted B. The replay memory is per process, so without the post-start
/// gate the new process serves it a second time; with it the replay is refused
/// (its signed time is before start + the cutoff) and a fresh request is served
/// as soon as it is stamped after the cutoff, which is earlier than the long
/// hold-off ends.
#[tokio::test]
async fn a_request_captured_before_a_restart_is_not_served_again_during_the_holdoff() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_secs(10)).await;
    let key = household_key();
    let a_member = &w.members[0];
    let b_topic = device_topic(&w.account, &b_id);

    // The captured bytes: a genuine signed request from A to B.
    let frame = encode(&Envelope {
        tag: 1,
        body: Some(t_publish(&b_topic, SVC_ECHO, b"once")),
    })
    .expect("encode");
    let captured = fabric_kit::encode_signed_frame(
        &key,
        KEY_ID,
        &b_topic,
        &FrameSigner::new(&a_id, &a_member.keypair(), now_ms()),
        Some(SVC_ECHO),
        &req_plaintext(&frame),
    )
    .expect("sign and seal");
    let deliver = |bytes: Vec<u8>| {
        let c = a_member.client.clone();
        let t = b_topic.clone();
        async move {
            c.publish_no_retain(&t, bytes, Some("qr.seal/box".into()))
                .await
                .expect("hub accepts");
        }
    };

    // Life 1: served once.
    let mut b1 = Node::start(&w, 1, allow(&[&a_id]), Duration::from_secs(10)).await;
    let (calls1, _) = b1.echo(&w);
    deliver(captured.clone()).await;
    wait_until("B to serve the original", || {
        calls1.load(Ordering::SeqCst) == 1
    })
    .await;
    drop(b1); // the process restarts: replay memory gone

    // Life 2, with the gate (hold-off 8 s, cutoff 1 s + the 5 s clock
    // tolerance): the replay, stamped before this process started, is dropped
    // and counted, not served.
    let life2_started = Instant::now();
    let mut b2 = Node::start_with(&w, 1, allow(&[&a_id]), Duration::from_secs(10), |c| {
        c.serve_holdoff = Duration::from_secs(8);
        c.serve_cutoff = Duration::from_secs(1);
    })
    .await;
    let (calls2, _) = b2.echo(&w);
    deliver(captured.clone()).await;
    let pb = b2.provider.clone();
    wait_until("the replay to hit the gate", move || {
        pb.stats().dropped_holdoff == 1
    })
    .await;
    assert_eq!(
        calls2.load(Ordering::SeqCst),
        0,
        "the replay was not served"
    );
    // R5: a FRESH request is served as soon as it is stamped after the cutoff
    // (start + 1 s + 5 s tolerance), before the long hold-off (8 s) has passed.
    tokio::time::sleep(Duration::from_millis(7000).saturating_sub(life2_started.elapsed())).await;
    let reply = a
        .router
        .messenger(a.provider.node_address(&b_id))
        .request(t_publish(&b_topic, SVC_ECHO, b"fresh"))
        .await
        .expect("served once stamped after the cutoff");
    assert_eq!(echoed(&reply), b"fresh");
    assert_eq!(calls2.load(Ordering::SeqCst), 1);
    drop(b2);

    // Control, the exposure the hold-off exists for: a restarted B with no
    // hold-off DOES serve the same captured bytes again.
    let mut b3 = Node::start(&w, 1, allow(&[&a_id]), Duration::from_secs(10)).await;
    let (calls3, _) = b3.echo(&w);
    deliver(captured).await;
    wait_until("the unprotected restart to serve the replay", || {
        calls3.load(Ordering::SeqCst) == 1
    })
    .await;
}

/// F8 (a). One permitted peer calling a slow handler cannot use up the others'
/// serving slots: with a per-peer share of 2, A's third concurrent call is
/// dropped as busy while C's call is still served.
#[tokio::test]
async fn one_peer_cannot_starve_the_other_peers_of_serving_slots() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(3).await;
    let ids: Vec<String> = w.members.iter().map(|m| m.id.clone()).collect();
    let all: Vec<&str> = ids.iter().map(String::as_str).collect();
    // A's own request timeout is what ends the call B refuses; it must be long
    // enough for B to authenticate A's first frames (a roster fetch on a
    // long-lived test account takes seconds in a debug build).
    let a = Node::start(&w, 0, allow(&all), Duration::from_secs(8)).await;
    let c = Node::start(&w, 2, allow(&all), Duration::from_secs(10)).await;
    let mut b = Node::start_with(&w, 1, allow(&all), Duration::from_secs(10), |cfg| {
        cfg.max_in_flight_per_peer = 2;
        cfg.max_serving = 8;
    })
    .await;
    let entered = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    b.serve(
        SVC_BLOCK,
        CountBlock {
            entered: entered.clone(),
            gate: gate.clone(),
        },
        true,
    );
    let (calls, _) = b.echo(&w);

    // A makes three slow calls, each after the previous handler is running, so
    // the third is refused by the SERVING share (the authenticating share has
    // been given back by then), not by the authentication stage.
    let mut slow = Vec::new();
    for i in 0..3usize {
        let m = a.router.messenger(a.provider.node_address(&b.id));
        let body = t_publish(&b.topic, SVC_BLOCK, format!("slow{i}").as_bytes());
        slow.push(tokio::spawn(async move { m.request(body).await }));
        if i < 2 {
            wait_until("the handler to be running", || {
                entered.load(Ordering::SeqCst) == i + 1
            })
            .await;
        }
    }
    let pb = b.provider.clone();
    wait_until("A's third call to be refused as busy", move || {
        pb.stats().dropped_busy == 1
    })
    .await;
    assert_eq!(entered.load(Ordering::SeqCst), 2, "only A's share ran");

    // C is unaffected by A's saturation.
    let reply = c
        .router
        .messenger(c.provider.node_address(&b.id))
        .request(t_publish(&b.topic, SVC_ECHO, b"from-c"))
        .await
        .expect("C is served while A holds its share");
    assert_eq!(echoed(&reply), b"from-c");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Release the two running handlers; the refused third ends at A's own
    // timeout with an error, not a hang.
    gate.add_permits(2);
    let mut released = 0;
    let mut errored = 0;
    for h in slow {
        match h.await.expect("join").expect("terminal reply") {
            Body::RPublish(_) => released += 1,
            Body::RError(_) => errored += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((released, errored), (2, 1));
}

/// F8 (b). A reply to this node's OWN request must not share the pool that
/// requests being served use: B's serving slots are all taken by a slow
/// handler, and B's own outstanding request still gets its answer from A.
#[tokio::test]
async fn replies_to_my_own_requests_do_not_share_the_serving_pool() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let mut a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_secs(10)).await;
    let (a_calls, _) = a.echo(&w);
    let mut b = Node::start_with(&w, 1, allow(&[&a_id]), Duration::from_secs(10), |cfg| {
        cfg.max_serving = 1;
        cfg.max_in_flight_per_peer = 1;
    })
    .await;
    let entered = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    b.serve(
        SVC_BLOCK,
        CountBlock {
            entered: entered.clone(),
            gate: gate.clone(),
        },
        true,
    );
    // A holds B's only serving slot.
    let m = a.router.messenger(a.provider.node_address(&b.id));
    let body = t_publish(&b.topic, SVC_BLOCK, b"slow");
    let slow = tokio::spawn(async move { m.request(body).await });
    wait_until("B's handler to be running", || {
        entered.load(Ordering::SeqCst) == 1
    })
    .await;

    // B asks A for something; A's reply arrives at B while B's pool is full.
    let reply = b
        .router
        .messenger(b.provider.node_address(&a_id))
        .request(t_publish(&a.topic, SVC_ECHO, b"b-asks"))
        .await
        .expect("B's own request is answered");
    assert_eq!(echoed(&reply), b"b-asks");
    assert_eq!(a_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        b.provider.stats().dropped_busy,
        0,
        "nothing was crowded out"
    );
    assert_eq!(b.provider.stats().replies_accepted, 1);

    gate.add_permits(1);
    assert!(matches!(
        slow.await.expect("join").expect("reply"),
        Body::RPublish(_)
    ));
}

/// F10. The inner `TPublish.topic` / `DDeliver.topic` is checked against this
/// node's own topic, as the send side already does: a frame that arrives on B's
/// topic (authenticated, signed) but names another device in its envelope is
/// dropped, not handed to a handler that might trust the field.
#[tokio::test]
async fn an_inbound_envelope_naming_another_topic_is_dropped() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let mut b = Node::start(&w, 1, allow(&[&a_id]), Duration::from_secs(10)).await;
    let (calls, _) = b.echo(&w);
    let a_member = &w.members[0];
    let elsewhere = device_topic(&w.account, "some-other-device");

    let send = |body: Body| {
        let env = encode(&Envelope {
            tag: if matches!(body, Body::TPublish(_)) {
                1
            } else {
                0
            },
            body: Some(body),
        })
        .expect("encode");
        let (c, kp, t, k) = (
            a_member.client.clone(),
            a_member.keypair(),
            b.topic.clone(),
            household_key(),
        );
        async move {
            c.publish_signed_typed_no_retain(&t, &k, KEY_ID, &kp, SVC_ECHO, &req_plaintext(&env))
                .await
                .expect("publish");
        }
    };
    send(t_publish(&elsewhere, SVC_ECHO, b"x")).await;
    send(Body::DDeliver(DDeliver {
        topic: elsewhere.clone(),
        sender_device_id: a_id.clone(),
        payload: b"x".to_vec(),
        payload_type: Some(SVC_ECHO.into()),
        ..Default::default()
    }))
    .await;
    let pb = b.provider.clone();
    wait_until("both mis-addressed envelopes to be dropped", move || {
        pb.stats().dropped_audience == 2
    })
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no handler ran");
    assert_eq!(b.provider.stats().requests_served, 0);

    // Control: the same request naming B's own topic is served.
    let b_topic = device_topic(&w.account, &b_id);
    send(t_publish(&b_topic, SVC_ECHO, b"ok")).await;
    wait_until("the well-addressed request to be served", || {
        calls.load(Ordering::SeqCst) == 1
    })
    .await;
}

// ---------------------------------------------------------------------------
// 9. Latency.
// ---------------------------------------------------------------------------

fn pct(sorted: &[Duration], p: f64) -> Duration {
    sorted[((sorted.len() as f64 - 1.0) * p).round() as usize]
}

fn summary(label: &str, mut v: Vec<Duration>) -> (Duration, Duration, Duration, Duration) {
    v.sort();
    let (min, p50, p95, max) = (v[0], pct(&v, 0.5), pct(&v, 0.95), v[v.len() - 1]);
    eprintln!(
        "LATENCY {label}: n={} min={:.2}ms p50={:.2}ms p95={:.2}ms max={:.2}ms",
        v.len(),
        min.as_secs_f64() * 1e3,
        p50.as_secs_f64() * 1e3,
        p95.as_secs_f64() * 1e3,
        max.as_secs_f64() * 1e3
    );
    (min, p50, p95, max)
}

#[tokio::test]
async fn request_reply_latency_through_the_hub() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup(2).await;
    let (a_id, b_id) = (w.members[0].id.clone(), w.members[1].id.clone());
    let a = Node::start(&w, 0, allow(&[&b_id]), Duration::from_secs(10)).await;
    let mut b = Node::start(&w, 1, allow(&[&a_id]), Duration::from_secs(10)).await;
    let _ = b.echo(&w);
    let m = a.router.messenger(a.provider.node_address(&b.id));
    let body = |n: usize| t_publish(&b.topic, SVC_ECHO, &vec![7u8; n]);

    // The hub allows 50 publishes a second per ACCOUNT and a request/reply is
    // two, so the loops below are paced to stay under it (and under the 6000 an
    // hour). The pacing is outside the timed section.
    let pace = || tokio::time::sleep(Duration::from_millis(70));

    // Warm up (roster fetch, first AEAD, connection paths).
    for _ in 0..10 {
        m.request(body(64)).await.expect("warm-up");
        pace().await;
    }

    // Baseline: one plain hub publish and its receipt, no provider involved.
    let mut base = Vec::new();
    for _ in 0..100 {
        let t = Instant::now();
        w.members[0]
            .client
            .publish_no_retain(&device_topic(&w.account, "nobody"), vec![0u8; 64], None)
            .await
            .expect("publish");
        base.push(t.elapsed());
        pace().await;
    }
    summary("hub publish + receipt (baseline, 64 B, no peer)", base);

    for n in [64usize, 4096, 32768] {
        let mut v = Vec::new();
        for _ in 0..100 {
            let t = Instant::now();
            let r = m.request(body(n)).await.expect("reply");
            v.push(t.elapsed());
            assert!(matches!(r, Body::RCatchup(_)));
            pace().await;
        }
        let (_, p50, _, _) = summary(
            &format!("A->B->A request/reply through the hub, {n} B echoed"),
            v,
        );
        assert!(p50 < Duration::from_millis(500), "p50 {p50:?}");
    }
}
