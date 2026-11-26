//! S0 (BenixOS network-transparent Venue plan): prove the Hearth hub path end
//! to end with EXISTING code only. Two paired `FabricClient`s (two device
//! identities, one household/account) exchange a `benixos.strip-board/1`
//! payload on each other's **device topics**, sealed (E1) and published
//! `EPHEMERAL`, through a real `quickring/hub` over a real Redis.
//!
//! What is asserted (each in its own test, all against a REAL hub):
//!
//! 1. `ephemeral_sealed_exchange_*` — A -> B and B -> A on each other's device
//!    topic; the receiver sees the hub-stamped `sender_device_id` of the
//!    sender; the inner `payload_type` and bytes survive; the wire carries only
//!    the `qr.seal/box` sentinel; `TCatchUp` on the receiver's device topic is
//!    EMPTY after the ephemeral publishes, and a retained control publish IS
//!    returned (so "empty" is not just a broken catch-up).
//! 2. `device_topic_delivery_reaches_only_the_addressed_device` — a third
//!    client's own device topic and the account broadcast topic see nothing,
//!    and a third client cannot subscribe to another device's topic.
//! 3. `unknown_and_unpaired_clients_*` — what the hub and the sealing layer
//!    actually refuse, and (equally important) what they do NOT.
//! 4. `characterize_*` — current hub behaviour that the memo's security
//!    section assumed away (bearer-only sessions; an account token is not a
//!    device identity). These pin the CURRENT behaviour so S4 notices when it
//!    changes; they are not endorsements.
//!
//! ## Gaps this file works around (all in the SDK, none hidden)
//!
//! * There is NO `publish_encrypted*_no_retain` in the SDK. `publish_encrypted`
//!   and `publish_encrypted_typed` call the retained `publish`
//!   (`src/client.rs`, the `self.publish(topic, encrypted_frame, sentinel_type)`
//!   tail of each). Here the frame is built with the public
//!   `payload::encode_frame_with_payload_type` and sent with the public
//!   `publish_no_retain`, stamping the same `qr.seal/box` sentinel by hand.
//! * There is NO `TCatchUp` API in the SDK. Catch-up is checked with a small
//!   raw WebSocket session built from `transport::ws_connect` and message-kit
//!   (`RawSession` below).
//! * `connect_signed` returns Ok whether or not a PoP signature was actually
//!   sent (no challenge -> silently bearer-only) and `SessionInfo` does not say
//!   which happened.
//!
//! Requires (same convention as `tests/live_*.rs`): `QR_HUB_URL` (default
//! `ws://127.0.0.1:8080/v1`) and `QR_REDIS_URL` (default
//! `redis://127.0.0.1:6379`) pointing at a hub + its Redis. `QR_REQUIRE_HUB`
//! turns "unreachable" into a hard failure instead of a skip. The tests
//! re-seed `acct-dev`'s device-0 root in that Redis, so point them ONLY at a
//! throwaway stack (never a shared hub).

use std::time::Duration;

use fabric_kit::sealing::SymmetricKey;
use fabric_kit::{
    payload, Delivery, DeviceKeypair, FabricClient, FabricError, GrantorAuthority, PairCredentials,
    PairOutcome, PublishReceipt, Subscription,
};
use message_kit::{decode, encode, messages as v1, Body, Envelope, MAX_ENVELOPE_BYTES};

/// The service type the BenixOS memo wants to carry (the INNER, sealed type).
const STRIP_BOARD: &str = "benixos.strip-board/1";
/// The only `payload_type` the hub ever sees on a sealed frame (P22).
const SENTINEL: &str = "qr.seal/box";
/// A small, binary-unsafe stand-in for a strip-wire frame.
const STRIP_BYTES: &[u8] = &[0x01, 0x00, 0xFF, 0xFE, b's', b't', b'r', b'i', b'p', 0x80];

fn hub_url() -> String {
    std::env::var("QR_HUB_URL").unwrap_or_else(|_| "ws://127.0.0.1:8080/v1".to_string())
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
    let hub = tokio::time::timeout(
        Duration::from_secs(2),
        FabricClient::connect(&hub_url(), "dev-token", "s0-probe"),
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

/// Serializes the tests in this binary: each one re-seeds `acct-dev`'s
/// device-0 root (DEL + SET), which races under cargo's default parallelism.
static SERIAL: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

async fn serial_guard() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

// ---------------------------------------------------------------------------
// Household setup: device-0 (authority root) pairs A and B, then seals a
// household content key to both through the verified roster. Same E0 path as
// tests/live_e1.rs and tests/live_roster.rs, for two devices instead of one.
// ---------------------------------------------------------------------------

/// Seed device-0's root key directly in the hub's own Redis (the existing
/// "device-0 simulation until that service exists" pattern of live_pairing.rs).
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
    kp
}

/// One household member: its pairing credentials, its device signing key (the
/// SDK does not keep it in `PairCredentials`; the claimant holds it), its live
/// signed connection, and its unwrapped copy of the household content key.
struct Member {
    creds: PairCredentials,
    keypair: DeviceKeypair,
    client: FabricClient,
    key: SymmetricKey,
}

impl Member {
    fn id(&self) -> &str {
        &self.creds.device_id
    }
}

struct World {
    account: String,
    root_pubkey: [u8; 32],
    device0: FabricClient,
    device0_key: SymmetricKey,
    a: Member,
    b: Member,
    key_id: [u8; 16],
}

fn device_topic(account: &str, device: &str) -> String {
    format!("account/{account}/device/{device}")
}

async fn pair_claimant(
    device0: &FabricClient,
    device0_kp: &DeviceKeypair,
    label: &str,
) -> (PairCredentials, DeviceKeypair) {
    let (initiated, waiter) = device0
        .pair_initiate(&format!("s0 {label}"))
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

async fn setup() -> World {
    let device0_kp = seed_device_zero_root("acct-dev").await;
    let root_pubkey = device0_kp.public_key_bytes();
    let device0 = FabricClient::connect(&hub_url(), "dev-token", "device-0")
        .await
        .expect("device-0 connects");
    let account = device0.session().account_id.clone();
    // `pair_approve` refuses a client on the default in-memory pin book unless it
    // is opted in by name (XREVIEW-8 P3); this throwaway test accepts the hole.
    let device0 = device0
        .with_pin_book(std::sync::Arc::new(
            fabric_kit::PinBook::in_memory_unsafe_for_approvals(account.clone()),
        ))
        .expect("pin book");

    let (a_creds, a_kp) = pair_claimant(&device0, &device0_kp, "s0 device A").await;
    let (b_creds, b_kp) = pair_claimant(&device0, &device0_kp, "s0 device B").await;

    // Fetch BOTH verified roster entries, then seal one content key to both.
    let ids = [a_creds.device_id.clone(), b_creds.device_id.clone()];
    let fetched = device0
        .fetch_roster(&ids, &root_pubkey)
        .await
        .expect("fetch_roster");
    assert_eq!(fetched.entries.len(), 2, "both devices in the roster");
    let authority_root = fetched.effective_authority_root_pubkey;
    let entries: Vec<_> = fetched.entries.into_values().collect();
    let key_bytes = [0x5Au8; 32];
    let key_id = [0x0Bu8; 16];
    let sealed = device0
        .seal_to_devices(
            &device0_kp,
            &SymmetricKey::from_bytes(key_bytes),
            key_id,
            0,
            &authority_root,
            &entries,
        )
        .expect("seal content key to the roster");

    // Each member connects with PoP (connect_signed) and unwraps ITS OWN grant
    // with ITS OWN sealing key; neither is handed the key out of band.
    let mut members = Vec::new();
    for (creds, kp) in [(a_creds, a_kp), (b_creds, b_kp)] {
        let client = FabricClient::connect_signed(
            &hub_url(),
            &creds.bearer_token,
            &creds.device_id,
            &account,
            &kp,
        )
        .await
        .expect("paired device connects with PoP");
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
        assert_eq!(key.to_bytes(), key_bytes);
        members.push(Member {
            creds,
            keypair: kp,
            client,
            key,
        });
    }
    let b = members.pop().unwrap();
    let a = members.pop().unwrap();
    World {
        account,
        root_pubkey: authority_root,
        device0,
        device0_key: SymmetricKey::from_bytes(key_bytes),
        a,
        b,
        key_id,
    }
}

// ---------------------------------------------------------------------------
// Sealed + EPHEMERAL send, and a STRICT receive.
// ---------------------------------------------------------------------------

/// Seal `plaintext` (with inner `payload_type`) for `topic` as `sender_id` and
/// publish it `EPHEMERAL`. The SDK has no sealed+ephemeral call (see module
/// docs); this is the public-API composition of the two halves.
async fn send_sealed_ephemeral(
    from: &FabricClient,
    sender_id: &str,
    topic: &str,
    key: &SymmetricKey,
    key_id: [u8; 16],
    payload_type: &str,
    plaintext: &[u8],
) -> PublishReceipt {
    let frame = payload::encode_frame_with_payload_type(
        key,
        key_id,
        topic,
        sender_id,
        payload_type,
        plaintext,
    )
    .expect("seal frame");
    from.publish_no_retain(topic, frame, Some(SENTINEL.to_string()))
        .await
        .expect("publish_no_retain")
}

/// What a receiver that cares MUST do. `Subscription::decrypt_if_sealed`
/// returns an UNSEALED delivery unchanged (`Ok`), so a bare call accepts
/// plaintext injected by any account member. This requires the sentinel,
/// decrypts, and requires the expected inner type.
fn open_strict(
    sub: &Subscription,
    d: Delivery,
    key: &SymmetricKey,
    expect_type: &str,
) -> Result<Vec<u8>, String> {
    if d.payload_type.as_deref() != Some(SENTINEL) {
        return Err(format!("not sealed (outer type {:?})", d.payload_type));
    }
    let opened = sub.decrypt_if_sealed(d, key).map_err(|e| e.to_string())?;
    if opened.payload_type.as_deref() != Some(expect_type) {
        return Err(format!("unexpected inner type {:?}", opened.payload_type));
    }
    Ok(opened.payload)
}

async fn recv(sub: &mut Subscription, secs: u64) -> Option<Delivery> {
    tokio::time::timeout(Duration::from_secs(secs), sub.next())
        .await
        .ok()
        .flatten()
}

async fn expect_silence(sub: &mut Subscription, what: &str) {
    if let Some(d) = recv(sub, 2).await {
        panic!(
            "{what}: unexpected delivery on {} from {}",
            d.topic, d.sender_device_id
        );
    }
}

// ---------------------------------------------------------------------------
// A tiny raw session: the SDK has no TCatchUp call.
// ---------------------------------------------------------------------------

struct RawSession {
    tx: Box<dyn fabric_kit::transport::TransportTx>,
    rx: Box<dyn fabric_kit::transport::TransportRx>,
    next_tag: u32,
}

impl RawSession {
    async fn request(&mut self, body: Body) -> Body {
        let tag = self.next_tag;
        self.next_tag += 1;
        let frame = encode(&Envelope {
            tag,
            body: Some(body),
        })
        .expect("encode")
        .to_vec();
        self.tx.send(frame).await.expect("send");
        loop {
            let bytes = tokio::time::timeout(Duration::from_secs(5), self.rx.recv())
                .await
                .expect("raw reply in time")
                .expect("raw stream open")
                .expect("raw frame ok");
            let env = decode(bytes.as_slice(), MAX_ENVELOPE_BYTES).expect("decode");
            if env.tag == tag {
                return env.body.expect("body");
            }
            // Unsolicited pushes (DDeliver / DPresence) carry other tags.
        }
    }

    /// Connect as a paired member, WITH proof of possession (mirrors the SDK's
    /// own `connect_signed` message: challenge || account || device_id).
    async fn connect_signed(m: &Member, account: &str) -> Self {
        let (tx, rx) = fabric_kit::transport::ws_connect(&hub_url())
            .await
            .expect("ws connect");
        let mut s = RawSession {
            tx,
            rx,
            next_tag: 1,
        };
        let challenge = match s
            .request(Body::TVersion(v1::TVersion {
                version: fabric_kit::PROTOCOL_VERSION.to_string(),
                max_envelope_size: 0,
            }))
            .await
        {
            Body::RVersion(v) => v.hello_challenge,
            other => panic!("expected RVersion, got {other:?}"),
        };
        assert!(
            !challenge.is_empty(),
            "hub issued no PoP challenge: connect_signed would silently be bearer-only"
        );
        let mut msg = challenge;
        msg.extend_from_slice(account.as_bytes());
        msg.extend_from_slice(m.id().as_bytes());
        let sig = m.keypair.sign(&msg).to_vec();
        match s
            .request(Body::THello(v1::THello {
                auth: Some(v1::t_hello::Auth::BearerToken(m.creds.bearer_token.clone())),
                device_id: m.id().to_string(),
                resume_token: None,
                client_info: None,
                device_key_signature: sig,
            }))
            .await
        {
            Body::RHello(_) => s,
            other => panic!("expected RHello, got {other:?}"),
        }
    }

    /// Subscribe to `topic`, then `TCatchUp` from `since_ms`; return the
    /// message ids the hub replays.
    async fn catchup_ids(&mut self, topic: &str, since_ms: i64) -> Vec<String> {
        let sub_id = match self
            .request(Body::TSubscribe(v1::TSubscribe {
                topic: topic.to_string(),
            }))
            .await
        {
            Body::RSubscribe(r) => r.subscription_id,
            other => panic!("expected RSubscribe, got {other:?}"),
        };
        match self
            .request(Body::TCatchup(v1::TCatchUp {
                subscription_id: sub_id,
                since_ms,
                limit: 100,
            }))
            .await
        {
            Body::RCatchup(r) => r.deliveries.into_iter().map(|d| d.message_id).collect(),
            other => panic!("expected RCatchup, got {other:?}"),
        }
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn hub_code(e: &FabricError) -> Option<i32> {
    match e {
        FabricError::Hub { code, .. } => Some(*code),
        _ => None,
    }
}

const AUTH_INVALID: i32 = 2;
const TOPIC_UNAUTHORIZED: i32 = 21;

// ---------------------------------------------------------------------------
// 1. The exchange.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ephemeral_sealed_exchange_between_two_paired_devices_stamps_sender_and_leaves_no_catchup()
{
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_a = device_topic(&w.account, w.a.id());
    let topic_b = device_topic(&w.account, w.b.id());
    eprintln!(
        "hub facts: server_version={:?} max_envelope_size={} protocol={}",
        w.a.client.session().server_version,
        w.a.client.session().max_envelope_size,
        w.a.client.session().negotiated_protocol_version
    );

    // Each device listens on its OWN device topic (the only one it may).
    let mut sub_a = w.a.client.subscribe(&topic_a).await.expect("A subscribes");
    let mut sub_b = w.b.client.subscribe(&topic_b).await.expect("B subscribes");

    // A -> B
    let t0 = now_ms() - 5_000;
    let r_ab = send_sealed_ephemeral(
        &w.a.client,
        w.a.id(),
        &topic_b,
        &w.a.key,
        w.key_id,
        STRIP_BOARD,
        STRIP_BYTES,
    )
    .await;
    let d = recv(&mut sub_b, 3).await.expect("B receives A's message");
    assert_eq!(d.message_id, r_ab.message_id);
    assert_eq!(d.topic, topic_b);
    // The hub stamps the sender; it is not in the payload.
    assert_eq!(d.sender_device_id, w.a.id(), "hub-stamped sender is A");
    assert_eq!(d.sender_account_id, w.account);
    // The hub saw only the sentinel; the service type is inside the seal.
    assert_eq!(d.payload_type.as_deref(), Some(SENTINEL));
    assert!(!d
        .payload
        .windows(STRIP_BYTES.len())
        .any(|win| win == STRIP_BYTES));
    let plain = open_strict(&sub_b, d, &w.b.key, STRIP_BOARD).expect("B opens A's frame");
    assert_eq!(plain, STRIP_BYTES);

    // B -> A
    let r_ba = send_sealed_ephemeral(
        &w.b.client,
        w.b.id(),
        &topic_a,
        &w.b.key,
        w.key_id,
        STRIP_BOARD,
        b"reply from B",
    )
    .await;
    let d = recv(&mut sub_a, 3).await.expect("A receives B's message");
    assert_eq!(d.message_id, r_ba.message_id);
    assert_eq!(d.sender_device_id, w.b.id(), "hub-stamped sender is B");
    let plain = open_strict(&sub_a, d, &w.a.key, STRIP_BOARD).expect("A opens B's frame");
    assert_eq!(plain, b"reply from B");

    // Catch-up on each receiver's device topic is EMPTY for the ephemeral
    // messages (raw TCatchUp; the SDK has no such call).
    let mut raw_b = RawSession::connect_signed(&w.b, &w.account).await;
    let mut raw_a = RawSession::connect_signed(&w.a, &w.account).await;
    assert_eq!(
        raw_b.catchup_ids(&topic_b, t0).await,
        Vec::<String>::new(),
        "ephemeral A->B must not be in B's catch-up"
    );
    assert_eq!(
        raw_a.catchup_ids(&topic_a, t0).await,
        Vec::<String>::new(),
        "ephemeral B->A must not be in A's catch-up"
    );

    // Positive control: the SAME sealed frame published RETAINED (plain
    // `publish`) IS replayed, so the empty result above is the hub honouring
    // EPHEMERAL, not a broken catch-up path.
    let frame = payload::encode_frame_with_payload_type(
        &w.a.key,
        w.key_id,
        &topic_b,
        w.a.id(),
        STRIP_BOARD,
        STRIP_BYTES,
    )
    .unwrap();
    let control =
        w.a.client
            .publish(&topic_b, frame, Some(SENTINEL.to_string()))
            .await
            .expect("retained control publish");
    let _ = recv(&mut sub_b, 3).await.expect("control delivered live");
    assert_eq!(
        raw_b.catchup_ids(&topic_b, t0).await,
        vec![control.message_id],
        "only the retained control message is replayed; the ephemeral one is not"
    );
}

// ---------------------------------------------------------------------------
// 2. Only the addressed device gets it.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn device_topic_delivery_reaches_only_the_addressed_device() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_a = device_topic(&w.account, w.a.id());
    let topic_b = device_topic(&w.account, w.b.id());

    // device-0 is a third household device on the same account: it listens on
    // its own device topic AND on the account broadcast topic.
    let topic_0 = device_topic(&w.account, "device-0");
    let broadcast = format!("account/{}/broadcast", w.account);
    let mut sub_0 = w.device0.subscribe(&topic_0).await.expect("device-0 own");
    let mut sub_0_bc = w.device0.subscribe(&broadcast).await.expect("broadcast");
    let mut sub_a = w.a.client.subscribe(&topic_a).await.expect("A own");
    let mut sub_b = w.b.client.subscribe(&topic_b).await.expect("B own");

    // No other device may even listen on B's topic (QR-116).
    let err = match w.device0.subscribe(&topic_b).await {
        Ok(_) => panic!("device-0 must not subscribe to B's device topic"),
        Err(e) => e,
    };
    assert_eq!(hub_code(&err), Some(TOPIC_UNAUTHORIZED), "{err:?}");
    let err = match w.a.client.subscribe(&topic_b).await {
        Ok(_) => panic!("A must not subscribe to B's device topic"),
        Err(e) => e,
    };
    assert_eq!(hub_code(&err), Some(TOPIC_UNAUTHORIZED), "{err:?}");

    // A -> B: only B gets it.
    send_sealed_ephemeral(
        &w.a.client,
        w.a.id(),
        &topic_b,
        &w.a.key,
        w.key_id,
        STRIP_BOARD,
        STRIP_BYTES,
    )
    .await;
    let d = recv(&mut sub_b, 3).await.expect("B receives");
    assert_eq!(d.sender_device_id, w.a.id());
    expect_silence(&mut sub_a, "sender's own device topic").await;
    expect_silence(&mut sub_0, "third device's own topic").await;
    expect_silence(&mut sub_0_bc, "account broadcast topic").await;
}

// ---------------------------------------------------------------------------
// 3. Unknown / unpaired clients.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unknown_and_unpaired_clients_are_refused_or_cannot_produce_an_accepted_frame() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_a = device_topic(&w.account, w.a.id());
    let topic_b = device_topic(&w.account, w.b.id());
    let mut sub_a = w.a.client.subscribe(&topic_a).await.expect("A own");
    let mut sub_b = w.b.client.subscribe(&topic_b).await.expect("B own");

    // R1: a client with a credential the hub does not know is refused at Hello.
    let err = match FabricClient::connect(&hub_url(), "not-a-real-token", "s0-stranger").await {
        Ok(_) => panic!("unknown bearer token must be refused"),
        Err(e) => e,
    };
    assert_eq!(hub_code(&err), Some(AUTH_INVALID), "{err:?}");

    // R2: a client that holds the account token but NOT A's device key cannot
    // claim A's device id WHEN it presents a PoP signature (it cannot sign).
    let err = match FabricClient::connect_signed(
        &hub_url(),
        &w.b.creds.bearer_token,
        w.a.id(),
        &w.account,
        &DeviceKeypair::generate(),
    )
    .await
    {
        Ok(_) => panic!("a wrong device key must fail PoP"),
        Err(e) => e,
    };
    assert_eq!(hub_code(&err), Some(AUTH_INVALID), "{err:?}");

    // R3: an UNPAIRED device id, using the account's bearer token, IS admitted
    // by the hub (bearer-only; see characterize_* below). What it gets:
    let t = FabricClient::connect(&hub_url(), "dev-token", "s0-unpaired")
        .await
        .expect("hub admits an unpaired device id on the account token");
    //   - it cannot listen on a paired device's topic
    let err = match t.subscribe(&topic_a).await {
        Ok(_) => panic!("unpaired device must not subscribe to A's topic"),
        Err(e) => e,
    };
    assert_eq!(hub_code(&err), Some(TOPIC_UNAUTHORIZED), "{err:?}");
    //   - it is not in the verified roster
    match w
        .a
        .client
        .fetch_roster(&["s0-unpaired".to_string()], &w.root_pubkey)
        .await
    {
        Ok(f) => assert!(!f.entries.contains_key("s0-unpaired"), "{:?}", f.entries),
        Err(e) => eprintln!("fetch_roster for an unknown device -> Err({e}) (also a refusal)"),
    }

    // R4: it CAN publish to B's device topic (the hub allows any account
    // device to target any sibling, `hub/src/topic.rs:can_publish`). The hub
    // stamps the intruder's own id. The defence is the seal, not the hub:
    //   (a) plaintext with the right inner type -> B must reject (not sealed)
    t.publish_no_retain(
        &topic_b,
        STRIP_BYTES.to_vec(),
        Some(STRIP_BOARD.to_string()),
    )
    .await
    .expect("hub accepts the intruder's plaintext publish");
    let d = recv(&mut sub_b, 3).await.expect("B receives the injection");
    assert_eq!(d.sender_device_id, "s0-unpaired", "hub stamps the intruder");
    assert!(open_strict(&sub_b, d.clone(), &w.b.key, STRIP_BOARD).is_err());
    //   FOOTGUN: the SDK's own helper happily returns it as Ok, untouched.
    let lax = sub_b
        .decrypt_if_sealed(d, &w.b.key)
        .expect("decrypt_if_sealed passes unsealed deliveries through");
    assert_eq!(lax.payload, STRIP_BYTES, "lax receive accepted plaintext");

    //   (b) sentinel + a frame sealed under the intruder's OWN key -> AEAD fails
    let own_key = SymmetricKey::from_bytes([0xC3u8; 32]);
    send_sealed_ephemeral(
        &t,
        "s0-unpaired",
        &topic_b,
        &own_key,
        [0u8; 16],
        STRIP_BOARD,
        STRIP_BYTES,
    )
    .await;
    let d = recv(&mut sub_b, 3).await.expect("B receives forgery (b)");
    assert!(open_strict(&sub_b, d, &w.b.key, STRIP_BOARD).is_err());

    //   (c) replay: A's genuine sealed frame, republished verbatim by the
    //   intruder. The hub re-stamps the sender, and the sender id is bound
    //   into the frame's AAD, so B refuses it.
    send_sealed_ephemeral(
        &w.a.client,
        w.a.id(),
        &topic_b,
        &w.a.key,
        w.key_id,
        STRIP_BOARD,
        STRIP_BYTES,
    )
    .await;
    let genuine = recv(&mut sub_b, 3).await.expect("B receives genuine");
    assert!(open_strict(&sub_b, genuine.clone(), &w.b.key, STRIP_BOARD).is_ok());
    t.publish_no_retain(
        &topic_b,
        genuine.payload.clone(),
        Some(SENTINEL.to_string()),
    )
    .await
    .expect("intruder republishes");
    let replay = recv(&mut sub_b, 3).await.expect("B receives replay");
    assert_eq!(replay.sender_device_id, "s0-unpaired");
    assert!(
        open_strict(&sub_b, replay, &w.b.key, STRIP_BOARD).is_err(),
        "sender id in the AAD must defeat a re-stamped replay"
    );

    // Nothing leaked to A throughout.
    expect_silence(&mut sub_a, "A's device topic").await;
}

// ---------------------------------------------------------------------------
// 4. Characterization of what the memo assumed away.
// ---------------------------------------------------------------------------

/// PINS CURRENT BEHAVIOUR (a gap, not a feature). The hub verifies device
/// proof-of-possession only when the client volunteers a signature
/// (`hub/src/session.rs:307-325`; `hub/src/conn.rs` computes the key lookup
/// only `if !th.device_key_signature.is_empty()`). A paired device's bearer
/// token authenticates the ACCOUNT, not the device. So device B can connect as
/// device A's id with no signature, receive A's device-topic traffic, and
/// publish with the hub stamping `sender_device_id = A`. The household content
/// key (which B legitimately holds) then makes the forgery open cleanly at a
/// third device. Memo section 4 item 2 ("PoP mandatory, no bearer-only
/// fallback") is NOT achievable against this hub as shipped.
#[tokio::test]
async fn characterize_unsigned_connect_as_another_paired_device_is_admitted_and_forges_sender() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_a = device_topic(&w.account, w.a.id());
    let topic_0 = device_topic(&w.account, "device-0");
    let mut sub_a_real = w.a.client.subscribe(&topic_a).await.expect("A own");
    let mut sub_0 = w.device0.subscribe(&topic_0).await.expect("device-0 own");

    // B presents ITS OWN token and A's id, with no signature.
    let impostor = FabricClient::connect(&hub_url(), &w.b.creds.bearer_token, w.a.id())
        .await
        .expect("(gap) hub admits an unsigned session claiming A's device id");

    // (1) It may listen on A's device topic, alongside the real A.
    let mut sub_a_impostor = impostor
        .subscribe(&topic_a)
        .await
        .expect("(gap) impostor subscribes to A's topic");
    let frame = payload::encode_frame_with_payload_type(
        &w.device0_key,
        w.key_id,
        &topic_a,
        "device-0",
        STRIP_BOARD,
        b"for A only",
    )
    .unwrap();
    w.device0
        .publish_no_retain(&topic_a, frame, Some(SENTINEL.to_string()))
        .await
        .unwrap();
    assert!(recv(&mut sub_a_real, 3).await.is_some(), "real A gets it");
    assert!(
        recv(&mut sub_a_impostor, 3).await.is_some(),
        "(gap) the impostor gets a copy of A's traffic too"
    );

    // (2) Its publishes are stamped as A, and a frame sealed with B's valid
    // household key and A's id in the AAD opens at device-0 as "from A".
    let forged = payload::encode_frame_with_payload_type(
        &w.b.key,
        w.key_id,
        &topic_0,
        w.a.id(),
        STRIP_BOARD,
        b"forged as A",
    )
    .unwrap();
    impostor
        .publish_no_retain(&topic_0, forged, Some(SENTINEL.to_string()))
        .await
        .unwrap();
    let d = recv(&mut sub_0, 3).await.expect("device-0 receives");
    assert_eq!(d.sender_device_id, w.a.id(), "(gap) hub stamped A");
    let plain = open_strict(&sub_0, d, &w.device0_key, STRIP_BOARD).expect("opens cleanly");
    assert_eq!(plain, b"forged as A");
}
