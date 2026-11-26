//! S1a (BenixOS network-transparent Venue plan): the fabric-kit primitives S0
//! found missing, proven against a REAL `quickring/hub` over a real Redis.
//!
//! 1. `publish_encrypted_typed_no_retain` / `publish_encrypted_no_retain`:
//!    sealed AND `EPHEMERAL`, no hand-stamped sentinel.
//! 2. `FabricClient::catch_up` (`TCatchUp`): what a reconnecting device would
//!    be replayed, asserted through the SDK instead of a hand-rolled session.
//! 3. `FabricClient::raw_frames` + `raw::RawFrame`: a caller-framed envelope
//!    on the hub session, byte for byte, with the tag partition in force.
//!    Also the sealed carriage of a message-kit frame (the Hearth provider's
//!    path), where no hub-session tag is shared with message-kit at all.
//! 4. `Subscription::open_strict`: refuses what the hub lets through. The
//!    difference from the unchanged `decrypt_if_sealed` is asserted.
//!
//! Sender authentication is NOT built into `open_strict` (it stays as it is).
//! S1c added `Subscription::open_authenticated`; the S1a `#[ignore]`d marker is
//! now `sender_check_plugs_in_at_open_authenticated` and passes. The full
//! hostile suite is `tests/live_hearth_signed_frames.rs`.
//!
//! The household setup below is a copy of `live_hearth_device_topics.rs`'s,
//! trimmed to what these tests use, so that S0's test file stays untouched.
//!
//! Requires `QR_HUB_URL` (default `ws://127.0.0.1:8080/v1`) and `QR_REDIS_URL`
//! (default `redis://127.0.0.1:6379`); `QR_REQUIRE_HUB` makes "unreachable" a
//! failure. The tests re-seed `acct-dev`'s device-0 root in that Redis, so
//! point them ONLY at a throwaway stack.

use std::time::Duration;

use fabric_kit::raw::{is_raw_tag, SESSION_TAG_MIN};
use fabric_kit::sealing::SymmetricKey;
use fabric_kit::{
    payload, Delivery, DeviceKeypair, FabricClient, GrantorAuthority, PairCredentials, PairOutcome,
    RawFrame, StrictOpenError, Subscription, WireDirection,
};
use message_kit::{encode, messages as v1, Body, Envelope};

/// The service type the BenixOS memo wants to carry (the INNER, sealed type).
const STRIP_BOARD: &str = "benixos.strip-board/1";
/// The only `payload_type` the hub ever sees on a sealed frame (P22).
const SENTINEL: &str = "qr.seal/box";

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

/// Whether the hub under test requires a signed Hello. Set `QR_REQUIRE_DEVICE_POP=1`
/// in the test environment when the hub is started with it (XREVIEW-6 F6): the
/// bearer-only impostors below are then refused at Hello, which is layer A of
/// the Hearth sender-authentication design doing its job, and the receiver-side
/// assertions that need an admitted impostor are exercised by the run with the
/// setting off (and by the unit tests).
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

/// One household member: its pairing credentials, its device signing key (the
/// SDK does not keep it in `PairCredentials`; the claimant holds it), its live
/// signed connection, and its unwrapped copy of the household content key.
struct Member {
    creds: PairCredentials,
    /// The device's identity key (the sender-signature tests sign with it).
    identity: DeviceKeypair,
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
    /// Shared so a `ClientRoster` can fetch through it (S1c).
    device0: std::sync::Arc<FabricClient>,
    authority_root: [u8; 32],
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
    let device0 = std::sync::Arc::new(
        FabricClient::connect_signed(&hub_url(), "dev-token", "device-0", "acct-dev", &device0_kp)
            .await
            .expect("device-0 connects")
            // `pair_approve` refuses the default in-memory pin book unless it is
            // opted in by name (XREVIEW-8 P3); this throwaway test accepts the hole.
            .with_pin_book(std::sync::Arc::new(
                fabric_kit::PinBook::in_memory_unsafe_for_approvals("acct-dev"),
            ))
            .expect("pin book"),
    );
    let account = device0.session().account_id.clone();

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
            identity: kp,
            client,
            key,
        });
    }
    let b = members.pop().unwrap();
    let a = members.pop().unwrap();
    World {
        account,
        device0,
        authority_root,
        device0_key: SymmetricKey::from_bytes(key_bytes),
        a,
        b,
        key_id,
    }
}

// ---------------------------------------------------------------------------
// Small helpers.
// ---------------------------------------------------------------------------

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

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn ids(page: &fabric_kit::CatchUp) -> Vec<String> {
    page.deliveries
        .iter()
        .map(|d| d.message_id.clone())
        .collect()
}

const STRIP_BYTES: &[u8] = &[0x01, 0x00, 0xFF, 0xFE, b's', b't', b'r', b'i', b'p', 0x80];

// ---------------------------------------------------------------------------
// 1 + 2 + 4. Sealed AND ephemeral publish; catch-up; strict open.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sealed_ephemeral_publish_opens_strict_and_is_absent_from_catch_up() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_b = device_topic(&w.account, w.b.id());
    let mut sub_b = w.b.client.subscribe(&topic_b).await.expect("B subscribes");
    let t0 = now_ms() - 5_000;

    // The new call: sealed + EPHEMERAL in one step, typed.
    let r = w
        .a
        .client
        .publish_encrypted_typed_no_retain(&topic_b, &w.a.key, w.key_id, STRIP_BOARD, STRIP_BYTES)
        .await
        .expect("sealed ephemeral publish");
    let d = recv(&mut sub_b, 3).await.expect("B receives it live");
    assert_eq!(d.message_id, r.message_id);
    assert_eq!(d.sender_device_id, w.a.id(), "hub-stamped sender is A");
    assert_eq!(
        d.payload_type.as_deref(),
        Some(SENTINEL),
        "hub sees only the sentinel"
    );
    assert!(!d
        .payload
        .windows(STRIP_BYTES.len())
        .any(|win| win == STRIP_BYTES));
    let opened = sub_b.open_strict(d, &w.b.key).expect("strict open");
    assert_eq!(opened.payload, STRIP_BYTES);
    assert_eq!(opened.payload_type.as_deref(), Some(STRIP_BOARD));

    // The untyped sibling is also ephemeral. Strict refuses it (no inner
    // type); the unchanged decrypt_if_sealed still opens it.
    let r2 =
        w.a.client
            .publish_encrypted_no_retain(&topic_b, &w.a.key, w.key_id, b"untyped")
            .await
            .expect("untyped sealed ephemeral publish");
    let d = recv(&mut sub_b, 3)
        .await
        .expect("B receives the untyped one");
    assert_eq!(d.message_id, r2.message_id);
    assert!(matches!(
        sub_b.open_strict(d.clone(), &w.b.key),
        Err(StrictOpenError::NoInnerType)
    ));
    assert_eq!(
        sub_b
            .decrypt_if_sealed(d, &w.b.key)
            .expect("legacy open")
            .payload,
        b"untyped"
    );

    // What a device would be replayed on reconnect: nothing.
    let page =
        w.b.client
            .catch_up(&sub_b, t0, 100)
            .await
            .expect("catch_up");
    assert_eq!(
        ids(&page),
        Vec::<String>::new(),
        "ephemeral must not be replayed"
    );
    assert!(!page.has_more);

    // Positive control: the RETAINED sealed publish IS replayed, and the
    // replayed delivery opens strict (sender stamp and topic still bind).
    let control =
        w.a.client
            .publish_encrypted_typed(&topic_b, &w.a.key, w.key_id, STRIP_BOARD, b"kept")
            .await
            .expect("retained control");
    let _ = recv(&mut sub_b, 3).await.expect("control delivered live");
    let page =
        w.b.client
            .catch_up(&sub_b, t0, 100)
            .await
            .expect("catch_up");
    assert_eq!(ids(&page), vec![control.message_id.clone()]);
    assert!(page.server_time_ms > 0);
    let replayed = page.deliveries.into_iter().next().unwrap();
    assert_eq!(replayed.sender_device_id, w.a.id());
    let opened = sub_b
        .open_strict(replayed, &w.b.key)
        .expect("open replayed");
    assert_eq!(opened.payload, b"kept");
}

#[tokio::test]
async fn ephemeral_to_a_device_with_no_live_subscription_is_lost_and_retained_is_replayed() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_b = device_topic(&w.account, w.b.id());
    let t0 = now_ms() - 5_000;

    // B has NOT subscribed yet. The publisher still gets a receipt.
    let lost =
        w.a.client
            .publish_encrypted_typed_no_retain(&topic_b, &w.a.key, w.key_id, STRIP_BOARD, b"lost")
            .await
            .expect("publisher gets a receipt even though nobody is listening");
    let kept =
        w.a.client
            .publish_encrypted_typed(&topic_b, &w.a.key, w.key_id, STRIP_BOARD, b"kept")
            .await
            .expect("retained publish");

    // B comes online: subscribe, then catch up.
    let mut sub_b = w.b.client.subscribe(&topic_b).await.expect("B subscribes");
    expect_silence(&mut sub_b, "a fresh subscription replays nothing live").await;
    let page =
        w.b.client
            .catch_up(&sub_b, t0, 100)
            .await
            .expect("catch_up");
    assert_eq!(
        ids(&page),
        vec![kept.message_id],
        "only the retained one survives"
    );
    assert!(!ids(&page).contains(&lost.message_id));
}

#[tokio::test]
async fn catch_up_pages_with_limit_and_since() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_b = device_topic(&w.account, w.b.id());
    let t0 = now_ms() - 5_000;
    let mut sent = Vec::new();
    for i in 0..3u8 {
        let r =
            w.a.client
                .publish_encrypted_typed(&topic_b, &w.a.key, w.key_id, STRIP_BOARD, &[i])
                .await
                .expect("retained publish");
        sent.push(r.message_id);
        // Distinct server timestamps, so `since_ms` can split them.
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let sub_b = w.b.client.subscribe(&topic_b).await.expect("B subscribes");

    let all = w.b.client.catch_up(&sub_b, t0, 100).await.expect("all");
    assert_eq!(ids(&all), sent, "all three, in publish order");
    assert!(!all.has_more);

    let first = w.b.client.catch_up(&sub_b, t0, 2).await.expect("page 1");
    assert_eq!(first.deliveries.len(), 2);
    assert!(first.has_more, "a third remains");
    let cursor = first.deliveries[1].server_time_ms;
    let rest =
        w.b.client
            .catch_up(&sub_b, cursor, 100)
            .await
            .expect("page 2");
    assert_eq!(ids(&rest), vec![sent[2].clone()]);
    assert!(!rest.has_more);
}

#[tokio::test]
async fn strict_open_refuses_what_the_hub_lets_through_and_decrypt_if_sealed_does_not() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_b = device_topic(&w.account, w.b.id());
    let mut sub_b = w.b.client.subscribe(&topic_b).await.expect("B subscribes");

    // An unpaired client on the account token (S0: the hub admits it) can
    // publish to B's device topic.
    let Some(intruder) = bearer_only("dev-token", "s1a-intruder").await else {
        return; // required mode: refused at Hello (layer A)
    };

    // (a) plaintext that even claims the right service type.
    intruder
        .publish_no_retain(&topic_b, b"plaintext".to_vec(), Some(STRIP_BOARD.into()))
        .await
        .expect("hub accepts plaintext to a sibling topic");
    let d = recv(&mut sub_b, 3).await.expect("B receives it");
    let old = sub_b.decrypt_if_sealed(d.clone(), &w.b.key);
    assert_eq!(
        old.expect("decrypt_if_sealed passes unsealed through (unchanged)")
            .payload,
        b"plaintext"
    );
    match sub_b.open_strict(d, &w.b.key) {
        Err(StrictOpenError::NotSealed { outer_payload_type }) => {
            assert_eq!(outer_payload_type.as_deref(), Some(STRIP_BOARD))
        }
        other => panic!("strict must refuse unsealed plaintext, got {other:?}"),
    }

    // (b) sealed under a key the household does not hold.
    let wrong = SymmetricKey::from_bytes([0xEE; 32]);
    let frame = payload::encode_frame_with_payload_type(
        &wrong,
        w.key_id,
        &topic_b,
        "s1a-intruder",
        STRIP_BOARD,
        b"x",
    )
    .unwrap();
    intruder
        .publish_no_retain(&topic_b, frame, Some(SENTINEL.into()))
        .await
        .unwrap();
    let d = recv(&mut sub_b, 3).await.expect("B receives it");
    assert!(matches!(
        sub_b.open_strict(d, &w.b.key),
        Err(StrictOpenError::Decrypt(_))
    ));

    // (c) A's genuine sealed frame, replayed verbatim by the intruder: the
    // hub re-stamps the sender, and the sender id is in the frame's AAD.
    let genuine = payload::encode_frame_with_payload_type(
        &w.a.key,
        w.key_id,
        &topic_b,
        w.a.id(),
        STRIP_BOARD,
        b"from A",
    )
    .unwrap();
    intruder
        .publish_no_retain(&topic_b, genuine, Some(SENTINEL.into()))
        .await
        .unwrap();
    let d = recv(&mut sub_b, 3).await.expect("B receives it");
    assert_eq!(d.sender_device_id, "s1a-intruder");
    assert!(matches!(
        sub_b.open_strict(d, &w.b.key),
        Err(StrictOpenError::Decrypt(_))
    ));
}

// ---------------------------------------------------------------------------
// 3. Raw frames on the hub session, and sealed carriage of a framed envelope.
// ---------------------------------------------------------------------------

fn framed(tag: u32, body: Body) -> Vec<u8> {
    encode(&Envelope {
        tag,
        body: Some(body),
    })
    .expect("encode")
    .to_vec()
}

fn t_publish(topic: &str, payload: &[u8], ty: &str) -> Body {
    Body::TPublish(v1::TPublish {
        topic: topic.to_string(),
        payload: payload.to_vec(),
        client_message_id: None,
        payload_type: Some(ty.to_string()),
        retention_class: v1::RetentionClass::Ephemeral as i32,
        retention_key: None,
    })
}

#[tokio::test]
async fn raw_channel_round_trips_beside_sdk_traffic_with_the_tag_partition_in_force() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_b = device_topic(&w.account, w.b.id());
    let mut sub_b = w.b.client.subscribe(&topic_b).await.expect("B subscribes");

    let mut tap = w.a.client.wire_events();
    let mut raw = w.a.client.raw_frames().expect("claim raw channel");
    assert!(
        w.a.client.raw_frames().is_err(),
        "one raw channel per session"
    );

    // A raw TPublish on tag 7 and an SDK publish, in flight together.
    let raw_pub = framed(
        7,
        t_publish(&topic_b, b"unsealed raw", "benixos.raw-probe/1"),
    );
    let (_, sdk) = tokio::join!(
        async {
            raw.send(RawFrame::parse(raw_pub).unwrap())
                .await
                .expect("raw send")
        },
        w.a.client.publish_no_retain(
            &topic_b,
            b"sdk".to_vec(),
            Some("benixos.sdk-probe/1".into())
        )
    );
    let sdk = sdk.expect("SDK publish resolves on its own reply");

    let reply = tokio::time::timeout(Duration::from_secs(3), raw.recv())
        .await
        .expect("raw reply in time")
        .expect("raw channel open");
    assert_eq!(reply.tag(), 7);
    assert_eq!(reply.type_name(), "RPublish");
    let raw_receipt = match message_kit::decode(reply.as_bytes(), message_kit::MAX_ENVELOPE_BYTES)
        .unwrap()
        .body
    {
        Some(Body::RPublish(r)) => r,
        other => panic!("expected RPublish, got {other:?}"),
    };
    assert_ne!(raw_receipt.message_id, sdk.message_id);

    // B got both; the raw one is plaintext (the hub reads raw frames), so
    // the strict open refuses it.
    let mut got = Vec::new();
    for _ in 0..2 {
        got.push(recv(&mut sub_b, 3).await.expect("delivery"));
    }
    let raw_d = got
        .iter()
        .find(|d| d.message_id == raw_receipt.message_id)
        .expect("the raw publish was delivered")
        .clone();
    assert_eq!(raw_d.payload, b"unsealed raw");
    assert_eq!(raw_d.sender_device_id, w.a.id());
    assert!(matches!(
        sub_b.open_strict(raw_d, &w.b.key),
        Err(StrictOpenError::NotSealed { .. })
    ));

    // A hub error comes back on the raw tag, not to an SDK waiter.
    raw.send(RawFrame::parse(framed(8, t_publish("not//a topic", b"x", "x/1"))).unwrap())
        .await
        .expect("raw send");
    let err = tokio::time::timeout(Duration::from_secs(3), raw.recv())
        .await
        .expect("raw error in time")
        .expect("raw channel open");
    assert_eq!(err.tag(), 8);
    assert_eq!(err.kind(), message_kit::Kind::Error);

    // The partition refuses an SDK-half tag and session control without
    // touching the wire.
    assert!(raw
        .send(RawFrame::parse(framed(SESSION_TAG_MIN, t_publish(&topic_b, b"x", "x/1"))).unwrap())
        .await
        .is_err());
    assert!(raw
        .send(RawFrame::parse(framed(9, Body::THello(v1::THello::default()))).unwrap())
        .await
        .is_err());

    // On the wire: raw frames used raw-range tags (7, 8) and every other
    // outbound request, handshake included, used the SDK's half.
    let mut outbound = Vec::new();
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(300), tap.next()).await {
        if ev.direction == WireDirection::Outbound {
            outbound.push((ev.tag, ev.kind));
        }
    }
    assert!(outbound.contains(&(7, "TPublish")) && outbound.contains(&(8, "TPublish")));
    for (tag, kind) in &outbound {
        if is_raw_tag(*tag) {
            assert!(
                *tag == 7 || *tag == 8,
                "unexpected raw-range tag {tag} ({kind})"
            );
        } else {
            assert!(*tag >= SESSION_TAG_MIN, "{kind} used tag {tag}");
        }
    }
    assert!(
        outbound
            .iter()
            .any(|(t, k)| *k == "THello" && *t >= SESSION_TAG_MIN),
        "the handshake itself was in the SDK half: {outbound:?}"
    );
}

#[tokio::test]
async fn a_message_kit_frame_rides_inside_the_seal_byte_for_byte_with_no_shared_tag() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_b = device_topic(&w.account, w.b.id());
    let mut sub_b = w.b.client.subscribe(&topic_b).await.expect("B subscribes");
    let mut tap = w.a.client.wire_events();

    // A message-kit-style frame: tag 1 (message-kit's own namespace, the
    // number the Router would allocate first), and made non-canonical with an
    // unknown trailing field so a re-encode would change it.
    let mut frame = framed(
        1,
        t_publish("anything", b"inner request", "benixos.strip-board/1"),
    );
    frame.extend_from_slice(&[0x80, 0xFA, 0x01, 0x01]);
    let raw = RawFrame::parse(frame.clone()).expect("a valid envelope");

    w.a.client
        .publish_encrypted_typed_no_retain(
            &topic_b,
            &w.a.key,
            w.key_id,
            STRIP_BOARD,
            raw.as_bytes(),
        )
        .await
        .expect("sealed ephemeral carriage");
    let d = recv(&mut sub_b, 3).await.expect("B receives it");
    let opened = sub_b.open_strict(d, &w.b.key).expect("strict open");
    assert_eq!(opened.payload_type.as_deref(), Some(STRIP_BOARD));
    // The service type routes it; the bytes are exactly what A framed.
    assert_eq!(opened.payload, frame);
    let back = RawFrame::parse(opened.payload).expect("still a valid envelope");
    assert_eq!(back.tag(), 1);

    // The hub-session request that carried it used the SDK's half; message-
    // kit's tag 1 never appeared on the hub WebSocket.
    let mut tags = Vec::new();
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(300), tap.next()).await {
        if ev.direction == WireDirection::Outbound {
            tags.push(ev.tag);
        }
    }
    assert!(
        !tags.is_empty() && tags.iter().all(|t| *t >= SESSION_TAG_MIN),
        "{tags:?}"
    );
    assert!(!tags.contains(&1));
}

// ---------------------------------------------------------------------------
// Sender authentication (S1c): the S1a marker, flipped.
// ---------------------------------------------------------------------------

/// This was the `#[ignore]`d S1a marker (`sender_check_plugs_in_at_open_strict`,
/// which failed by design). It now passes, through the NEW
/// `Subscription::open_authenticated` (`open_strict` is unchanged, and still
/// accepts the unsigned forgery below, which is why a receiver that acts on
/// who sent a frame must not use it).
///
/// S0 characterised that the hub admits a paired device that connects under a
/// sibling's id without a signature, and stamps that id on its publishes. B
/// does that to impersonate A toward device-0; the hub still lets it in, and
/// the RECEIVER now refuses.
#[tokio::test]
async fn sender_check_plugs_in_at_open_authenticated() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_0 = device_topic(&w.account, "device-0");
    let mut sub_0 = w
        .device0
        .subscribe(&topic_0)
        .await
        .expect("device-0 listens");
    let auth_0 = fabric_kit::FrameAuthenticator::new(
        w.account.clone(),
        "device-0",
        Box::new(fabric_kit::ClientRoster::new(
            w.device0.clone(),
            w.authority_root,
        )),
    );

    // B connects under A's id, bearer-only (no device signature).
    let Some(b_as_a) = bearer_only(&w.b.creds.bearer_token, w.a.id()).await else {
        // Required mode: layer A refuses B-as-A, so only the genuine-A control
        // (step 3 below) is left to prove.
        w.a.client
            .publish_signed_typed_no_retain(
                &topic_0,
                &w.a.key,
                w.key_id,
                &w.a.identity,
                STRIP_BOARD,
                b"real",
            )
            .await
            .expect("publish");
        let d = recv(&mut sub_0, 3).await.expect("device-0 receives it");
        let ok = sub_0
            .open_authenticated(d, fabric_kit::DeliveryOrigin::Live, &w.device0_key, &auth_0)
            .await
            .expect("the genuine A passes");
        assert_eq!(ok.sender_device_id, w.a.id());
        return;
    };

    // (1) The unsigned forgery of S1a. The hub stamps A's id, and `open_strict`
    //     still accepts it as from A: this is what S1a documented.
    b_as_a
        .publish_encrypted_typed_no_retain(&topic_0, &w.b.key, w.key_id, STRIP_BOARD, b"forged")
        .await
        .expect("publish");
    let d = recv(&mut sub_0, 3).await.expect("device-0 receives it");
    assert_eq!(d.sender_device_id, w.a.id(), "the hub stamped A's id");
    assert!(
        sub_0
            .open_strict(d.clone(), &w.device0_key)
            .is_ok_and(|o| o.sender_device_id == w.a.id()),
        "open_strict is unchanged: it still takes the stamp at its word"
    );
    // ...and the authenticated path refuses it: no signature at all.
    let verdict = sub_0
        .open_authenticated(d, fabric_kit::DeliveryOrigin::Live, &w.device0_key, &auth_0)
        .await;
    assert!(
        matches!(verdict, Err(fabric_kit::AuthError::Unsigned)),
        "{verdict:?}"
    );

    // (2) The signed forgery: B signs with its own key, A's id is stamped.
    b_as_a
        .publish_signed_typed_no_retain(
            &topic_0,
            &w.b.key,
            w.key_id,
            &w.b.identity,
            STRIP_BOARD,
            b"forged",
        )
        .await
        .expect("publish");
    let d = recv(&mut sub_0, 3).await.expect("device-0 receives it");
    assert_eq!(d.sender_device_id, w.a.id(), "the hub stamped A's id");
    let verdict = sub_0
        .open_authenticated(d, fabric_kit::DeliveryOrigin::Live, &w.device0_key, &auth_0)
        .await;
    assert!(
        matches!(verdict, Err(fabric_kit::AuthError::BadSignature { .. })),
        "a frame forged by B under A's id must be refused, got {verdict:?}"
    );

    // (3) The genuine A passes, and is attributed to A.
    w.a.client
        .publish_signed_typed_no_retain(
            &topic_0,
            &w.a.key,
            w.key_id,
            &w.a.identity,
            STRIP_BOARD,
            b"real",
        )
        .await
        .expect("publish");
    let d = recv(&mut sub_0, 3).await.expect("device-0 receives it");
    let ok = sub_0
        .open_authenticated(d, fabric_kit::DeliveryOrigin::Live, &w.device0_key, &auth_0)
        .await
        .expect("A's own frame authenticates");
    assert_eq!(ok.sender_device_id, w.a.id());
    assert_eq!(ok.delivery.payload, b"real");
}
