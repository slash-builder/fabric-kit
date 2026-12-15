//! S1c (Hearth plan): sender authentication inside
//! the seal, proven against a REAL hub over a real Redis.
//!
//! The hub in this stack does NOT require a signed Hello: a paired device can
//! connect under a sibling's id with only the account token, and the hub stamps
//! that id on what it publishes. Layer B does not depend on the hub fixing that.
//! The RECEIVER (device C, a paired device with a PoP-signed session) opens each
//! frame with `Subscription::open_authenticated`, which checks a signature by
//! the stamped sender against the verified roster, a freshness window, and a
//! nonce replay cache.
//!
//! Household: device-0 (authority root) pairs A, B and C and seals one content
//! key to all three. A is the honest sender, B the hostile household member, C
//! the receiver.
//!
//! Requires `QR_HUB_URL` (default `ws://127.0.0.1:8080/v1`) and `QR_REDIS_URL`
//! (default `redis://127.0.0.1:6379`); `QR_REQUIRE_HUB` makes "unreachable" a
//! failure. The tests re-seed `acct-dev`'s device-0 root in that Redis, so point
//! them ONLY at a throwaway stack.

use std::sync::Arc;
use std::time::Duration;

use fabric_kit::sealing::SymmetricKey;
use fabric_kit::{
    encode_signed_frame, AuthError, ClientRoster, Delivery, DeliveryOrigin, DeviceKeypair,
    FabricClient, FrameAuthenticator, FrameSigner, GrantorAuthority, PairCredentials, PairOutcome,
    Subscription,
};

/// The service type the provider would carry (the INNER, sealed type).
const SVC: &str = "example.strip-board/1";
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
/// in the test environment when the hub is started with it (review round 6 F6): the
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
    // (review round 6 F6), and "something is listening" is all this needs to know.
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
// Household setup (same E0 path as the S1a file, for three devices).
// ---------------------------------------------------------------------------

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
    // (review round 6 F6).
    let _: i64 = redis::cmd("INCR")
        .arg(format!("qr:devicegen:{account}:device-0"))
        .query_async(&mut conn)
        .await
        .expect("seed device-0 generation");
    kp
}

/// One household member: credentials, its identity key, its PoP-signed
/// session and its unwrapped copy of the household content key.
struct Member {
    creds: PairCredentials,
    identity: DeviceKeypair,
    client: Arc<FabricClient>,
    key: SymmetricKey,
}

impl Member {
    fn id(&self) -> &str {
        &self.creds.device_id
    }
}

struct World {
    account: String,
    authority_root: [u8; 32],
    /// device-0's identity key seed (device-0 is the household root).
    device0_seed: [u8; 32],
    a: Member,
    b: Member,
    c: Member,
    key_id: [u8; 16],
    /// The receiver's authenticator: C's own id, C's roster fetch.
    auth_c: FrameAuthenticator,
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
        .pair_initiate(&format!("s1c {label}"))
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
    let device0 =
        FabricClient::connect_signed(&hub_url(), "dev-token", "device-0", "acct-dev", &device0_kp)
            .await
            .expect("device-0 connects");
    let account = device0.session().account_id.clone();
    // `pair_approve` refuses a client on the default in-memory pin book unless it
    // is opted in by name (review round 8 P3); this throwaway test accepts the hole.
    let device0 = device0
        .with_pin_book(std::sync::Arc::new(
            fabric_kit::PinBook::in_memory_unsafe_for_approvals(account.clone()),
        ))
        .expect("pin book");

    let (a_creds, a_kp) = pair_claimant(&device0, &device0_kp, "s1c device A").await;
    let (b_creds, b_kp) = pair_claimant(&device0, &device0_kp, "s1c device B").await;
    let (c_creds, c_kp) = pair_claimant(&device0, &device0_kp, "s1c device C").await;

    let ids = [
        a_creds.device_id.clone(),
        b_creds.device_id.clone(),
        c_creds.device_id.clone(),
    ];
    let fetched = device0
        .fetch_roster(&ids, &root_pubkey)
        .await
        .expect("fetch_roster");
    assert_eq!(fetched.entries.len(), 3, "all three devices in the roster");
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

    let mut members = Vec::new();
    for (creds, kp) in [(a_creds, a_kp), (b_creds, b_kp), (c_creds, c_kp)] {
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
            client: Arc::new(client),
            key,
        });
    }
    let c = members.pop().unwrap();
    let b = members.pop().unwrap();
    let a = members.pop().unwrap();
    let auth_c = FrameAuthenticator::new(
        account.clone(),
        c.id().to_string(),
        Box::new(ClientRoster::new(c.client.clone(), authority_root)),
    );
    World {
        account,
        authority_root,
        device0_seed: device0_kp.to_bytes(),
        a,
        b,
        c,
        key_id,
        auth_c,
    }
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

async fn recv(sub: &mut Subscription, secs: u64) -> Option<(Delivery, DeliveryOrigin)> {
    tokio::time::timeout(Duration::from_secs(secs), sub.next_with_origin())
        .await
        .ok()
        .flatten()
}

async fn expect_silence(sub: &mut Subscription, what: &str) {
    if let Some((d, _)) = recv(sub, 2).await {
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

const BODY: &[u8] = &[0x01, 0x00, 0xFF, 0xFE, b's', b't', b'r', b'i', b'p', 0x80];

/// C opens one live delivery through the authenticated path.
async fn c_opens(
    w: &World,
    sub: &Subscription,
    d: Delivery,
    origin: DeliveryOrigin,
) -> Result<fabric_kit::AuthenticatedDelivery, AuthError> {
    sub.open_authenticated(d, origin, &w.c.key, &w.auth_c).await
}

macro_rules! assert_refused {
    ($res:expr, $pat:pat) => {{
        match $res {
            Err($pat) => {}
            other => panic!("expected {}, got {:?}", stringify!($pat), other),
        }
    }};
}

// ---------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------

/// Control: an honest signed frame from A reaches C and authenticates, with the
/// SIGNED sender id, the inner type and the exact bytes back. The hub saw only
/// the sentinel and ciphertext.
#[tokio::test]
async fn honest_signed_frame_authenticates_at_the_receiver() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");

    w.a.client
        .publish_signed_typed_no_retain(&topic_c, &w.a.key, w.key_id, &w.a.identity, SVC, BODY)
        .await
        .expect("A publishes");
    let (d, origin) = recv(&mut sub_c, 3).await.expect("C receives it");
    assert_eq!(origin, DeliveryOrigin::Live);
    assert_eq!(
        d.payload_type.as_deref(),
        Some(SENTINEL),
        "hub-visible type"
    );
    assert!(
        !d.payload.windows(BODY.len()).any(|win| win == BODY),
        "the plaintext is not on the wire"
    );
    assert_eq!(d.sender_device_id, w.a.id());

    let ok = c_opens(&w, &sub_c, d, origin).await.expect("authenticates");
    assert_eq!(ok.sender_device_id, w.a.id());
    assert_eq!(ok.sender_public_key, w.a.identity.public_key_bytes());
    assert_eq!(ok.delivery.payload, BODY);
    assert_eq!(ok.delivery.payload_type.as_deref(), Some(SVC));
    assert!((now_ms() - ok.signed_at_ms).abs() < 30_000);
}

/// THE flipped S1a marker. B connects under A's id with only the account
/// token; the hub admits it and stamps A's id on B's frame; the household key
/// opens it. `open_strict` still accepts it as "from A" (unchanged on
/// purpose). `open_authenticated` refuses it, and A's own frame still passes.
#[tokio::test]
async fn impostor_admitted_by_the_hub_is_refused_by_the_receiver() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");

    // B as A: bearer-only, no device signature. The hub lets it in, unless it
    // requires a signed Hello (then layer A stops the impostor at the door and
    // only the genuine-A control below is left to run).
    let Some(b_as_a) = bearer_only(&w.b.creds.bearer_token, w.a.id()).await else {
        w.a.client
            .publish_signed_typed_no_retain(
                &topic_c,
                &w.a.key,
                w.key_id,
                &w.a.identity,
                SVC,
                b"real",
            )
            .await
            .expect("A publishes");
        let (d, origin) = recv(&mut sub_c, 3).await.expect("C receives A's frame");
        let ok = c_opens(&w, &sub_c, d, origin).await.expect("A passes");
        assert_eq!(ok.sender_device_id, w.a.id());
        return;
    };
    // B signs with ITS OWN identity key (it does not have A's).
    b_as_a
        .publish_signed_typed_no_retain(&topic_c, &w.b.key, w.key_id, &w.b.identity, SVC, b"forged")
        .await
        .expect("publish");
    let (d, origin) = recv(&mut sub_c, 3).await.expect("C receives it");
    assert_eq!(d.sender_device_id, w.a.id(), "the hub stamped A's id");

    // `open_strict` is unchanged: it proves only "a household member sealed it".
    // The signed frame is a bit-1 frame, which the unsigned decode refuses, so
    // show the unsigned form of the same attack for the contrast.
    let plain_forgery = bearer_only(&w.b.creds.bearer_token, w.a.id())
        .await
        .expect("second impostor session");
    plain_forgery
        .publish_encrypted_typed_no_retain(&topic_c, &w.b.key, w.key_id, SVC, b"forged")
        .await
        .expect("publish");
    let (d_plain, _) = recv(&mut sub_c, 3).await.expect("C receives it");
    let strict = sub_c
        .open_strict(d_plain.clone(), &w.c.key)
        .expect("open_strict accepts it");
    assert_eq!(strict.sender_device_id, w.a.id(), "accepted as from A");
    // ...and the authenticated path refuses the same unsigned forgery.
    assert_refused!(
        c_opens(&w, &sub_c, d_plain, DeliveryOrigin::Live).await,
        AuthError::Unsigned
    );

    // The signed forgery: the seal opens, the signature does not.
    assert_refused!(
        c_opens(&w, &sub_c, d, origin).await,
        AuthError::BadSignature { .. }
    );

    // The genuine A is unaffected.
    w.a.client
        .publish_signed_typed_no_retain(&topic_c, &w.a.key, w.key_id, &w.a.identity, SVC, b"real")
        .await
        .expect("A publishes");
    let (d, origin) = recv(&mut sub_c, 3).await.expect("C receives A's frame");
    let ok = c_opens(&w, &sub_c, d, origin).await.expect("A passes");
    assert_eq!(ok.sender_device_id, w.a.id());
    assert_eq!(ok.delivery.payload, b"real");
}

/// The hub re-delivers (here: the same bytes published again under A's id).
/// Same nonce: refused. A new publish with a fresh nonce: accepted.
#[tokio::test]
async fn a_replayed_frame_with_the_same_nonce_is_refused() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");

    let frame = encode_signed_frame(
        &w.a.key,
        w.key_id,
        &topic_c,
        &FrameSigner::new(w.a.id(), &w.a.identity, now_ms()),
        Some(SVC),
        BODY,
    )
    .unwrap();
    for round in 0..2 {
        w.a.client
            .publish_no_retain(&topic_c, frame.clone(), Some(SENTINEL.to_string()))
            .await
            .expect("publish");
        let (d, origin) = recv(&mut sub_c, 3).await.expect("delivered");
        let r = c_opens(&w, &sub_c, d, origin).await;
        if round == 0 {
            r.expect("first delivery authenticates");
        } else {
            assert_refused!(r, AuthError::Replay);
        }
    }
}

/// Frames for the wrong audience: another device's topic (a sibling can
/// subscribe as anyone the hub lets it), and the broadcast topic.
#[tokio::test]
async fn frames_for_the_wrong_audience_are_refused() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let topic_b = device_topic(&w.account, w.b.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");
    // A sibling listens on B's device topic by connecting under B's id with
    // only the account token (the hub gates subscribe on the asserted id), and
    // on broadcast. The receiver's authenticator is applied to what they see,
    // which is what a provider serving more than one topic would face.
    let Some(snoop) = bearer_only(&w.c.creds.bearer_token, w.b.id()).await else {
        // Required mode: the sibling cannot even subscribe as B (layer A).
        return;
    };
    let mut sub_b_topic = snoop.subscribe(&topic_b).await.expect("on B's topic");
    let broadcast = format!("account/{}/broadcast", w.account);
    let mut sub_bc =
        w.c.client
            .subscribe(&broadcast)
            .await
            .expect("C on broadcast");

    // A's frame, honestly sealed and signed FOR B.
    w.a.client
        .publish_signed_typed_no_retain(&topic_b, &w.a.key, w.key_id, &w.a.identity, SVC, BODY)
        .await
        .expect("A to B");
    let (d, origin) = recv(&mut sub_b_topic, 3).await.expect("seen on B's topic");
    assert_refused!(
        sub_b_topic
            .open_authenticated(d, origin, &w.c.key, &w.auth_c)
            .await,
        AuthError::WrongAudience { .. }
    );

    // A's frame signed for broadcast.
    w.a.client
        .publish_signed_typed_no_retain(&broadcast, &w.a.key, w.key_id, &w.a.identity, SVC, BODY)
        .await
        .expect("A to broadcast");
    let (d, origin) = recv(&mut sub_bc, 3).await.expect("seen on broadcast");
    assert_refused!(
        sub_bc
            .open_authenticated(d, origin, &w.c.key, &w.auth_c)
            .await,
        AuthError::WrongAudience { .. }
    );

    // A frame sealed for B, MOVED onto C's topic: the AEAD binds the topic.
    let for_b = encode_signed_frame(
        &w.a.key,
        w.key_id,
        &topic_b,
        &FrameSigner::new(w.a.id(), &w.a.identity, now_ms()),
        Some(SVC),
        BODY,
    )
    .unwrap();
    w.a.client
        .publish_no_retain(&topic_c, for_b, Some(SENTINEL.to_string()))
        .await
        .expect("moved");
    let (d, origin) = recv(&mut sub_c, 3).await.expect("seen on C's topic");
    assert_refused!(c_opens(&w, &sub_c, d, origin).await, AuthError::Decrypt(_));
}

/// A frame signed 130 s ago (or 130 s ahead) is refused; one signed 100 s
/// ago is not.
#[tokio::test]
async fn a_stale_timestamp_is_refused() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");

    // Margins, not the edge: a real hub round trip and a roster fetch sit
    // between signing and checking. The exact +/-120 s edge is a unit test.
    for (age_ms, ok) in [(100_000, true), (130_000, false), (-130_000, false)] {
        let frame = encode_signed_frame(
            &w.a.key,
            w.key_id,
            &topic_c,
            &FrameSigner::new(w.a.id(), &w.a.identity, now_ms() - age_ms),
            Some(SVC),
            BODY,
        )
        .unwrap();
        w.a.client
            .publish_no_retain(&topic_c, frame, Some(SENTINEL.to_string()))
            .await
            .expect("publish");
        let (d, origin) = recv(&mut sub_c, 3).await.expect("delivered");
        let r = c_opens(&w, &sub_c, d, origin).await;
        if ok {
            r.expect("inside the window");
        } else {
            assert_refused!(r, AuthError::TimestampOutsideWindow { .. });
        }
    }
}

/// A well-formed signed frame from a device that is not in the household
/// roster: the hub's bearer-only session lets it publish, the roster does not
/// know it.
#[tokio::test]
async fn a_sender_not_in_the_roster_is_refused() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");

    // Holds the account token and the household key (a stolen device), plus a
    // fresh identity key nobody attested.
    let ghost_kp = DeviceKeypair::generate();
    let Some(ghost) = bearer_only(&w.b.creds.bearer_token, "ghost-device").await else {
        // Required mode: an unregistered id is refused at Hello (layer A).
        return;
    };
    ghost
        .publish_signed_typed_no_retain(&topic_c, &w.b.key, w.key_id, &ghost_kp, SVC, BODY)
        .await
        .expect("publish");
    let (d, origin) = recv(&mut sub_c, 3).await.expect("delivered");
    assert_eq!(d.sender_device_id, "ghost-device");
    assert_refused!(
        c_opens(&w, &sub_c, d, origin).await,
        AuthError::UnknownSender { .. }
    );
}

/// X's genuine frame, re-published by Y so the hub stamps Y: the sender in the
/// AAD no longer matches. And a frame Y seals as X with X's id in the AAD but
/// signs with Y's key: the signature fails (that is the impostor test).
#[tokio::test]
async fn a_frame_signed_by_x_but_delivered_claiming_y_is_refused() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");

    let a_frame = encode_signed_frame(
        &w.a.key,
        w.key_id,
        &topic_c,
        &FrameSigner::new(w.a.id(), &w.a.identity, now_ms()),
        Some(SVC),
        BODY,
    )
    .unwrap();
    // B publishes A's bytes on its OWN (signed) session: the hub stamps B.
    w.b.client
        .publish_no_retain(&topic_c, a_frame, Some(SENTINEL.to_string()))
        .await
        .expect("publish");
    let (d, origin) = recv(&mut sub_c, 3).await.expect("delivered");
    assert_eq!(d.sender_device_id, w.b.id());
    assert_refused!(c_opens(&w, &sub_c, d, origin).await, AuthError::Decrypt(_));
}

/// C publishes to its own topic: the hub delivers it back to C.
#[tokio::test]
async fn a_reflection_is_refused() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");

    w.c.client
        .publish_signed_typed_no_retain(&topic_c, &w.c.key, w.key_id, &w.c.identity, SVC, BODY)
        .await
        .expect("C publishes to itself");
    let (d, origin) = recv(&mut sub_c, 3).await.expect("reflected back");
    assert_eq!(d.sender_device_id, w.c.id());
    assert_refused!(c_opens(&w, &sub_c, d, origin).await, AuthError::Reflection);
}

/// One changed byte, anywhere, never passes (header, nonce, ciphertext, tag).
#[tokio::test]
async fn one_changed_byte_is_refused() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");

    let frame = encode_signed_frame(
        &w.a.key,
        w.key_id,
        &topic_c,
        &FrameSigner::new(w.a.id(), &w.a.identity, now_ms()),
        Some(SVC),
        BODY,
    )
    .unwrap();
    let len = frame.len();
    for i in (0..len).step_by(7).chain([len - 1]) {
        let mut bent = frame.clone();
        bent[i] ^= 0x40;
        w.a.client
            .publish_no_retain(&topic_c, bent, Some(SENTINEL.to_string()))
            .await
            .expect("publish");
        let (d, origin) = recv(&mut sub_c, 3).await.expect("delivered");
        let r = c_opens(&w, &sub_c, d, origin).await;
        assert!(r.is_err(), "byte {i} of {len} changed but the frame passed");
    }
    // The untouched frame still passes: nothing above consumed its nonce.
    w.a.client
        .publish_no_retain(&topic_c, frame, Some(SENTINEL.to_string()))
        .await
        .expect("publish");
    let (d, origin) = recv(&mut sub_c, 3).await.expect("delivered");
    c_opens(&w, &sub_c, d, origin)
        .await
        .expect("untouched passes");
}

/// Retained and catch-up. A signed request published HISTORY by mistake still
/// arrives live as an ordinary delivery (the receiver cannot see the class),
/// but its catch-up copy is refused. (A retained last value replayed at
/// subscribe time is covered by unit tests; see the note at the end.)
#[tokio::test]
async fn a_retained_or_catch_up_copy_is_refused() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");

    // HISTORY publish of a signed frame.
    let frame = encode_signed_frame(
        &w.a.key,
        w.key_id,
        &topic_c,
        &FrameSigner::new(w.a.id(), &w.a.identity, now_ms()),
        Some(SVC),
        BODY,
    )
    .unwrap();
    w.a.client
        .publish(&topic_c, frame, Some(SENTINEL.to_string()))
        .await
        .expect("retained publish");
    // Live: indistinguishable from an ephemeral one. Documented limit.
    let (d, origin) = recv(&mut sub_c, 3).await.expect("delivered live");
    assert_eq!(origin, DeliveryOrigin::Live);
    c_opens(&w, &sub_c, d, origin)
        .await
        .expect("live copy passes");

    // Catch-up: the same frame is in the page. As what it is, it is refused;
    // forced through as Live, the nonce replay cache catches it.
    let page =
        w.c.client
            .catch_up(&sub_c, now_ms() - 3_600_000, 50)
            .await
            .expect("catch_up");
    assert_eq!(page.deliveries.len(), 1);
    let replayed = page.deliveries[0].clone();
    assert_refused!(
        c_opens(&w, &sub_c, replayed.clone(), DeliveryOrigin::CatchUp).await,
        AuthError::NotLive { .. }
    );
    assert_refused!(
        c_opens(&w, &sub_c, replayed, DeliveryOrigin::Live).await,
        AuthError::Replay
    );

    // A retained LAST_VALUE replay at subscribe time (`DDeliver.retained`) is
    // NOT exercised live: this hub (0eee92a) accepts the class but does not
    // implement the retained store (`pubsub.rs`: "LAST_VALUE is deliberately
    // NOT handled here"). The client mapping of the wire bit is covered by
    // `next_with_origin_carries_the_wire_retained_bit` and the refusal by the
    // `frame_sig` unit tests.
}

/// B, in the hostile household role, cannot make C accept a frame by sending
/// plaintext or an unsigned seal, either.
#[tokio::test]
async fn plaintext_and_unsigned_seals_are_refused() {
    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let topic_c = device_topic(&w.account, w.c.id());
    let mut sub_c = w.c.client.subscribe(&topic_c).await.expect("C listens");

    w.b.client
        .publish_no_retain(&topic_c, BODY.to_vec(), Some(SVC.to_string()))
        .await
        .expect("plaintext");
    let (d, origin) = recv(&mut sub_c, 3).await.expect("delivered");
    assert_refused!(
        c_opens(&w, &sub_c, d, origin).await,
        AuthError::NotSealed { .. }
    );

    w.b.client
        .publish_encrypted_typed_no_retain(&topic_c, &w.b.key, w.key_id, SVC, BODY)
        .await
        .expect("sealed, unsigned");
    let (d, origin) = recv(&mut sub_c, 3).await.expect("delivered");
    assert_refused!(c_opens(&w, &sub_c, d, origin).await, AuthError::Unsigned);
    expect_silence(&mut sub_c, "nothing else queued").await;
    let _ = w.authority_root;
}

/// review round 7 R1, against the real hub. The hub mints `new_device_id` at CLAIM
/// and relays it in `DPairClaim`. A hostile hub that rewrites it to an existing
/// device's id, to get the user's approval of an attacker's device attested
/// under that id, is simulated by a relay between device-0 and the hub that
/// rewrites the relayed claim. `pair_approve` must refuse (the real roster
/// serves an entry for A's id), sign nothing, and the claimant must not be
/// paired; A's roster entry is unchanged.
#[tokio::test]
async fn a_claim_relayed_with_an_existing_device_id_is_not_approved() {
    use async_trait::async_trait;
    use fabric_kit::transport::{ws_connect, TransportRx};
    use message_kit::{decode, encode, Body, Envelope, MAX_ENVELOPE_BYTES};

    struct RewriteClaimId {
        inner: Box<dyn TransportRx>,
        to: String,
    }
    #[async_trait]
    impl TransportRx for RewriteClaimId {
        async fn recv(&mut self) -> Option<Result<Vec<u8>, fabric_kit::FabricError>> {
            let frame = match self.inner.recv().await? {
                Ok(f) => f,
                Err(e) => return Some(Err(e)),
            };
            let Ok(mut env) = decode(frame.as_slice(), MAX_ENVELOPE_BYTES) else {
                return Some(Ok(frame));
            };
            if let Some(Body::DPairClaim(c)) = env.body.as_mut() {
                c.new_device_id = self.to.clone();
                let rewritten: Envelope = env;
                return Some(Ok(encode(&rewritten).expect("encode").to_vec()));
            }
            Some(Ok(frame))
        }
    }

    let _serial = serial_guard().await;
    if !stack_available().await {
        return;
    }
    let w = setup().await;
    let device0_kp = DeviceKeypair::from_bytes(w.device0_seed);

    // device-0, reached through the hostile relay.
    let (tx, rx) = ws_connect(&hub_url()).await.expect("ws");
    let relayed = FabricClient::connect_signed_over(
        tx,
        Box::new(RewriteClaimId {
            inner: rx,
            to: w.a.id().to_string(),
        }),
        "dev-token",
        "device-0",
        "acct-dev",
        &device0_kp,
    )
    .await
    .expect("device-0 connects through the relay")
    .with_pin_book(Arc::new(
        fabric_kit::PinBook::in_memory_unsafe_for_approvals("acct-dev"),
    ))
    .expect("pin book");

    let (initiated, waiter) = relayed
        .pair_initiate("r1 evil tablet")
        .await
        .expect("initiate");
    let evil = DeviceKeypair::generate();
    let (_acked, pending) =
        FabricClient::pair_claim(&hub_url(), &initiated.pair_session_id, &evil, "evil tablet")
            .await
            .expect("claim");
    let notice = waiter.wait(Duration::from_secs(5)).await.expect("notice");
    assert_eq!(
        notice.new_device_id,
        w.a.id(),
        "the relay put A's id on the claim"
    );

    let res = relayed
        .pair_approve(&initiated.pair_session_id, &device0_kp, &notice)
        .await;
    match res {
        Err(fabric_kit::FabricError::Protocol(m)) => {
            assert!(m.contains("already in use"), "{m}")
        }
        Err(other) => panic!("expected a Protocol refusal, got {other:?}"),
        Ok(_) => panic!("device-0 approved an attacker's device under A's id"),
    }
    // The claimant was not paired.
    let outcome = tokio::time::timeout(
        Duration::from_millis(1500),
        pending.wait_for_result(Duration::from_secs(1)),
    )
    .await;
    assert!(
        !matches!(outcome, Ok(Ok(PairOutcome::Approved(_)))),
        "the attacker's device must not be approved"
    );
    // A's roster entry is still A's.
    let fetched =
        w.c.client
            .fetch_roster(&[w.a.id().to_string()], &w.authority_root)
            .await
            .expect("roster");
    assert_eq!(
        fetched.entries.get(w.a.id()).map(|e| e.ed25519_pubkey),
        Some(w.a.identity.public_key_bytes())
    );
}

// ---------------------------------------------------------------------------
// L1 receiver key pinning (S1 ruling 5), against the real hub.
// ---------------------------------------------------------------------------

mod l1 {
    use super::*;
    use async_trait::async_trait;
    use fabric_kit::attestation::sign_attestation_v2;
    use fabric_kit::sealing::{cross_sign_sealing_key, SealingKeypair};
    use fabric_kit::transport::{ws_connect, TransportRx};
    use fabric_kit::{FabricError, FilePinStorage, PinBook};
    use message_kit::messages as v1;
    use message_kit::{decode, encode, Body, Envelope, MAX_ENVELOPE_BYTES};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// What the hostile relay does to the roster replies the victim sees.
    #[derive(Clone, Default)]
    pub struct Hostility {
        /// Remove `target`'s entry from every `RRoster`.
        pub omit: Arc<AtomicBool>,
        /// Replace `target`'s entry with this one (when set and `substitute` is on).
        pub substitute: Arc<AtomicBool>,
        pub replacement: Arc<std::sync::Mutex<Option<v1::RosterEntry>>>,
        /// Rewrite `DPairClaim.new_device_id` to `target`.
        pub rewrite_claim: Arc<AtomicBool>,
    }

    struct Relay {
        inner: Box<dyn TransportRx>,
        target: String,
        h: Hostility,
    }

    #[async_trait]
    impl TransportRx for Relay {
        async fn recv(&mut self) -> Option<Result<Vec<u8>, FabricError>> {
            let frame = match self.inner.recv().await? {
                Ok(f) => f,
                Err(e) => return Some(Err(e)),
            };
            let Ok(mut env) = decode(frame.as_slice(), MAX_ENVELOPE_BYTES) else {
                return Some(Ok(frame));
            };
            let mut changed = false;
            match env.body.as_mut() {
                Some(Body::RRoster(r)) => {
                    if self.h.omit.load(Ordering::SeqCst) {
                        r.entries.retain(|e| e.device_id != self.target);
                        changed = true;
                    }
                    if self.h.substitute.load(Ordering::SeqCst) {
                        if let Some(rep) = self.h.replacement.lock().unwrap().clone() {
                            for e in r.entries.iter_mut() {
                                if e.device_id == self.target {
                                    *e = rep.clone();
                                    changed = true;
                                }
                            }
                        }
                    }
                }
                Some(Body::DPairClaim(c)) if self.h.rewrite_claim.load(Ordering::SeqCst) => {
                    c.new_device_id = self.target.clone();
                    changed = true;
                }
                _ => {}
            }
            if changed {
                let rewritten: Envelope = env;
                return Some(Ok(encode(&rewritten).expect("encode").to_vec()));
            }
            Some(Ok(frame))
        }
    }

    /// Connect `device_id` (signed) through the relay.
    pub async fn via_relay(
        token: &str,
        device_id: &str,
        account: &str,
        kp: &DeviceKeypair,
        target: &str,
        h: &Hostility,
    ) -> FabricClient {
        let (tx, rx) = ws_connect(&hub_url()).await.expect("ws");
        FabricClient::connect_signed_over(
            tx,
            Box::new(Relay {
                inner: rx,
                target: target.to_string(),
                h: h.clone(),
            }),
            token,
            device_id,
            account,
            kp,
        )
        .await
        .expect("connects through the relay")
    }

    /// A roster entry for `target`'s id with the attacker's keys, attested
    /// directly by the household authority root (device-0 in this harness): the
    /// entry a hostile hub could serve once an approver had signed for it.
    pub fn substitute_entry(
        root_signer: &DeviceKeypair,
        target: &str,
        evil: &DeviceKeypair,
    ) -> v1::RosterEntry {
        let x = SealingKeypair::generate().public_key_bytes();
        let ed = evil.public_key_bytes();
        let at = now_ms();
        let sig = sign_attestation_v2(root_signer, target, &ed, &x, at).expect("sign");
        v1::RosterEntry {
            device_id: target.to_string(),
            ed25519_pubkey: ed.to_vec(),
            x25519_pubkey: x.to_vec(),
            sealing_binding_sig: cross_sign_sealing_key(evil, &x, at).to_vec(),
            sealing_created_at_ms: at,
            attestation: Some(v1::PairingAttestation {
                version: 2,
                approver_device_id: "device-0".into(),
                approver_pubkey: root_signer.public_key_bytes().to_vec(),
                signature: sig.to_vec(),
                signed_at_ms: at,
            }),
        }
    }

    pub fn tmp_store(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "fk-live-pin-{tag}-{}-{:x}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&d).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        d
    }

    /// Authenticate one delivery on C's topic with C's content key.
    async fn live(
        au: &FrameAuthenticator,
        w: &World,
        d: Delivery,
    ) -> Result<fabric_kit::AuthenticatedDelivery, AuthError> {
        let topic = device_topic(&w.account, w.c.id());
        au.authenticate(d, DeliveryOrigin::Live, &topic, &w.c.key)
            .await
    }

    fn book(path: &std::path::Path, account: &str) -> Arc<PinBook> {
        Arc::new(
            PinBook::open(
                account,
                Box::new(FilePinStorage::new(path).unsafe_allow_volatile_filesystem()),
            )
            .expect("open pins"),
        )
    }

    /// review round 7 R1-bis, the reviewer's omission relay (`xr8_...`), now
    /// refused. Session 1: device-0 fetches the honest roster directly and its
    /// persistent pin book records A. Session 2 (a new connection, the same
    /// book file): the hub omits A from every roster device-0 sees and relays a
    /// claim carrying A's id. `pair_approve` refuses with `DeviceIdPinned` and
    /// signs nothing. The control (a fresh in-memory book, no persisted pins)
    /// passes every local check and is stopped only by the honest real hub
    /// (code 42), exactly as the reviewer found.
    #[tokio::test]
    async fn the_omission_relay_is_refused_by_an_approver_that_pinned_a() {
        let _serial = serial_guard().await;
        if !stack_available().await {
            return;
        }
        let w = setup().await;
        let device0_kp = DeviceKeypair::from_bytes(w.device0_seed);
        let dir = tmp_store("approver");
        let path = dir.join("pins.bin");

        // Session 1: honest, direct. Pins every v2 device the roster serves.
        {
            let d0 = FabricClient::connect_signed(
                &hub_url(),
                "dev-token",
                "device-0",
                &w.account,
                &device0_kp,
            )
            .await
            .expect("device-0 connects")
            .with_pin_book(book(&path, &w.account))
            .unwrap();
            let r = d0
                .fetch_roster(&[], &w.authority_root)
                .await
                .expect("whole roster");
            assert!(r.entries.contains_key(w.a.id()), "A is in the roster");
            assert!(d0.pins().is_pinned(w.a.id()), "and is now pinned");
        }

        let h = Hostility::default();
        h.omit.store(true, Ordering::SeqCst);
        h.rewrite_claim.store(true, Ordering::SeqCst);

        // One pair session for both halves (the hub allows three open at once
        // per account and a refused approval leaves the session open).
        let relayed = via_relay(
            "dev-token",
            "device-0",
            &w.account,
            &device0_kp,
            w.a.id(),
            &h,
        )
        .await;
        // The control approver is on a throwaway in-memory book, which it must
        // opt in to by name before `pair_approve` will run on it (review round 8 P3).
        let relayed = relayed
            .with_pin_book(Arc::new(PinBook::in_memory_unsafe_for_approvals(
                w.account.clone(),
            )))
            .unwrap();
        let (initiated, waiter) = relayed.pair_initiate("l1 omission").await.expect("init");
        let evil = DeviceKeypair::generate();
        let (_a, pending) =
            FabricClient::pair_claim(&hub_url(), &initiated.pair_session_id, &evil, "evil tablet")
                .await
                .expect("claim");
        let notice = waiter.wait(Duration::from_secs(5)).await.expect("notice");
        assert_eq!(
            notice.new_device_id,
            w.a.id(),
            "the relay put A's id on the claim"
        );

        // Control: no persisted pins (the default in-memory book). The omission
        // gets past every local check; only the honest real hub refuses (the
        // reviewer's result: code 42, "approval signature did not verify").
        let res = relayed
            .pair_approve(&initiated.pair_session_id, &device0_kp, &notice)
            .await;
        match res {
            Err(FabricError::Hub { .. }) => {}
            other => panic!(
                "control: expected the real hub to be the only refusal, got {:?}",
                other.map(|_| "approved")
            ),
        }

        // With the persisted pins: the same session, now refused locally,
        // typed, and nothing is sent.
        let relayed = relayed.with_pin_book(book(&path, &w.account)).unwrap();
        let res = relayed
            .pair_approve(&initiated.pair_session_id, &device0_kp, &notice)
            .await;
        match res {
            Err(FabricError::DeviceIdPinned { device_id }) => assert_eq!(device_id, w.a.id()),
            other => panic!(
                "expected DeviceIdPinned, got {:?}",
                other.map(|_| "approved")
            ),
        }
        // review round 8's `xr9` variant, same session: the approver saw A through a
        // direct session and the relayed session shares that session's ONE
        // in-memory book (opted in by name). Refused the same way.
        let shared = Arc::new(PinBook::in_memory_unsafe_for_approvals(w.account.clone()));
        let direct = FabricClient::connect_signed(
            &hub_url(),
            "dev-token",
            "device-0",
            &w.account,
            &device0_kp,
        )
        .await
        .expect("direct")
        .with_pin_book(shared.clone())
        .unwrap();
        direct
            .fetch_roster(&[], &w.authority_root)
            .await
            .expect("honest roster");
        assert!(shared.is_pinned(w.a.id()), "the approver pinned A");
        let relayed = relayed.with_pin_book(shared).unwrap();
        match relayed
            .pair_approve(&initiated.pair_session_id, &device0_kp, &notice)
            .await
        {
            Err(FabricError::DeviceIdPinned { device_id }) => assert_eq!(device_id, w.a.id()),
            other => panic!(
                "expected DeviceIdPinned, got {:?}",
                other.map(|_| "approved")
            ),
        }
        let outcome = tokio::time::timeout(
            Duration::from_millis(1500),
            pending.wait_for_result(Duration::from_secs(1)),
        )
        .await;
        assert!(
            !matches!(outcome, Ok(Ok(PairOutcome::Approved(_)))),
            "the attacker's device must not be approved"
        );
        let fetched =
            w.c.client
                .fetch_roster(&[w.a.id().to_string()], &w.authority_root)
                .await
                .expect("roster");
        assert_eq!(
            fetched.entries.get(w.a.id()).map(|e| e.ed25519_pubkey),
            Some(w.a.identity.public_key_bytes()),
            "A's roster entry is still A's"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The receiver side, live. C pins A over a real session; a relay between C
    /// and the hub then serves an entry for A's id with the attacker's keys,
    /// **root-attested and so fully valid** (it verifies against the real
    /// household root: that is what a hub holding an approver's signature
    /// for the attacker's device would serve). The attacker's validly signed
    /// frame is refused as a pin mismatch, also in a NEW process that
    /// reloads the pin file. Controls: a receiver with no pins accepts the
    /// attacker (the stated first-use residual), and A's own frames work again
    /// once the hub serves A's real entry.
    #[tokio::test]
    async fn a_receiver_that_pinned_a_refuses_a_root_attested_substitute() {
        let _serial = serial_guard().await;
        if !stack_available().await {
            return;
        }
        let w = setup().await;
        let device0_kp = DeviceKeypair::from_bytes(w.device0_seed);
        let c_kp_seed_source = &w.c;
        let _ = c_kp_seed_source;
        let evil = DeviceKeypair::generate();
        let dir = tmp_store("receiver");
        let path = dir.join("pins.bin");
        let topic_c = device_topic(&w.account, w.c.id());

        // The relay-connected C needs C's own identity key (a PoP-signed Hello).
        let c_identity = DeviceKeypair::from_bytes(w.c.identity.to_bytes());
        let h = Hostility::default();
        *h.replacement.lock().unwrap() = Some(substitute_entry(&device0_kp, w.a.id(), &evil));

        let attack_frame = |now: i64| Delivery {
            topic: topic_c.clone(),
            message_id: "m".into(),
            sender_device_id: w.a.id().to_string(),
            sender_account_id: w.account.clone(),
            server_time_ms: now,
            payload: encode_signed_frame(
                &w.c.key,
                w.key_id,
                &topic_c,
                &FrameSigner::new(w.a.id(), &evil, now),
                Some(SVC),
                BODY,
            )
            .unwrap(),
            payload_type: Some(SENTINEL.into()),
        };
        // The honest frame for the same receiver, A's real key.
        let honest_frame = |now: i64| Delivery {
            topic: topic_c.clone(),
            message_id: "m".into(),
            sender_device_id: w.a.id().to_string(),
            sender_account_id: w.account.clone(),
            server_time_ms: now,
            payload: encode_signed_frame(
                &w.c.key,
                w.key_id,
                &topic_c,
                &FrameSigner::new(w.a.id(), &w.a.identity, now),
                Some(SVC),
                BODY,
            )
            .unwrap(),
            payload_type: Some(SENTINEL.into()),
        };

        // Phase 1: honest. C (a real session through the pass-through relay)
        // authenticates an honest A frame, which pins A in the file.
        // One book for the client and its authenticator (the client first).
        let pins = book(&path, &w.account);
        let client = Arc::new(
            via_relay(
                &w.c.creds.bearer_token,
                w.c.id(),
                &w.account,
                &c_identity,
                w.a.id(),
                &h,
            )
            .await
            .with_pin_book(pins.clone())
            .unwrap(),
        );
        let au = FrameAuthenticator::new(
            w.account.clone(),
            w.c.id().to_string(),
            Box::new(ClientRoster::new(client.clone(), w.authority_root)),
        )
        .with_pins(pins.clone())
        .unwrap();
        let ok = live(&au, &w, honest_frame(now_ms()))
            .await
            .expect("honest A");
        assert_eq!(ok.sender_public_key, w.a.identity.public_key_bytes());
        assert!(pins.is_pinned(w.a.id()));
        assert!(pins.is_pinned(w.b.id()), "every verified entry is pinned");
        drop(au);
        drop(client);

        // Phase 2: a NEW process (reload the file, a new session) whose hub now
        // serves the attacker's root-attested entry for A.
        h.substitute.store(true, Ordering::SeqCst);
        // One book for the client and its authenticator (the client first).
        let pins = book(&path, &w.account);
        let client = Arc::new(
            via_relay(
                &w.c.creds.bearer_token,
                w.c.id(),
                &w.account,
                &c_identity,
                w.a.id(),
                &h,
            )
            .await
            .with_pin_book(pins.clone())
            .unwrap(),
        );
        let au = FrameAuthenticator::new(
            w.account.clone(),
            w.c.id().to_string(),
            Box::new(ClientRoster::new(client.clone(), w.authority_root)),
        )
        .with_pins(pins.clone())
        .unwrap();
        match live(&au, &w, attack_frame(now_ms())).await {
            Err(AuthError::PinMismatch { sender_device_id }) => {
                assert_eq!(sender_device_id, w.a.id())
            }
            other => panic!("expected PinMismatch, got {other:?}"),
        }
        let events = pins.mismatches();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].offered_ed25519, evil.public_key_bytes());
        assert_eq!(events[0].pinned.ed25519, w.a.identity.public_key_bytes());
        // A's own frames are refused while the hub serves the substitute...
        assert!(matches!(
            live(&au, &w, honest_frame(now_ms())).await,
            Err(AuthError::PinMismatch { .. })
        ));
        // ...a sibling that was not tampered with still authenticates.
        {
            let now = now_ms();
            let d = Delivery {
                topic: topic_c.clone(),
                message_id: "m".into(),
                sender_device_id: w.b.id().to_string(),
                sender_account_id: w.account.clone(),
                server_time_ms: now,
                payload: encode_signed_frame(
                    &w.c.key,
                    w.key_id,
                    &topic_c,
                    &FrameSigner::new(w.b.id(), &w.b.identity, now),
                    Some(SVC),
                    BODY,
                )
                .unwrap(),
                payload_type: Some(SENTINEL.into()),
            };
            live(&au, &w, d).await.expect("B is unaffected");
        }

        // Control: a receiver with NO pins (cold start) accepts the attacker.
        // The substituted entry is valid against the real root, so it is the pin
        // alone that stops it.
        let cold_client = Arc::new(
            via_relay(
                &w.c.creds.bearer_token,
                w.c.id(),
                &w.account,
                &c_identity,
                w.a.id(),
                &h,
            )
            .await,
        );
        let cold = FrameAuthenticator::new(
            w.account.clone(),
            w.c.id().to_string(),
            Box::new(ClientRoster::new(cold_client, w.authority_root)),
        );
        let cold_ok = live(&cold, &w, attack_frame(now_ms())).await;
        assert!(
            cold_ok.is_ok(),
            "control: with no pins the substitute is trusted on first use: {cold_ok:?}"
        );

        // Recovery: the hub stops substituting, A's real entry is served again.
        h.substitute.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1100)).await; // past the refetch floor
        live(&au, &w, honest_frame(now_ms()))
            .await
            .expect("A's pinned key works again");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
