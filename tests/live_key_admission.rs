//! §5.6 acceptance (integration): the real `qr.view/invoke /keys/request`
//! ↔ `qr.view/reply` exchange (`key_admission.rs`) against a real hub and
//! real Redis.
//!
//! Mirrors `tests/live_roster.rs`'s pattern exactly (same `hub_url`/
//! `redis_url`/`require_hub!`/`require_redis!`/`seed_device_key`/
//! `seed_device_zero_root`/`serial_guard` helpers, same
//! `pair_a_real_device` shape) — device-0 is both the household authority
//! root (pre-handoff, ADR-0004) and, for this test, the existing key
//! holder ("device A"); a freshly real-paired device is the requester
//! ("device B"). Real pairing (not a hand-seeded roster entry) is used
//! here because device B's step-1 request needs a real, roster-verifiable
//! identity and a real minted sealing key, which only a real pairing
//! produces through this SDK's public API (see `live_roster.rs`'s own
//! module docs on why a bare Redis seed cannot substitute for a v2
//! pairing).
//!
//! ## The real, live scenario this file drives end to end
//!
//! 1. Device-0 (A) subscribes to the account broadcast topic.
//! 2. Device B (freshly paired) subscribes to its own device topic.
//! 3. B publishes a real step-1 `qr.view/invoke /keys/request` frame
//!    (`FabricClient::request_content_key_admission`).
//! 4. A receives it on its live subscription, parses it
//!    (`key_admission::parse_key_request`), fetches and verifies B's real
//!    roster entry (`FabricClient::fetch_roster`, §5.4.4
//!    fetch-before-wrap), and replies with a real §5.7 grant
//!    (`FabricClient::reply_to_key_request`, authorized via
//!    `GrantAuthorization::HumanConfirmed` — simulating a real human tap
//!    naming B and its fingerprint, never bypassed).
//! 5. B receives the reply on its live subscription, parses it
//!    (`key_admission::parse_key_grant_reply`), and unwraps it
//!    (`FabricClient::unwrap_content_key`).
//! 6. The test asserts B's recovered key is byte-identical to the content
//!    key A held all along, and that the reply's `in_reply_to` equals the
//!    real `message_id` B's own publish call recorded.

use std::time::Duration;

use fabric_kit::sealing::SymmetricKey;
use fabric_kit::{key_admission, DeviceKeypair, FabricClient, GrantorAuthority};

fn hub_url() -> String {
    std::env::var("QR_HUB_URL").unwrap_or_else(|_| "ws://127.0.0.1:8080/v1".to_string())
}

fn redis_url() -> String {
    std::env::var("QR_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string())
}

async fn try_connect(device: &str) -> Option<FabricClient> {
    match tokio::time::timeout(
        Duration::from_secs(2),
        FabricClient::connect(&hub_url(), "dev-token", device),
    )
    .await
    {
        Ok(Ok(client)) => Some(client),
        _ => None,
    }
}

macro_rules! require_hub {
    ($device:expr) => {
        match try_connect($device).await {
            Some(client) => client,
            None => {
                let note = format!(
                    "no hub reachable at {} (run `make up` in the hub repository)",
                    hub_url()
                );
                if std::env::var_os("QR_REQUIRE_HUB").is_some() {
                    panic!("QR_REQUIRE_HUB set but {note}");
                }
                eprintln!("SKIPPED: {note}");
                return;
            }
        }
    };
}

async fn redis_available() -> bool {
    match redis::Client::open(redis_url()) {
        Ok(client) => tokio::time::timeout(
            Duration::from_millis(800),
            client.get_multiplexed_async_connection(),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false),
        Err(_) => false,
    }
}

macro_rules! require_redis {
    () => {
        if !redis_available().await {
            let note = format!("no redis reachable at {} (try `make redis`)", redis_url());
            if std::env::var_os("QR_REQUIRE_HUB").is_some() {
                panic!("QR_REQUIRE_HUB set but {note}");
            }
            eprintln!("SKIPPED: {note}");
            return;
        }
    };
}

/// Seed a device's Ed25519 key directly in the hub's own Redis store —
/// same `qr:devicekey:<account>:<device_id>` coupling `live_pairing.rs`/
/// `live_roster.rs` use, for the same reason (simulating a device that
/// already completed a prior pairing).
async fn seed_device_key(account: &str, device_id: &str, pubkey: &[u8]) {
    let client = redis::Client::open(redis_url()).expect("redis client");
    let mut conn = client
        .get_multiplexed_async_connection()
        .await
        .expect("redis connect");
    let _: () = redis::cmd("SET")
        .arg(format!("qr:devicekey:{account}:{device_id}"))
        .arg(pubkey)
        .query_async(&mut conn)
        .await
        .expect("seed device key");
}

/// Serializes the tests in this binary — same reason as `live_roster.rs`'s
/// own `SERIAL`: every test here re-seeds the same `acct-dev` device-0 root
/// key (DEL + SET), and concurrent tests clobber each other's device-0
/// keypair mid-pairing.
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
        .expect("delete any stale/throwaway device-0 root key");

    let device0_keypair = DeviceKeypair::generate();
    seed_device_key(account, "device-0", &device0_keypair.public_key_bytes()).await;
    device0_keypair
}

/// Everything one real, completed live pairing produces that this test
/// needs — mirrors `live_roster.rs`'s `PairedDevice`.
struct PairedDevice {
    device0_keypair: DeviceKeypair,
    device0_pubkey: [u8; 32],
    account: String,
    creds: fabric_kit::PairCredentials,
    /// The real §3.2 binding signature this pairing produced at
    /// `TPair(CLAIM)` time, read back verbatim via device-0's own
    /// `DPairClaim` — the actual bytes that crossed the wire.
    sealing_binding_sig: Vec<u8>,
}

/// Run one real pairing to completion: device-0 is (re-)seeded and owned
/// by this call, then approves a fresh claimant device — mirrors
/// `live_roster.rs::pair_a_real_device`.
async fn pair_a_real_device(label_suffix: &str) -> (FabricClient, PairedDevice) {
    let account_id = "acct-dev";
    let device0_keypair = seed_device_zero_root(account_id).await;
    let device0_pubkey = device0_keypair.public_key_bytes();

    let device0 = FabricClient::connect(&hub_url(), "dev-token", "device-0")
        .await
        .expect("connect as device-0 (just seeded above)");
    let account = device0.session().account_id.clone();
    // `pair_approve` refuses a client on the default in-memory pin book unless it
    // is opted in by name (review round 8 P3); this throwaway test accepts the hole.
    let device0 = device0
        .with_pin_book(std::sync::Arc::new(
            fabric_kit::PinBook::in_memory_unsafe_for_approvals(account.clone()),
        ))
        .expect("pin book");
    assert_eq!(
        account, account_id,
        "dev-token always authenticates as acct-dev"
    );

    let (initiated, claim_waiter) = device0
        .pair_initiate(&format!("key admission test {label_suffix}"))
        .await
        .expect("initiate");

    let new_keypair = DeviceKeypair::generate();
    let (_acked, pending) = FabricClient::pair_claim(
        &hub_url(),
        &initiated.pair_session_id,
        &new_keypair,
        &format!("key admission new device {label_suffix}"),
    )
    .await
    .expect("claim");

    let notice = claim_waiter
        .wait(Duration::from_secs(5))
        .await
        .expect("claim notice");
    let sealing = notice
        .sealing
        .as_ref()
        .expect("F7: every claim made through this SDK now carries sealing-key material")
        .clone();

    device0
        .pair_approve(&initiated.pair_session_id, &device0_keypair, &notice)
        .await
        .expect("approve");

    let outcome = pending
        .wait_for_result(Duration::from_secs(5))
        .await
        .expect("pairing result");
    let creds = match outcome {
        fabric_kit::PairOutcome::Approved(creds) => creds,
        other => panic!("expected Approved, got {other:?}"),
    };

    (
        device0,
        PairedDevice {
            device0_keypair,
            device0_pubkey,
            account,
            creds,
            sealing_binding_sig: sealing.binding_sig,
        },
    )
}

/// The real, live §5.6 exchange, end to end: B requests, A (a real,
/// roster-verified key holder) grants after a simulated human
/// confirmation, B unwraps — and recovers the exact key A held.
#[tokio::test]
async fn full_key_admission_exchange_via_the_sdk() {
    let _serial = serial_guard().await;
    require_hub!("key-admission-probe");
    require_redis!();

    // --- Setup: a real pairing gives us device-0 (A, the key holder) and
    // a freshly paired device (B, the requester) with a real roster-
    // verifiable identity and a real minted sealing key.
    let (device_a, paired) = pair_a_real_device("exchange").await;
    let account = paired.account.clone();
    let device0_pubkey = paired.device0_pubkey;
    let requester_device_id = paired.creds.device_id.clone();

    // Device A already holds a household content key — generated locally
    // here, standing in for whatever E0 bootstrap already populated it
    // with (not this test's concern; §5.6 starts from "A already holds
    // the plaintext content key").
    let content_key = SymmetricKey::from_bytes([0x7Au8; 32]);
    let key_id = [0x99u8; 16];
    let epoch = 0u32;

    // A subscribes to the broadcast topic BEFORE B publishes anything —
    // subscriptions are forward-only, so ordering here is not
    // incidental.
    let broadcast_topic = format!("account/{account}/broadcast");
    let mut a_broadcast_sub = device_a
        .subscribe(&broadcast_topic)
        .await
        .expect("A subscribes to the broadcast topic");

    // B connects with its own real, pairing-issued credentials — the
    // realistic shape (same pattern as `live_pairing.rs`/`live_roster.rs`).
    let device_b = FabricClient::connect(
        &hub_url(),
        &paired.creds.bearer_token,
        &paired.creds.device_id,
    )
    .await
    .expect("B connects with its own issued credentials");
    assert_eq!(device_b.session().account_id, account);

    // B subscribes to its own device topic BEFORE publishing the request,
    // same forward-only reasoning as A above.
    let device_topic = format!("account/{account}/device/{requester_device_id}");
    let mut b_device_sub = device_b
        .subscribe(&device_topic)
        .await
        .expect("B subscribes to its own device topic");

    // --- Step 1: B publishes the real qr.view/invoke /keys/request frame.
    let b_sealing_pubkey = paired.creds.sealing_keypair.public_key_bytes();
    let sealing_binding_sig: [u8; 64] = paired
        .sealing_binding_sig
        .as_slice()
        .try_into()
        .expect("64-byte binding signature");
    let sent = device_b
        .request_content_key_admission(Some(key_id), b_sealing_pubkey, sealing_binding_sig)
        .await
        .expect("B publishes the step-1 key request");
    assert!(!sent.request_id.is_empty());
    assert!(!sent.message_id.is_empty());

    // --- Step 2 (A's side): receive the real delivery, parse it, fetch
    // and verify B's real roster entry, and reply with a real grant.
    let request_delivery = tokio::time::timeout(Duration::from_secs(5), a_broadcast_sub.next())
        .await
        .expect("A receives a delivery before timing out")
        .expect("the broadcast subscription is still open");
    assert_eq!(request_delivery.sender_device_id, requester_device_id);

    let parsed_request = key_admission::parse_key_request(&request_delivery)
        .expect("A parses the delivery as a real §5.6 step-1 request");
    assert_eq!(parsed_request.request_id, sent.request_id);
    assert_eq!(parsed_request.requester_device_id, requester_device_id);
    assert_eq!(
        parsed_request.requester_sealing_pubkey,
        hex::encode(b_sealing_pubkey)
    );

    // §5.4.4 fetch-before-wrap: A fetches and verifies B's roster entry
    // fresh, immediately before granting — the real, live roster read.
    let fetched = device_a
        .fetch_roster(std::slice::from_ref(&requester_device_id), &device0_pubkey)
        .await
        .expect("A fetches and verifies B's real roster entry");
    let requester_entry = fetched
        .entries
        .get(&requester_device_id)
        .expect("B is present as a fully verified roster entry");
    assert_eq!(
        requester_entry
            .sealing
            .expect("B's v2 pairing must yield a usable sealing key")
            .x25519_pubkey,
        b_sealing_pubkey
    );

    // A replies — authorized via HumanConfirmed, simulating a real human
    // confirming, on a screen naming `requester_device_id` and showing its
    // fingerprint, that this specific admission should proceed. Never
    // bypassed, per this crate's own §5.6 "not automatic" rule.
    let reply_receipt = device_a
        .reply_to_key_request(
            &parsed_request,
            &request_delivery.message_id,
            &paired.device0_keypair,
            &content_key,
            key_id,
            epoch,
            requester_entry,
            key_admission::GrantAuthorization::HumanConfirmed,
        )
        .await
        .expect("A publishes the real step-2 grant reply");
    assert!(!reply_receipt.message_id.is_empty());

    // --- Step 3 (B's side): receive the real reply, parse it, unwrap it.
    let reply_delivery = tokio::time::timeout(Duration::from_secs(5), b_device_sub.next())
        .await
        .expect("B receives a delivery before timing out")
        .expect("B's device-topic subscription is still open");

    let parsed_reply = key_admission::parse_key_grant_reply(&reply_delivery)
        .expect("B parses the delivery as a real §5.6 step-2 reply");
    assert_eq!(
        parsed_reply.in_reply_to, request_delivery.message_id,
        "the reply's in_reply_to must equal the real message_id of B's own step-1 publish"
    );
    assert_eq!(parsed_reply.in_reply_to, sent.message_id);

    let recovered = device_b
        .unwrap_content_key(
            &parsed_reply.grant_bytes,
            &paired.creds.sealing_keypair,
            Some(GrantorAuthority::AuthorityRoot(device0_pubkey)),
            None,
        )
        .expect("B verifies and unwraps the real grant");

    // The real proof: B now holds the EXACT SAME content key A had all
    // along, obtained through nothing but the real, live §5.6 wire
    // exchange — no shortcut, no in-process bypass.
    assert_eq!(
        recovered.to_bytes(),
        content_key.to_bytes(),
        "§5.6 end-to-end: B must recover byte-identically the content key A held"
    );
}
