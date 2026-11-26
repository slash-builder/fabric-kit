//! QR-141 acceptance (integration): E1 encrypted messaging over a real hub
//! and real Redis, between two independently connected devices.
//!
//! `tests/e1_encrypted_messaging.rs` proves the E1 crypto (`payload::
//! encode_frame`/`decode_frame`, the P22 sentinel, AAD binding) entirely
//! in-memory — nothing there ever touches a wire. This file is the missing
//! piece: pair a real device (reusing `tests/live_roster.rs`'s E0 pattern —
//! `seed_device_zero_root`/`pair_a_real_device`/`fetch_roster`/
//! `seal_to_devices`/`unwrap_content_key`), then use the resulting real
//! content key to actually publish and receive an encrypted delivery
//! between two real, independently connected `FabricClient`s over the live
//! hub, and decrypt it with the same production `Subscription::
//! decrypt_if_sealed` a real caller would use.
//!
//! Mirrors `tests/live_roster.rs`'s patterns exactly: requires `QR_HUB_URL`
//! (default `ws://127.0.0.1:8080/v1`), `QR_REDIS_URL` (default
//! `redis://127.0.0.1:6379`), `QR_REQUIRE_HUB` makes an unreachable hub a
//! hard failure instead of a skip (CI sets it), and the same
//! `seed_device_key`/`seed_device_zero_root`/`pair_a_real_device` helpers
//! (copied here rather than shared — every `tests/live_*.rs` file in this
//! crate already keeps its own copy of `hub_url`/`require_hub!`/etc. rather
//! than a shared `tests/common` module, so this follows the same,
//! already-established convention rather than introducing a new one).
//!
//! ## History: the `qr.view/*` gate (found here, fixed by ruling)
//!
//! This file originally found that `FabricClient::publish_encrypted`
//! (`src/client.rs`) unconditionally required its topic to start with
//! `qr.view/` and mislabelled that as "P22", while `quickring/hub`'s own
//! topic grammar (`src/topic.rs`) recognizes only
//! `account/<id>/{broadcast,feed,device/<dev>}` and `dm/<a>/<b>` — `qr.view`
//! appears nowhere in the hub. Every `publish_encrypted` call therefore
//! failed `TOPIC_INVALID` (wire code 20) against a real hub, live-confirmed.
//!
//! messaging-architect ruled on it
//! (`dlockamy/vault: wiki/decisions/qr-e1-topic-scope-ruling.md`): E1
//! sealing is a **payload-layer** property, orthogonal to topic — a sealed
//! frame rides any topic the hub's own grammar accepts, identified by the
//! `qr.seal/box` `payload_type` sentinel (the *actual* content of P22), not
//! by a topic-name prefix. The `qr.view/*` allow-list was a namespace
//! conflation (`qr.view/*` is a gateway op-set `payload_type` family,
//! §5.6/§8, never a hub topic) and has been deleted from
//! `publish_encrypted` — no replacement allow-list, no deny-list, no
//! client-side topic validation at all; the hub is the sole topic
//! validator, same as every other publish. What follows now proves the
//! real, fixed, **high-level** E1 API (`publish_encrypted` →
//! `decrypt_if_sealed`) end to end over the live hub, not a lower-level
//! workaround around a bug in it.

use std::time::Duration;

use fabric_kit::sealing::SymmetricKey;
use fabric_kit::{DeviceKeypair, FabricClient, GrantorAuthority};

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
                    "no hub reachable at {} (run `make up` in quickring/hub)",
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

/// Seed a device's Ed25519 key directly in the hub's own Redis store — same
/// `qr:devicekey:<account>:<device_id>` coupling `live_pairing.rs`/
/// `live_roster.rs` use.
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

/// Hand this test suite ownership of `account`'s device-0 root,
/// deterministically, every call — see `tests/live_roster.rs`'s identical
/// helper for the full rationale (dev/staging pre-seeds a throwaway
/// keypair; this `DEL`s then plain-`SET`s the exact
/// `qr:devicekey:<account>:device-0` key hub's
/// `pairing::register_device_key_if_absent` writes, to install a keypair
/// this test generated and fully controls).
/// Serializes the tests in this binary — same rationale as
/// `live_roster.rs`: every test re-seeds the same `acct-dev` device-0 root
/// (DEL + SET), so parallel execution (cargo test's default) races the
/// seed and breaks `pair_approve` hub-side (code 42).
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

/// Everything one real, completed live pairing produces that this file
/// needs — same shape as `tests/live_roster.rs`'s `PairedDevice`.
#[allow(dead_code)]
struct PairedDevice {
    device0_keypair: DeviceKeypair,
    device0_pubkey: [u8; 32],
    account: String,
    new_keypair: DeviceKeypair,
    creds: fabric_kit::PairCredentials,
}

/// Run one real pairing to completion: device-0 is (re-)seeded and owned by
/// this call, then approves a fresh claimant device — see
/// `tests/live_roster.rs`'s identical helper for why device-0 itself (not a
/// separate seeded approver) must be the one performing `pair_approve` for
/// the resulting entry to client-side verify.
async fn pair_a_real_device(label_suffix: &str) -> PairedDevice {
    let account_id = "acct-dev";
    let device0_keypair = seed_device_zero_root(account_id).await;
    let device0_pubkey = device0_keypair.public_key_bytes();

    let device0 = FabricClient::connect(&hub_url(), "dev-token", "device-0")
        .await
        .expect("connect as device-0 (just seeded above)");
    let account = device0.session().account_id.clone();
    // `pair_approve` refuses a client on the default in-memory pin book unless it
    // is opted in by name (XREVIEW-8 P3); this throwaway test accepts the hole.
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
        .pair_initiate(&format!("e1 test {label_suffix}"))
        .await
        .expect("initiate");

    let new_keypair = DeviceKeypair::generate();
    let (_acked, pending) = FabricClient::pair_claim(
        &hub_url(),
        &initiated.pair_session_id,
        &new_keypair,
        &format!("e1 new device {label_suffix}"),
    )
    .await
    .expect("claim");

    let notice = claim_waiter
        .wait(Duration::from_secs(5))
        .await
        .expect("claim notice");

    let approved = device0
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
    assert_eq!(creds.device_id, approved.new_device_id);

    PairedDevice {
        device0_keypair,
        device0_pubkey,
        account,
        new_keypair,
        creds,
    }
}

/// The full chain, live: pair a device (E0 setup) → fetch its verified
/// roster entry → seal a fresh household content key to it → unwrap on the
/// paired device's own connection (E0, already proven in
/// `tests/live_roster.rs`, reused here to get a real content key onto two
/// real, independently connected devices) → publish an encrypted delivery
/// from one connection via the real `publish_encrypted` and decrypt it on
/// the other via the real `Subscription::decrypt_if_sealed` (E1), over the
/// real hub, with binary-unsafe plaintext. This is the last unverified
/// claim in the E2E gate, and — per the messaging-architect ruling (see
/// module docs) — now exercises the actual high-level SDK API a caller
/// would use, not a lower-level stand-in for it.
#[tokio::test]
async fn e0_then_e1_round_trip_over_the_live_hub() {
    let _serial = serial_guard().await;
    require_hub!("e1-setup-probe");
    require_redis!();

    // --- E0: pair, fetch, seal, unwrap (same shape as live_roster.rs) ---
    let paired = pair_a_real_device("e1").await;

    let reader = FabricClient::connect(&hub_url(), "dev-token", "e1-roster-refetch")
        .await
        .expect("reconnect to fetch roster");
    let fetched = reader
        .fetch_roster(
            std::slice::from_ref(&paired.creds.device_id),
            &paired.device0_pubkey,
        )
        .await
        .expect("fetch_roster");
    assert_eq!(fetched.entries.len(), 1, "entries: {:?}", fetched.entries);

    let content_key = SymmetricKey::from_bytes([0x77u8; 32]);
    let key_id = [0x22u8; 16];
    let authority_root = fetched.effective_authority_root_pubkey;
    let roster_entries: Vec<_> = fetched.entries.into_values().collect();
    let sealed = reader
        .seal_to_devices(
            &paired.device0_keypair,
            &content_key,
            key_id,
            0,
            &authority_root,
            &roster_entries,
        )
        .expect("seal to the fetched roster");
    let grant = sealed
        .sealed
        .iter()
        .find(|w| w.target_device_id == paired.creds.device_id)
        .expect("a sealed content key for the paired device");

    // Connection B: the newly paired device, connected with its own issued
    // credentials — the realistic shape.
    let device_b = FabricClient::connect(
        &hub_url(),
        &paired.creds.bearer_token,
        &paired.creds.device_id,
    )
    .await
    .expect("the newly paired device connects with its own issued credentials");
    let unwrapped = device_b
        .unwrap_content_key(
            &grant.grant_bytes,
            &paired.creds.sealing_keypair,
            Some(GrantorAuthority::AuthorityRoot(authority_root)),
            None,
        )
        .expect("unwrap with the device's own minted sealing key");
    assert_eq!(
        unwrapped.to_bytes(),
        content_key.to_bytes(),
        "E0 round trip must recover the original content key byte-for-byte"
    );
    // Both sides of the E1 exchange below use their own, independently
    // obtained copy of the key: device-0's is the one it minted and sealed
    // (never left this process in plaintext until now); device_b's is the
    // one it just unwrapped over the wire. They must be equal (asserted
    // above) but are deliberately not the same Rust value.
    let key_for_device0 = SymmetricKey::from_bytes(content_key.to_bytes());
    let key_for_device_b = SymmetricKey::from_bytes(unwrapped.to_bytes());

    // Connection A: device-0, reconnected fresh (its pairing-time
    // connection was dropped inside `pair_a_real_device`).
    let device_a = FabricClient::connect(&hub_url(), "dev-token", "device-0")
        .await
        .expect("reconnect as device-0");
    let account = device_a.session().account_id.clone();

    // --- E1, live, via the HIGH-LEVEL API: publish_encrypted -> decrypt_if_sealed ---
    //
    // Per the messaging-architect ruling (module docs): sealed frames ride
    // any ordinary hub topic — no qr.view/* gate, no client-side topic
    // validation of any kind. `account/<id>/broadcast` is an entirely
    // ordinary content topic, and is exactly the kind of topic §6.5
    // describes as carrying E1 content once it's live for a household.
    let topic = format!("account/{account}/broadcast");
    let mut sub_a = device_a
        .subscribe(&topic)
        .await
        .expect("subscribe (connection A)");

    // Binary-unsafe plaintext: invalid UTF-8 byte sequences mixed with
    // ASCII, matching tests/e1_encrypted_messaging.rs's in-memory coverage.
    // rustc's own `invalid_from_utf8` lint already confirms statically that
    // this exact literal is not valid UTF-8 (allowed below rather than
    // relying on that lint, since the point is to assert the runtime
    // property publish_encrypted/decrypt_if_sealed actually care about).
    let plaintext: &[u8] = &[0x00, 0x01, 0xFF, 0xFE, 0x80, 0xBF, b'h', b'i', b'!'];
    #[allow(invalid_from_utf8)]
    let plaintext_is_invalid_utf8 = std::str::from_utf8(plaintext).is_err();
    assert!(
        plaintext_is_invalid_utf8,
        "fixture must actually be invalid UTF-8 to prove the binary-unsafe claim"
    );

    // Connection B publishes via the real, high-level publish_encrypted --
    // this is the call this file originally found always failed
    // TOPIC_INVALID against a real hub; it must now succeed.
    let receipt = device_b
        .publish_encrypted_typed(&topic, &key_for_device_b, key_id, "qr.msg/text", plaintext)
        .await
        .expect(
            "publish_encrypted must succeed on an ordinary hub topic now that the \
             qr.view/* gate is gone (messaging-architect ruling)",
        );

    let delivery = tokio::time::timeout(Duration::from_secs(3), sub_a.next())
        .await
        .expect("delivery in time")
        .expect("stream open");

    // --- Wire observations. publish_encrypted doesn't hand the caller its
    // internally-built frame back, so these are inferred from the received
    // Delivery rather than compared against a locally-built copy (the QRE1
    // nonce is fresh per call — see tests/e1_encrypted_messaging.rs's
    // test_e1_nonce_uniqueness — so a second, independently-built frame
    // would not be byte-identical to this one anyway; frame *size* is
    // still exactly determined by the format). ---
    assert_eq!(delivery.message_id, receipt.message_id);
    assert_eq!(
        delivery.payload_type.as_deref(),
        Some("qr.seal/box"),
        "P22 sentinel must be relayed verbatim by the hub -- this is the entire, \
         correct content of P22 (the topic gate this docstring used to misattribute \
         to P22 is gone; see src/client.rs and the ruling)"
    );
    // §6.5 inner header: payload_type_len(1) ‖ "qr.msg/text"(11 bytes) is
    // sealed alongside `plaintext` now that publish_encrypted carries a
    // real inner payload_type -- accounted for in the expected frame size.
    let inner_header_len = 1 + "qr.msg/text".len();
    assert_eq!(
        delivery.payload.len(),
        52 + inner_header_len + plaintext.len() + 16,
        "QRE1 frame size on the wire: 52-byte header + {}-byte inner header + \
         {}-byte plaintext + 16-byte Poly1305 tag",
        inner_header_len,
        plaintext.len()
    );
    assert_eq!(delivery.sender_device_id, paired.creds.device_id);

    // --- The high-level receive path: Subscription::decrypt_if_sealed,
    // over a real wire delivery produced by the real publish_encrypted. ---
    let decrypted = sub_a
        .decrypt_if_sealed(delivery.clone(), &key_for_device0)
        .expect(
            "decrypt_if_sealed must recover the plaintext publish_encrypted sealed, \
             over the live hub",
        );
    assert_eq!(
        decrypted.payload, plaintext,
        "byte-identical plaintext recovery, including invalid-UTF-8 bytes, over the live \
         hub, through the full high-level publish_encrypted -> decrypt_if_sealed path"
    );
    assert_eq!(
        decrypted.payload_type.as_deref(),
        Some("qr.msg/text"),
        "decrypt_if_sealed must surface the REAL inner payload_type (§6.5) publish_encrypted \
         sealed, not the outer qr.seal/box sentinel"
    );

    // --- Wrong key fails cleanly ---
    let wrong_key = SymmetricKey([0xEEu8; 32]);
    let wrong_key_result = sub_a.decrypt_if_sealed(delivery.clone(), &wrong_key);
    assert!(
        wrong_key_result.is_err(),
        "decrypting a real wire delivery with the wrong content key must fail"
    );

    // --- Topic/AAD binding, live ---
    // decrypt_if_sealed binds to `self.topic` (the *subscription's* topic,
    // not a parameter the caller can override per call) — so the live
    // equivalent of "deliver on topic X, attempt decrypt asserting topic Y
    // binding fails" is: take the delivery actually received via sub_a
    // (topic X = account/<id>/broadcast) and decrypt it through a
    // *different* subscription, on a different hub-valid, same-account
    // topic Y (account/<id>/feed). Nothing in the public API stops this —
    // decrypt_if_sealed does not check that the Delivery it's given
    // actually originated from `self` — which is exactly what makes this
    // cheaply assertable live: no second publish, no second hub round
    // trip beyond the extra subscribe. This binding is unaffected by the
    // topic-gate fix above: it was, and remains, real.
    let other_topic = format!("account/{account}/feed");
    let sub_other = device_a
        .subscribe(&other_topic)
        .await
        .expect("subscribe on a different, hub-valid topic");
    let cross_topic_result = sub_other.decrypt_if_sealed(delivery, &key_for_device0);
    assert!(
        cross_topic_result.is_err(),
        "decrypt_if_sealed's AAD must bind to the subscription's own topic — a delivery \
         received on one topic must not decrypt under a different one, live, same as the \
         in-memory tests/e1_encrypted_messaging.rs::test_e1_topic_binding already proves \
         for the frame format itself"
    );
}

/// Regression for the messaging-architect ruling's own qa-engineer routing
/// note (`dlockamy/vault: wiki/decisions/qr-e1-topic-scope-ruling.md`):
/// `publish_encrypted` succeeds — and stamps the P22 sentinel — on every
/// hub topic family reachable with a single dev-token account:
/// `account/<id>/broadcast`, `account/<id>/feed`, and the targeted
/// `account/<id>/device/<dev>` (any device on the account may
/// target-publish to another, per `hub/src/topic.rs`'s `can_publish` —
/// only the *listening* side is restricted to the named device). `dm/<a>/
/// <b>` needs a second, distinct account id (its two components are
/// account ids, not device ids — `hub/src/topic.rs`) and is not covered
/// here; the dev/staging environment this suite runs against has exactly
/// one (`acct-dev`).
#[tokio::test]
async fn publish_encrypted_succeeds_on_every_reachable_hub_topic_family() {
    let _serial = serial_guard().await;
    let a = require_hub!("e1-topics-a");
    let b = require_hub!("e1-topics-b");
    let account = a.session().account_id.clone();
    assert_eq!(account, b.session().account_id);

    let key = SymmetricKey([0x5Au8; 32]);
    let key_id = [0x5Bu8; 16];

    for topic in [
        format!("account/{account}/broadcast"),
        format!("account/{account}/feed"),
        format!("account/{account}/device/e1-topics-b"),
    ] {
        let mut sub = b
            .subscribe(&topic)
            .await
            .unwrap_or_else(|e| panic!("subscribe to {topic}: {e}"));
        let receipt = a
            .publish_encrypted(&topic, &key, key_id, b"topic family regression")
            .await
            .unwrap_or_else(|e| panic!("publish_encrypted on {topic} must succeed: {e}"));

        let delivery = tokio::time::timeout(Duration::from_secs(3), sub.next())
            .await
            .unwrap_or_else(|_| panic!("delivery in time on {topic}"))
            .unwrap_or_else(|| panic!("stream open on {topic}"));
        assert_eq!(delivery.message_id, receipt.message_id, "topic {topic}");
        assert_eq!(
            delivery.payload_type.as_deref(),
            Some("qr.seal/box"),
            "P22 sentinel on topic {topic}"
        );
    }
}
