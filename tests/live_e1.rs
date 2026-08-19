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
//! ## Boundary finding: `publish_encrypted` cannot reach a real hub today
//!
//! `FabricClient::publish_encrypted` (`src/client.rs`) unconditionally
//! requires its topic to start with `qr.view/` (P22). `quickring/hub`'s own
//! topic grammar (`src/topic.rs`, confirmed by reading it and by grepping
//! the entire hub repo for `qr.view` — zero hits outside comments) parses
//! **only** `account/<id>/{broadcast,feed,device/<dev>}` and `dm/<a>/<b>`;
//! anything else, including every `qr.view/...` string, is `TOPIC_INVALID`
//! (wire code 20). There is no topic string that satisfies both
//! `publish_encrypted`'s own client-side gate and the hub's server-side
//! parser at the same time — confirmed live below
//! (`the_sdks_own_e1_publish_entry_point_cannot_reach_a_real_hub_today`),
//! not guessed. `qr.view/*` is a fabric-kit-side naming convention that was
//! never actually implemented hub-side; this is a real, structural
//! SDK↔hub incompatibility in the E1 *entry point* specifically, separate
//! from (and not fixed by) the E1 crypto itself, which works correctly —
//! see below. Feature code is out of scope for this fix, so this is
//! reported, not patched around: the tests that follow prove the real E1
//! wire path using the exact same lower-level production primitives
//! `publish_encrypted`/`decrypt_if_sealed` are built from
//! (`payload::encode_frame`, the P22 sentinel set explicitly, the real
//! `FabricClient::publish`/`Subscription::decrypt_if_sealed`), over a topic
//! the hub actually accepts.

use std::time::Duration;

use fabric_kit::sealing::SymmetricKey;
use fabric_kit::{payload, DeviceKeypair, FabricClient, FabricError};
use fabric_kit::{HouseholdContentKey, SealRequest};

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
/// from one connection and decrypt it on the other (E1), over the real
/// hub, with binary-unsafe plaintext. This is the last unverified claim in
/// the E2E gate.
#[tokio::test]
async fn e0_then_e1_round_trip_over_the_live_hub() {
    require_hub!("e1-setup-probe");
    require_redis!();

    // --- E0: pair, fetch, seal, unwrap (same shape as live_roster.rs) ---
    let paired = pair_a_real_device("e1").await;

    let reader = FabricClient::connect(&hub_url(), "dev-token", "e1-roster-refetch")
        .await
        .expect("reconnect to fetch roster");
    let fetched = reader
        .fetch_roster(&[paired.creds.device_id.clone()], &paired.device0_pubkey)
        .await
        .expect("fetch_roster");
    assert_eq!(fetched.entries.len(), 1, "entries: {:?}", fetched.entries);

    let content_key = HouseholdContentKey::from_bytes(&[0x77u8; 32]);
    let key_id = [0x22u8; 16];
    let seal_request = SealRequest {
        content_key,
        key_id,
        roster: fetched.entries.into_values().collect(),
    };
    let sealed = fabric_kit::seal_to_devices(seal_request).expect("seal to the fetched roster");
    let wrapped = sealed
        .wrapped_keys
        .iter()
        .find(|w| w.target_device_id == paired.creds.device_id)
        .expect("a wrapped key for the paired device");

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
            wrapped,
            &paired.creds.sealing_keypair,
            key_id,
            &paired.creds.device_id,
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
    let key_for_device0 = SymmetricKey(*content_key.to_bytes());
    let key_for_device_b = SymmetricKey(*unwrapped.to_bytes());

    // Connection A: device-0, reconnected fresh (its pairing-time
    // connection was dropped inside `pair_a_real_device`).
    let device_a = FabricClient::connect(&hub_url(), "dev-token", "device-0")
        .await
        .expect("reconnect as device-0");
    let account = device_a.session().account_id.clone();

    // --- Boundary finding, asserted precisely (see module docs) ---
    let doomed_topic = format!("qr.view/{account}/messages");
    let publish_encrypted_result = device_b
        .publish_encrypted(&doomed_topic, &key_for_device_b, key_id, b"never reaches the wire")
        .await;
    match publish_encrypted_result {
        Err(FabricError::Hub { code, ref message }) => {
            assert_eq!(
                code, 20, // TOPIC_INVALID
                "expected TOPIC_INVALID, got code {code} ({message})"
            );
        }
        other => panic!(
            "publish_encrypted's failure mode against the live hub changed since this \
             was last verified — was Hub{{code: 20 (TOPIC_INVALID), message: \"topic \
             rejected\"}}. Got {other:?}. If the hub now accepts qr.view/* topics, this \
             file's module-doc boundary finding is stale and publish_encrypted itself \
             (not just the lower-level primitives below) should be exercised directly."
        ),
    }

    // --- E1, live: the same production primitives publish_encrypted/
    // decrypt_if_sealed are built from, over a topic the hub actually
    // accepts. ---
    let topic = format!("account/{account}/broadcast");
    let mut sub_a = device_a.subscribe(&topic).await.expect("subscribe (connection A)");

    // Binary-unsafe plaintext: invalid UTF-8 byte sequences mixed with
    // ASCII, matching tests/e1_encrypted_messaging.rs's in-memory coverage.
    // rustc's own `invalid_from_utf8` lint already confirms statically that
    // this exact literal is not valid UTF-8 (allowed below rather than
    // relying on that lint, since the point is to assert the runtime
    // property `payload::encode_frame`/`decode_frame` actually care about).
    let plaintext: &[u8] = &[0x00, 0x01, 0xFF, 0xFE, 0x80, 0xBF, b'h', b'i', b'!'];
    #[allow(invalid_from_utf8)]
    let plaintext_is_invalid_utf8 = std::str::from_utf8(plaintext).is_err();
    assert!(
        plaintext_is_invalid_utf8,
        "fixture must actually be invalid UTF-8 to prove the binary-unsafe claim"
    );

    let frame = payload::encode_frame(
        &key_for_device_b,
        key_id,
        &topic,
        &device_b.session().device_id,
        plaintext,
    )
    .expect("encode_frame (the same primitive publish_encrypted uses internally)");

    // The P22 sentinel, set explicitly here (publish_encrypted sets it
    // unconditionally and identically — see src/client.rs).
    let receipt = device_b
        .publish(&topic, frame.clone(), Some("qr.seal/box".to_string()))
        .await
        .expect("publish the sealed frame");

    let delivery = tokio::time::timeout(Duration::from_secs(3), sub_a.next())
        .await
        .expect("delivery in time")
        .expect("stream open");

    // --- Wire observations ---
    assert_eq!(delivery.message_id, receipt.message_id);
    assert_eq!(
        delivery.payload_type.as_deref(),
        Some("qr.seal/box"),
        "P22 sentinel must be relayed verbatim by the hub"
    );
    assert_eq!(
        delivery.payload, frame,
        "the hub must relay the sealed payload byte-identically (opaque relay) — \
         frame was {} bytes (52-byte header + {}-byte plaintext + 16-byte tag)",
        frame.len(),
        plaintext.len()
    );
    assert_eq!(delivery.payload.len(), frame.len());
    assert_eq!(delivery.sender_device_id, paired.creds.device_id);

    // --- Real decrypt, real key, real wire delivery ---
    let decrypted = sub_a
        .decrypt_if_sealed(delivery.clone(), &key_for_device0)
        .expect("decrypt with the real content key over the real wire delivery");
    assert_eq!(
        decrypted.payload, plaintext,
        "byte-identical plaintext recovery, including invalid-UTF-8 bytes, over the live hub"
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
    // trip beyond the extra subscribe.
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
