//! QR-48-50 acceptance (integration): the SDK's pairing client
//! (`FabricClient::pair_initiate`/`pair_approve`/`pair_claim`) against a
//! real hub and a real Redis.
//!
//! Requires `QR_HUB_URL` (default `ws://127.0.0.1:8080/v1`) and
//! `QR_REDIS_URL` (default `redis://127.0.0.1:6379`) — same
//! require-or-skip convention as `tests/live_hub.rs`; `QR_REQUIRE_HUB` makes
//! an unreachable hub a hard failure instead of a skip (CI sets it).
//!
//! Seeds an "existing" device's key directly in Redis, using the *exact*
//! key format `quickring/hub`'s own `src/pairing.rs` writes
//! (`qr:devicekey:<account>:<device_id>`) — simulating a device that
//! already completed a prior pairing (or is device-0, per ADR-0004).
//! This is a deliberate, explicit coupling to the hub's internal storage
//! format for *this integration test only*; nothing in the published SDK
//! does this, and no other fabric-kit code depends on it.

use std::time::Duration;

use fabric_kit::{DeviceKeypair, FabricClient, FabricError, PairOutcome};
// QR-220: the wire types are message-kit's now. `fabric_kit::proto::v1`
// still resolves via the deprecated compat shim, but new code uses the
// canonical path — and the shim's own coverage lives in
// tests/proto_shim_compat.rs, so this file does not need to trip the
// deprecation lint to keep that path tested.
use message_kit::messages as v1;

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

/// Seed a device's Ed25519 key directly in the hub's own Redis store —
/// see this file's module docs for why that coupling is deliberate here.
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

#[tokio::test]
async fn full_pairing_flow_via_the_sdk() {
    require_redis!();

    let approver_keypair = DeviceKeypair::generate();
    // dev-token always authenticates as acct-dev (StaticCreds::dev_default).
    seed_device_key(
        "acct-dev",
        "sdk-pairing-existing",
        &approver_keypair.public_key_bytes(),
    )
    .await;

    let existing = require_hub!("sdk-pairing-existing");
    let account = existing.session().account_id.clone();
    // `pair_approve` refuses a client on the default in-memory pin book unless it
    // is opted in by name (XREVIEW-8 P3); this throwaway test accepts the hole.
    let existing = existing
        .with_pin_book(std::sync::Arc::new(
            fabric_kit::PinBook::in_memory_unsafe_for_approvals(account.clone()),
        ))
        .expect("pin book");

    let (initiated, claim_waiter) = existing
        .pair_initiate("SDK integration test")
        .await
        .expect("initiate");
    assert!(initiated
        .qr_payload
        .starts_with("quickring://pair?session="));
    assert_eq!(initiated.pair_session_id.len(), 36); // uuid
    assert!(initiated.expires_at_ms > 0);

    let new_keypair = DeviceKeypair::generate();
    let (acked, pending) = FabricClient::pair_claim(
        &hub_url(),
        &initiated.pair_session_id,
        &new_keypair,
        "SDK New Device",
    )
    .await
    .expect("claim");
    assert_eq!(acked.pair_session_id, initiated.pair_session_id);

    let notice = claim_waiter
        .wait(Duration::from_secs(5))
        .await
        .expect("claim notice");
    assert_eq!(
        notice.new_device_pubkey,
        new_keypair.public_key_bytes().to_vec()
    );
    assert_eq!(notice.proposed_device_name, "SDK New Device");
    // F7: a claim made through this SDK is now always v2 — the hub reserved
    // a real device id at CLAIM time and relayed the sealing-key material
    // verbatim on DPairClaim.
    assert_eq!(
        notice.new_device_id.len(),
        36,
        "device id is a real hub-minted uuid, reserved at CLAIM (F7)"
    );
    let sealing = notice
        .sealing
        .as_ref()
        .expect("a pairing claimed through this SDK must carry F7 sealing-key material");
    assert_eq!(sealing.x25519_pubkey.len(), 32);
    assert_eq!(sealing.binding_sig.len(), 64);
    assert!(sealing.created_at_ms > 0);

    let approved = existing
        .pair_approve(&initiated.pair_session_id, &approver_keypair, &notice)
        .await
        .expect("approve");
    assert_eq!(approved.new_device_name, "SDK New Device");
    assert_eq!(approved.new_device_id, notice.new_device_id);

    let outcome = pending
        .wait_for_result(Duration::from_secs(5))
        .await
        .expect("result");
    let creds = match outcome {
        PairOutcome::Approved(creds) => creds,
        other => panic!("expected Approved, got {other:?}"),
    };
    assert_eq!(creds.device_id, approved.new_device_id);
    assert_eq!(creds.account_id, account);
    assert!(!creds.bearer_token.is_empty());

    // The real proof this pairing round-tripped a usable sealing key, not
    // just a signature the hub happened to accept: the claiming device's
    // returned `sealing_keypair` (never sent over the wire — only its
    // public half was) has exactly the public key that was cross-signed
    // and relayed to the approver above.
    assert_eq!(
        creds.sealing_keypair.public_key_bytes().to_vec(),
        sealing.x25519_pubkey,
        "PairCredentials.sealing_keypair must be the same key claimed on the wire"
    );

    // And the strongest layer reachable without a working fetch_roster
    // (blocked — see tests/live_roster.rs's module docs, fact 1): the
    // binding signature that actually crossed the wire in this real
    // pairing (relayed DPairClaim → this notice) verifies under the
    // production primitive a roster reader would use, against the real
    // claiming device's real identity key.
    let sealing_pubkey: [u8; 32] = sealing.x25519_pubkey.as_slice().try_into().unwrap();
    let binding_sig: [u8; 64] = sealing.binding_sig.as_slice().try_into().unwrap();
    fabric_kit::sealing::verify_sealing_key_cross_signature(
        &new_keypair.public_key_bytes(),
        &sealing_pubkey,
        sealing.created_at_ms,
        &binding_sig,
    )
    .expect(
        "the sealing-key binding signature produced by a real pair_claim_over call, \
         relayed verbatim by the hub, and read back via DPairClaim must verify",
    );

    // The real proof: the issued credential actually works for a fresh
    // connection — the whole point of pairing is a device that can now
    // authenticate on its own.
    let fresh = FabricClient::connect(&hub_url(), &creds.bearer_token, &creds.device_id)
        .await
        .expect("connect with the pairing-issued token");
    assert_eq!(fresh.session().account_id, account);
}

#[tokio::test]
async fn claim_on_an_unknown_session_surfaces_as_a_hub_error() {
    // Establishes (and immediately drops) a throwaway connection purely to
    // reuse require_hub!'s skip-or-hard-fail semantics before the real
    // check below, which uses the standalone pair_claim path instead of an
    // existing FabricClient.
    let _probe = require_hub!("sdk-pairing-probe");

    let keypair = DeviceKeypair::generate();
    let result = FabricClient::pair_claim(
        &hub_url(),
        "not-a-real-session-id",
        &keypair,
        "Ghost Device",
    )
    .await;
    match result {
        Err(FabricError::Hub { code, .. }) => {
            assert_eq!(code, v1::ErrorCode::PairSessionNotFound as i32);
        }
        Err(other) => panic!("expected FabricError::Hub(PAIR_SESSION_NOT_FOUND), got {other:?}"),
        Ok(_) => panic!("claim on an unknown session unexpectedly succeeded"),
    }
}
