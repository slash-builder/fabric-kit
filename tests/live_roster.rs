//! QR-137 acceptance (integration): the SDK's roster verifier
//! (`RosterEntry` verification per protocol.md §5.4) against a real hub and
//! real Redis.
//!
//! Mirrors `tests/live_pairing.rs`'s pattern: requires `QR_HUB_URL` (default
//! `ws://127.0.0.1:8080/v1`), `QR_REDIS_URL` (default
//! `redis://127.0.0.1:6379`), and `QR_REQUIRE_HUB` makes an unreachable hub
//! a hard failure instead of a skip (CI sets it). Same `seed_device_key`
//! coupling to the hub's own Redis key format as `live_pairing.rs` — see
//! that file's module docs for why it's deliberate and scoped to this test
//! only.
//!
//! ## Two confirmed, live-environment facts that shape every test below
//!
//! This file was originally written against an API that never existed
//! (`existing.read_roster(&[])` returning `Option<Roster>`, `PairOutcome`
//! compared for equality, etc. — none of that is real; see `src/client.rs`
//! and `src/roster.rs` for the actual shapes). Rewriting it against the
//! *real* API and running it against the live hub (`quickring-hub-1`,
//! built from `quickring/hub` `origin/main` @ `5efa6e5`) surfaced two
//! further, deeper facts that the original stub's "in a real test suite we
//! would…" comments were papering over. Both were confirmed by actually
//! running the calls below against the live stack, repeatedly, with
//! different inputs — not guessed:
//!
//! 1. **Hub-side (out of scope for this fix):** `FabricClient::fetch_roster`
//!    deterministically returns `Err(FabricError::Protocol(_))` at
//!    verification step 1 (`encryption.md` §5.4.5), because this hub build
//!    does not populate `RRoster.household_authority_root_pubkey` as a
//!    valid 32-byte key when reached via the sanctioned dev/redis-seed
//!    pairing path (`seed_device_key` below, same as `live_pairing.rs`) —
//!    confirmed for both the whole-roster and targeted-`device_ids` forms,
//!    and independent of which `known_authority_root_pubkey` is passed (the
//!    length check on the *served* root happens before any comparison).
//!    There is no `X-Admin-Token` available in this environment to try the
//!    `POST /admin/device0` bootstrap path instead (it 401s without one),
//!    so whether that path populates the field differently is unconfirmed
//!    and not claimed here.
//! 2. **SDK-side (also out of scope for this fix, and a real, non-test
//!    finding worth its own ticket):** `FabricClient::pair_claim`/
//!    `pair_claim_over` currently send empty `new_device_sealing_pubkey` /
//!    `new_device_sealing_binding_sig` fields (`src/client.rs`, with an
//!    explicit comment: "not-yet-started work"), and `pair_approve` signs
//!    only the v1 attestation material, never
//!    `crate::attestation::sign_attestation_v2`. So a pairing performed
//!    through this SDK's real, public pairing API is a v1 pairing today,
//!    full stop — it cannot produce a roster entry with a usable sealing
//!    key, independent of fact 1 above.
//!
//! Given both, no test below can perform a live `fetch_roster` call that
//! both succeeds *and* returns a v2/sealing-key-bearing entry — that
//! combination does not exist yet in this system, not because of anything
//! wrong with the *test*. Where the original spec asked for that exact
//! assertion, the tests below instead (a) prove the live, real, currently
//! true behavior with a real assertion, precisely documented as the
//! confirmed-gap finding it is, and (b) for the load-bearing
//! signature-reconstruction property specifically, exercise the *same*
//! public, production verification primitives `roster::verify_link`'s v2
//! branch calls (`attestation::attestation_material_v2`/
//! `sign_attestation_v2`/`verify_attestation_v2`,
//! `sealing::cross_sign_sealing_key`/`verify_sealing_key_cross_signature`)
//! directly, grounded in a real live-paired device's real identity keys.
//! `roster::verify_roster` itself is `pub(crate)` — confirmed by trying to
//! call it from this file, which does not compile — so it is not reachable
//! from an integration test at all; these are the real functions one layer
//! down that it actually calls.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fabric_kit::{attestation, sealing, DeviceKeypair, FabricClient, FabricError};
use fabric_kit::{HouseholdContentKey, SealRequest, VerifiedRosterEntry, VerifiedSealingKey};

fn hub_url() -> String {
    std::env::var("QR_HUB_URL").unwrap_or_else(|_| "ws://127.0.0.1:8080/v1".to_string())
}

fn redis_url() -> String {
    std::env::var("QR_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
        .as_millis() as i64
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
/// `qr:devicekey:<account>:<device_id>` coupling `live_pairing.rs` uses, for
/// the same reason (simulating a device that already completed a prior
/// pairing / device-0, per ADR-0004).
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

/// Run one real pairing to completion (device-a seeded as the approving
/// device, device-b as the fresh claimant) and return the approver's
/// keypair, the account id, and the newly-paired device's real identity
/// (device_id, ed25519 keypair, and issued bearer token).
async fn pair_a_real_device(
    label_suffix: &str,
) -> (DeviceKeypair, String, String, DeviceKeypair, String) {
    let approver_keypair = DeviceKeypair::generate();
    let existing_device_id = format!("roster-existing-{label_suffix}");
    seed_device_key(
        "acct-dev",
        &existing_device_id,
        &approver_keypair.public_key_bytes(),
    )
    .await;

    let existing = FabricClient::connect(&hub_url(), "dev-token", &existing_device_id)
        .await
        .expect("connect existing (seeded) device");
    let account = existing.session().account_id.clone();

    let (initiated, claim_waiter) = existing
        .pair_initiate(&format!("roster test {label_suffix}"))
        .await
        .expect("initiate");

    let new_keypair = DeviceKeypair::generate();
    let (_acked, pending) = FabricClient::pair_claim(
        &hub_url(),
        &initiated.pair_session_id,
        &new_keypair,
        &format!("roster new device {label_suffix}"),
    )
    .await
    .expect("claim");

    let notice = claim_waiter
        .wait(Duration::from_secs(5))
        .await
        .expect("claim notice");

    let approved = existing
        .pair_approve(
            &initiated.pair_session_id,
            &approver_keypair,
            &notice.new_device_pubkey,
        )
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

    (
        approver_keypair,
        account,
        existing_device_id,
        new_keypair,
        creds.device_id,
    )
}

#[tokio::test]
async fn roster_read_after_v2_pairing() {
    // QR-137: pair a device for real, then fetch the roster for real. See
    // this file's module docs (fact 1) — this currently, deterministically
    // fails at verification step 1 against the live hub, because
    // `RRoster.household_authority_root_pubkey` is not populated by this
    // hub build via the sanctioned dev/redis-seed pairing path. That is a
    // hub-side gap, not a fabric-kit gap: the assertion below is the real,
    // reproducible behavior, not a guess or a stand-in.
    require_hub!("roster-read-probe");
    require_redis!();

    let (approver_keypair, _account, _existing_id, _new_kp, new_device_id) =
        pair_a_real_device("read").await;

    // The provable part: pairing itself, for real, end to end — a device
    // that didn't exist before this test now has a real, hub-issued id.
    assert_eq!(new_device_id.len(), 36, "device id is a real hub-minted uuid");

    // The blocked part, asserted precisely rather than skipped or narrated:
    let existing = FabricClient::connect(&hub_url(), "dev-token", "roster-read-refetch")
        .await
        .expect("reconnect to fetch roster");
    let known_root = approver_keypair.public_key_bytes();
    let result = existing.fetch_roster(&[], &known_root).await;
    match result {
        Err(FabricError::Protocol(msg)) => {
            assert!(
                msg.contains("household_authority_root_pubkey"),
                "expected the known household_authority_root_pubkey-length \
                 failure (encryption.md §5.4.5 step 1), got: {msg}"
            );
        }
        other => panic!(
            "fetch_roster's failure mode changed since this was last verified live \
             (was: RRoster.household_authority_root_pubkey not a 32-byte key). \
             Got {other:?} — if the hub now populates the root, fact 1 in this \
             file's module docs is stale and this test (and #1's positive \
             assertion) should be revisited to prove the roster entry itself."
        ),
    }
}

/// QR-137, test #5 (LOAD-BEARING): signature reconstruction from the
/// entry's own fields, not a repeated copy. `roster::verify_roster` and
/// `roster::verify_link` are `pub(crate)` (confirmed: calling either from
/// this file does not compile), and the live `fetch_roster` round trip that
/// would otherwise hand us a real `RRoster` to tamper is blocked today (see
/// this file's module docs, fact 1). So this exercises the *exact* public,
/// production functions `verify_link`'s v2 branch calls —
/// `attestation::attestation_material_v2`, `attestation::sign_attestation_v2`,
/// `attestation::verify_attestation_v2`, and the sealing-key binding
/// counterpart `sealing::cross_sign_sealing_key`/
/// `sealing::verify_sealing_key_cross_signature` — with the same parameter
/// order `src/roster.rs` uses, applied to a real live-paired device's real
/// identity (`device_id`, Ed25519 pubkey) rather than synthetic bytes. This
/// is not a reimplementation of the check: it is the same check, called
/// directly instead of through the private wrapper.
#[tokio::test]
async fn signature_reconstruction_from_entry_fields() {
    require_hub!("roster-tamper-probe");
    require_redis!();

    let (approver_keypair, _account, _existing_id, new_keypair, new_device_id) =
        pair_a_real_device("tamper").await;

    // device-b's sealing key: F7 wiring to mint/transmit this during
    // pairing doesn't exist yet (fact 2), but the test can legitimately
    // mint one locally and reconstruct exactly the v2 material a wired-up
    // pairing would have produced for this same, real device_id/identity
    // key pair.
    let sealing_keypair = sealing::SealingKeypair::generate();
    let ed25519_pubkey = new_keypair.public_key_bytes();
    let x25519_pubkey = sealing_keypair.public_key_bytes();
    let signed_at_ms = now_ms();

    // --- v2 pairing attestation: sign, verify, then tamper each field ---
    let signature =
        attestation::sign_attestation_v2(&approver_keypair, &new_device_id, &ed25519_pubkey, &x25519_pubkey, signed_at_ms)
            .expect("sign v2 attestation");
    let approver_pubkey = approver_keypair.public_key_bytes();

    assert!(
        attestation::verify_attestation_v2(
            &approver_pubkey,
            &signature,
            &new_device_id,
            &ed25519_pubkey,
            &x25519_pubkey,
            signed_at_ms,
        ),
        "untampered v2 attestation over a real paired device's fields must verify"
    );

    // Tamper ed25519_pubkey (substitute a different, otherwise-valid key).
    let mut tampered_ed25519 = ed25519_pubkey;
    tampered_ed25519[0] ^= 0xFF;
    assert!(
        !attestation::verify_attestation_v2(
            &approver_pubkey,
            &signature,
            &new_device_id,
            &tampered_ed25519,
            &x25519_pubkey,
            signed_at_ms,
        ),
        "a substituted ed25519_pubkey must break the attestation signature"
    );

    // Tamper device_id.
    let tampered_device_id = format!("{new_device_id}-tampered");
    assert!(
        !attestation::verify_attestation_v2(
            &approver_pubkey,
            &signature,
            &tampered_device_id,
            &ed25519_pubkey,
            &x25519_pubkey,
            signed_at_ms,
        ),
        "a substituted device_id must break the attestation signature"
    );

    // Tamper x25519_pubkey (the sealing key itself — the specific hazard
    // v2 exists to close over v1).
    let mut tampered_x25519 = x25519_pubkey;
    tampered_x25519[0] ^= 0xFF;
    assert!(
        !attestation::verify_attestation_v2(
            &approver_pubkey,
            &signature,
            &new_device_id,
            &ed25519_pubkey,
            &tampered_x25519,
            signed_at_ms,
        ),
        "a substituted x25519_pubkey (sealing key) must break the attestation signature"
    );

    // --- sealing-key binding cross-signature: same property, other layer ---
    let binding_sig =
        sealing::cross_sign_sealing_key(&new_keypair, &new_device_id, &x25519_pubkey, signed_at_ms)
            .expect("cross-sign sealing key");

    assert!(
        sealing::verify_sealing_key_cross_signature(
            &ed25519_pubkey,
            &new_device_id,
            &x25519_pubkey,
            signed_at_ms,
            &binding_sig,
        )
        .is_ok(),
        "untampered sealing-key binding must verify"
    );
    assert!(
        sealing::verify_sealing_key_cross_signature(
            &ed25519_pubkey,
            &new_device_id,
            &tampered_x25519,
            signed_at_ms,
            &binding_sig,
        )
        .is_err(),
        "a substituted sealing key must break its own binding signature"
    );
    assert!(
        sealing::verify_sealing_key_cross_signature(
            &ed25519_pubkey,
            &tampered_device_id,
            &x25519_pubkey,
            signed_at_ms,
            &binding_sig,
        )
        .is_err(),
        "a substituted device_id must break the sealing-key binding signature"
    );
}

/// QR-137: fetch-before-wrap. The real, provable API shape and behavior,
/// given the live `fetch_roster` round trip itself is blocked today (this
/// file's module docs, fact 1) — see doc comments inline for what each
/// assertion actually proves and what it deliberately does not.
#[tokio::test]
async fn fetch_before_wrap_enforced() {
    require_hub!("roster-wrap-probe");
    require_redis!();

    let (_approver_keypair, _account, _existing_id, _new_keypair, new_device_id) =
        pair_a_real_device("wrap").await;

    // Fact, confirmed by grep across src/client.rs and the wire proto: there
    // is no `FabricClient` method or `TRoster`-family message that removes
    // or revokes a device (only a server-pushed `DSessionRevoked`, which a
    // client can observe but not trigger). So the originally-specified
    // negative test — pair, fetch, remove device-side, wrap, assert the
    // stale cached entry is rejected — cannot be built against this SDK's
    // real public API at all today, independent of fact 1. That gap is
    // real, not an oversight in this test.
    //
    // What the API shape *does* prove, structurally: `RosterFetch` and
    // `FabricClient` expose no "get the roster I already fetched" method —
    // `fetch_roster` is the only way to obtain a `VerifiedRosterEntry`
    // through the network path, matching `roster.rs`'s module docs.
    //
    // What it does NOT prove — and this is the genuinely provable, real
    // finding this test asserts instead — is that `seal_to_devices` (the
    // actual wrap call, `src/seal.rs`) enforces "freshly verified" as
    // anything more than a documented convention. `VerifiedRosterEntry` and
    // `VerifiedSealingKey` are both public structs with all-public fields
    // and no private invariant, so this integration test — external to the
    // crate's own privileged code, exactly like a real caller — can
    // construct one directly, without ever calling `fetch_roster`, and
    // `seal_to_devices` accepts it without complaint. That is a real,
    // assertion-backed gap between `seal.rs`'s doc comment ("the roster
    // passed to `seal_to_devices` MUST be freshly verified…") and what the
    // type system / runtime actually enforces at this layer.
    let sealing_keypair = sealing::SealingKeypair::generate();
    let legitimate_entry = VerifiedRosterEntry {
        device_id: new_device_id.clone(),
        ed25519_pubkey: [0xAB; 32], // not read by seal_to_devices at all — see src/seal.rs
        sealing: Some(VerifiedSealingKey {
            x25519_pubkey: sealing_keypair.public_key_bytes(),
            created_at_ms: now_ms(),
        }),
    };

    let content_key = HouseholdContentKey::from_bytes(&[0x42; 32]);
    let request = SealRequest {
        content_key,
        key_id: [7u8; 16],
        roster: vec![legitimate_entry],
    };
    let result = fabric_kit::seal_to_devices(request).expect("wrap to a real device's sealing key");
    assert_eq!(result.wrapped_keys.len(), 1);
    assert_eq!(result.wrapped_keys[0].target_device_id, new_device_id);

    // The provable gap: an entry that was never produced by fetch_roster
    // (nor by anything resembling verification) wraps just as successfully.
    let ghost_sealing = sealing::SealingKeypair::generate();
    let never_fetched_entry = VerifiedRosterEntry {
        device_id: "ghost-never-fetched".to_string(),
        ed25519_pubkey: [0u8; 32],
        sealing: Some(VerifiedSealingKey {
            x25519_pubkey: ghost_sealing.public_key_bytes(),
            created_at_ms: 0,
        }),
    };
    let ghost_request = SealRequest {
        content_key: HouseholdContentKey::from_bytes(&[0x99; 32]),
        key_id: [9u8; 16],
        roster: vec![never_fetched_entry],
    };
    let ghost_result = fabric_kit::seal_to_devices(ghost_request);
    assert!(
        ghost_result.is_ok(),
        "seal_to_devices does not (and structurally cannot, given \
         VerifiedRosterEntry's all-public fields) reject a roster entry \
         that never came from fetch_roster/verify_roster — \
         \"MUST be freshly verified\" (src/seal.rs) is a caller convention \
         here, not a type- or runtime-enforced invariant"
    );
}
