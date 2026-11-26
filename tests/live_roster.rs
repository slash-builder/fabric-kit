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
//! ## History (both blockers below are now CLOSED — kept as one line each
//! ## for context; this file used to work around them, it no longer needs
//! ## to)
//!
//! 1. **Hub-side, closed by `quickring/hub` PR #20 (`b0d9b58`).**
//!    `RRoster.household_authority_root_pubkey` was not populated via the
//!    sanctioned dev/redis-seed pairing path, so `fetch_roster`
//!    deterministically failed at verification step 1 (previously asserted
//!    here as the expected, documented failure mode). Hub PR #20 makes the
//!    dev-seed path able to bootstrap device-0 (ADR-0004: pre-handoff,
//!    device-0's own registered identity key IS the household authority
//!    root, `encryption.md` §4.1/§4.3) — this file now bootstraps its own
//!    device-0 root directly for every test (`seed_device_zero_root`),
//!    mirroring hub's own
//!    `tests/ws_roster.rs::dev_seeded_device0_yields_a_stable_correct_root_after_a_real_pairing`
//!    at the SDK/Redis layer (this test has no access to hub's internal
//!    `bootstrap_cli` crate, only the wire and Redis) rather than depending
//!    on whatever the live stack happens to be pre-seeded with.
//! 2. **SDK-side, closed by fabric-kit PR #11 (`97b522d`).**
//!    `pair_claim`/`pair_approve` used to send/sign only v1 material, so a
//!    live pairing through this SDK could never produce a sealing-key-
//!    bearing roster entry. They now mint and cross-sign a real X25519
//!    sealing key and sign v2 attestation material for every claim, so a
//!    live pairing through this SDK is a v2 pairing, full stop.
//!
//! With both closed, `fetch_roster` now succeeds end to end and returns a
//! real, verified, sealing-key-bearing entry —
//! [`roster_read_after_v2_pairing`], this file's original, no-longer-
//! worked-around acceptance criterion — and [`fetch_before_wrap_enforced`]'s
//! positive path now wraps to an actually-fetched roster instead of a
//! hand-constructed stand-in.
//!
//! ## Two things that are still true, and still shape this file
//!
//! - `roster::verify_roster` and `roster::verify_link` remain `pub(crate)`
//!   (confirmed: calling either from this file does not compile), so
//!   [`signature_reconstruction_from_entry_fields`] still exercises the
//!   *same* public production functions `verify_link`'s v2 branch calls
//!   directly (`attestation::{attestation_material_v2,sign_attestation_v2,
//!   verify_attestation_v2}`, `sealing::{cross_sign_sealing_key,
//!   verify_sealing_key_cross_signature}`) rather than the private wrapper
//!   — not a reimplementation of the check, the same check, called
//!   directly. It is now grounded in an identity that
//!   [`roster_read_after_v2_pairing`] independently proves DOES verify end
//!   to end via the real, now-unblocked `fetch_roster` path, which it
//!   didn't when this test was first written.
//! - Every real pairing in this file has device-0 itself perform
//!   `pair_approve`, not a separate seeded approver. This is not
//!   arbitrary: `roster::verify_link` only terminates a chain at the root
//!   directly (`approver_pubkey == root`) or by recursively resolving the
//!   approver's *own* attestation — and a device registered only via a
//!   bare identity-key seed (no attestation of its own) can never supply
//!   one. An attestation approved by any device other than device-0 would
//!   therefore never client-side-verify here, independent of both facts
//!   above. This matches ADR-0004's own shape ("device 0 ... is the
//!   'existing device'" for a household's first real pairing) — it is the
//!   correct actor for this flow, not a workaround.
//! - `VerifiedRosterEntry`/`VerifiedSealingKey` are still public structs
//!   with all-public fields and no private invariant, so
//!   [`fetch_before_wrap_enforced`]'s negative half (an entry that never
//!   came from `fetch_roster` wraps just as successfully) is unaffected by
//!   either fix above — it is a property of the type shape, not of
//!   whatever the hub or a live pairing currently do.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fabric_kit::sealing::SymmetricKey;
use fabric_kit::{attestation, sealing, DeviceKeypair, FabricClient};
use fabric_kit::{GrantorAuthority, VerifiedRosterEntry, VerifiedSealingKey};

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
/// pairing).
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
/// deterministically, every call — see this file's module docs ("History",
/// point 1). The live dev/staging stack seeds `acct-dev`'s device-0 once
/// with a throwaway keypair whose private half was discarded on purpose (so
/// nothing could ever sign under it), and hub PR #20's own bootstrap
/// primitive (`bootstrap_cli::bootstrap_device0`) is `SET NX` — first write
/// wins — so a second bootstrap attempt through *that* path is correctly a
/// no-op (confirmed by `quickring/hub`'s own
/// `dev_seeded_device0_yields_a_stable_correct_root_after_a_real_pairing`).
/// This test has no access to that hub-internal primitive — only the wire
/// and Redis — so it mirrors hub's own dev-seed pattern at the layer it CAN
/// reach: `DEL` the exact key `pairing::register_device_key_if_absent`
/// writes (`qr:devicekey:<account>:device-0`, confirmed against
/// `quickring/hub`'s `src/pairing.rs`: `device_key_key` /
/// `DEVICE_ZERO_ID == "device-0"`), then a plain, unconditional `SET` — the
/// same `seed_device_key` helper already used for every other seeded
/// device in this file — to install a keypair this test generated and
/// fully controls. `roster.rs`'s root resolution reads this exact key
/// directly (`pairing::device_pubkey(.., DEVICE_ZERO_ID)`), not through
/// roster-set membership, so no other write is needed for device-0 to
/// resolve correctly.
/// Serializes the tests in this binary. Every test here re-seeds the SAME
/// `acct-dev` device-0 root key (DEL + SET) — run in parallel (cargo test's
/// default, and what CI does), concurrent tests clobber each other's
/// device-0 keypair mid-pairing and `pair_approve` fails hub-side with
/// code 42 "approval signature did not verify" (observed as
/// different-tests-fail-each-run in CI builds #21/#23). A tokio mutex is
/// used so holding the guard across `.await` is sound.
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

/// Everything one real, completed live pairing produces that a test below
/// might want — named fields rather than a growing tuple.
#[allow(dead_code)]
struct PairedDevice {
    /// device-0's own keypair for this test run — also the household
    /// authority root (pre-handoff, ADR-0004) and the approver of record
    /// on the new device's attestation. See this file's module docs for
    /// why device-0 itself, not a separate seeded approver, performs
    /// `pair_approve` here.
    device0_keypair: DeviceKeypair,
    device0_pubkey: [u8; 32],
    account: String,
    new_keypair: DeviceKeypair,
    /// Per F7 (fabric-kit PR #11), includes the real `sealing_keypair` this
    /// pairing minted.
    creds: fabric_kit::PairCredentials,
    /// The real §3.2 binding signature this pairing produced at
    /// `TPair(CLAIM)` time, read back verbatim via device-0's own
    /// `DPairClaim` — i.e. the actual bytes that crossed the wire, not a
    /// locally-reconstructed stand-in.
    sealing_binding_sig: Vec<u8>,
    sealing_created_at_ms: i64,
}

/// Run one real pairing to completion: device-0 is (re-)seeded and owned by
/// this call (see `seed_device_zero_root`), then approves a fresh claimant
/// device — the household's first real device, per ADR-0004's own shape.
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
    let sealing = notice
        .sealing
        .as_ref()
        .expect("F7: every claim made through this SDK now carries sealing-key material")
        .clone();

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
        sealing_binding_sig: sealing.binding_sig,
        sealing_created_at_ms: sealing.created_at_ms,
    }
}

/// QR-137: pair a device for real, fetch the real roster, and confirm the
/// paired device shows up as a fully verified, sealing-key-bearing entry —
/// this file's original acceptance criterion, no longer blocked (see module
/// docs, "History"). Stretch goal folded in here rather than as a separate
/// test, since it is the natural continuation of "fetch_roster returned a
/// real entry": drives the actual E0 primitives live —
/// `seal_to_devices` against the just-fetched roster, then
/// `unwrap_content_key` on the paired device's own connection with its own
/// minted sealing keypair — and asserts the round-tripped content key is
/// byte-identical to the one that was sealed. This makes the test the E0
/// live-verification path end to end: real pairing → real roster read →
/// real HPKE wrap → real HPKE unwrap, no synthetic stand-in anywhere in the
/// chain.
#[tokio::test]
async fn roster_read_after_v2_pairing() {
    let _serial = serial_guard().await;
    require_hub!("roster-read-probe");
    require_redis!();

    let paired = pair_a_real_device("read").await;
    assert_eq!(
        paired.creds.device_id.len(),
        36,
        "device id is a real hub-minted uuid"
    );

    let reader = FabricClient::connect(&hub_url(), "dev-token", "roster-read-refetch")
        .await
        .expect("reconnect to fetch roster");
    // Targeted (not whole-roster) form: `acct-dev` is a long-lived shared
    // dev/staging account that accumulates devices across every CI/dev
    // run of this suite, and an explicit-device-ids request is never
    // truncated (protocol.md, NORMATIVE) — a whole-roster fetch could in
    // principle be truncated below this run's own device on a
    // sufficiently stale account. This entry's chain is exactly one hop
    // (device-0 is the direct approver — see module docs), so the
    // whole-roster form's multi-hop-chain benefit doesn't apply here
    // anyway.
    let fetched = reader
        .fetch_roster(
            std::slice::from_ref(&paired.creds.device_id),
            &paired.device0_pubkey,
        )
        .await
        .expect(
            "fetch_roster now succeeds — hub PR #20 closed the \
             household_authority_root_pubkey gap",
        );

    assert_eq!(
        fetched.effective_authority_root_pubkey, paired.device0_pubkey,
        "the verified root must be device-0's own key (pre-handoff, ADR-0004)"
    );

    let entry = fetched
        .entries
        .get(&paired.creds.device_id)
        .expect("the just-paired device is present as a fully verified roster entry");
    assert_eq!(entry.device_id, paired.creds.device_id);
    assert_eq!(entry.ed25519_pubkey, paired.new_keypair.public_key_bytes());

    let sealing = entry
        .sealing
        .expect("F7 (fabric-kit PR #11): a v2 pairing must yield a usable sealing key");
    assert_eq!(
        sealing.x25519_pubkey,
        paired.creds.sealing_keypair.public_key_bytes(),
        "the roster-served sealing key must match what this device actually minted"
    );

    // --- Stretch: the E0 live round trip ---
    //
    // The grantor is device-0 — the household entity, whose identity key is
    // the household authority root. It signs each §5.7 record; the paired
    // device accepts it only because that signature verifies against the
    // root it already holds (QR-228: before the content_key.rs cutover this
    // path emitted an unsigned blob and would have accepted a record from
    // anyone who could read the public roster).
    let content_key = SymmetricKey::from_bytes([0x5Eu8; 32]);
    let key_id = [0x11u8; 16];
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
        .expect("seal to the just-fetched roster");
    let grant = sealed
        .sealed
        .iter()
        .find(|w| w.target_device_id == paired.creds.device_id)
        .expect("a sealed content key for the paired device");

    // The paired device connects with its own issued credentials — the
    // realistic shape (see `live_pairing.rs`'s `full_pairing_flow_via_the_sdk`
    // for the same "fresh connect proves the credential actually works"
    // pattern) — and unwraps with the sealing keypair it minted at claim
    // time.
    let new_device = FabricClient::connect(
        &hub_url(),
        &paired.creds.bearer_token,
        &paired.creds.device_id,
    )
    .await
    .expect("the newly paired device connects with its own issued credentials");
    let unwrapped = new_device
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
        "E0 round trip: seal_to_devices -> unwrap_content_key must recover \
         the original content key byte-for-byte"
    );

    // The other half of QR-228, live: the same record must be *rejected*
    // when the signer cannot be resolved to an authority this device holds.
    // `None` is §5.8 step 3's "unverifiable grantor", and a wrong root is a
    // signer mismatch — both deny, and neither yields a key.
    assert!(
        new_device
            .unwrap_content_key(
                &grant.grant_bytes,
                &paired.creds.sealing_keypair,
                None,
                None
            )
            .is_err(),
        "an unresolvable grantor must deny (encryption.md §5.8 step 3)"
    );
    assert!(
        new_device
            .unwrap_content_key(
                &grant.grant_bytes,
                &paired.creds.sealing_keypair,
                Some(GrantorAuthority::AuthorityRoot(
                    DeviceKeypair::generate().public_key_bytes()
                )),
                None,
            )
            .is_err(),
        "a record whose signer is not the authority root this device holds must deny"
    );
}

/// QR-137, test #5 (LOAD-BEARING): signature reconstruction from the
/// entry's own fields, not a repeated copy. `roster::verify_roster` and
/// `roster::verify_link` are `pub(crate)` (confirmed: calling either from
/// this file does not compile), so this exercises the *exact* public,
/// production functions `verify_link`'s v2 branch calls —
/// `attestation::attestation_material_v2`, `attestation::sign_attestation_v2`,
/// `attestation::verify_attestation_v2`, and the sealing-key binding
/// counterpart `sealing::cross_sign_sealing_key`/
/// `sealing::verify_sealing_key_cross_signature` — with the same parameter
/// order `src/roster.rs` uses, applied to a real live-paired device's real
/// identity (`device_id`, Ed25519 pubkey) rather than synthetic bytes. This
/// is not a reimplementation of the check: it is the same check, called
/// directly instead of through the private wrapper — and, per this file's
/// module docs, `roster_read_after_v2_pairing` now independently proves
/// (via the real, unblocked `fetch_roster` path) that these are exactly
/// the right materials: an identically-constructed entry actually verifies
/// end to end there.
///
/// `x25519_pubkey`, `binding_sig`, and `created_at_ms` below are the actual
/// values `pair_claim_over` produced at `TPair(CLAIM)` time and read back,
/// verbatim, via device-0's `DPairClaim` — not minted/signed locally by the
/// test. Only the v2 *attestation* signature is still test-local
/// (fabric-kit's public API never returns the one `pair_approve` actually
/// sent — see `full_pairing_flow_via_the_sdk` in `tests/live_pairing.rs`
/// for the proof that the real one verifies, by way of the hub accepting
/// it).
#[tokio::test]
async fn signature_reconstruction_from_entry_fields() {
    let _serial = serial_guard().await;
    require_hub!("roster-tamper-probe");
    require_redis!();

    let paired = pair_a_real_device("tamper").await;
    let device0_keypair = paired.device0_keypair;
    let new_keypair = paired.new_keypair;
    let new_device_id = paired.creds.device_id.clone();

    // The real sealing key this pairing minted (F7) — not a synthetic
    // stand-in.
    let ed25519_pubkey = new_keypair.public_key_bytes();
    let x25519_pubkey = paired.creds.sealing_keypair.public_key_bytes();
    let signed_at_ms = now_ms();

    // --- v2 pairing attestation: sign, verify, then tamper each field ---
    // (Still test-local — see doc comment above for why.)
    let signature = attestation::sign_attestation_v2(
        &device0_keypair,
        &new_device_id,
        &ed25519_pubkey,
        &x25519_pubkey,
        signed_at_ms,
    )
    .expect("sign v2 attestation");
    let approver_pubkey = device0_keypair.public_key_bytes();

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

    // --- sealing-key binding cross-signature: the REAL bytes this pairing
    // produced at TPair(CLAIM) time, read back verbatim via DPairClaim —
    // not a locally-reconstructed stand-in (F7). Per the 2026-08-18
    // security sign-off §4 correction, this binding covers
    // `identity_pubkey ‖ sealing_pubkey ‖ created_at_ms` — deliberately
    // NOT `device_id` (unlike the attestation above, which does cover it —
    // that's the approver's job, not this self-binding's).
    let real_binding_sig = paired.sealing_binding_sig;
    let real_created_at_ms = paired.sealing_created_at_ms;

    assert!(
        sealing::verify_sealing_key_cross_signature(
            &ed25519_pubkey,
            &x25519_pubkey,
            real_created_at_ms,
            real_binding_sig.as_slice().try_into().expect("64-byte sig"),
        )
        .is_ok(),
        "the untampered binding signature actually produced by a real pair_claim_over \
         call, relayed verbatim by the hub, must verify"
    );
    assert!(
        sealing::verify_sealing_key_cross_signature(
            &ed25519_pubkey,
            &tampered_x25519,
            real_created_at_ms,
            real_binding_sig.as_slice().try_into().expect("64-byte sig"),
        )
        .is_err(),
        "a substituted sealing key must break the real binding signature"
    );
    assert!(
        sealing::verify_sealing_key_cross_signature(
            &tampered_ed25519,
            &x25519_pubkey,
            real_created_at_ms,
            real_binding_sig.as_slice().try_into().expect("64-byte sig"),
        )
        .is_err(),
        "a substituted identity key must break the real binding signature \
         (§3.2, as corrected: the binding covers the identity key, not device_id)"
    );
    assert!(
        sealing::verify_sealing_key_cross_signature(
            &ed25519_pubkey,
            &x25519_pubkey,
            real_created_at_ms + 1,
            real_binding_sig.as_slice().try_into().expect("64-byte sig"),
        )
        .is_err(),
        "a substituted created_at_ms must break the real binding signature"
    );
}

/// QR-137: fetch-before-wrap. Now that `fetch_roster` is unblocked (module
/// docs, "History"), the positive path wraps to an actually-fetched,
/// actually-verified roster — no hand-constructed entry needed for that
/// half any more. See doc comments inline for what each assertion proves.
#[tokio::test]
async fn fetch_before_wrap_enforced() {
    let _serial = serial_guard().await;
    require_hub!("roster-wrap-probe");
    require_redis!();

    let paired = pair_a_real_device("wrap").await;

    let reader = FabricClient::connect(&hub_url(), "dev-token", "roster-wrap-refetch")
        .await
        .expect("reconnect to fetch roster");
    let fetched = reader
        .fetch_roster(
            std::slice::from_ref(&paired.creds.device_id),
            &paired.device0_pubkey,
        )
        .await
        .expect("fetch_roster now succeeds (hub PR #20)");
    assert_eq!(fetched.entries.len(), 1, "entries: {:?}", fetched.entries);

    // The real, provable positive path: seal to the actual freshly-fetched,
    // actually-verified roster.
    let content_key = SymmetricKey::from_bytes([0x42u8; 32]);
    let authority_root = fetched.effective_authority_root_pubkey;
    let roster_entries: Vec<_> = fetched.entries.into_values().collect();
    let result = reader
        .seal_to_devices(
            &paired.device0_keypair,
            &content_key,
            [7u8; 16],
            0,
            &authority_root,
            &roster_entries,
        )
        .expect("wrap to the real, freshly fetched roster");
    assert_eq!(result.sealed.len(), 1);
    assert_eq!(result.sealed[0].target_device_id, paired.creds.device_id);

    // Fact, confirmed by grep across src/client.rs and the wire proto: there
    // is no `FabricClient` method or `TRoster`-family message that removes
    // or revokes a device (only a server-pushed `DSessionRevoked`, which a
    // client can observe but not trigger). So the originally-specified
    // negative test — pair, fetch, remove device-side, wrap, assert the
    // stale cached entry is rejected — cannot be built against this SDK's
    // real public API at all today. That gap is real, not an oversight in
    // this test, and is unrelated to (and unaffected by) either fix in this
    // file's "History" section.
    //
    // What the API shape *does* prove, structurally: `RosterFetch` and
    // `FabricClient` expose no "get the roster I already fetched" method —
    // `fetch_roster` is the only way to obtain a `VerifiedRosterEntry`
    // through the network path, matching `roster.rs`'s module docs.
    //
    // What it does NOT prove — and this is the genuinely provable, real
    // finding this test asserts instead — is that `seal_to_devices` enforces
    // "freshly verified" as anything more than a documented convention.
    // `VerifiedRosterEntry` and `VerifiedSealingKey` are both public structs
    // with all-public fields and no private invariant, so this integration
    // test — external to the crate's own privileged code, exactly like a
    // real caller — can construct one directly, without ever calling
    // `fetch_roster`, and `seal_to_devices` wraps to it without complaint.
    // That is a real, assertion-backed gap between the documented rule ("the
    // roster passed to `seal_to_devices` MUST be freshly verified…") and
    // what the type system / runtime actually enforces at this layer.
    //
    // QR-228 narrowed this but did not close it, and the distinction is
    // worth stating precisely, because it is the difference between two
    // very different bugs:
    //
    //   * The *recipient* side is now closed. A record's signature is
    //     checked against an authority the recipient independently holds,
    //     so a forged or misdirected record is rejected (asserted directly
    //     in `roster_read_after_v2_pairing` above).
    //   * The *grantor* side is still open. Nothing stops a caller from
    //     wrapping a real content key to a sealing key it never verified —
    //     which discloses that key to whoever holds the matching private
    //     half. Fetch-before-wrap is still the caller's obligation, and it
    //     is still unenforced by this API. That is a type-shape property,
    //     not something either QR-228 or a live hub changes.
    let ghost_sealing = sealing::SealingKeypair::generate();
    let never_fetched_entry = VerifiedRosterEntry {
        device_id: "ghost-never-fetched".to_string(),
        ed25519_pubkey: [0u8; 32],
        sealing: Some(VerifiedSealingKey {
            x25519_pubkey: ghost_sealing.public_key_bytes(),
            created_at_ms: 0,
        }),
    };
    let ghost_result = reader.seal_to_devices(
        &paired.device0_keypair,
        &SymmetricKey::from_bytes([0x99u8; 32]),
        [9u8; 16],
        0,
        &authority_root,
        std::slice::from_ref(&never_fetched_entry),
    );
    // FLIPPED (XREVIEW-8 Q1). This characterization test used to assert that
    // `seal_to_devices` wraps to an entry that never came from `fetch_roster`.
    // The grantor side is now closed as far as the type shape allows: the SDK
    // keeps a pin for every device it verified through `fetch_roster`, and
    // `seal_to_devices` refuses an entry for a device it has no pin for
    // ("fetch the roster first") without ever recording one. A hand-built entry
    // for a device this client did fetch but with other keys is dropped too.
    match ghost_result {
        Err(fabric_kit::FabricError::Protocol(m)) => assert!(
            m.contains("ghost-never-fetched") && m.contains("fetch_roster"),
            "{m}"
        ),
        other => panic!(
            "a never-fetched entry must be refused, got {:?}",
            other.map(|r| r.sealed.len())
        ),
    }
    assert!(
        !reader.pins().is_pinned("ghost-never-fetched"),
        "and refusing it must not record a pin"
    );
}
