//! review round 6 regression tests. The reviewer's adversarial tests for the S1
//! signed-frames layer (findings F1, F2, F7, F9, F11, F12 and the receive-path
//! fuzz), converted from "demonstrates the bug" to "asserts the fix". Each
//! test names its finding; the original assertion is kept in the doc comment.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use message_kit::messages as v1;
use message_kit::{decode, encode, Body, Envelope, MAX_ENVELOPE_BYTES};
use rand::{Rng, RngExt};
use tokio::sync::mpsc;

use crate::client::{Delivery, FabricClient, PairClaimNotice, PROTOCOL_VERSION};
use crate::error::FabricError;
use crate::frame_sig::*;
use crate::household::HouseholdAuthorityRoot;
use crate::pairing::DeviceKeypair;
use crate::payload::{frame_aad, join_inner_payload_type, HEADER_LEN};
use crate::roster::{verify_roster, RosterFetch, VerifiedRosterEntry};
use crate::sealing::{self, SymmetricKey};
use crate::transport::{TransportRx, TransportTx};

pub(crate) const ACCT: &str = "acct-1";
pub(crate) const OWN: &str = "dev-c";
pub(crate) const T0: i64 = 1_700_000_000_000;
pub(crate) const KEY_ID: [u8; 16] = [0x22; 16];

struct Roster {
    keys: Mutex<HashMap<String, [u8; 32]>>,
    fetches: AtomicUsize,
    delay_ms: u64,
    /// Serve entries as v1-attested (no sealing key), as a hub relabelling a
    /// v1 attestation would.
    v1_only: std::sync::atomic::AtomicBool,
    /// Make every fetch fail (after `delay_ms`).
    fail: std::sync::atomic::AtomicBool,
}

struct R(Arc<Roster>);

#[async_trait]
impl RosterSource for R {
    async fn fetch_verified_roster(&self, ids: &[String]) -> Result<RosterFetch, FabricError> {
        self.0.fetches.fetch_add(1, Ordering::SeqCst);
        if self.0.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.0.delay_ms)).await;
        }
        if self.0.fail.load(Ordering::SeqCst) {
            return Err(FabricError::Transport("roster withheld".into()));
        }
        let entries = self
            .0
            .keys
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| ids.is_empty() || ids.contains(id))
            .map(|(id, pk)| {
                (
                    id.clone(),
                    VerifiedRosterEntry {
                        device_id: id.clone(),
                        ed25519_pubkey: *pk,
                        sealing: if self.0.v1_only.load(Ordering::SeqCst) {
                            None
                        } else {
                            Some(crate::roster::VerifiedSealingKey {
                                x25519_pubkey: [0x55; 32],
                                created_at_ms: 1,
                            })
                        },
                    },
                )
            })
            .collect();
        Ok(RosterFetch {
            entries,
            truncated: false,
            server_time_ms: 0,
            effective_authority_root_pubkey: [0; 32],
        })
    }
}

fn roster(keys: &[(&str, [u8; 32])], delay_ms: u64) -> Arc<Roster> {
    Arc::new(Roster {
        keys: Mutex::new(keys.iter().map(|(k, v)| (k.to_string(), *v)).collect()),
        fetches: AtomicUsize::new(0),
        delay_ms,
        v1_only: std::sync::atomic::AtomicBool::new(false),
        fail: std::sync::atomic::AtomicBool::new(false),
    })
}

fn authn(r: Arc<Roster>, clock: Arc<AtomicI64>, cfg: AuthConfig) -> FrameAuthenticator {
    FrameAuthenticator::new(ACCT, OWN, Box::new(R(r)))
        .with_config(cfg)
        .with_clock(move || clock.load(Ordering::SeqCst))
}

pub(crate) fn own_topic() -> String {
    format!("account/{ACCT}/device/{OWN}")
}

pub(crate) fn delivery(frame: Vec<u8>, sender: &str, server_time_ms: i64) -> Delivery {
    Delivery {
        topic: own_topic(),
        message_id: "m".into(),
        sender_device_id: sender.into(),
        sender_account_id: ACCT.into(),
        server_time_ms,
        payload: frame,
        payload_type: Some("qr.seal/box".into()),
    }
}

pub(crate) fn signed(key: &SymmetricKey, kp: &DeviceKeypair, sender: &str, at: i64) -> Vec<u8> {
    encode_signed_frame(
        key,
        KEY_ID,
        &own_topic(),
        &FrameSigner::new(sender, kp, at),
        Some("svc/1"),
        b"hello",
    )
    .unwrap()
}

/// F12. A sender whose clock is +120 s ahead. The frame is accepted at T0.
/// Before the fix its nonce was kept only until T0 + 240 000 and purged at
/// that exact millisecond while the window check still passed, so the
/// identical frame was accepted a second time. Now the nonce is kept through
/// T0 + 240 000 (replay), and at T0 + 240 001 the frame is outside the window.
#[tokio::test]
async fn xr_f12_replay_is_refused_at_the_exact_retention_boundary() {
    let key = SymmetricKey::from_bytes([9; 32]);
    let a = DeviceKeypair::generate();
    let clock = Arc::new(AtomicI64::new(T0));
    let au = authn(
        roster(&[("dev-a", a.public_key_bytes())], 0),
        clock.clone(),
        AuthConfig::default(),
    );
    let f = signed(&key, &a, "dev-a", T0 + FRAME_SIG_WINDOW_MS);
    let first = au
        .authenticate(
            delivery(f.clone(), "dev-a", T0),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(first.is_ok(), "{first:?}");
    // one ms before the boundary: refused as a replay
    clock.store(T0 + 2 * FRAME_SIG_WINDOW_MS - 1, Ordering::SeqCst);
    let mid = au
        .authenticate(
            delivery(f.clone(), "dev-a", clock.load(Ordering::SeqCst)),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(matches!(mid, Err(AuthError::Replay)), "{mid:?}");
    clock.store(T0 + 2 * FRAME_SIG_WINDOW_MS, Ordering::SeqCst);
    let second = au
        .authenticate(
            delivery(f.clone(), "dev-a", clock.load(Ordering::SeqCst)),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(matches!(second, Err(AuthError::Replay)), "{second:?}");
    // One millisecond later the frame is simply stale.
    clock.store(T0 + 2 * FRAME_SIG_WINDOW_MS + 1, Ordering::SeqCst);
    let third = au
        .authenticate(
            delivery(f, "dev-a", clock.load(Ordering::SeqCst)),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(
        matches!(third, Err(AuthError::TimestampOutsideWindow { .. })),
        "{third:?}"
    );
}

/// F7. The replay memory used to be one global pool: one roster member filled
/// it and every other sender got ReplayCacheFull. Now each sender has a share
/// (default half of the bound): B is refused at its share, A is still served.
#[tokio::test]
async fn xr_f7_one_sender_cannot_fill_the_replay_memory_and_starve_the_rest() {
    let key = SymmetricKey::from_bytes([9; 32]);
    let a = DeviceKeypair::generate();
    let b = DeviceKeypair::generate();
    let clock = Arc::new(AtomicI64::new(T0));
    let au = authn(
        roster(
            &[
                ("dev-a", a.public_key_bytes()),
                ("dev-b", b.public_key_bytes()),
            ],
            0,
        ),
        clock.clone(),
        AuthConfig::default().replay_capacity(8),
    );
    // capacity 8 => B's default share is a quarter, 2.
    for _ in 0..2 {
        let f = signed(&key, &b, "dev-b", T0);
        au.authenticate(
            delivery(f, "dev-b", T0),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await
        .unwrap();
    }
    let more_b = signed(&key, &b, "dev-b", T0);
    let r = au
        .authenticate(
            delivery(more_b, "dev-b", T0),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(
        matches!(r, Err(AuthError::SenderReplayQuota { .. })),
        "B past its share: {r:?}"
    );
    // A is unaffected, up to its own share.
    for _ in 0..2 {
        let honest = signed(&key, &a, "dev-a", T0);
        let r = au
            .authenticate(
                delivery(honest, "dev-a", T0),
                DeliveryOrigin::Live,
                &own_topic(),
                &key,
            )
            .await;
        assert!(r.is_ok(), "honest A after B hit its share: {r:?}");
    }
    // The global bound still holds when every share together exceeds it.
    let tight = authn(
        roster(
            &[
                ("dev-a", a.public_key_bytes()),
                ("dev-b", b.public_key_bytes()),
            ],
            0,
        ),
        Arc::new(AtomicI64::new(T0)),
        AuthConfig::default()
            .replay_capacity(3)
            .replay_per_sender(3),
    );
    for _ in 0..3 {
        let f = signed(&key, &b, "dev-b", T0);
        tight
            .authenticate(
                delivery(f, "dev-b", T0),
                DeliveryOrigin::Live,
                &own_topic(),
                &key,
            )
            .await
            .unwrap();
    }
    let f = signed(&key, &a, "dev-a", T0);
    let r = tight
        .authenticate(
            delivery(f, "dev-a", T0),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(matches!(r, Err(AuthError::ReplayCacheFull)), "{r:?}");
}

/// F11. The refetch was rate-limited but not single-flight: 32 concurrent
/// misses each ran a whole-roster fetch while the first was in flight. Now
/// they share one fetch, with the default interval and also with the interval
/// at 0 (which isolates the single-flight gate from the rate limit).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xr_f11_concurrent_misses_share_one_roster_fetch() {
    for interval in [1_000, 0] {
        concurrent_misses_cost_one_fetch(interval).await;
    }
}

async fn concurrent_misses_cost_one_fetch(refetch_min_interval_ms: i64) {
    let a = DeviceKeypair::generate();
    let r = roster(&[("dev-a", a.public_key_bytes())], 200);
    let clock = Arc::new(AtomicI64::new(T0));
    let au = Arc::new(authn(
        r.clone(),
        clock.clone(),
        AuthConfig::default().refetch_min_interval_ms(refetch_min_interval_ms),
    ));
    let mut hs = Vec::new();
    for i in 0..32 {
        let au = au.clone();
        let key = SymmetricKey::from_bytes([9; 32]);
        let kp = DeviceKeypair::generate();
        hs.push(tokio::spawn(async move {
            let id = format!("ghost-{i}");
            let f = signed(&key, &kp, &id, T0);
            au.authenticate(
                delivery(f, &id, T0),
                DeliveryOrigin::Live,
                &own_topic(),
                &key,
            )
            .await
        }));
    }
    for h in hs {
        assert!(h.await.unwrap().is_err());
    }
    let n = r.fetches.load(Ordering::SeqCst);
    assert_eq!(
        n, 1,
        "32 concurrent unknown senders must cost one roster fetch (interval {refetch_min_interval_ms})"
    );
}

/// F11, second half: the free timestamp checks run before any roster work. A
/// stale frame and a skewed-clock delivery from an unknown sender cost no
/// fetch at all.
#[tokio::test]
async fn xr_f11_timestamp_checks_run_before_any_roster_work() {
    let key = SymmetricKey::from_bytes([9; 32]);
    let ghost = DeviceKeypair::generate();
    let r = roster(&[], 0);
    let clock = Arc::new(AtomicI64::new(T0));
    let au = authn(r.clone(), clock, AuthConfig::default());
    let stale = signed(&key, &ghost, "ghost", T0 - 3 * FRAME_SIG_WINDOW_MS);
    let res = au
        .authenticate(
            delivery(stale, "ghost", T0),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(
        matches!(res, Err(AuthError::TimestampOutsideWindow { .. })),
        "{res:?}"
    );
    let fresh = signed(&key, &ghost, "ghost", T0);
    let res = au
        .authenticate(
            delivery(fresh, "ghost", T0 + 3 * FRAME_SIG_WINDOW_MS),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(matches!(res, Err(AuthError::ClockSkew { .. })), "{res:?}");
    assert_eq!(
        r.fetches.load(Ordering::SeqCst),
        0,
        "no roster work was done"
    );
}

/// F9. Arithmetic on hub- and signer-controlled i64s. In a debug build this
/// used to panic (overflow at `i64::MIN`); release wrapped and refused. Now
/// every extreme is a typed refusal in both profiles, never a panic.
#[tokio::test]
async fn xr_f9_extreme_timestamps_are_refused_not_a_panic() {
    let key = SymmetricKey::from_bytes([9; 32]);
    let a = DeviceKeypair::generate();
    let clock = Arc::new(AtomicI64::new(T0));
    let au = Arc::new(authn(
        roster(&[("dev-a", a.public_key_bytes())], 0),
        clock,
        AuthConfig::default(),
    ));
    for server_time in [i64::MIN, i64::MAX, i64::MIN + 1, i64::MAX - 1] {
        let f = signed(&key, &a, "dev-a", T0);
        let au2 = au.clone();
        let k2 = SymmetricKey::from_bytes([9; 32]);
        let res = tokio::spawn(async move {
            au2.authenticate(
                delivery(f, "dev-a", server_time),
                DeliveryOrigin::Live,
                &own_topic(),
                &k2,
            )
            .await
            .map(|_| ())
        })
        .await;
        let res = res.expect("authenticate must not panic");
        assert!(
            matches!(res, Err(AuthError::ClockSkew { .. })),
            "{server_time}: {res:?}"
        );
    }
    // A roster member signing an extreme `signed_at`.
    for signed_at in [i64::MIN, i64::MAX, i64::MIN + 1, i64::MAX - 1] {
        let f2 = signed(&key, &a, "dev-a", signed_at);
        let au3 = au.clone();
        let k3 = SymmetricKey::from_bytes([9; 32]);
        let res = tokio::spawn(async move {
            au3.authenticate(
                delivery(f2, "dev-a", T0),
                DeliveryOrigin::Live,
                &own_topic(),
                &k3,
            )
            .await
            .map(|_| ())
        })
        .await;
        let res = res.expect("authenticate must not panic");
        assert!(
            matches!(res, Err(AuthError::TimestampOutsideWindow { .. })),
            "{signed_at}: {res:?}"
        );
    }
}

/// F2. A v1 attestation covers only the identity key, never the device id, so
/// a hub could serve B's genuine v1-attested key under A's device id, and
/// (last copy wins) override A's genuine v2 entry. Now: `verify_roster` denies
/// BOTH copies of a duplicated device id, and the frame authenticator takes
/// only v2-attested senders, so a lone relabelled v1 entry cannot sign as
/// anyone either.
#[test]
fn xr_f2_a_relabelled_v1_entry_is_denied_by_the_roster_verifier() {
    use crate::attestation::{attestation_material_v1, attestation_material_v2};
    let root = HouseholdAuthorityRoot::generate();
    let a = DeviceKeypair::generate();
    let a_seal = crate::sealing::SealingKeypair::generate();
    let b = DeviceKeypair::generate();
    let at = 1_755_300_000_000;
    let ax = a_seal.public_key_bytes();
    let a_att =
        root.sign(&attestation_material_v2("dev-a", &a.public_key_bytes(), &ax, at).unwrap());
    let a_bind = crate::sealing::cross_sign_sealing_key(&a, &ax, at);
    let genuine_a = v1::RosterEntry {
        device_id: "dev-a".into(),
        ed25519_pubkey: a.public_key_bytes().to_vec(),
        x25519_pubkey: ax.to_vec(),
        sealing_binding_sig: a_bind.to_vec(),
        sealing_created_at_ms: at,
        attestation: Some(v1::PairingAttestation {
            version: 2,
            approver_device_id: "root".into(),
            approver_pubkey: root.public_key_bytes().to_vec(),
            signature: a_att.to_vec(),
            signed_at_ms: at,
        }),
    };
    // B's genuine v1 attestation (paired without a sealing key), relabelled.
    let b_att = root.sign(&attestation_material_v1(&b.public_key_bytes()));
    let relabelled = v1::RosterEntry {
        device_id: "dev-a".into(),
        ed25519_pubkey: b.public_key_bytes().to_vec(),
        attestation: Some(v1::PairingAttestation {
            version: 1,
            approver_device_id: "root".into(),
            approver_pubkey: root.public_key_bytes().to_vec(),
            signature: b_att.to_vec(),
            signed_at_ms: 0,
        }),
        ..Default::default()
    };
    let reply = v1::RRoster {
        entries: vec![genuine_a, relabelled],
        household_authority_root_pubkey: root.public_key_bytes().to_vec(),
        authority_transition: None,
        truncated: false,
        server_time_ms: at,
    };
    let got = verify_roster(&reply, &root.public_key_bytes(), "acct-1").unwrap();
    assert!(
        !got.entries.contains_key("dev-a"),
        "both copies of a duplicated device id must be denied"
    );

    // Each entry alone still verifies: that is what a v1 attestation proves
    // (a key the authority approved), and a lone relabelled copy is
    // indistinguishable from a genuine one at this layer. This is why the
    // frame authenticator takes only v2-attested senders; it is also why the
    // v1 copy carries no sealing key.
    let lone = v1::RRoster {
        entries: vec![reply.entries[1].clone()],
        ..reply.clone()
    };
    let got = verify_roster(&lone, &root.public_key_bytes(), "acct-1").unwrap();
    let e = got.entries.get("dev-a").unwrap();
    assert!(
        e.sealing.is_none(),
        "a v1-attested entry has no sealing key"
    );
    // ...and the genuine v2 entry alone has one.
    let genuine = v1::RRoster {
        entries: vec![reply.entries[0].clone()],
        ..reply
    };
    let got = verify_roster(&genuine, &root.public_key_bytes(), "acct-1").unwrap();
    assert!(got.entries.get("dev-a").unwrap().sealing.is_some());
}

/// F2, the receive side. A roster that serves only a v1-attested (sealing-less)
/// key for a sender, however correctly it signs, is not a frame sender: the
/// hub-supplied id is not bound by that attestation.
#[tokio::test]
async fn xr_f2_a_v1_attested_sender_is_not_a_frame_sender() {
    let key = SymmetricKey::from_bytes([9; 32]);
    let a = DeviceKeypair::generate();
    let r = roster(&[("dev-a", a.public_key_bytes())], 0);
    let clock = Arc::new(AtomicI64::new(T0));
    let au = authn(r.clone(), clock.clone(), AuthConfig::default());
    let f = signed(&key, &a, "dev-a", T0);

    r.v1_only.store(true, Ordering::SeqCst);
    let res = au
        .authenticate(
            delivery(f.clone(), "dev-a", T0),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(
        matches!(res, Err(AuthError::UnknownSender { .. })),
        "{res:?}"
    );

    // Control: the same frame passes once the roster entry is v2-attested.
    r.v1_only.store(false, Ordering::SeqCst);
    clock.fetch_add(2_000, Ordering::SeqCst);
    let res = au
        .authenticate(
            delivery(f, "dev-a", clock.load(Ordering::SeqCst)),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(res.is_ok(), "{res:?}");
}

// ---- (a) the v1 pair-approve signing oracle --------------------------------

struct Tx(mpsc::Sender<Vec<u8>>);
#[async_trait]
impl TransportTx for Tx {
    async fn send(&mut self, f: Vec<u8>) -> Result<(), FabricError> {
        self.0.send(f).await.map_err(|_| FabricError::NotConnected)
    }
}
struct Rx(mpsc::Receiver<Vec<u8>>);
#[async_trait]
impl TransportRx for Rx {
    async fn recv(&mut self) -> Option<Result<Vec<u8>, FabricError>> {
        self.0.recv().await.map(Ok)
    }
}

/// A mock hub that completes the handshake and records every frame the client
/// sends, so a test can say what did and did not go out.
pub(crate) async fn recording_hub() -> (FabricClient, Arc<Mutex<Vec<Vec<u8>>>>) {
    recording_hub_with(HubRoster::Empty).await
}

/// How the mock hub answers `TRoster`.
#[derive(Clone)]
pub(crate) enum HubRoster {
    /// A roster with no entry for what is asked.
    Empty,
    /// A roster that serves an entry for each of these ids when asked.
    Has(Vec<String>),
    /// `RError`.
    Fails,
    /// This exact `RRoster`, whatever is asked.
    Serve(v1::RRoster),
}

pub(crate) async fn recording_hub_with(
    roster_mode: HubRoster,
) -> (FabricClient, Arc<Mutex<Vec<Vec<u8>>>>) {
    let (client, seen) = recording_hub_plain(roster_mode).await;
    // These tests approve on a throwaway in-memory book, which `pair_approve`
    // refuses unless it is opted in by name (review round 8 P3).
    let client = client
        .with_pin_book(Arc::new(
            crate::pin_store::PinBook::in_memory_unsafe_for_approvals(ACCT),
        ))
        .unwrap();
    (client, seen)
}

/// The same mock hub, with the client left on its **default** pin book.
pub(crate) async fn recording_hub_plain(
    roster_mode: HubRoster,
) -> (FabricClient, Arc<Mutex<Vec<Vec<u8>>>>) {
    let (c_tx, mut hub_rx) = mpsc::channel::<Vec<u8>>(32);
    let (hub_tx, c_rx) = mpsc::channel::<Vec<u8>>(32);
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let seen2 = seen.clone();
    tokio::spawn(async move {
        while let Some(f) = hub_rx.recv().await {
            seen2.lock().unwrap().push(f.clone());
            let env = decode(f.as_slice(), MAX_ENVELOPE_BYTES).unwrap();
            let reply = match env.body.unwrap() {
                Body::TVersion(_) => Some(Body::RVersion(v1::RVersion {
                    version: PROTOCOL_VERSION.into(),
                    max_envelope_size: 1 << 20,
                    hello_challenge: Vec::new(),
                    server_version: "xr".into(),
                    hello_pop_format: 0,
                })),
                Body::THello(_) => Some(Body::RHello(v1::RHello {
                    session_id: "s".into(),
                    account_id: ACCT.into(),
                    server_time_ms: 1,
                    ..Default::default()
                })),
                Body::TRoster(t) => Some(match &roster_mode {
                    HubRoster::Fails => Body::RError(v1::RError {
                        code: 91,
                        message: "roster unavailable".into(),
                        details: Vec::new(),
                    }),
                    HubRoster::Empty => Body::RRoster(v1::RRoster::default()),
                    HubRoster::Serve(r) => Body::RRoster(r.clone()),
                    HubRoster::Has(ids) => Body::RRoster(v1::RRoster {
                        entries: t
                            .device_ids
                            .iter()
                            .filter(|id| ids.contains(id))
                            .map(|id| v1::RosterEntry {
                                device_id: id.clone(),
                                ..Default::default()
                            })
                            .collect(),
                        ..Default::default()
                    }),
                }),
                _ => None,
            };
            if let Some(b) = reply {
                let bytes = encode(&Envelope {
                    tag: env.tag,
                    body: Some(b),
                })
                .unwrap()
                .to_vec();
                let _ = hub_tx.send(bytes).await;
            }
        }
    });
    let client = FabricClient::connect_over(Box::new(Tx(c_tx)), Box::new(Rx(c_rx)), "tok", "dev-0")
        .await
        .unwrap();
    (client, seen)
}

/// The `TPairApprove` signatures the hub saw.
pub(crate) fn approvals_seen(seen: &Arc<Mutex<Vec<Vec<u8>>>>) -> Vec<Vec<u8>> {
    seen.lock()
        .unwrap()
        .iter()
        .filter_map(
            |f| match decode(f.as_slice(), MAX_ENVELOPE_BYTES).unwrap().body {
                Some(Body::TPair(v1::TPair {
                    step_body: Some(v1::t_pair::StepBody::Approve(a)),
                    ..
                })) => Some(a.signature),
                _ => None,
            },
        )
        .collect()
}

pub(crate) fn v1_notice(new_device_pubkey: Vec<u8>) -> PairClaimNotice {
    PairClaimNotice {
        new_device_pubkey,
        proposed_device_name: "Kitchen tablet".into(),
        new_device_id: String::new(),
        sealing: None,
    }
}

/// F1 (client half). A hub (or a claimant, since an unfixed hub stores any
/// length at CLAIM) puts `qr-frame-sig-v1` material in the v1 claim's
/// "pubkey". `pair_approve`'s v1 branch used to sign it raw, with no length
/// check and no context string, and the signature was a valid frame signature
/// by the approver that a content-key holder could seal into a frame
/// authenticating "from the approver". `pair_approve` refuses a
/// `new_device_pubkey` that is not 32 bytes before signing or sending anything.
/// Since S1 ruling 10 (v1 off) a sealing-less claim, whatever its key length,
/// is refused one step earlier as `PairingFormatRetired`, so this test keeps
/// the length rule alive on the v2 branch too (below).
#[tokio::test]
async fn xr_f1_pair_approve_will_not_sign_frame_material() {
    let (approver_client, seen) = recording_hub().await;
    let approver = DeviceKeypair::generate();

    // The exact attack material: frame-signature material for a frame from
    // dev-0 to the own topic.
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(b"QRE1");
    header.extend_from_slice(&[1, 1]);
    header.extend_from_slice(&3u16.to_be_bytes());
    header.extend_from_slice(&KEY_ID);
    header.extend_from_slice(&0u32.to_be_bytes());
    header.extend_from_slice(&[0x77; 24]);
    let rest = join_inner_payload_type("svc/1", b"unlock the front door").unwrap();
    let m = frame_sig_material(&header, &own_topic(), "dev-0", T0 + 60_000, &rest).unwrap();
    assert!(m.len() > 32);

    for len_variant in [m, vec![], vec![7u8; 31], vec![7u8; 33], vec![7u8; 64]] {
        let res = tokio::time::timeout(
            Duration::from_millis(500),
            approver_client.pair_approve("ps-1", &approver, &v1_notice(len_variant.clone())),
        )
        .await
        .expect("must refuse at once, not wait on the hub");
        assert!(
            matches!(res, Err(FabricError::PairingFormatRetired)),
            "a {}-byte pubkey in a sealing-less claim must be refused as the retired v1 format",
            len_variant.len()
        );
    }
    // The v2 branch too: a sealing claim with a mis-sized identity key.
    let claimant = DeviceKeypair::generate();
    let sk = sealing::SealingKeypair::generate();
    let mut v2 = crate::client::PairClaimNotice {
        new_device_pubkey: claimant.public_key_bytes().to_vec(),
        proposed_device_name: "t".into(),
        new_device_id: "dev-new".into(),
        sealing: None,
    };
    v2.new_device_pubkey.extend_from_slice(&[0u8; 129]);
    v2.sealing = Some(crate::client::PairClaimSealing {
        x25519_pubkey: sk.public_key_bytes().to_vec(),
        binding_sig: vec![0u8; 64],
        created_at_ms: 1,
    });
    let res = approver_client.pair_approve("ps-1", &approver, &v2).await;
    assert!(matches!(res, Err(FabricError::Protocol(_))));

    assert!(
        approvals_seen(&seen).is_empty(),
        "nothing may have been signed or sent"
    );
}

/// S1 ruling 10 (v1 off), SDK half. A claim with no sealing key, even an honest
/// 32-byte one (what a pre-F7 claimant sends), is refused with the typed
/// `FabricError::PairingFormatRetired` before anything is signed or sent, and
/// the refusal never touches the roster. This replaces the F1 control that used
/// to assert such a claim *was* approved with the bare-key signature.
#[tokio::test]
async fn v1_off_a_sealing_less_claim_is_refused_with_the_typed_error_and_nothing_is_sent() {
    let (approver_client, seen) = recording_hub().await;
    let approver = DeviceKeypair::generate();
    let claimant = DeviceKeypair::generate();
    let pk = claimant.public_key_bytes();

    // An honest 32-byte v1 claim, with and without a plausible device id (a hub
    // that strips the sealing key from a v2 claim relays exactly this).
    for id in ["", "0b6ea5c4-1c4e-4f43-8f43-2f3c1d5a7e90"] {
        let mut notice = v1_notice(pk.to_vec());
        notice.new_device_id = id.into();
        let res = tokio::time::timeout(
            Duration::from_millis(500),
            approver_client.pair_approve("ps-1", &approver, &notice),
        )
        .await
        .expect("must refuse at once, not wait on the hub");
        match res {
            Err(e @ FabricError::PairingFormatRetired) => {
                // The message is what a user sees: it must say what to do.
                let msg = e.to_string();
                assert!(msg.contains("v1 pairing format"), "{msg}");
                assert!(msg.contains("update"), "{msg}");
                assert!(msg.contains("pair again"), "{msg}");
            }
            Err(other) => panic!("expected PairingFormatRetired, got {other:?}"),
            Ok(_) => panic!("a v1 claim must never be approved"),
        }
    }

    let frames = seen.lock().unwrap().clone();
    assert!(
        approvals_seen(&seen).is_empty(),
        "no TPairApprove may have been sent"
    );
    let asked_roster = frames.iter().any(|f| {
        matches!(
            decode(f.as_slice(), MAX_ENVELOPE_BYTES).unwrap().body,
            Some(Body::TRoster(_))
        )
    });
    assert!(
        !asked_roster,
        "the refusal comes before any roster question"
    );
}

/// S1 ruling 10, the control: a v2 claim (sealing key present) is still
/// approved, with a v2 attestation. (The R1 test above verifies the signature
/// bytes; this one pins that the v1 switch-off did not break the v2 path.)
#[tokio::test]
async fn v1_off_a_v2_claim_is_still_approved_with_a_v2_attestation() {
    let (approver_client, seen) = recording_hub().await;
    let approver = DeviceKeypair::generate();
    let fresh = "0b6ea5c4-1c4e-4f43-8f43-2f3c1d5a7e90";
    let notice = v2_notice(fresh);
    // The mock hub never answers TPair, so the call times out; what matters is
    // what it sent.
    let _ = tokio::time::timeout(
        Duration::from_millis(400),
        approver_client.pair_approve("ps-1", &approver, &notice),
    )
    .await;
    let sigs = approvals_seen(&seen);
    assert_eq!(sigs.len(), 1, "a v2 claim is approved");
    assert_eq!(sigs[0].len(), 64);
    let bare_key_signature = approver.sign(&notice.new_device_pubkey).to_vec();
    assert_ne!(
        sigs[0], bare_key_signature,
        "the approval must not be the v1 bare-key signature"
    );
}

// ---- (d) structured fuzz of the receive path --------------------------------

/// Random bytes, random flags, short plaintexts, overrunning type lengths,
/// valid seals over garbage, single and multi byte flips of a good frame. The
/// receiver must return Err, never panic, and never Ok for a mutated frame.
#[tokio::test]
async fn xr_fuzz_authenticate_never_panics_or_admits_a_mutation() {
    let iters: usize = std::env::var("XR_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);
    let key = SymmetricKey::from_bytes([9; 32]);
    let a = DeviceKeypair::generate();
    let clock = Arc::new(AtomicI64::new(T0));
    let au = authn(
        roster(&[("dev-a", a.public_key_bytes())], 0),
        clock.clone(),
        AuthConfig::default().replay_capacity(usize::MAX),
    );
    let mut rng = rand::rng();
    let mut oks = 0usize;
    for i in 0..iters {
        let mode = i % 5;
        let frame: Vec<u8> = match mode {
            0 => {
                let n = rng.random_range(0..200);
                (0..n).map(|_| rng.random()).collect()
            }
            1 | 2 => {
                // a valid seal, attacker-chosen flags and plaintext
                let mut h = Vec::new();
                h.extend_from_slice(b"QRE1");
                h.extend_from_slice(&[1, 1]);
                let flags: u16 = if mode == 1 { 3 } else { rng.random() };
                h.extend_from_slice(&flags.to_be_bytes());
                h.extend_from_slice(&KEY_ID);
                h.extend_from_slice(&0u32.to_be_bytes());
                let mut nonce = [0u8; 24];
                rng.fill_bytes(&mut nonce);
                h.extend_from_slice(&nonce);
                let n = rng.random_range(0..160);
                let mut pt: Vec<u8> = (0..n).map(|_| rng.random()).collect();
                if n > 72 && rng.random_bool(0.5) {
                    pt[72] = 255; // type_len overrun
                }
                let aad = frame_aad(&h, &own_topic(), "dev-a").unwrap();
                let ct = sealing::encrypt_with_nonce(&key, &nonce, &pt, &aad).unwrap();
                h.extend_from_slice(&ct);
                h
            }
            _ => {
                let good = signed(&key, &a, "dev-a", T0);
                let mut f = good.clone();
                let flips = rng.random_range(1..4);
                for _ in 0..flips {
                    let p = rng.random_range(0..f.len());
                    f[p] ^= 1 << rng.random_range(0..8);
                }
                if rng.random_bool(0.1) {
                    let cut = rng.random_range(0..f.len());
                    f.truncate(cut);
                }
                if f == good {
                    f[0] ^= 0x80;
                }
                f
            }
        };
        let r = au
            .authenticate(
                delivery(frame, "dev-a", T0),
                DeliveryOrigin::Live,
                &own_topic(),
                &key,
            )
            .await;
        if r.is_ok() {
            oks += 1;
        }
    }
    println!("XR fuzz iterations {iters}, admitted {oks}");
    assert_eq!(oks, 0);
}

/// message-kit decode and RawFrame::parse on hostile bytes (what the provider
/// parses after authentication).
#[test]
fn xr_fuzz_inner_parsers_never_panic() {
    let mut rng = rand::rng();
    for _ in 0..200_000 {
        let n = rng.random_range(0..64);
        let b: Vec<u8> = (0..n).map(|_| rng.random()).collect();
        let _ = decode(&b, MAX_ENVELOPE_BYTES);
        let _ = crate::raw::RawFrame::parse(b.clone());
        let _ = crate::payload::split_inner_payload_type(&b);
    }
}

// ---------------------------------------------------------------------------
// review round 7 (R1 to R4), the second round.
// ---------------------------------------------------------------------------

/// R2. With the default share (a quarter of the bound) two colluding roster
/// members cannot fill the replay memory and starve a third sender; it takes
/// four. The reviewer's variant (two senders at capacity 8) now leaves room.
#[tokio::test]
async fn xr7_r2_two_senders_cannot_fill_the_replay_memory() {
    let key = SymmetricKey::from_bytes([9; 32]);
    let (a, b, c) = (
        DeviceKeypair::generate(),
        DeviceKeypair::generate(),
        DeviceKeypair::generate(),
    );
    let roster_of = || {
        roster(
            &[
                ("dev-a", a.public_key_bytes()),
                ("dev-b", b.public_key_bytes()),
                ("dev-x", c.public_key_bytes()),
                ("dev-y", DeviceKeypair::generate().public_key_bytes()),
            ],
            0,
        )
    };
    let clock = Arc::new(AtomicI64::new(T0));
    let au = authn(roster_of(), clock, AuthConfig::default().replay_capacity(8));
    for (kp, id) in [(&b, "dev-b"), (&c, "dev-x")] {
        // Each tries four; a quarter of the bound (2) is all it gets.
        let mut accepted = 0;
        for _ in 0..4 {
            let f = signed(&key, kp, id, T0);
            let r = au
                .authenticate(
                    delivery(f, id, T0),
                    DeliveryOrigin::Live,
                    &own_topic(),
                    &key,
                )
                .await;
            match r {
                Ok(_) => accepted += 1,
                Err(AuthError::SenderReplayQuota { .. }) => {}
                Err(other) => panic!("{other:?}"),
            }
        }
        assert_eq!(accepted, 2, "{id} may hold a quarter of the memory");
    }
    let r = au
        .authenticate(
            delivery(signed(&key, &a, "dev-a", T0), "dev-a", T0),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(r.is_ok(), "two senders at their share leave room: {r:?}");
    // The defaults: a quarter of the bound is 16 384, which covers a sender at
    // the hub's whole account cap (50/s x 240 s = 12 000) over the retention.
    let cfg = AuthConfig::default();
    assert_eq!(cfg.effective_per_sender_for_tests(), 16_384);
    // (A compile-time check: a share covers the hub's whole account cap.)
    const HUB_ACCOUNT_CAP_OVER_RETENTION: usize = 50 * 240;
    const _: () = assert!(DEFAULT_REPLAY_CAPACITY / 4 >= HUB_ACCOUNT_CAP_OVER_RETENTION);
}

/// R3. A roster fetch that FAILS (after a long wait) must not be retried by
/// every task that waited behind it. 32 concurrent unknown senders, a roster
/// that withholds its reply for 300 ms and then errors: one fetch, and all 32
/// come back at about the cost of one, not 32 in series.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xr7_r3_a_failing_roster_fetch_is_shared_by_the_waiters() {
    let key = SymmetricKey::from_bytes([9; 32]);
    let r = roster(&[], 300);
    r.fail.store(true, Ordering::SeqCst);
    let clock = Arc::new(AtomicI64::new(T0));
    let au = Arc::new(authn(r.clone(), clock.clone(), AuthConfig::default()));
    let started = std::time::Instant::now();
    let mut hs = Vec::new();
    for i in 0..32 {
        let au = au.clone();
        let key = SymmetricKey::from_bytes([9; 32]);
        let kp = DeviceKeypair::generate();
        hs.push(tokio::spawn(async move {
            let id = format!("ghost-{i}");
            let f = signed(&key, &kp, &id, T0);
            au.authenticate(
                delivery(f, &id, T0),
                DeliveryOrigin::Live,
                &own_topic(),
                &key,
            )
            .await
        }));
    }
    for h in hs {
        assert!(matches!(
            h.await.unwrap(),
            Err(AuthError::RosterUnavailable(_))
        ));
    }
    assert_eq!(
        r.fetches.load(Ordering::SeqCst),
        1,
        "one failed fetch, shared"
    );
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "32 waiters took {:?}; they retried in series",
        started.elapsed()
    );
    // After the backoff window the next miss fetches again, and a recovered
    // roster is used.
    r.fail.store(false, Ordering::SeqCst);
    clock.fetch_add(DEFAULT_ROSTER_FAILURE_BACKOFF_MS + 1, Ordering::SeqCst);
    let kp = DeviceKeypair::generate();
    r.keys
        .lock()
        .unwrap()
        .insert("dev-n".into(), kp.public_key_bytes());
    let now = clock.load(Ordering::SeqCst);
    let f = signed(&key, &kp, "dev-n", now);
    let res = au
        .authenticate(
            delivery(f, "dev-n", now),
            DeliveryOrigin::Live,
            &own_topic(),
            &key,
        )
        .await;
    assert!(res.is_ok(), "{res:?}");
    assert_eq!(r.fetches.load(Ordering::SeqCst), 2);
}

/// A v2 claim by an attacker-held device, carrying `new_device_id` as relayed
/// by the hub (the reviewer's builder).
pub(crate) fn v2_notice(new_device_id: &str) -> PairClaimNotice {
    use crate::client::PairClaimSealing;
    let evil = DeviceKeypair::generate();
    let x = sealing::SealingKeypair::generate().public_key_bytes();
    let bind = sealing::cross_sign_sealing_key(&evil, &x, T0);
    PairClaimNotice {
        new_device_pubkey: evil.public_key_bytes().to_vec(),
        proposed_device_name: "Kitchen tablet".into(),
        new_device_id: new_device_id.into(),
        sealing: Some(PairClaimSealing {
            x25519_pubkey: x.to_vec(),
            binding_sig: bind.to_vec(),
            created_at_ms: T0,
        }),
    }
}

/// R1 (the reviewer's `xr7_pair_approve_signs_v2_for_an_existing_device_id`,
/// converted). The hub mints `new_device_id` and relays it, and a v2
/// attestation binds that id. Before the fix `pair_approve` signed for any id,
/// including an existing device's, so a hub could later serve only the
/// attacker's entry for it (one copy: no duplicate-id rule fires). Now it signs
/// only for an unused canonical UUIDv4, and refuses, signing nothing, when the
/// id is a human label or a fixed id (`dev-a`, `device-0`: the reviewer's exact
/// attack), the roster serves an entry for it, this client already knows it, or
/// the roster question cannot be answered.
#[tokio::test]
async fn xr7_r1_pair_approve_refuses_an_id_that_exists_or_may_exist() {
    let approver = DeviceKeypair::generate();
    let taken = "5d0f6f0e-4b5e-4f0a-9a52-6a7b8c9d0e1f";
    let fresh = "0b6ea5c4-1c4e-4f43-8f43-2f3c1d5a7e90";

    // The reviewer's attack: the hub reuses an existing device's id; plus
    // non-canonical forms.
    for bad_id in [
        "dev-a",
        "device-0",
        "",
        "5D0F6F0E-4B5E-4F0A-9A52-6A7B8C9D0E1F",
    ] {
        let (client, seen) = recording_hub().await;
        let res = client
            .pair_approve("ps-1", &approver, &v2_notice(bad_id))
            .await;
        assert!(matches!(res, Err(FabricError::Protocol(_))), "{bad_id:?}");
        assert!(
            approvals_seen(&seen).is_empty(),
            "{bad_id:?}: nothing signed"
        );
    }
    // A well-formed id the roster says exists.
    let (client, seen) = recording_hub_with(HubRoster::Has(vec![taken.into()])).await;
    let res = client
        .pair_approve("ps-1", &approver, &v2_notice(taken))
        .await;
    assert!(matches!(res, Err(FabricError::Protocol(_))));
    assert!(approvals_seen(&seen).is_empty());
    // The hub omits it from the reply, but this client already knows the id
    // (seeded from its own device list): the approver's own view wins.
    let (client, seen) = recording_hub().await;
    client.note_known_devices([taken.to_string()]);
    let res = client
        .pair_approve("ps-1", &approver, &v2_notice(taken))
        .await;
    assert!(matches!(res, Err(FabricError::Protocol(_))));
    assert!(approvals_seen(&seen).is_empty());
    // Fail closed: a roster that cannot be fetched is a refusal.
    let (client, seen) = recording_hub_with(HubRoster::Fails).await;
    let res = client
        .pair_approve("ps-1", &approver, &v2_notice(fresh))
        .await;
    assert!(matches!(res, Err(FabricError::Protocol(_))));
    assert!(approvals_seen(&seen).is_empty());

    // Control: an unused canonical UUIDv4 is signed, and the attestation binds
    // exactly that id.
    let (client, seen) = recording_hub().await;
    let notice = v2_notice(fresh);
    let _ = tokio::time::timeout(
        Duration::from_millis(400),
        client.pair_approve("ps-1", &approver, &notice),
    )
    .await;
    let sent = seen.lock().unwrap().iter().find_map(|f| {
        match decode(f.as_slice(), MAX_ENVELOPE_BYTES).unwrap().body {
            Some(Body::TPair(v1::TPair {
                step_body: Some(v1::t_pair::StepBody::Approve(a)),
                ..
            })) => Some((a.signature, a.signed_at_ms)),
            _ => None,
        }
    });
    let (sig, signed_at) = sent.expect("an unused id is approved");
    let ed: [u8; 32] = notice.new_device_pubkey.clone().try_into().unwrap();
    let x: [u8; 32] = notice
        .sealing
        .as_ref()
        .unwrap()
        .x25519_pubkey
        .clone()
        .try_into()
        .unwrap();
    assert!(crate::attestation::verify_attestation_v2(
        &approver.public_key_bytes(),
        &sig.try_into().unwrap(),
        fresh,
        &ed,
        &x,
        signed_at,
    ));
}
