//! L1 receiver key pinning (S1 ruling 5; device-lifecycle design stage L1).
//! The hostile tests: each one is an attack a hostile hub could mount that the
//! pins must refuse, and each fails if the pin check is broken (the mutation
//! checks in the stage report). The receive path is driven through the real
//! [`FrameAuthenticator`]; the approver through a real [`FabricClient`] over a
//! recording mock hub; the live, real-hub versions are in
//! `tests/live_hearth_signed_frames.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::client::Delivery;
use crate::error::FabricError;
use crate::frame_sig::*;
use crate::pairing::DeviceKeypair;
use crate::pin_store::{
    encode, FilePinStorage, MemoryPinStorage, PinBook, PinState, PinStorage, PinStoreError,
    PinnedKeys,
};
use crate::roster::{RosterFetch, VerifiedRosterEntry, VerifiedSealingKey};
use crate::sealing::{SealingKeypair, SymmetricKey};
use crate::xr6_regressions::{
    approvals_seen, delivery, own_topic, recording_hub, recording_hub_plain, recording_hub_with,
    signed, v2_notice, HubRoster, ACCT, OWN, T0,
};

const A: &str = "dev-a";
const B: &str = "dev-b";

/// (identity key, sealing key) a mock roster serves for one id.
type Served = ([u8; 32], [u8; 32]);

/// A roster the test fully controls: which keys it serves per id (identity and
/// sealing), which ids it omits, and whether it fails.
struct Mock {
    served: Mutex<HashMap<String, Served>>,
    omitted: Mutex<HashSet<String>>,
    fail: AtomicBool,
    fetches: AtomicUsize,
}

struct Src(Arc<Mock>);

#[async_trait]
impl RosterSource for Src {
    async fn fetch_verified_roster(&self, ids: &[String]) -> Result<RosterFetch, FabricError> {
        self.0.fetches.fetch_add(1, Ordering::SeqCst);
        if self.0.fail.load(Ordering::SeqCst) {
            return Err(FabricError::Transport("roster withheld".into()));
        }
        let omitted = self.0.omitted.lock().unwrap().clone();
        let entries = self
            .0
            .served
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| !omitted.contains(*id) && (ids.is_empty() || ids.contains(id)))
            .map(|(id, (ed, x))| {
                (
                    id.clone(),
                    VerifiedRosterEntry {
                        device_id: id.clone(),
                        ed25519_pubkey: *ed,
                        sealing: Some(VerifiedSealingKey {
                            x25519_pubkey: *x,
                            created_at_ms: 1,
                        }),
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

impl Mock {
    fn new(served: &[(&str, &DeviceKeypair)]) -> Arc<Self> {
        Arc::new(Self {
            served: Mutex::new(
                served
                    .iter()
                    .map(|(id, kp)| (id.to_string(), (kp.public_key_bytes(), [0x55; 32])))
                    .collect(),
            ),
            omitted: Mutex::new(HashSet::new()),
            fail: AtomicBool::new(false),
            fetches: AtomicUsize::new(0),
        })
    }
    fn serve(&self, id: &str, kp: &DeviceKeypair) {
        self.served
            .lock()
            .unwrap()
            .insert(id.to_string(), (kp.public_key_bytes(), [0x55; 32]));
    }
    fn serve_sealing(&self, id: &str, kp: &DeviceKeypair, x: [u8; 32]) {
        self.served
            .lock()
            .unwrap()
            .insert(id.to_string(), (kp.public_key_bytes(), x));
    }
    fn omit(&self, id: &str) {
        self.omitted.lock().unwrap().insert(id.to_string());
    }
    fn unomit(&self, id: &str) {
        self.omitted.lock().unwrap().remove(id);
    }
}

fn clock() -> Arc<AtomicI64> {
    Arc::new(AtomicI64::new(T0))
}

/// An authenticator over `mock` and `pins`, refetching on every miss so a test
/// sees the hub's current answer.
fn authn(mock: &Arc<Mock>, pins: Arc<PinBook>, clock: &Arc<AtomicI64>) -> FrameAuthenticator {
    let c = clock.clone();
    FrameAuthenticator::new(ACCT, OWN, Box::new(Src(mock.clone())))
        .with_pins(pins)
        .unwrap()
        .with_config(
            AuthConfig::default()
                .refetch_min_interval_ms(0)
                .roster_ttl_ms(0),
        )
        .with_clock(move || c.load(Ordering::SeqCst))
}

async fn send(
    au: &FrameAuthenticator,
    key: &SymmetricKey,
    kp: &DeviceKeypair,
    id: &str,
    clock: &Arc<AtomicI64>,
) -> Result<AuthenticatedDelivery, AuthError> {
    // The clock moves 1 ms per frame, so a zero-TTL roster cache is really
    // expired on the next frame (age 0 would count as fresh).
    let now = clock.fetch_add(1, Ordering::SeqCst) + 1;
    // A distinct nonce per frame comes from encode_signed_frame itself.
    let d: Delivery = delivery(signed(key, kp, id, now), id, now);
    au.authenticate(d, DeliveryOrigin::Live, &own_topic(), key)
        .await
}

fn key() -> SymmetricKey {
    SymmetricKey::from_bytes([9; 32])
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "fk-l1-{tag}-{}-{:x}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    d
}

macro_rules! assert_pin_mismatch {
    ($res:expr, $id:expr) => {
        match $res {
            Err(AuthError::PinMismatch { sender_device_id }) => {
                assert_eq!(sender_device_id, $id)
            }
            other => panic!("expected PinMismatch for {}, got {other:?}", $id),
        }
    };
}

// ---------------------------------------------------------------------------
// The reviewer's omission attack, from the receiver's side.
// ---------------------------------------------------------------------------

/// review round 7 R1-bis, receiver half. A receiver has verified honest `A` once. A
/// hostile hub then (1) omits `A` and (2) serves only an attacker-signed entry
/// for `A`'s id (the entry a hub gets once an approver signed for it). The
/// attacker's frames, validly signed under the substituted key, are refused as
/// a pin mismatch that names the device; they were accepted before pinning.
#[tokio::test]
async fn the_omission_then_substitution_attack_is_refused_at_a_receiver_that_pinned_a() {
    let (a, evil) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    let mock = Mock::new(&[(A, &a)]);
    let clk = clock();
    let pins = Arc::new(PinBook::in_memory(ACCT));
    let au = authn(&mock, pins.clone(), &clk);

    send(&au, &key(), &a, A, &clk)
        .await
        .expect("honest A, first sight, pins A");
    assert!(pins.is_pinned(A));

    // The hub omits A: denial of service only, and A stays pinned.
    mock.omit(A);
    assert!(matches!(
        send(&au, &key(), &a, A, &clk).await,
        Err(AuthError::UnknownSender { .. })
    ));
    assert!(pins.is_pinned(A), "absence is not removal");

    // The hub now serves the attacker's key under A's id.
    mock.unomit(A);
    mock.serve(A, &evil);
    let res = send(&au, &key(), &evil, A, &clk).await;
    assert_pin_mismatch!(res, A);
    let events = pins.mismatches();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].device_id, A);
    assert_eq!(events[0].offered_ed25519, evil.public_key_bytes());
    assert_eq!(events[0].pinned.ed25519, a.public_key_bytes());
}

/// The same attack against the unpinned control: with no prior sighting the
/// first key served wins. This is the stated residual (a first-use attack), and
/// the reason a persistent store matters.
#[tokio::test]
async fn control_a_receiver_that_never_saw_the_honest_entry_accepts_the_substitution() {
    let (a, evil) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    let mock = Mock::new(&[(A, &evil)]);
    let clk = clock();
    let au = authn(&mock, Arc::new(PinBook::in_memory(ACCT)), &clk);
    send(&au, &key(), &evil, A, &clk)
        .await
        .expect("trust on first use: the residual pinning does not close");
    // ...and now it is stuck with the attacker's key against the real A.
    mock.serve(A, &a);
    assert_pin_mismatch!(send(&au, &key(), &a, A, &clk).await, A);
}

// ---------------------------------------------------------------------------
// A different key for a pinned id.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_roster_that_serves_a_different_identity_key_for_a_pinned_id_is_refused() {
    let (a, evil) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    let mock = Mock::new(&[(A, &a)]);
    let clk = clock();
    let au = authn(&mock, Arc::new(PinBook::in_memory(ACCT)), &clk);
    send(&au, &key(), &a, A, &clk).await.expect("pins A");

    // First seen, then a key swap. The attacker signs; the real A signs.
    mock.serve(A, &evil);
    assert_pin_mismatch!(send(&au, &key(), &evil, A, &clk).await, A);
    // Denial of service, as the design says: A's own frames stay refused while
    // the hub keeps serving the other key...
    assert_pin_mismatch!(send(&au, &key(), &a, A, &clk).await, A);
    // ...and are accepted again the moment the roster serves A's key.
    mock.serve(A, &a);
    send(&au, &key(), &a, A, &clk)
        .await
        .expect("the pinned key still works");
}

#[tokio::test]
async fn a_different_sealing_key_for_a_pinned_identity_is_refused_too() {
    let a = DeviceKeypair::generate();
    let mock = Mock::new(&[(A, &a)]);
    let clk = clock();
    let au = authn(&mock, Arc::new(PinBook::in_memory(ACCT)), &clk);
    send(&au, &key(), &a, A, &clk).await.expect("pins A");
    // Same identity key, a re-attested sealing key (a compromised approver or
    // a hub that obtained one): a wrap would go to it, so it is not agreed.
    mock.serve_sealing(A, &a, [0x66; 32]);
    assert_pin_mismatch!(send(&au, &key(), &a, A, &clk).await, A);
}

/// A cached key is also checked against the pins: a conflict another process
/// recorded and this one merged (here by way of a second authenticator sharing
/// the book) takes effect for a key the first authenticator still has cached,
/// without waiting for its cache to expire.
#[tokio::test]
async fn a_pin_conflict_merged_after_the_fetch_applies_to_the_cached_key_at_once() {
    let (a, b) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    let mock = Mock::new(&[(A, &a)]);
    let clk = clock();
    let storage = MemoryPinStorage::new();
    let pins = Arc::new(PinBook::open(ACCT, Box::new(storage.clone())).unwrap());
    // au1 keeps a long cache, so a second frame from A is served from it.
    let c = clk.clone();
    let au1 = FrameAuthenticator::new(ACCT, OWN, Box::new(Src(mock.clone())))
        .with_pins(pins.clone())
        .unwrap()
        .with_clock(move || c.load(Ordering::SeqCst));
    send(&au1, &key(), &a, A, &clk)
        .await
        .expect("caches A's key");
    let fetches = mock.fetches.load(Ordering::SeqCst);
    send(&au1, &key(), &a, A, &clk)
        .await
        .expect("from the cache");
    assert_eq!(
        mock.fetches.load(Ordering::SeqCst),
        fetches,
        "served from the cache"
    );

    // Another process records two different first-use keys for A (a conflict).
    let conflicted = BTreeMap::from([(
        A.to_string(),
        PinState::Conflicted {
            keys: [
                PinnedKeys {
                    ed25519: a.public_key_bytes(),
                    x25519: [0x55; 32],
                },
                PinnedKeys {
                    ed25519: [9; 32],
                    x25519: [9; 32],
                },
            ],
            first_seen_ms: 1,
        },
    )]);
    storage
        .update(&mut |_| Ok(Some(encode(ACCT, &conflicted).unwrap())))
        .unwrap();
    // A second authenticator on the same book meets a new device, which makes
    // it consult the store and merge the conflict in.
    let mock2 = Mock::new(&[(B, &b)]);
    let au2 = authn(&mock2, pins.clone(), &clk);
    send(&au2, &key(), &b, B, &clk)
        .await
        .expect("B is new and fine");
    assert!(matches!(pins.get(A), Some(PinState::Conflicted { .. })));

    // au1's cached key for A no longer stands.
    let res = send(&au1, &key(), &a, A, &clk).await;
    assert_pin_mismatch!(res, A);
}

// ---------------------------------------------------------------------------
// Absence is not removal; honest frames keep working.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_pinned_device_missing_from_a_later_roster_stays_pinned() {
    let (a, b, evil) = (
        DeviceKeypair::generate(),
        DeviceKeypair::generate(),
        DeviceKeypair::generate(),
    );
    let mock = Mock::new(&[(A, &a), (B, &b)]);
    let clk = clock();
    let pins = Arc::new(PinBook::in_memory(ACCT));
    let au = authn(&mock, pins.clone(), &clk);
    send(&au, &key(), &a, A, &clk).await.expect("pins A and B");
    assert!(
        pins.is_pinned(B),
        "every verified entry is pinned, not only the sender"
    );

    mock.omit(A);
    for _ in 0..3 {
        assert!(matches!(
            send(&au, &key(), &a, A, &clk).await,
            Err(AuthError::UnknownSender { .. })
        ));
    }
    send(&au, &key(), &b, B, &clk).await.expect("B unaffected");
    assert!(pins.is_pinned(A));
    // Absent for a long time, then back with someone else's key: refused.
    mock.unomit(A);
    mock.serve(A, &evil);
    assert_pin_mismatch!(send(&au, &key(), &evil, A, &clk).await, A);
}

#[tokio::test]
async fn frames_from_a_pinned_device_are_still_accepted_and_report_the_pinned_key() {
    let a = DeviceKeypair::generate();
    let mock = Mock::new(&[(A, &a)]);
    let clk = clock();
    let au = authn(&mock, Arc::new(PinBook::in_memory(ACCT)), &clk);
    for i in 0..20 {
        let ok = send(&au, &key(), &a, A, &clk)
            .await
            .unwrap_or_else(|e| panic!("frame {i}: {e}"));
        assert_eq!(ok.sender_device_id, A);
        assert_eq!(ok.sender_public_key, a.public_key_bytes());
    }
}

// ---------------------------------------------------------------------------
// Persistence: restarts.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pins_survive_a_restart_with_a_persistent_store() {
    let dir = tmpdir("restart");
    let path = dir.join("pins.bin");
    let (a, evil) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    let clk = clock();
    {
        let mock = Mock::new(&[(A, &a)]);
        let pins = Arc::new(
            PinBook::open(
                ACCT,
                Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
            )
            .unwrap(),
        );
        let au = authn(&mock, pins, &clk);
        send(&au, &key(), &a, A, &clk).await.expect("pins A");
    } // the process "exits"

    // A new process, a hostile hub that now serves only the attacker for A.
    let mock = Mock::new(&[(A, &evil)]);
    let pins = Arc::new(
        PinBook::open(
            ACCT,
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap(),
    );
    let au = authn(&mock, pins, &clk);
    assert_pin_mismatch!(send(&au, &key(), &evil, A, &clk).await, A);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Characterization, on purpose: an in-memory store forgets, so after a
/// restart the same attack succeeds. This is the documented limit of
/// [`MemoryPinStorage`] and of the default book.
#[tokio::test]
async fn an_in_memory_store_restores_the_hole_after_a_restart() {
    let (a, evil) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    let clk = clock();
    {
        let mock = Mock::new(&[(A, &a)]);
        let au = authn(&mock, Arc::new(PinBook::in_memory(ACCT)), &clk);
        send(&au, &key(), &a, A, &clk).await.expect("pins A");
    }
    let mock = Mock::new(&[(A, &evil)]);
    let au = authn(&mock, Arc::new(PinBook::in_memory(ACCT)), &clk); // a new process
    send(&au, &key(), &evil, A, &clk)
        .await
        .expect("the substitution is accepted again after a restart with no persisted pins");
}

#[tokio::test]
async fn a_corrupt_or_truncated_store_is_not_opened_so_no_sender_is_accepted() {
    let dir = tmpdir("corrupt");
    let path = dir.join("pins.bin");
    let a = DeviceKeypair::generate();
    let clk = clock();
    {
        let mock = Mock::new(&[(A, &a)]);
        let pins = Arc::new(
            PinBook::open(
                ACCT,
                Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
            )
            .unwrap(),
        );
        let au = authn(&mock, pins, &clk);
        send(&au, &key(), &a, A, &clk).await.expect("pins A");
    }
    let good = std::fs::read(&path).unwrap();
    for damaged in [
        good[..good.len() / 2].to_vec(),
        b"garbage".to_vec(),
        Vec::new(),
    ] {
        std::fs::write(&path, &damaged).unwrap();
        // The process cannot build a book, so it has nothing to authenticate
        // with: there is no "start empty" path.
        let opened = PinBook::open(
            ACCT,
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        );
        assert!(
            matches!(opened, Err(PinStoreError::Corrupt(_))),
            "{} bytes: {:?}",
            damaged.len(),
            opened.err()
        );
        // The file was left alone for the user (or support) to look at.
        assert_eq!(std::fs::read(&path).unwrap(), damaged);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_store_that_goes_bad_while_running_refuses_unpinned_senders_and_keeps_pinned_ones() {
    let dir = tmpdir("midrun");
    let path = dir.join("pins.bin");
    let (a, b) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    let mock = Mock::new(&[(A, &a)]);
    let clk = clock();
    let pins = Arc::new(
        PinBook::open(
            ACCT,
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap(),
    );
    let au = authn(&mock, pins, &clk);
    send(&au, &key(), &a, A, &clk).await.expect("pins A");

    std::fs::write(&path, b"damaged").unwrap();
    // B appears: recording its pin needs the store, which is unreadable.
    mock.serve(B, &b);
    let res = send(&au, &key(), &b, B, &clk).await;
    assert!(
        matches!(res, Err(AuthError::PinStore(PinStoreError::Corrupt(_)))),
        "{res:?}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// A store that reads but cannot be written (a read-only volume, a full disk).
struct Unwritable {
    inner: MemoryPinStorage,
    broken: Arc<AtomicBool>,
}
impl PinStorage for Unwritable {
    fn is_durable(&self) -> bool {
        true
    }
    fn load(&self) -> Result<Option<Vec<u8>>, PinStoreError> {
        self.inner.load()
    }
    fn update(
        &self,
        f: &mut dyn FnMut(Option<Vec<u8>>) -> Result<Option<Vec<u8>>, PinStoreError>,
    ) -> Result<(), PinStoreError> {
        if self.broken.load(Ordering::SeqCst) {
            // Run the merge, as a real backend would, then fail to persist it.
            let _ = f(self.inner.load()?)?;
            return Err(PinStoreError::Io("read-only file system".into()));
        }
        self.inner.update(f)
    }
}

#[tokio::test]
async fn a_pin_store_that_cannot_be_written_fails_closed_for_a_new_device_only() {
    let (a, b) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    let mock = Mock::new(&[(A, &a)]);
    let clk = clock();
    let broken = Arc::new(AtomicBool::new(false));
    let pins = Arc::new(
        PinBook::open(
            ACCT,
            Box::new(Unwritable {
                inner: MemoryPinStorage::new(),
                broken: broken.clone(),
            }),
        )
        .unwrap(),
    );
    let au = authn(&mock, pins.clone(), &clk);
    send(&au, &key(), &a, A, &clk).await.expect("pins A");

    broken.store(true, Ordering::SeqCst);
    mock.serve(B, &b);
    let res = send(&au, &key(), &b, B, &clk).await;
    assert!(
        matches!(res, Err(AuthError::PinStore(PinStoreError::Io(_)))),
        "{res:?}"
    );
    assert!(!pins.is_pinned(B), "an unrecorded pin is not kept");
    // The refusal also counts as a failed fetch for the backoff, so a broken
    // store does not make every frame cost a roster fetch.
    let fetches = mock.fetches.load(Ordering::SeqCst);
    assert!(matches!(
        send(&au, &key(), &b, B, &clk).await,
        Err(AuthError::RosterUnavailable(_))
    ));
    assert_eq!(mock.fetches.load(Ordering::SeqCst), fetches);

    // Repaired: B is pinned and accepted.
    broken.store(false, Ordering::SeqCst);
    clk.fetch_add(DEFAULT_ROSTER_FAILURE_BACKOFF_MS + 1, Ordering::SeqCst);
    send(&au, &key(), &b, B, &clk).await.expect("recorded now");
    assert!(pins.is_pinned(B));
}

// ---------------------------------------------------------------------------
// Two processes.
// ---------------------------------------------------------------------------

/// Two processes on one device share one store. The first to see `A` pins it;
/// the second, whose hub reply carries a different key, finds the first's pin
/// when it merges before deciding and refuses.
#[tokio::test]
async fn two_processes_disagreeing_on_first_use_do_not_both_win() {
    let dir = tmpdir("twoproc");
    let path = dir.join("pins.bin");
    let (k1, k2) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    let clk = clock();
    let (m1, m2) = (Mock::new(&[(A, &k1)]), Mock::new(&[(A, &k2)]));
    let p1 = Arc::new(
        PinBook::open(
            ACCT,
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap(),
    );
    let p2 = Arc::new(
        PinBook::open(
            ACCT,
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap(),
    );
    let (au1, au2) = (authn(&m1, p1, &clk), authn(&m2, p2.clone(), &clk));
    send(&au1, &key(), &k1, A, &clk).await.expect("first wins");
    assert_pin_mismatch!(send(&au2, &key(), &k2, A, &clk).await, A);
    assert_eq!(p2.mismatches().len(), 1);
    // The other process's view: its honest key is the one that works.
    m2.serve(A, &k1);
    send(&au2, &key(), &k1, A, &clk)
        .await
        .expect("agrees with the pin");
    std::fs::remove_dir_all(dir).unwrap();
}

/// The same race, concurrent: many processes (separate books over one file)
/// each served a different key for the same new id. Exactly one pins; every
/// other is refused; none is accepted under a key the store does not hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_use_over_one_store_has_exactly_one_winner() {
    let dir = tmpdir("concurrent");
    let path = dir.join("pins.bin");
    let clk = clock();
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let (path, clk) = (path.clone(), clk.clone());
        tasks.push(tokio::spawn(async move {
            let kp = DeviceKeypair::generate();
            let mock = Mock::new(&[(A, &kp)]);
            let pins = Arc::new(
                PinBook::open(
                    ACCT,
                    Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
                )
                .unwrap(),
            );
            let au = authn(&mock, pins, &clk);
            let res = send(&au, &key(), &kp, A, &clk).await;
            (kp.public_key_bytes(), res.is_ok(), res)
        }));
    }
    let mut winners = Vec::new();
    for t in tasks {
        let (pk, ok, res) = t.await.unwrap();
        if ok {
            winners.push(pk);
        } else {
            assert!(matches!(res, Err(AuthError::PinMismatch { .. })), "{res:?}");
        }
    }
    assert_eq!(winners.len(), 1, "exactly one key wins first use");
    let book = PinBook::open(
        ACCT,
        Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
    )
    .unwrap();
    match book.get(A) {
        Some(PinState::Pinned { keys, .. }) => assert_eq!(keys.ed25519, winners[0]),
        other => panic!("{other:?}"),
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Many tasks on ONE authenticator, honest and hostile mixed: the hostile key
/// for the pinned id never gets through, and every honest frame does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_frames_on_one_authenticator_never_admit_the_substituted_key() {
    let (a, evil) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    let mock = Mock::new(&[(A, &a)]);
    let clk = clock();
    let au = Arc::new(authn(&mock, Arc::new(PinBook::in_memory(ACCT)), &clk));
    send(&au, &key(), &a, A, &clk).await.expect("pins A");
    let mut tasks = Vec::new();
    for i in 0..48 {
        let (au, clk) = (au.clone(), clk.clone());
        let (kp, hostile) = if i % 2 == 0 {
            (DeviceKeypair::from_bytes(a.to_bytes()), false)
        } else {
            (DeviceKeypair::from_bytes(evil.to_bytes()), true)
        };
        tasks.push(tokio::spawn(async move {
            (hostile, send(&au, &key(), &kp, A, &clk).await)
        }));
    }
    for t in tasks {
        let (hostile, res) = t.await.unwrap();
        if hostile {
            // The roster serves A's real key: the hostile frame is signed by
            // another key, so it is a bad signature (and never accepted).
            assert!(
                matches!(res, Err(AuthError::BadSignature { .. })),
                "hostile frame: {res:?}"
            );
        } else {
            assert!(res.is_ok(), "honest frame: {res:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// The approver.
// ---------------------------------------------------------------------------

/// review round 7 R1-bis, approver half. A new session of an approver that pinned
/// `A` in an earlier session (a persistent book). The hub omits `A` from every
/// roster it shows this session, so the session-local known-id set and the
/// roster question both say "unused", and relays a claim carrying `A`'s id.
/// The approver refuses with the typed error and signs nothing.
#[tokio::test]
async fn pair_approve_refuses_an_id_pinned_in_an_earlier_session_even_if_the_hub_omits_it() {
    let a_id = "5d0f6f0e-4b5e-4f0a-9a52-6a7b8c9d0e1f";
    let storage = MemoryPinStorage::new();
    {
        // An earlier session pinned A (the roster was honest then).
        let book = PinBook::open(ACCT, Box::new(storage.clone())).unwrap();
        book.filter_roster(HashMap::from([(
            a_id.to_string(),
            VerifiedRosterEntry {
                device_id: a_id.into(),
                ed25519_pubkey: [1; 32],
                sealing: Some(VerifiedSealingKey {
                    x25519_pubkey: [2; 32],
                    created_at_ms: 1,
                }),
            },
        )]))
        .unwrap();
    }
    let approver = DeviceKeypair::generate();

    // Control: with no persisted pins this same hub gets the signature (the
    // omission attack as the reviewer ran it).
    let (cold, seen) = recording_hub().await;
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(400),
        cold.pair_approve("ps", &approver, &v2_notice(a_id)),
    )
    .await;
    assert_eq!(
        approvals_seen(&seen).len(),
        1,
        "control: a cold approver signs for A's id"
    );

    // With the persisted book: refused, typed, nothing signed.
    let (client, seen) = recording_hub().await;
    let client = client
        .with_pin_book(Arc::new(
            PinBook::open(ACCT, Box::new(Durable(storage))).unwrap(),
        ))
        .unwrap();
    let res = client.pair_approve("ps", &approver, &v2_notice(a_id)).await;
    match res {
        Err(FabricError::DeviceIdPinned { device_id }) => assert_eq!(device_id, a_id),
        other => panic!(
            "expected DeviceIdPinned, got {:?}",
            other.map(|_| "approved")
        ),
    }
    assert!(approvals_seen(&seen).is_empty(), "nothing signed");
}

#[tokio::test]
async fn a_pin_book_for_another_account_is_refused_by_the_client_and_the_authenticator() {
    let (client, _) = recording_hub().await;
    let other = Arc::new(PinBook::in_memory("someone-else"));
    assert!(matches!(
        client.with_pin_book(other.clone()),
        Err(FabricError::PinStore(PinStoreError::WrongAccount { .. }))
    ));
    let mock = Mock::new(&[]);
    let au = FrameAuthenticator::new(ACCT, OWN, Box::new(Src(mock)));
    assert!(matches!(
        au.with_pins(other),
        Err(PinStoreError::WrongAccount { .. })
    ));
}

// ---------------------------------------------------------------------------
// Wrap targets.
// ---------------------------------------------------------------------------

/// A wrap to a substituted sealing key would hand the household content key to
/// the attacker, worse than a forged frame. `seal_to_devices` drops a target
/// whose keys disagree with its pin and wraps to the rest.
#[tokio::test]
async fn seal_to_devices_does_not_wrap_to_a_substituted_sealing_key() {
    let (client, _) = recording_hub().await;
    let grantor = DeviceKeypair::generate();
    let entry = |id: &str, ed: [u8; 32], x: [u8; 32]| VerifiedRosterEntry {
        device_id: id.into(),
        ed25519_pubkey: ed,
        sealing: Some(VerifiedSealingKey {
            x25519_pubkey: x,
            created_at_ms: 1,
        }),
    };
    let a_x = SealingKeypair::generate().public_key_bytes();
    let b_x = SealingKeypair::generate().public_key_bytes();
    let evil_x = SealingKeypair::generate().public_key_bytes();
    let a_ed = DeviceKeypair::generate().public_key_bytes();
    let b_ed = DeviceKeypair::generate().public_key_bytes();

    // The first, honest roster, as `fetch_roster` would have left it: both are
    // pinned. (`seal_to_devices` only checks pins; it never records one.)
    let honest = [entry("dev-a", a_ed, a_x), entry("dev-b", b_ed, b_x)];
    client
        .pins()
        .filter_roster(
            honest
                .iter()
                .map(|e| (e.device_id.clone(), e.clone()))
                .collect(),
        )
        .unwrap();
    let sealed = client
        .seal_to_devices(
            &grantor,
            &SymmetricKey::from_bytes([5; 32]),
            [1; 16],
            0,
            &[0xAA; 32],
            &honest,
        )
        .unwrap();
    assert_eq!(sealed.sealed.len(), 2);

    // Later the hub serves A's id with the attacker's sealing key.
    let hostile = [entry("dev-a", a_ed, evil_x), entry("dev-b", b_ed, b_x)];
    let sealed = client
        .seal_to_devices(
            &grantor,
            &SymmetricKey::from_bytes([5; 32]),
            [1; 16],
            1,
            &[0xAA; 32],
            &hostile,
        )
        .unwrap();
    let targets: Vec<_> = sealed
        .sealed
        .iter()
        .map(|s| s.target_device_id.as_str())
        .collect();
    assert_eq!(
        targets,
        ["dev-b"],
        "no grant is sealed to the substituted key"
    );
}

/// A `MemoryPinStorage` that reports itself durable: it stands for a file or a
/// keychain that outlives the process, so the book may approve pairings.
struct Durable(MemoryPinStorage);
impl PinStorage for Durable {
    fn is_durable(&self) -> bool {
        true
    }
    fn load(&self) -> Result<Option<Vec<u8>>, PinStoreError> {
        self.0.load()
    }
    fn update(
        &self,
        f: &mut dyn FnMut(Option<Vec<u8>>) -> Result<Option<Vec<u8>>, PinStoreError>,
    ) -> Result<(), PinStoreError> {
        self.0.update(f)
    }
}

// ---------------------------------------------------------------------------
// review round 8 fixes.
// ---------------------------------------------------------------------------

fn wrap_entry(id: &str, ed: [u8; 32], x: [u8; 32]) -> VerifiedRosterEntry {
    VerifiedRosterEntry {
        device_id: id.into(),
        ed25519_pubkey: ed,
        sealing: Some(VerifiedSealingKey {
            x25519_pubkey: x,
            created_at_ms: 1,
        }),
    }
}

/// P1 (the reviewer's `xr8_seal_to_devices_duplicate_id_bypasses_the_pin`,
/// converted). `seal_to_devices` used to filter the caller's list by device id:
/// `[A_attacker, A_genuine]` with A pinned to the genuine key kept BOTH, and the
/// content key was wrapped to the attacker's sealing key. Now a list that
/// repeats an id is refused, and an entry is kept only if its own keys agree.
#[tokio::test]
async fn seal_to_devices_refuses_a_list_that_repeats_an_id_and_never_wraps_to_the_attacker() {
    let (client, _) = recording_hub().await;
    let grantor = DeviceKeypair::generate();
    let genuine = wrap_entry(
        "dev-a",
        DeviceKeypair::generate().public_key_bytes(),
        SealingKeypair::generate().public_key_bytes(),
    );
    let attacker = wrap_entry(
        "dev-a",
        DeviceKeypair::generate().public_key_bytes(),
        SealingKeypair::generate().public_key_bytes(),
    );
    client
        .pins()
        .filter_roster(HashMap::from([("dev-a".to_string(), genuine.clone())]))
        .unwrap();
    let seal = |roster: &[VerifiedRosterEntry]| {
        client.seal_to_devices(
            &grantor,
            &SymmetricKey::from_bytes([9; 32]),
            [1; 16],
            0,
            &[7; 32],
            roster,
        )
    };
    // The reviewer's input, in both orders: refused outright, nothing sealed.
    for list in [
        [attacker.clone(), genuine.clone()],
        [genuine.clone(), attacker.clone()],
    ] {
        match seal(&list) {
            Err(FabricError::Protocol(m)) => assert!(m.contains("more than once"), "{m}"),
            other => panic!(
                "expected a refusal, got {:?}",
                other.map(|r| r.sealed.len())
            ),
        }
    }
    // The attacker alone: no wrap. The genuine one alone: one wrap.
    assert_eq!(seal(&[attacker]).unwrap().sealed.len(), 0);
    assert_eq!(seal(&[genuine]).unwrap().sealed.len(), 1);
}

/// P3(a). An approver on an in-memory book would have forgotten every device
/// after a restart, which is the state the R1 omission attack needs. It refuses
/// to sign, typed, unless it opted in by name; a durable book approves.
#[tokio::test]
async fn pair_approve_refuses_to_run_on_an_in_memory_book_unless_opted_in() {
    let approver = DeviceKeypair::generate();
    let fresh = "0b6ea5c4-1c4e-4f43-8f43-2f3c1d5a7e90";

    // The default book: refused, and nothing is sent (not even a roster question).
    let (client, seen) = recording_hub_plain(HubRoster::Empty).await;
    assert!(!client.pins().approvals_allowed());
    match client
        .pair_approve("ps", &approver, &v2_notice(fresh))
        .await
    {
        Err(FabricError::PinStore(PinStoreError::NotDurable)) => {}
        other => panic!("expected NotDurable, got {:?}", other.map(|_| "approved")),
    }
    assert!(approvals_seen(&seen).is_empty());
    assert!(
        !seen.lock().unwrap().iter().any(|f| matches!(
            message_kit::decode(f.as_slice(), message_kit::MAX_ENVELOPE_BYTES)
                .unwrap()
                .body,
            Some(message_kit::Body::TRoster(_))
        )),
        "refused before asking the hub anything"
    );
    // An opened book over a store that does not survive the process is the same.
    let (client, _) = recording_hub_plain(HubRoster::Empty).await;
    let client = client
        .with_pin_book(Arc::new(
            PinBook::open(ACCT, Box::new(MemoryPinStorage::new())).unwrap(),
        ))
        .unwrap();
    assert!(matches!(
        client
            .pair_approve("ps", &approver, &v2_notice(fresh))
            .await,
        Err(FabricError::PinStore(PinStoreError::NotDurable))
    ));
    // The v1 refusal still comes first (it is the more useful message).
    assert!(matches!(
        client
            .pair_approve(
                "ps",
                &approver,
                &crate::xr6_regressions::v1_notice(vec![7; 32])
            )
            .await,
        Err(FabricError::PairingFormatRetired)
    ));

    // Opted in by name: approves.
    let (client, seen) = recording_hub().await;
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(400),
        client.pair_approve("ps", &approver, &v2_notice(fresh)),
    )
    .await;
    assert_eq!(approvals_seen(&seen).len(), 1, "the opt-in approves");
    // A durable book approves.
    let (client, seen) = recording_hub_plain(HubRoster::Empty).await;
    let client = client
        .with_pin_book(Arc::new(
            PinBook::open(ACCT, Box::new(Durable(MemoryPinStorage::new()))).unwrap(),
        ))
        .unwrap();
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(400),
        client.pair_approve("ps", &approver, &v2_notice(fresh)),
    )
    .await;
    assert_eq!(approvals_seen(&seen).len(), 1, "a durable book approves");
}

/// P3(c), the ordering trap. Giving only the authenticator a persistent book
/// would leave the client's approvals and wraps on an in-memory one; that is
/// refused. The right order (the client first, the authenticator over it)
/// shares one book.
#[tokio::test]
async fn the_authenticator_and_its_client_cannot_end_up_on_different_books() {
    let root = [3u8; 32];
    let durable =
        || Arc::new(PinBook::open(ACCT, Box::new(Durable(MemoryPinStorage::new()))).unwrap());
    let new_auth = |client: Arc<crate::FabricClient>| {
        FrameAuthenticator::new(ACCT, OWN, Box::new(ClientRoster::new(client, root)))
    };

    // The trap: the client is on its default in-memory book; a persistent book
    // given only to the authenticator is refused.
    let (client, _) = recording_hub_plain(HubRoster::Empty).await;
    let client = Arc::new(client);
    let persistent = durable();
    assert!(matches!(
        new_auth(client.clone()).with_pins(persistent.clone()),
        Err(PinStoreError::BookMismatch)
    ));

    // By default they share ONE book.
    let au = new_auth(client.clone());
    assert!(Arc::ptr_eq(au.pins(), client.pins()));

    // The right order: install on the client, then build over that client.
    let (client, _) = recording_hub_plain(HubRoster::Empty).await;
    let book = durable();
    let client = Arc::new(client.with_pin_book(book.clone()).unwrap());
    let au = new_auth(client.clone()).with_pins(book.clone()).unwrap();
    assert!(Arc::ptr_eq(au.pins(), &book) && Arc::ptr_eq(client.pins(), &book));
    assert!(au.pins().approvals_allowed());
}

/// V2. A legacy v1-attested device is neither returned by `fetch_roster` nor
/// accepted as a content-key grantor (v1 pairing is off).
#[tokio::test]
async fn a_v1_attested_entry_is_not_returned_by_fetch_roster() {
    use crate::attestation::{attestation_material_v1, attestation_material_v2};
    use crate::household::HouseholdAuthorityRoot;
    use crate::sealing::cross_sign_sealing_key;
    use message_kit::messages as v1;

    let root = HouseholdAuthorityRoot::generate();
    // A v1-attested device: the root signs the bare identity key.
    let old = DeviceKeypair::generate();
    let v1_entry = v1::RosterEntry {
        device_id: "dev-old".into(),
        ed25519_pubkey: old.public_key_bytes().to_vec(),
        attestation: Some(v1::PairingAttestation {
            version: 1,
            approver_device_id: "root".into(),
            approver_pubkey: root.public_key_bytes().to_vec(),
            signature: root
                .sign(&attestation_material_v1(&old.public_key_bytes()))
                .to_vec(),
            signed_at_ms: T0,
        }),
        ..Default::default()
    };
    // A v2 device.
    let new = DeviceKeypair::generate();
    let x = SealingKeypair::generate().public_key_bytes();
    let v2_entry = v1::RosterEntry {
        device_id: "dev-new".into(),
        ed25519_pubkey: new.public_key_bytes().to_vec(),
        x25519_pubkey: x.to_vec(),
        sealing_binding_sig: cross_sign_sealing_key(&new, &x, T0).to_vec(),
        sealing_created_at_ms: T0,
        attestation: Some(v1::PairingAttestation {
            version: 2,
            approver_device_id: "root".into(),
            approver_pubkey: root.public_key_bytes().to_vec(),
            signature: root
                .sign(&attestation_material_v2("dev-new", &new.public_key_bytes(), &x, T0).unwrap())
                .to_vec(),
            signed_at_ms: T0,
        }),
    };
    let reply = v1::RRoster {
        entries: vec![v1_entry, v2_entry],
        household_authority_root_pubkey: root.public_key_bytes().to_vec(),
        server_time_ms: T0,
        ..Default::default()
    };
    let (client, _) = recording_hub_with(HubRoster::Serve(reply)).await;
    let fetched = client
        .fetch_roster(&[], &root.public_key_bytes())
        .await
        .expect("fetch");
    assert!(fetched.entries.contains_key("dev-new"));
    assert!(
        !fetched.entries.contains_key("dev-old"),
        "a v1-attested device is not returned"
    );
    // It is still a KNOWN id, so an approver never reuses it, and it is not pinned.
    assert!(!client.pins().is_pinned("dev-old"));
}

/// Q1 (the reviewer's `XR10 hand-built unpinned entry`, converted).
/// `seal_to_devices` used to CREATE a pin from an entry a caller built by hand:
/// it was wrapped to and then permanently pinned, which is first use from data
/// this client never verified. It now only checks: an id with no pin is refused
/// ("fetch the roster first"), nothing is wrapped, and nothing is recorded.
#[tokio::test]
async fn seal_to_devices_never_creates_a_pin_from_a_hand_built_entry() {
    let (client, _) = recording_hub().await;
    let grantor = DeviceKeypair::generate();
    let fresh = wrap_entry(
        "dev-new",
        DeviceKeypair::generate().public_key_bytes(),
        SealingKeypair::generate().public_key_bytes(),
    );
    let res = client.seal_to_devices(
        &grantor,
        &SymmetricKey::from_bytes([9; 32]),
        [1; 16],
        0,
        &[7; 32],
        std::slice::from_ref(&fresh),
    );
    match res {
        Err(FabricError::Protocol(m)) => {
            assert!(m.contains("dev-new") && m.contains("fetch_roster"), "{m}")
        }
        other => panic!(
            "expected a refusal, got {:?}",
            other.map(|r| r.sealed.len())
        ),
    }
    assert!(
        !client.pins().is_pinned("dev-new"),
        "a hand-built entry must not be pinned"
    );
    // Once the roster has been fetched through this client (here: filtered, as
    // fetch_roster does) the same entry is wrapped to, and then it is pinned.
    client
        .pins()
        .filter_roster(HashMap::from([("dev-new".to_string(), fresh.clone())]))
        .unwrap();
    let ok = client
        .seal_to_devices(
            &grantor,
            &SymmetricKey::from_bytes([9; 32]),
            [1; 16],
            0,
            &[7; 32],
            &[fresh],
        )
        .unwrap();
    assert_eq!(ok.sealed.len(), 1);
}
