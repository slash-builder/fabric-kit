//! `FabricClient::subscribe_shared` against a scripted in-memory hub that
//! enforces the real hub's rule: every accepted `TSubscribe` takes one of
//! `CONN_SUBSCRIBE_MAX_ACTIVE` (50) slots and nothing gives a slot back
//! (`quickring/hub: src/ratelimit.rs`; the 51st gets `ErrorCode` 24).
//!
//! These are the client-level counterparts of the unit tests in
//! `src/shared_subscription.rs`: the same behaviours, driven through the real
//! read/write tasks, tag correlation and `RSubscribe` wiring instead of a fake
//! link. They also pin the wire: the single `TSubscribe` that
//! `subscribe_shared` sends is **byte-identical to `tests/golden/t_subscribe.bin`**
//! (the vendored message-kit golden corpus that `tests/golden_vectors.rs`
//! gates on), and to what plain `subscribe` sends.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fabric_kit::transport::{TransportRx, TransportTx};
use fabric_kit::{FabricClient, FabricError, SHARED_SLOT_BUDGET, SUBSCRIBE_RATE_LIMITED};
use message_kit::messages as v1;
use message_kit::{decode, encode, Body, Envelope, MAX_ENVELOPE_BYTES};
use tokio::sync::mpsc;

/// The real hub's per-connection cap.
const HUB_CAP: usize = 50;

struct MockTx(mpsc::Sender<Vec<u8>>);
#[async_trait]
impl TransportTx for MockTx {
    async fn send(&mut self, frame: Vec<u8>) -> Result<(), FabricError> {
        self.0
            .send(frame)
            .await
            .map_err(|_| FabricError::NotConnected)
    }
}

struct MockRx(mpsc::Receiver<Vec<u8>>);
#[async_trait]
impl TransportRx for MockRx {
    async fn recv(&mut self) -> Option<Result<Vec<u8>, FabricError>> {
        self.0.recv().await.map(Ok)
    }
}

fn frame(tag: u32, body: Body) -> Vec<u8> {
    encode(&Envelope {
        tag,
        body: Some(body),
    })
    .expect("encode")
    .to_vec()
}

enum Cmd {
    /// Push one `DDeliver` to every subscription on the topic.
    Deliver { topic: String, id: String },
    /// Push `DSessionRevoked`.
    Revoke,
    /// Hang up on the client.
    Close,
}

/// What the test can observe and drive.
struct Hub {
    /// Every raw `TSubscribe` envelope frame the client sent, in order.
    subscribe_frames: Arc<Mutex<Vec<Vec<u8>>>>,
    cmd: mpsc::Sender<Cmd>,
}

impl Hub {
    fn subscribes(&self) -> usize {
        self.subscribe_frames.lock().unwrap().len()
    }
    async fn deliver(&self, topic: &str, id: &str) {
        self.cmd
            .send(Cmd::Deliver {
                topic: topic.into(),
                id: id.into(),
            })
            .await
            .unwrap();
    }
}

async fn connect() -> (FabricClient, Hub) {
    let (client_out_tx, mut client_out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (hub_out_tx, hub_out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Cmd>(64);
    let frames = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&frames);

    tokio::spawn(async move {
        // topic -> subscription ids; a delivery goes to each, as the hub does.
        let mut subs: Vec<(String, String)> = Vec::new();
        let mut active = 0usize;
        loop {
            tokio::select! {
                got = client_out_rx.recv() => {
                    let Some(raw) = got else { break };
                    let env = decode(raw.as_slice(), MAX_ENVELOPE_BYTES).expect("decode");
                    let tag = env.tag;
                    let reply = match env.body.expect("body") {
                        Body::TVersion(_) => Some(Body::RVersion(v1::RVersion {
                            version: fabric_kit::PROTOCOL_VERSION.to_string(),
                            max_envelope_size: 1024 * 1024,
                            hello_challenge: Vec::new(),
                            server_version: "mock".into(),
                        })),
                        Body::THello(_) => Some(Body::RHello(v1::RHello {
                            session_id: "sess".into(),
                            account_id: "acct".into(),
                            resume_token: Vec::new(),
                            presence_digest: Vec::new(),
                            server_time_ms: 1,
                        })),
                        Body::TPublish(tp) => Some(Body::RPublish(v1::RPublish {
                            message_id: format!("id-{}", tp.topic),
                            server_time_ms: 3,
                        })),
                        Body::TSubscribe(ts) => {
                            seen.lock().unwrap().push(raw.clone());
                            if active >= HUB_CAP {
                                Some(Body::RError(v1::RError {
                                    code: SUBSCRIBE_RATE_LIMITED,
                                    message: "too many active subscriptions on this connection".into(),
                                    details: Vec::new(),
                                }))
                            } else {
                                active += 1; // never released: there is no unsubscribe
                                let id = format!("sub-{active}");
                                subs.push((ts.topic.clone(), id.clone()));
                                Some(Body::RSubscribe(v1::RSubscribe {
                                    subscription_id: id,
                                    topic: ts.topic,
                                    server_time_ms: 1,
                                }))
                            }
                        }
                        _ => None,
                    };
                    if let Some(body) = reply {
                        let _ = hub_out_tx.send(frame(tag, body)).await;
                    }
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(Cmd::Deliver { topic, id }) => {
                        for (t, sub_id) in subs.iter().filter(|(t, _)| *t == topic) {
                            let d = Body::DDeliver(v1::DDeliver {
                                subscription_id: sub_id.clone(),
                                topic: t.clone(),
                                message_id: id.clone(),
                                sender_device_id: "peer".into(),
                                sender_account_id: "acct".into(),
                                retained: false,
                                server_time_ms: 2,
                                payload: id.clone().into_bytes(),
                                payload_type: None,
                            });
                            let _ = hub_out_tx.send(frame(0, d)).await;
                        }
                    }
                    Some(Cmd::Revoke) => {
                        let d = Body::DSessionRevoked(v1::DSessionRevoked {
                            device_id: "dev".into(),
                            account_id: "acct".into(),
                            reason: v1::SessionRevokeReason::RevokedByOwner as i32,
                            revoked_at_ms: 1,
                        });
                        let _ = hub_out_tx.send(frame(0, d)).await;
                    }
                    Some(Cmd::Close) | None => break,
                },
            }
        }
        // Dropping `hub_out_tx` ends the client's read task.
    });

    let client = FabricClient::connect_over(
        Box::new(MockTx(client_out_tx)),
        Box::new(MockRx(hub_out_rx)),
        "tok",
        "dev",
    )
    .await
    .expect("connect");
    (
        client,
        Hub {
            subscribe_frames: frames,
            cmd: cmd_tx,
        },
    )
}

async fn next(sub: &mut fabric_kit::SharedSubscription) -> Option<fabric_kit::Delivery> {
    tokio::time::timeout(Duration::from_secs(2), sub.next())
        .await
        .expect("no delivery in time")
        .map(|item| item.expect("this test must not lag"))
}

// ---------------------------------------------------------------------------
// The wire is untouched.
// ---------------------------------------------------------------------------

/// The `TSubscribe` frame `subscribe_shared` puts on the wire is
/// **byte-identical to the vendored golden `t_subscribe.bin`** (tag 5, topic
/// `account/acct-1/feed`). Two publishes first make the subscribe the fifth
/// request on the connection (TVersion=1, THello=2, publishes=3,4), so its tag
/// really is 5 and nothing in the comparison is patched.
#[tokio::test]
async fn the_shared_tsubscribe_is_byte_identical_to_the_golden_vector() {
    let golden = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/t_subscribe.bin"),
    )
    .expect("golden");
    let (client, hub) = connect().await;
    client.publish("x", vec![], None).await.unwrap();
    client.publish("x", vec![], None).await.unwrap();
    let _sub = client
        .subscribe_shared("account/acct-1/feed")
        .await
        .unwrap();
    let frames = hub.subscribe_frames.lock().unwrap().clone();
    assert_eq!(frames.len(), 1);
    assert_eq!(
        frames[0],
        golden,
        "got {} want {}",
        hex(&frames[0]),
        hex(&golden)
    );
}

/// And it is the same bytes plain `subscribe` sends, so nothing about the wire
/// depends on which call a consumer uses.
#[tokio::test]
async fn shared_and_plain_subscribe_send_identical_frames() {
    let (a, hub_a) = connect().await;
    let (b, hub_b) = connect().await;
    let _s1 = a.subscribe("t/one").await.unwrap();
    let _s2 = b.subscribe_shared("t/one").await.unwrap();
    assert_eq!(
        hub_a.subscribe_frames.lock().unwrap().clone(),
        hub_b.subscribe_frames.lock().unwrap().clone()
    );
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------
// The leak.
// ---------------------------------------------------------------------------

/// The bug this exists for, shown on the unchanged call: the 51st plain
/// `subscribe` is refused with code 24.
#[tokio::test]
async fn plain_subscribe_runs_out_of_slots_at_fifty() {
    let (client, hub) = connect().await;
    let mut held = Vec::new();
    for _ in 0..HUB_CAP {
        held.push(client.subscribe("t").await.unwrap());
    }
    match client.subscribe("t").await {
        Err(FabricError::Hub { code, .. }) => assert_eq!(code, SUBSCRIBE_RATE_LIMITED),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("the 51st subscribe must be refused"),
    }
    assert_eq!(hub.subscribes(), HUB_CAP + 1);
}

#[tokio::test]
async fn a_thousand_shared_subscribes_cost_one_slot() {
    let (client, hub) = connect().await;
    for _ in 0..1000 {
        let _sub = client
            .subscribe_shared("account/a/device/me")
            .await
            .unwrap();
    }
    assert_eq!(hub.subscribes(), 1);
}

#[tokio::test]
async fn concurrent_first_subscribes_send_one_tsubscribe() {
    let (client, hub) = connect().await;
    let client = Arc::new(client);
    let mut joins = Vec::new();
    for _ in 0..40 {
        let c = Arc::clone(&client);
        joins.push(tokio::spawn(async move {
            c.subscribe_shared("t").await.is_ok()
        }));
    }
    for j in joins {
        assert!(j.await.unwrap());
    }
    assert_eq!(hub.subscribes(), 1);
}

#[tokio::test]
async fn many_topics_cost_one_slot_each_up_to_the_local_budget() {
    let (client, hub) = connect().await;
    for i in 0..SHARED_SLOT_BUDGET {
        let _s = client.subscribe_shared(&format!("t/{i}")).await.unwrap();
        let _again = client.subscribe_shared(&format!("t/{i}")).await.unwrap();
    }
    assert_eq!(hub.subscribes(), SHARED_SLOT_BUDGET);
    // One topic more is refused here, with the hub's code 24, and the hub is
    // never asked: the rest of its 50 slots stays free for the session's own
    // topics (security review 15, F2).
    for _ in 0..20 {
        match client.subscribe_shared("t/new").await {
            Err(FabricError::Hub { code, message }) => {
                assert_eq!(code, SUBSCRIBE_RATE_LIMITED);
                assert!(message.contains("not sent to the hub"), "{message}");
            }
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("the budget is used up"),
        }
    }
    assert_eq!(
        hub.subscribes(),
        SHARED_SLOT_BUDGET,
        "the hub saw none of them"
    );
    // Topics already held are unaffected.
    assert!(client.subscribe_shared("t/0").await.is_ok());
}

/// Junk topics (say, built from remote data) cannot lock the session out of
/// its own broadcast and device topics (security review 15, F2).
#[tokio::test]
async fn junk_topics_cannot_lock_out_the_sessions_own_topics() {
    let (client, hub) = connect().await; // mock hub: account "acct", device "dev"
    for i in 0..(HUB_CAP - 1) {
        let _ = client
            .subscribe_shared(&format!("account/acct/device/junk{i}"))
            .await;
    }
    assert_eq!(hub.subscribes(), SHARED_SLOT_BUDGET);
    assert!(client
        .subscribe_shared("account/acct/broadcast")
        .await
        .is_ok());
    assert!(client
        .subscribe_shared("account/acct/device/dev")
        .await
        .is_ok());
}

/// The hub's own 24 (here forced by plain `subscribe` filling the connection)
/// still passes through, remembered, so a polling caller asks the hub once.
#[tokio::test]
async fn the_hubs_own_code_24_still_passes_through_and_is_remembered() {
    let (client, hub) = connect().await;
    let mut held = Vec::new();
    for i in 0..HUB_CAP {
        held.push(client.subscribe(&format!("plain/{i}")).await.unwrap());
    }
    for _ in 0..20 {
        match client.subscribe_shared("t/new").await {
            Err(FabricError::Hub { code, message }) => {
                assert_eq!(code, SUBSCRIBE_RATE_LIMITED);
                assert!(message.contains("too many active subscriptions"));
            }
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("the hub is full"),
        }
    }
    assert_eq!(hub.subscribes(), HUB_CAP + 1, "20 polls, one ask");
}

// ---------------------------------------------------------------------------
// Fan-out, ordering, join point.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_listener_gets_every_delivery_in_hub_order() {
    let (client, hub) = connect().await;
    let mut a = client.subscribe_shared("t").await.unwrap();
    let mut b = client.subscribe_shared("t").await.unwrap();
    assert_eq!(a.topic(), "t");
    for i in 0..20 {
        hub.deliver("t", &format!("m{i}")).await;
    }
    for i in 0..20 {
        assert_eq!(next(&mut a).await.unwrap().message_id, format!("m{i}"));
        assert_eq!(next(&mut b).await.unwrap().message_id, format!("m{i}"));
    }
}

#[tokio::test]
async fn deliveries_go_only_to_the_topic_they_belong_to() {
    let (client, hub) = connect().await;
    let mut a = client.subscribe_shared("a").await.unwrap();
    let mut b = client.subscribe_shared("b").await.unwrap();
    hub.deliver("b", "for-b").await;
    hub.deliver("a", "for-a").await;
    assert_eq!(next(&mut a).await.unwrap().message_id, "for-a");
    assert_eq!(next(&mut b).await.unwrap().message_id, "for-b");
}

#[tokio::test]
async fn a_late_listener_sees_only_later_deliveries() {
    let (client, hub) = connect().await;
    let mut early = client.subscribe_shared("t").await.unwrap();
    hub.deliver("t", "old").await;
    assert_eq!(next(&mut early).await.unwrap().message_id, "old");
    let mut late = client.subscribe_shared("t").await.unwrap();
    hub.deliver("t", "new").await;
    assert_eq!(next(&mut late).await.unwrap().message_id, "new");
    assert_eq!(next(&mut early).await.unwrap().message_id, "new");
}

/// Dropping every listener sends nothing and leaves the topic subscribed; the
/// next listener reuses the slot (no `TUnsubscribe` exists to send).
#[tokio::test]
async fn dropping_all_listeners_keeps_the_topic_and_sends_nothing() {
    let (client, hub) = connect().await;
    drop(client.subscribe_shared("t").await.unwrap());
    let mut again = client.subscribe_shared("t").await.unwrap();
    hub.deliver("t", "m").await;
    assert_eq!(next(&mut again).await.unwrap().message_id, "m");
    assert_eq!(hub.subscribes(), 1);
}

#[tokio::test]
async fn shared_and_plain_subscriptions_are_independent() {
    let (client, hub) = connect().await;
    let mut shared = client.subscribe_shared("t").await.unwrap();
    let mut plain = client.subscribe("t").await.unwrap();
    assert_eq!(hub.subscribes(), 2, "two hub subscriptions, by design");
    hub.deliver("t", "m").await;
    assert_eq!(next(&mut shared).await.unwrap().message_id, "m");
    let d = tokio::time::timeout(Duration::from_secs(2), plain.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.message_id, "m");
}

// ---------------------------------------------------------------------------
// The connection ending.
// ---------------------------------------------------------------------------

/// Paused clock: a request on a dead connection fails by the client's own
/// 10 s timeout (the hub never answers), which would otherwise be 10 real
/// seconds of test.
#[tokio::test(start_paused = true)]
async fn a_closed_connection_ends_listeners_and_later_subscribes_fail_honestly() {
    let (client, hub) = connect().await;
    let mut rx = client.subscribe_shared("t").await.unwrap();
    hub.cmd.send(Cmd::Close).await.unwrap();
    assert!(next(&mut rx).await.is_none(), "listeners see the end");
    // The topic is forgotten, so this asks again and gets the connection's own
    // error rather than a stale shared handle.
    let err = client.subscribe_shared("t").await.err().expect("must fail");
    assert!(
        matches!(err, FabricError::NotConnected | FabricError::Timeout),
        "{err:?}"
    );
}

#[tokio::test]
async fn revocation_ends_listeners_and_is_not_cached_as_a_subscribe_failure() {
    let (client, hub) = connect().await;
    let mut rx = client.subscribe_shared("t").await.unwrap();
    hub.cmd.send(Cmd::Revoke).await.unwrap();
    assert!(next(&mut rx).await.is_none(), "revoked: listeners end");
    match client.subscribe_shared("t").await {
        Err(FabricError::SessionRevoked { .. }) => {}
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("a revoked session must refuse"),
    }
}
