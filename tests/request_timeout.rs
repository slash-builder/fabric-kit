//! A request must give up after `REQUEST_TIMEOUT` even when the frame cannot
//! be queued: if the writer stalls, the bounded out queue fills and the send
//! used to be awaited outside the timer, so the caller hung for good
//! (security review 15, F3). Time is paused, so the 10 s costs nothing.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fabric_kit::transport::{TransportRx, TransportTx};
use fabric_kit::{FabricClient, FabricError};
use message_kit::messages as v1;
use message_kit::{decode, encode, Body, Envelope, MAX_ENVELOPE_BYTES};
use tokio::sync::mpsc;

/// Passes the first `free` frames (the handshake), then never completes a send.
struct StallingTx {
    sent: Arc<AtomicUsize>,
    hub: mpsc::Sender<Vec<u8>>,
    free: usize,
}

#[async_trait]
impl TransportTx for StallingTx {
    async fn send(&mut self, frame: Vec<u8>) -> Result<(), FabricError> {
        if self.sent.fetch_add(1, Ordering::SeqCst) >= self.free {
            std::future::pending::<()>().await;
        }
        self.hub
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

#[tokio::test(start_paused = true)]
async fn requests_time_out_when_the_writer_stalls() {
    let (to_hub, mut hub_rx) = mpsc::channel::<Vec<u8>>(64);
    let (hub_out_tx, hub_out_rx) = mpsc::channel::<Vec<u8>>(64);
    // Answer the two handshake frames, then stop reading.
    tokio::spawn(async move {
        while let Some(raw) = hub_rx.recv().await {
            let env = decode(raw.as_slice(), MAX_ENVELOPE_BYTES).expect("decode");
            let reply = match env.body.expect("body") {
                Body::TVersion(_) => Body::RVersion(v1::RVersion {
                    version: fabric_kit::PROTOCOL_VERSION.to_string(),
                    max_envelope_size: 1024 * 1024,
                    hello_challenge: Vec::new(),
                    server_version: "mock".into(),
                }),
                Body::THello(_) => Body::RHello(v1::RHello {
                    session_id: "sess".into(),
                    account_id: "acct".into(),
                    resume_token: Vec::new(),
                    presence_digest: Vec::new(),
                    server_time_ms: 1,
                }),
                _ => continue,
            };
            let _ = hub_out_tx.send(frame(env.tag, reply)).await;
        }
    });
    let client = Arc::new(
        FabricClient::connect_over(
            Box::new(StallingTx {
                sent: Arc::new(AtomicUsize::new(0)),
                hub: to_hub,
                free: 2,
            }),
            Box::new(MockRx(hub_out_rx)),
            "tok",
            "dev",
        )
        .await
        .expect("connect"),
    );

    // More requests than the writer and the out queue (32) can hold: the
    // last ones cannot even be queued.
    let mut calls = Vec::new();
    for i in 0..48 {
        let c = Arc::clone(&client);
        calls.push(tokio::spawn(async move {
            c.publish(&format!("t/{i}"), vec![1], None).await
        }));
    }
    let all = async {
        for call in calls {
            match call.await.unwrap() {
                Err(FabricError::Timeout) => {}
                other => panic!("expected a timeout, got {other:?}"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(60), all)
        .await
        .expect("WEDGED: a request that could not be queued never gave up");
}
