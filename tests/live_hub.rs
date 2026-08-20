//! QR-7 acceptance (integration): the SDK against a live hub.
//!
//! Requires a running hub (`make up` in `quickring/hub`) at `QR_HUB_URL`
//! (default `ws://127.0.0.1:8080/v1`) with the dev credential. Tests SKIP with
//! a notice when no hub is reachable, so `make test` stays runnable without it.

use std::time::Duration;

use fabric_kit::{FabricClient, FabricError};

fn hub_url() -> String {
    std::env::var("QR_HUB_URL").unwrap_or_else(|_| "ws://127.0.0.1:8080/v1".to_string())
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
                // CI provisions a hub + redis and sets QR_REQUIRE_HUB=1, so an
                // unreachable hub is a hard failure there — never a silent skip
                // that would let the SDK↔hub path go unvalidated. Local runs
                // without the flag still skip gracefully.
                if std::env::var_os("QR_REQUIRE_HUB").is_some() {
                    panic!("QR_REQUIRE_HUB set but {note}");
                }
                eprintln!("SKIPPED: {note}");
                return;
            }
        }
    };
}

#[tokio::test]
async fn connect_publish_and_receive_own_and_peer_delivery() {
    let a = require_hub!("sdk-dev-a");
    let b = require_hub!("sdk-dev-b");

    let account = a.session().account_id.clone();
    assert_eq!(account, b.session().account_id);
    let topic = format!("account/{account}/broadcast");

    let mut sub_a = a.subscribe(&topic).await.expect("subscribe a");
    let mut sub_b = b.subscribe(&topic).await.expect("subscribe b");

    let receipt = a
        .publish(&topic, b"hello from the sdk".to_vec(), Some("text".into()))
        .await
        .expect("publish");
    assert_eq!(receipt.message_id.len(), 26); // ULID

    // Both the sender (broadcast echoes) and the peer receive the delivery.
    let da = tokio::time::timeout(Duration::from_secs(3), sub_a.next())
        .await
        .expect("own delivery in time")
        .expect("stream open");
    let db = tokio::time::timeout(Duration::from_secs(3), sub_b.next())
        .await
        .expect("peer delivery in time")
        .expect("stream open");

    assert_eq!(da.message_id, receipt.message_id);
    assert_eq!(db.message_id, receipt.message_id);
    assert_eq!(db.payload, b"hello from the sdk");
    assert_eq!(db.sender_device_id, "sdk-dev-a");
}

#[tokio::test]
async fn presence_digest_visible_to_second_client() {
    let _a = require_hub!("sdk-presence-a");
    let b = require_hub!("sdk-presence-b");

    // The first client should appear in the second's Hello-time digest.
    assert!(
        b.session()
            .devices
            .iter()
            .any(|d| d.device_id == "sdk-presence-a" && d.online),
        "expected sdk-presence-a in the presence digest: {:?}",
        b.session().devices
    );
}

#[tokio::test]
async fn unauthorized_publish_surfaces_hub_error() {
    let a = require_hub!("sdk-authz-a");

    let err = a
        .publish("account/not-my-account/broadcast", b"x".to_vec(), None)
        .await
        .expect_err("must be rejected");
    match err {
        FabricError::Hub { code, .. } => assert_eq!(code, 21), // TOPIC_UNAUTHORIZED
        other => panic!("expected Hub error, got {other:?}"),
    }
}

/// Version/Diagnostics debug surface (QR — DJ-requested, 2026-08-20):
/// `RVersion.server_version` (additive field 4, not yet ratified by
/// messaging-architect) round-trips end to end against a REAL hub — not
/// just the in-process mock in `src/client.rs`'s unit tests. Only
/// meaningful against a hub built from a branch that sends the field; an
/// older/unmodified hub is expected to leave `server_version` empty, which
/// this test cannot tell apart from "hub reachable but doesn't stamp the
/// field yet" — see this PR's description for how it was actually verified
/// against a hub image rebuilt from this change.
#[tokio::test]
async fn session_reports_negotiated_version_facts_from_a_live_hub() {
    let a = require_hub!("sdk-version-a");
    let session = a.session();

    assert_eq!(
        session.negotiated_protocol_version,
        fabric_kit::PROTOCOL_VERSION
    );
    assert!(session.max_envelope_size > 0);
    eprintln!(
        "live hub server_version = {:?} (empty is expected/valid on a hub that predates field 4)",
        session.server_version
    );
}
