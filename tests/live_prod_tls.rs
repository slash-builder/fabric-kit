//! TLS transport acceptance: `FabricClient::connect()` against a real
//! `wss://` production hub endpoint.
//!
//! Distinct from `tests/live_hub.rs` (which drives a local, plain-`ws://`
//! dev hub with the dev credential and full protocol coverage). This file
//! exists for one narrow thing: proving the TLS transport itself works.
//!
//! Added 2026-08-02 after discovering `tokio-tungstenite` had never had a
//! TLS feature enabled here (see Cargo.toml's comment on the
//! `rustls-tls-webpki-roots` feature) — `connect_async` could not upgrade to
//! `wss://` at all, so every real (non-loopback) hub was unreachable
//! regardless of credentials. `dev-token` is not a valid credential against
//! the production hub's `StaticCreds` map (see `quickring/hub/src/auth.rs`
//! — it only accepts whatever the ops-managed `/quickring/production/
//! hub-tokens` secret contains), so this test cannot and does not assert a
//! successful `RHello`. What it *can* prove, and does: a clean TLS
//! handshake, a correct `RVersion`, and a proper `RError(AUTH_INVALID)` —
//! i.e. the full wire path up through Hello genuinely round-trips over TLS
//! against the live hub. Getting anything else back (a transport error, a
//! timeout, a different error code) means TLS or the handshake itself is
//! broken, not just that this particular credential is unrecognized.
//!
//! Network-dependent (hits the real internet), so this test soft-skips on
//! any failure to even open the connection — same spirit as
//! `live_hub.rs`'s `require_hub!`, just without a "start one locally"
//! fallback since there's nothing to start. It does NOT soft-skip on
//! getting the wrong *kind* of result once connected — that's a real
//! regression, not an environment issue.

use fabric_kit::{FabricClient, FabricError};

/// The parallel-run verification host (`infra/target_group.tf` in
/// `quickring/hub`) — same backend as `ws.quickring.me`, kept separate so
/// tooling like this never has to touch the "real" production hostname.
const VERIFY_URL: &str = "wss://ws-ecs.quickring.me/v1";

#[tokio::test]
async fn tls_handshake_reaches_hello_and_gets_a_proper_auth_rejection() {
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        FabricClient::connect(VERIFY_URL, "dev-token", "sdk-tls-verify"),
    )
    .await;

    let result = match result {
        Ok(r) => r,
        Err(_) => {
            eprintln!(
                "SKIPPED: timed out reaching {VERIFY_URL} (no network egress in this environment?)"
            );
            return;
        }
    };

    match result {
        Err(FabricError::Hub { code, message }) => {
            assert_eq!(
                code,
                2, // v1::ErrorCode::AuthInvalid
                "expected AUTH_INVALID from an unrecognized dev-token, got code {code} ({message})"
            );
        }
        Ok(_) => panic!(
            "dev-token unexpectedly authenticated against {VERIFY_URL} — \
             either the production token map now contains it (should not), \
             or this now points somewhere unintended"
        ),
        Err(FabricError::Transport(e)) => {
            panic!("TLS/transport failure against {VERIFY_URL}: {e} — TLS support is broken again")
        }
        Err(other) => panic!("unexpected error against {VERIFY_URL}: {other:?}"),
    }
}
