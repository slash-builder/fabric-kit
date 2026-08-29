//! Coverage for the deprecated `fabric_kit::proto::v1` compatibility shim
//! (QR-220).
//!
//! `pub mod proto` was public API before QR-220, and this crate ships to the
//! Nexus `lockamy` registry as `fabric-kit = { version = "0.1" }`. Removing
//! the path outright would have been a breaking change *inside a
//! semver-compatible range* — cargo would resolve the new version into
//! `quickring/api` and the qr-glue crates and break them with no version
//! signal. So the path survives as re-exports of message-kit's canonical
//! types, deprecated, scheduled for removal at QR-33's major bump.
//!
//! This file is the only place that is allowed to trip the deprecation
//! lint, so that CI's `clippy --all-targets -- -D warnings` stays clean
//! while the compat path still has a test proving it actually resolves.
//!
//! What it asserts is *identity*, not merely existence: the shim must name
//! the very same types message-kit does. If it ever became a second
//! definition rather than a re-export, these would stop compiling — which
//! is the property that matters. One wire contract, never two.
#![allow(deprecated)]

use fabric_kit::proto::v1;

/// The shim's `Envelope` is message-kit's `Envelope` — the same type, not a
/// structurally similar copy. Assigning one to the other proves it.
#[test]
fn the_shim_envelope_is_message_kits_envelope() {
    let via_shim: v1::Envelope = v1::Envelope {
        tag: 7,
        body: Some(v1::envelope::Body::TPing(v1::TPing {
            client_time_ms: 1_730_000_000_000,
        })),
    };

    // Type-checks only if these are literally the same type.
    let via_canonical: message_kit::Envelope = via_shim.clone();
    assert_eq!(via_shim, via_canonical);

    // ...and the same `Body` type, reached through both spellings.
    let body: message_kit::Body = via_canonical.body.expect("body");
    let _: v1::envelope::Body = body;
}

/// Payload types and nested step-oneofs resolve through the shim too, so a
/// downstream caller that imported `fabric_kit::proto::v1::*` still builds.
#[test]
fn payload_types_and_nested_oneofs_resolve_through_the_shim() {
    let t_pair: message_kit::messages::TPair = v1::TPair {
        step: v1::PairStep::Claim as i32,
        step_body: Some(v1::t_pair::StepBody::Claim(v1::TPairClaim {
            pair_session_id: "pair-01HZY".into(),
            new_device_pubkey: vec![0x11; 32],
            client_info: None,
            proposed_device_name: "Kitchen".into(),
            new_device_sealing_pubkey: vec![0x22; 32],
            new_device_sealing_binding_sig: vec![0x33; 64],
            sealing_created_at_ms: 1_730_000_003_000,
        })),
    };
    assert_eq!(t_pair.step, v1::PairStep::Claim as i32);

    // The error-code enum `live_pairing.rs` and downstream callers match on.
    let _: message_kit::messages::ErrorCode = v1::ErrorCode::PairSessionNotFound;
}

/// The shim carries no schema of its own: an envelope built through it
/// encodes with message-kit's codec, because it *is* message-kit's type.
#[test]
fn the_shim_encodes_through_message_kits_codec() {
    let env = v1::Envelope {
        tag: 4,
        body: Some(v1::envelope::Body::TPing(v1::TPing { client_time_ms: 1 })),
    };

    let bytes = message_kit::encode(&env).expect("encode");
    let back = message_kit::decode(&bytes, message_kit::MAX_ENVELOPE_BYTES).expect("decode");
    assert_eq!(env, back);

    // Same bytes as the canonical `t_ping` golden: `08 04 72 02 08 01`.
    assert_eq!(bytes.as_ref(), &[0x08, 0x04, 0x72, 0x02, 0x08, 0x01]);
}
