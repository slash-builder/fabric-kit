//! Generated Quickring protocol types (v1).
//!
//! Generated at build time by `build.rs` (protox + prost-build) from the
//! **vendored canonical schema** `proto/quickring/v1/quickring.proto` — a pinned
//! copy of the Quickring wire standard (see `proto/VENDORED.md` and ADR-0002).
//! Do not edit the generated code, and do not edit the vendored `.proto` here;
//! the source of truth is `quickring/quickring.me`.
//!
//! The schema is self-describing: every message rides in a single
//! [`v1::Envelope`] whose `body` oneof enumerates all v1 message types. The
//! base layer (envelope, tag, T/R/D, RError, addressing) is what DeviceNix
//! message-kit implements on-device; the fabric layer (sessions, pub/sub,
//! pairing, presence, catch-up) is the hub's.

/// `quickring.v1` — the generated protobuf module (the full canonical schema).
pub mod v1 {
    // Generated code; keep lints off the include.
    #![allow(clippy::all, clippy::pedantic, missing_docs)]
    include!(concat!(env!("OUT_DIR"), "/quickring.v1.rs"));
}

#[cfg(test)]
mod tests {
    use super::v1;
    use pretty_assertions::assert_eq;
    use prost::Message;

    // A fabric message rides in the Envelope's `body` oneof, and the whole
    // Envelope round-trips. This is the core wire shape (ADR-0002).
    #[test]
    fn envelope_carries_tpublish() {
        let env = v1::Envelope {
            tag: 5,
            body: Some(v1::envelope::Body::TPublish(v1::TPublish {
                topic: "account/acct_123/broadcast".to_string(),
                payload: b"hello quickring".to_vec(),
                client_message_id: None,
                payload_type: Some("post".to_string()),
            })),
        };

        let decoded =
            v1::Envelope::decode(env.encode_to_vec().as_slice()).expect("decode Envelope");
        assert_eq!(env, decoded);

        match decoded.body {
            Some(v1::envelope::Body::TPublish(p)) => {
                assert_eq!(p.topic, "account/acct_123/broadcast");
            }
            other => panic!("unexpected body variant: {other:?}"),
        }
    }

    // A D-push (tag 0) carrying RHello with a nested repeated PresenceDigest.
    #[test]
    fn envelope_carries_rhello_with_presence() {
        let env = v1::Envelope {
            tag: 1,
            body: Some(v1::envelope::Body::RHello(v1::RHello {
                session_id: "sess_1".to_string(),
                account_id: "acct_123".to_string(),
                resume_token: b"rt".to_vec(),
                presence_digest: vec![v1::DevicePresence {
                    device_id: "dev_a".to_string(),
                    state: v1::PresenceState::PresenceOnline as i32,
                    last_seen_ms: 1_730_000_000_000,
                    client_info: None,
                }],
                server_time_ms: 1_730_000_000_000,
            })),
        };

        let decoded =
            v1::Envelope::decode(env.encode_to_vec().as_slice()).expect("decode Envelope");
        assert_eq!(env, decoded);
    }

    // The pairing flow uses a nested oneof inside TPair; round-trip it.
    #[test]
    fn tpair_nested_oneof_round_trips() {
        let tpair = v1::TPair {
            step: v1::PairStep::Claim as i32,
            step_body: Some(v1::t_pair::StepBody::Claim(v1::TPairClaim {
                pair_session_id: "ps_1".to_string(),
                new_device_pubkey: b"pubkey".to_vec(),
                client_info: None,
                proposed_device_name: "Doug's iPad".to_string(),
                // F7 (encryption.md §5.3) — empty here since this test only
                // exercises the nested-oneof round trip, not a real claim.
                new_device_sealing_pubkey: Vec::new(),
                new_device_sealing_binding_sig: Vec::new(),
                sealing_created_at_ms: 0,
            })),
        };

        let decoded = v1::TPair::decode(tpair.encode_to_vec().as_slice()).expect("decode TPair");
        assert_eq!(tpair, decoded);
        assert!(matches!(
            decoded.step_body,
            Some(v1::t_pair::StepBody::Claim(_))
        ));
    }

    // Guards the canonical ErrorCode / PresenceState numbering against drift.
    #[test]
    fn enum_numbering_is_stable() {
        assert_eq!(v1::ErrorCode::TagInUse as i32, 10);
        assert_eq!(v1::ErrorCode::TopicUnauthorized as i32, 21);
        assert_eq!(v1::ErrorCode::CatchupHorizonExceeded as i32, 30);
        assert_eq!(v1::ErrorCode::PairSignatureInvalid as i32, 42);
        assert_eq!(v1::PresenceState::PresenceOnline as i32, 2);
    }
}
