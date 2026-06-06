//! Generated Quickring protocol types (v0 subset).
//!
//! Source of truth: the public Quickring protocol spec
//! (`quickring/quickring.me/docs/protocol.md`) and `proto/quickring/v1/quickring.proto`.
//! Generated at build time by `build.rs` (protox + prost-build) — do not edit
//! the generated code by hand.
//!
//! The Quickring fabric messages defined here are carried inside the
//! message-kit envelope payload. Wiring the envelope dependency from
//! Messaging Kit's generated bindings is tracked as AGENT.md open work
//! (pending message-kit's first release).

/// `quickring.v1` — the generated Quickring fabric message types.
pub mod v1 {
    // Generated code; keep lints off the include.
    #![allow(clippy::all, clippy::pedantic, missing_docs)]
    include!(concat!(env!("OUT_DIR"), "/quickring.v1.rs"));
}

/// The shared message-kit envelope wire-spec (`messagekit.v1`).
///
/// Per ADR-0001 this is consumed as a generated artifact from a shared
/// `.proto`, NOT via the message-kit crate. The fabric messages in [`v1`] ride
/// inside an [`wire::Envelope`]'s payload. Currently generated from a tracked
/// stub; swap for message-kit's canonical artifact when published.
pub mod wire {
    // Generated code; keep lints off the include.
    #![allow(clippy::all, clippy::pedantic, missing_docs)]
    include!(concat!(env!("OUT_DIR"), "/messagekit.v1.rs"));
}

#[cfg(test)]
mod tests {
    use super::{v1, wire};
    use pretty_assertions::assert_eq;
    use prost::Message;

    // QR-2 acceptance: marshal a message, unmarshal it, assert equality.
    #[test]
    fn tpublish_round_trips() {
        let publish = v1::TPublish {
            topic: "account/acct_123/broadcast".to_string(),
            payload: b"hello quickring".to_vec(),
            payload_type: "text/plain".to_string(),
        };

        let bytes = publish.encode_to_vec();
        let decoded = v1::TPublish::decode(bytes.as_slice()).expect("decode TPublish");

        assert_eq!(publish, decoded);
    }

    // A nested-message round-trip (RHello carries a PresenceDigest, QR-6).
    #[test]
    fn rhello_round_trips_with_presence_digest() {
        let hello = v1::RHello {
            session_id: "sess_1".to_string(),
            account_id: "acct_123".to_string(),
            server_time_ms: 1_730_000_000_000,
            resume_token: String::new(),
            presence_digest: Some(v1::PresenceDigest {
                devices: vec![v1::DevicePresence {
                    device_id: "dev_a".to_string(),
                    state: v1::PresenceState::Online as i32,
                    last_seen_ms: 1_730_000_000_000,
                }],
            }),
        };

        let decoded = v1::RHello::decode(hello.encode_to_vec().as_slice()).expect("decode RHello");

        assert_eq!(hello, decoded);
    }

    // ADR-0001: a fabric message rides inside the message-kit envelope payload,
    // and the whole envelope round-trips. Exercises the wire seam end to end.
    #[test]
    fn fabric_message_rides_in_envelope() {
        let publish = v1::TPublish {
            topic: "account/acct_123/broadcast".to_string(),
            payload: b"hello quickring".to_vec(),
            payload_type: "text/plain".to_string(),
        };

        let env = wire::Envelope {
            tag: 7,
            to: None,
            from: None,
            payload_type: "quickring.v1.TPublish".to_string(),
            payload: publish.encode_to_vec(),
        };

        let wire_bytes = env.encode_to_vec();
        let env_back = wire::Envelope::decode(wire_bytes.as_slice()).expect("decode Envelope");
        assert_eq!(env, env_back);

        assert_eq!(env_back.payload_type, "quickring.v1.TPublish");
        let publish_back =
            v1::TPublish::decode(env_back.payload.as_slice()).expect("decode inner TPublish");
        assert_eq!(publish, publish_back);
    }

    // Guards the v0 ErrorCode numbering against accidental reordering.
    #[test]
    fn error_code_numbering_is_stable() {
        assert_eq!(v1::ErrorCode::HelloRequired as i32, 1);
        assert_eq!(v1::ErrorCode::TagInUse as i32, 5);
        assert_eq!(v1::ErrorCode::TopicUnauthorized as i32, 6);
    }
}
