//! Envelopes, topic names and `payload_type` strings that ride the Hearth
//! fabric between a device (Courier) and a household gateway.
//!
//! Each item was a private duplicate: [`SignalEnvelope`] in
//! `qr-gateway/src/stream_relay.rs` and `quickring/courier`
//! `rust/src/api/stream.rs`; [`ReplyEnvelope`] as a `json!` literal in
//! `qr-gateway/src/hub.rs::invoke_result_frame` and as two identical structs
//! in Courier (`InvokeResultEnvelope` in `stream.rs`, `ViewResultEnvelope` in
//! `view.rs`); the topic builders in `hub.rs` and `stream.rs`; the
//! `payload_type` literals in both.
//!
//! Layering rule these names encode (messaging-architect, 2026-09-11):
//! fanout state on [`broadcast_topic`], addressed request/response on
//! [`device_topic`].

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// `TPublish.payload_type` of a WebRTC signal envelope. Message Kit's own
/// name for the motivating case of `no_retain`.
pub const SIGNAL_PAYLOAD_TYPE: &str = "signal";

/// `TPublish.payload_type` of a remote invoke request.
pub const INVOKE_PAYLOAD_TYPE: &str = "qr.view/invoke";

/// `TPublish.payload_type` of the addressed reply to an invoke that carried
/// `reply_to`.
pub const INVOKE_RESULT_PAYLOAD_TYPE: &str = "qr.view/invoke-result";

/// `TPublish.payload_type` of a remote view (`walk` or `read`) request.
pub const VIEW_PAYLOAD_TYPE: &str = "qr.view/view";

/// `TPublish.payload_type` of the addressed reply to a view request.
pub const VIEW_RESULT_PAYLOAD_TYPE: &str = "qr.view/view-result";

/// The hub's fanout topic for an account: every device on it reads it.
pub fn broadcast_topic(account_id: &str) -> String {
    format!("account/{account_id}/broadcast")
}

/// The hub's addressed topic for one device. The hub enforces it: only the
/// named device may subscribe (QR-116).
pub fn device_topic(account_id: &str, device_id: &str) -> String {
    format!("account/{account_id}/device/{device_id}")
}

/// Wraps one relayed WebRTC signal frame with the routing a bare frame does
/// not carry: which session it belongs to and which two devices it is
/// between. Published with `publish_no_retain` under [`SIGNAL_PAYLOAD_TYPE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalEnvelope {
    /// Minted by the offering peer, never by the relay.
    pub session_id: String,
    /// Publishing device.
    pub from_device_id: String,
    /// Intended recipient; every other device on the topic must ignore it.
    pub to_device_id: String,
    /// A `fabric_kit::webrtc::SignalMessage` (`{"kind":"Offer"|"Answer"|
    /// "IceCandidate",...}`), kept opaque so a relay need not link webrtc.
    pub signal: Value,
    /// Tunnel capability (see [`crate::channel`]): on an `Offer`, the highest
    /// tunnel version the offerer supports; on an `Answer`, the version the
    /// answerer agreed to. Absent on the wire for a peer that predates the
    /// capability, and never written as `0`, so an old peer's envelopes are
    /// byte-identical to what they always were and a new one's parse in an
    /// old peer (serde ignores the unknown key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_v: Option<u8>,
}

impl SignalEnvelope {
    /// Should this envelope be applied to `session_id`'s session on
    /// `my_device_id`? Both must match: a frame for another device, or for
    /// another session sharing the topic, is never applied.
    pub fn is_for(&self, my_device_id: &str, session_id: &str) -> bool {
        self.to_device_id == my_device_id && self.session_id == session_id
    }

    /// `true` when [`signal`](Self::signal) is a `SignalMessage::Offer`, the
    /// only frame allowed to open a new session.
    pub fn is_offer(&self) -> bool {
        signal_is_offer(&self.signal)
    }
}

/// `true` when `signal` is a `SignalMessage::Offer` frame (tag check only).
pub fn signal_is_offer(signal: &Value) -> bool {
    signal.get("kind").and_then(Value::as_str) == Some("Offer")
}

/// The addressed reply to a `qr.view/invoke` or `qr.view/view` request that
/// carried `reply_to` and `request_id`. `R` is the reply body: the gateway
/// puts its typed `qr_proto::Response` here, a client reads a [`Value`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyEnvelope<R = Value> {
    /// The caller's correlation id; absent if the caller sent none.
    pub request_id: Option<String>,
    /// The replying gateway's device id.
    pub from_device_id: String,
    /// The caller's device id (`reply_to` on the request).
    pub to_device_id: String,
    /// The reply body.
    pub result: R,
}

impl<R> ReplyEnvelope<R> {
    /// Is this *the* reply to the request `request_id`, sent by
    /// `expected_from_device_id` to `my_device_id`? All three must match; a
    /// reply with no `request_id` never matches.
    pub fn is_reply_to(
        &self,
        my_device_id: &str,
        expected_from_device_id: &str,
        request_id: &str,
    ) -> bool {
        self.to_device_id == my_device_id
            && self.from_device_id == expected_from_device_id
            && self.request_id.as_deref() == Some(request_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn topic_shapes_match_the_hub() {
        assert_eq!(broadcast_topic("acct-1"), "account/acct-1/broadcast");
        assert_eq!(
            device_topic("acct-1", "dev-2"),
            "account/acct-1/device/dev-2"
        );
        assert_ne!(device_topic("acct-1", "dev-2"), broadcast_topic("acct-1"));
    }

    #[test]
    fn signal_envelope_is_for_requires_device_and_session() {
        let env = SignalEnvelope {
            session_id: "sess-1".into(),
            from_device_id: "dev-remote".into(),
            to_device_id: "dev-me".into(),
            signal: json!({"kind": "Answer", "sdp": "v=0"}),
            tunnel_v: None,
        };
        assert!(env.is_for("dev-me", "sess-1"));
        assert!(!env.is_for("dev-other", "sess-1"));
        assert!(!env.is_for("dev-me", "sess-2"));
    }

    #[test]
    fn is_offer_checks_the_kind_tag_only() {
        assert!(signal_is_offer(&json!({"kind": "Offer", "sdp": "v=0"})));
        assert!(!signal_is_offer(&json!({"kind": "Answer", "sdp": "v=0"})));
        assert!(!signal_is_offer(&json!({"no_kind_field": true})));
    }

    #[test]
    fn reply_matching_needs_device_gateway_and_request_id_together() {
        let env: ReplyEnvelope = ReplyEnvelope {
            request_id: Some("req-1".into()),
            from_device_id: "gw-device".into(),
            to_device_id: "courier-device".into(),
            result: json!({"kind": "value", "value": {"ticket": "abc.def"}}),
        };
        assert!(env.is_reply_to("courier-device", "gw-device", "req-1"));
        assert!(!env.is_reply_to("other-device", "gw-device", "req-1"));
        assert!(!env.is_reply_to("courier-device", "other-gw", "req-1"));
        assert!(!env.is_reply_to("courier-device", "gw-device", "req-2"));
    }

    #[test]
    fn a_reply_with_no_request_id_never_matches() {
        let env: ReplyEnvelope = ReplyEnvelope {
            request_id: None,
            from_device_id: "gw-device".into(),
            to_device_id: "courier-device".into(),
            result: json!({"kind": "error", "message": "denied"}),
        };
        assert!(!env.is_reply_to("courier-device", "gw-device", "req-1"));
    }

    #[test]
    fn payload_type_literals_are_the_deployed_ones() {
        assert_eq!(SIGNAL_PAYLOAD_TYPE, "signal");
        assert_eq!(INVOKE_PAYLOAD_TYPE, "qr.view/invoke");
        assert_eq!(INVOKE_RESULT_PAYLOAD_TYPE, "qr.view/invoke-result");
        assert_eq!(VIEW_PAYLOAD_TYPE, "qr.view/view");
        assert_eq!(VIEW_RESULT_PAYLOAD_TYPE, "qr.view/view-result");
    }
}
