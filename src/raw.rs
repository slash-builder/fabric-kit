//! Raw frames and the tag partition (stage S1a of the Hearth plan).
//!
//! message-kit's `RemoteTransport` provider hands the SDK a **fully framed**
//! `Envelope` (`message_kit::codec::encode` output) and requires that the
//! carrier "reframes, never re-encodes or inspects" it. The SDK's own
//! `publish*` calls take a payload and build the envelope themselves, so they
//! cannot carry a frame verbatim. [`RawFrame`] is the typed, validated
//! container for such bytes, and [`crate::client::RawFrameChannel`] writes them
//! to the hub session and reads the replies back, byte for byte.
//!
//! ## Two ways to carry a message-kit frame, and where the tags live
//!
//! 1. **Inside a seal (the Hearth provider's path).** The frame is the
//!    *plaintext* of an E1-sealed, `EPHEMERAL` publish to a peer's device topic
//!    ([`crate::FabricClient::publish_encrypted_typed_no_retain`]), and the
//!    receiver recovers it with [`crate::Subscription::open_strict`] and
//!    [`RawFrame::parse`]. The frame's tag is in message-kit's per-direction
//!    namespace and is only ever seen by the two routers at the ends. The hub
//!    sees one `TPublish` carrying an SDK-allocated session tag and an opaque
//!    `qr.seal/box` payload. **No tag on the hub WebSocket is shared with
//!    message-kit on this path**, so there is nothing to partition and nothing
//!    to rewrite.
//! 2. **On the hub session itself (the raw channel).** The frame is written to
//!    the WebSocket as is, and the hub's `R*` reply comes back on the frame's
//!    own tag. The hub WebSocket then has *one* tag namespace shared by two
//!    originators: this SDK (`THello`, `TPing`, `TSubscribe`, `TPublish`,
//!    `TCatchUp`, ...) and the raw caller. They are partitioned by value:
//!
//! | Range (inclusive)              | Owner                               |
//! |--------------------------------|-------------------------------------|
//! | `0`                            | `D*` pushes only (grammar, not an allocation) |
//! | `1 ..= 0x7FFF_FFFF`            | raw caller: message-kit's `Router` counts up from 1 and stays here |
//! | `0x8000_0000 ..= 0xFFFF_FFFF`  | this SDK's own requests on the hub session |
//!
//! The SDK moved its own counter to the upper half for this; before S1a it
//! counted up from 1, so a session's first request was tag 1. Tags are opaque
//! correlation ids on the wire (the hub echoes them), so this is not
//! wire-visible to a conforming hub. The one place the number is observable is
//! [`crate::WireEvent::tag`].
//!
//! The read task routes an inbound `R*`/`RError` by that rule alone: lower half
//! to the raw channel (if one was claimed), upper half to the SDK's pending
//! requests. `D*` pushes (tag 0) are never raw-routed; deliveries reach the
//! caller through [`crate::Subscription`], decoded, because the hub stamps
//! `sender_device_id` there and the strict open needs it.
//!
//! **A raw frame on the hub WebSocket is NOT sealed.** The hub reads it. It is
//! for hub-protocol requests only, which is why the send allow-list is a
//! single body kind. Never put application data on it; use path 1.
//!
//! ## Why the send allow-list is [`RAW_SEND_ALLOWED`] and not everything
//!
//! `TVersion`, `THello` and `TPair` change what the session *is*; a raw caller
//! must not be able to re-authenticate, renegotiate or pair it behind the SDK's
//! back. `R*`/`D*` bodies are not requests at all. Widening the list is an
//! additive change, narrowing it is not, so it starts at the one kind the
//! provider needs.

use message_kit::{decode, Body, Kind, MAX_ENVELOPE_BYTES};

use crate::error::FabricError;

/// Lowest tag a raw caller may originate.
pub const RAW_TAG_MIN: u32 = 1;
/// Highest tag a raw caller may originate.
pub const RAW_TAG_MAX: u32 = 0x7FFF_FFFF;
/// Lowest tag the SDK allocates for its own requests on a hub session.
pub const SESSION_TAG_MIN: u32 = 0x8000_0000;
/// Highest tag the SDK allocates for its own requests on a hub session.
pub const SESSION_TAG_MAX: u32 = u32::MAX;

/// Request bodies a raw caller may put on the hub session (by wire type name,
/// the same names as `WireEvent::kind`).
pub const RAW_SEND_ALLOWED: &[&str] = &["TPublish"];

/// Whether `tag` is in the raw caller's half of the partition.
pub fn is_raw_tag(tag: u32) -> bool {
    (RAW_TAG_MIN..=RAW_TAG_MAX).contains(&tag)
}

/// A complete message-kit `Envelope` as bytes, validated once and carried
/// unchanged. The bytes are never re-encoded: [`RawFrame::as_bytes`] returns
/// exactly what was handed to [`RawFrame::parse`] (or received from the hub).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    tag: u32,
    kind: Kind,
    type_name: &'static str,
    bytes: Vec<u8>,
}

impl RawFrame {
    /// Validate `bytes` as one complete `Envelope` and keep them untouched.
    ///
    /// Checks only what is needed to route it: it decodes within
    /// `MAX_ENVELOPE_BYTES`, has a body, and satisfies the grammar
    /// `tag == 0 <=> D*`.
    pub fn parse(bytes: Vec<u8>) -> Result<Self, FabricError> {
        let env = decode(bytes.as_slice(), MAX_ENVELOPE_BYTES)
            .map_err(|e| FabricError::Protocol(format!("raw frame is not an envelope: {e}")))?;
        let body = env
            .body
            .as_ref()
            .ok_or_else(|| FabricError::Protocol("raw frame has an empty body".into()))?;
        let kind = body.kind();
        if !kind.tag_is_valid(env.tag) {
            return Err(FabricError::Protocol(format!(
                "raw frame breaks the tag grammar: {} on tag {}",
                body.type_name(),
                env.tag
            )));
        }
        Ok(Self {
            tag: env.tag,
            kind,
            type_name: body.type_name(),
            bytes,
        })
    }

    /// The frame's envelope tag.
    pub fn tag(&self) -> u32 {
        self.tag
    }

    /// Request, response, error or delivery (message-kit's grammar).
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The body's wire type name, e.g. `"TPublish"`.
    pub fn type_name(&self) -> &'static str {
        self.type_name
    }

    /// The frame exactly as received or supplied.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Take the bytes back, unchanged.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Refuse anything the hub session must not carry from a raw caller.
    pub(crate) fn check_sendable(&self) -> Result<(), FabricError> {
        if self.kind != Kind::Request {
            return Err(FabricError::Protocol(format!(
                "raw send: {} is not a request",
                self.type_name
            )));
        }
        if !is_raw_tag(self.tag) {
            return Err(FabricError::Protocol(format!(
                "raw send: tag {} is outside the raw range {RAW_TAG_MIN}..={RAW_TAG_MAX} \
                 (the upper half belongs to the SDK's own session requests)",
                self.tag
            )));
        }
        if !RAW_SEND_ALLOWED.contains(&self.type_name) {
            return Err(FabricError::Protocol(format!(
                "raw send: {} is not on the raw allow-list {RAW_SEND_ALLOWED:?}",
                self.type_name
            )));
        }
        Ok(())
    }

    /// Whether the inbound `body` should be routed to the raw channel instead
    /// of the SDK's pending requests: a terminal reply on a raw-range tag.
    pub(crate) fn routes_to_raw(tag: u32, body: &Body) -> bool {
        is_raw_tag(tag) && body.is_terminal_reply()
    }
}

/// Why [`crate::Subscription::open_strict`] refused a delivery.
#[derive(Debug)]
#[non_exhaustive]
pub enum StrictOpenError {
    /// The delivery was not sealed: its outer `payload_type` is not the
    /// `qr.seal/box` sentinel (or is absent). The hub lets any device on the
    /// account publish to a sibling's device topic, so this is what a plain
    /// or forged frame looks like. Carries the outer type for diagnostics.
    NotSealed { outer_payload_type: Option<String> },
    /// Sealed, but the frame carries no §6.5 inner `payload_type` (a legacy
    /// frame from `publish_encrypted`). A strict receiver routes on the inner
    /// type, so an untyped frame is refused rather than guessed at.
    NoInnerType,
    /// The seal did not open: wrong key, tampered bytes, or a frame bound to
    /// a different topic or sender.
    Decrypt(FabricError),
}

impl std::fmt::Display for StrictOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSealed { outer_payload_type } => write!(
                f,
                "refused: delivery is not sealed (outer payload_type {outer_payload_type:?})"
            ),
            Self::NoInnerType => write!(f, "refused: sealed frame carries no inner payload_type"),
            Self::Decrypt(e) => write!(f, "refused: seal did not open: {e}"),
        }
    }
}

impl std::error::Error for StrictOpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decrypt(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use message_kit::{encode, messages as v1, Envelope};

    fn frame(tag: u32, body: Body) -> Vec<u8> {
        encode(&Envelope {
            tag,
            body: Some(body),
        })
        .unwrap()
        .to_vec()
    }

    fn t_publish() -> Body {
        Body::TPublish(v1::TPublish {
            topic: "account/a/device/d".into(),
            payload: vec![1, 2, 3],
            client_message_id: None,
            payload_type: None,
            retention_class: v1::RetentionClass::Ephemeral as i32,
            retention_key: None,
        })
    }

    #[test]
    fn partition_halves_are_disjoint_and_cover_all_nonzero_tags() {
        assert_eq!(RAW_TAG_MIN, 1);
        assert_eq!(RAW_TAG_MAX + 1, SESSION_TAG_MIN);
        assert_eq!(SESSION_TAG_MAX, u32::MAX);
        assert!(!is_raw_tag(0));
        assert!(is_raw_tag(1));
        assert!(is_raw_tag(RAW_TAG_MAX));
        assert!(!is_raw_tag(SESSION_TAG_MIN));
        assert!(!is_raw_tag(u32::MAX));
    }

    #[test]
    fn parse_keeps_the_bytes_untouched() {
        let bytes = frame(7, t_publish());
        let f = RawFrame::parse(bytes.clone()).unwrap();
        assert_eq!(f.tag(), 7);
        assert_eq!(f.type_name(), "TPublish");
        assert_eq!(f.kind(), Kind::Request);
        assert_eq!(f.as_bytes(), bytes.as_slice());
        assert_eq!(f.into_bytes(), bytes);
    }

    #[test]
    fn parse_rejects_garbage_and_grammar_violations() {
        assert!(RawFrame::parse(vec![0xFF, 0xFF, 0xFF]).is_err());
        // A request on tag 0 and a delivery on a non-zero tag both break the
        // grammar `tag == 0 <=> D*`.
        assert!(RawFrame::parse(frame(0, t_publish())).is_err());
        let d = Body::DDeliver(v1::DDeliver::default());
        assert!(RawFrame::parse(frame(5, d)).is_err());
    }

    #[test]
    fn send_check_accepts_a_raw_range_publish_only() {
        let ok = RawFrame::parse(frame(9, t_publish())).unwrap();
        ok.check_sendable().unwrap();

        // Upper half is the SDK's.
        let high = RawFrame::parse(frame(SESSION_TAG_MIN, t_publish())).unwrap();
        assert!(high.check_sendable().is_err());
        let top = RawFrame::parse(frame(u32::MAX, t_publish())).unwrap();
        assert!(top.check_sendable().is_err());

        // Session-control and non-allow-listed requests.
        for body in [
            Body::TVersion(v1::TVersion::default()),
            Body::THello(v1::THello::default()),
            Body::TPair(v1::TPair::default()),
            Body::TPing(v1::TPing::default()),
            Body::TSubscribe(v1::TSubscribe::default()),
        ] {
            let name = body.type_name();
            let f = RawFrame::parse(frame(3, body)).unwrap();
            assert!(f.check_sendable().is_err(), "{name} must be refused");
        }

        // Not a request at all.
        let r = RawFrame::parse(frame(3, Body::RPublish(v1::RPublish::default()))).unwrap();
        assert!(r.check_sendable().is_err());
    }

    #[test]
    fn replies_route_to_raw_by_tag_half_alone() {
        let reply = Body::RPublish(v1::RPublish::default());
        assert!(RawFrame::routes_to_raw(5, &reply));
        assert!(!RawFrame::routes_to_raw(SESSION_TAG_MIN, &reply));
        assert!(!RawFrame::routes_to_raw(0, &reply));
        // A request or push on a raw-range tag is never a reply to anything.
        assert!(!RawFrame::routes_to_raw(5, &t_publish()));
    }
}
