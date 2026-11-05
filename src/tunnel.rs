//! Framing of one tunneled HTTP request over a WebRTC data channel.
//!
//! Moved verbatim from `qr-stream-bridge/src/tunnel.rs` (server side) and
//! `quickring/courier` `rust/src/api/stream_tunnel.rs` (client side), where
//! the same three items existed as private duplicates.
//!
//! ## Wire shape
//!
//! One request, one response, strictly sequential on a channel:
//!
//! 1. client to terminator, one **text** message: a [`TunnelRequest`] as JSON;
//! 2. terminator to client, one **text** message: a [`TunnelResponseHead`] as
//!    JSON;
//! 3. terminator to client, zero or more **binary** messages, each a verbatim
//!    chunk of the response body;
//! 4. terminator to client, one **text** message: [`END`].
//!
//! There is no version field, no frame-length cap, no error frame and no
//! credit-based flow control. An upstream failure mid-body is
//! indistinguishable from a normal end on the wire (the terminator sends
//! [`END`] after logging it), and a request the terminator cannot parse or
//! build is dropped without any reply. Those are properties of the framing as
//! it stood when it was extracted; this module does not change them.

use serde::{Deserialize, Serialize};

/// Terminates a response's body. A plain text sentinel rather than a third
/// JSON frame variant, so a receiver can tell "body chunk" (binary) from
/// "body is done" (this, text) without parsing.
pub const END: &str = "end";

/// The path prefix the terminator's router serves tickets under
/// (`qr-stream-bridge::proxy::router`: `/stream/*resource?ticket=...`).
pub const STREAM_PATH_PREFIX: &str = "/stream";

/// One tunneled HTTP request, client to terminator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelRequest {
    /// What the terminator's router expects verbatim:
    /// `/stream/<resource>?ticket=<ticket>`. See [`TunnelRequest::for_ticket`].
    pub path_and_query: String,
    /// Forwarded to the synthesized request's `Range` header, for seek
    /// support. Serialized as `null` when absent, not omitted.
    pub range: Option<String>,
}

impl TunnelRequest {
    /// Build the request a client sends for `resource` under `ticket`.
    ///
    /// `resource` already carries its leading slash (the shape of
    /// `TicketClaims::resource`, e.g. `/Videos/<id>/stream`), so it is
    /// concatenated, not re-joined. Neither part is percent-encoded: a ticket
    /// is base64url plus `.`, which needs none, but a `resource` containing
    /// `?`, `#` or whitespace would corrupt the request. Existing behaviour on
    /// both sides, preserved here.
    pub fn for_ticket(resource: &str, ticket: &str, range: Option<String>) -> Self {
        Self {
            path_and_query: format!("{STREAM_PATH_PREFIX}{resource}?ticket={ticket}"),
            range,
        }
    }

    /// The text-message body to send.
    pub fn encode(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }

    /// Decode a received message body.
    pub fn decode(data: &[u8]) -> serde_json::Result<Self> {
        serde_json::from_slice(data)
    }
}

/// A tunneled response's status and headers, terminator to client, sent once
/// ahead of the body chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelResponseHead {
    /// HTTP status code.
    pub status: u16,
    /// Header name and value pairs, in the order the terminator produced
    /// them. Names are lowercase as `http::HeaderName` renders them.
    pub headers: Vec<(String, String)>,
}

impl TunnelResponseHead {
    /// The text-message body to send.
    pub fn encode(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }

    /// Decode a received message body.
    pub fn decode(text: &str) -> serde_json::Result<Self> {
        serde_json::from_str(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn for_ticket_concatenates_without_a_second_slash() {
        let r = TunnelRequest::for_ticket("/Videos/abc123/stream", "tick.et", None);
        assert_eq!(
            r.path_and_query,
            "/stream/Videos/abc123/stream?ticket=tick.et"
        );
        assert_eq!(r.range, None);
    }

    #[test]
    fn absent_range_serializes_as_null_not_omitted() {
        let r = TunnelRequest::for_ticket("/x", "t", None);
        assert_eq!(
            r.encode().unwrap(),
            r#"{"path_and_query":"/stream/x?ticket=t","range":null}"#
        );
    }

    #[test]
    fn a_missing_range_field_still_decodes() {
        // Not what either side emits, but serde accepts it for Option; pinned
        // so a future `deny_unknown_fields` or required-field change is seen.
        let r = TunnelRequest::decode(br#"{"path_and_query":"/stream/x?ticket=t"}"#).unwrap();
        assert_eq!(r.range, None);
    }

    #[test]
    fn head_round_trips_through_text() {
        let h = TunnelResponseHead {
            status: 206,
            headers: vec![("content-type".into(), "video/mp4".into())],
        };
        assert_eq!(TunnelResponseHead::decode(&h.encode().unwrap()).unwrap(), h);
    }

    #[test]
    fn end_is_the_literal_the_deployed_terminator_sends() {
        assert_eq!(END, "end");
    }
}
