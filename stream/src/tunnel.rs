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

/// The most bytes of JSON a receiver should accept for one [`TunnelRequest`].
/// Real requests are a ticket and a short path (well under 2 KiB).
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;

/// The most bytes of JSON a receiver should accept for one
/// [`TunnelResponseHead`]. Real heads are a status and a few dozen short
/// headers.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;

/// The most headers a receiver should accept in one [`TunnelResponseHead`].
pub const MAX_HEADERS: usize = 64;

/// How many inbound data-channel messages a receiver should queue between the
/// channel callback and the task that consumes them. Use a **bounded**
/// channel of this depth and `send().await` in the callback: the await holds
/// the channel's read loop, which is how SCTP flow control reaches the sender.
/// An unbounded queue lets a slow consumer, or a hostile peer, grow memory
/// without limit.
pub const INBOUND_QUEUE_DEPTH: usize = 64;

/// Why a bounded decode refused a frame.
#[derive(Debug)]
#[non_exhaustive]
pub enum BoundedDecodeError {
    /// The frame is longer than the limit; it was not parsed.
    TooLarge {
        /// The frame's length in bytes.
        len: usize,
        /// The limit that applies.
        max: usize,
    },
    /// A response head with more headers than [`MAX_HEADERS`].
    TooManyHeaders {
        /// How many headers the frame carried.
        count: usize,
    },
    /// Not valid JSON of the expected shape.
    Malformed(serde_json::Error),
}

impl std::fmt::Display for BoundedDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { len, max } => write!(f, "frame is {len} bytes, limit is {max}"),
            Self::TooManyHeaders { count } => {
                write!(f, "head has {count} headers, limit is {MAX_HEADERS}")
            }
            Self::Malformed(e) => write!(f, "malformed frame: {e}"),
        }
    }
}

impl std::error::Error for BoundedDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Malformed(e) => Some(e),
            _ => None,
        }
    }
}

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
    ///
    /// Unbounded: prefer [`TunnelRequest::decode_bounded`] on anything that
    /// came off the network.
    pub fn decode(data: &[u8]) -> serde_json::Result<Self> {
        serde_json::from_slice(data)
    }

    /// Like [`TunnelRequest::decode`], but refuses a frame over
    /// [`MAX_REQUEST_BYTES`] before parsing it. The wire is unchanged.
    pub fn decode_bounded(data: &[u8]) -> Result<Self, BoundedDecodeError> {
        if data.len() > MAX_REQUEST_BYTES {
            return Err(BoundedDecodeError::TooLarge {
                len: data.len(),
                max: MAX_REQUEST_BYTES,
            });
        }
        serde_json::from_slice(data).map_err(BoundedDecodeError::Malformed)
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
    ///
    /// Unbounded: prefer [`TunnelResponseHead::decode_bounded`] on anything
    /// that came off the network.
    pub fn decode(text: &str) -> serde_json::Result<Self> {
        serde_json::from_str(text)
    }

    /// Like [`TunnelResponseHead::decode`], but refuses a frame over
    /// [`MAX_HEAD_BYTES`] before parsing it and a head with more than
    /// [`MAX_HEADERS`] headers. The wire is unchanged.
    pub fn decode_bounded(text: &str) -> Result<Self, BoundedDecodeError> {
        if text.len() > MAX_HEAD_BYTES {
            return Err(BoundedDecodeError::TooLarge {
                len: text.len(),
                max: MAX_HEAD_BYTES,
            });
        }
        let head: Self = serde_json::from_str(text).map_err(BoundedDecodeError::Malformed)?;
        if head.headers.len() > MAX_HEADERS {
            return Err(BoundedDecodeError::TooManyHeaders {
                count: head.headers.len(),
            });
        }
        Ok(head)
    }
}

/// A response body that does not match its head's `Content-Length`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyMismatch {
    /// The body ended (or the sentinel arrived) before `expected` bytes did.
    /// What a dropped chunk looks like on the lossy channel.
    Short {
        /// The head's `Content-Length`.
        expected: u64,
        /// Bytes that actually arrived.
        got: u64,
    },
    /// More than `expected` bytes arrived.
    Long {
        /// The head's `Content-Length`.
        expected: u64,
        /// Bytes received so far (already past `expected`).
        got: u64,
    },
}

impl std::fmt::Display for BodyMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Short { expected, got } => {
                write!(
                    f,
                    "body ended after {got} of {expected} bytes (chunks lost?)"
                )
            }
            Self::Long { expected, got } => {
                write!(f, "body is at {got} bytes, head said {expected}")
            }
        }
    }
}

impl std::error::Error for BodyMismatch {}

/// Accounts the body chunks of one response against the head's
/// `Content-Length`, so a receiver notices a body that lost chunks instead of
/// treating the [`END`] sentinel as proof of a clean transfer.
///
/// This is a safety net, not a substitute for the reliable channel. It sees
/// only the byte count: a dropped chunk is caught, two swapped chunks are not,
/// and a head without `Content-Length` (and 1xx/204/304 responses) is not
/// checked at all.
#[derive(Debug, Clone)]
pub struct BodyCheck {
    expected: Option<u64>,
    seen: u64,
}

impl BodyCheck {
    /// Start accounting for the body that follows `head`.
    pub fn for_head(head: &TunnelResponseHead) -> Self {
        let bodyless = head.status < 200 || head.status == 204 || head.status == 304;
        let expected = if bodyless {
            None
        } else {
            head.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<u64>().ok())
        };
        Self { expected, seen: 0 }
    }

    /// Count one body chunk. Errors the moment the total passes the declared
    /// length.
    pub fn add(&mut self, len: usize) -> Result<(), BodyMismatch> {
        self.seen = self.seen.saturating_add(len as u64);
        match self.expected {
            Some(expected) if self.seen > expected => Err(BodyMismatch::Long {
                expected,
                got: self.seen,
            }),
            _ => Ok(()),
        }
    }

    /// The [`END`] sentinel arrived: was the body complete?
    pub fn finish(&self) -> Result<(), BodyMismatch> {
        match self.expected {
            Some(expected) if self.seen < expected => Err(BodyMismatch::Short {
                expected,
                got: self.seen,
            }),
            _ => Ok(()),
        }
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

    // -- bounded decode (security review 15, F4) ------------------------------------

    fn head_with(n: usize) -> String {
        TunnelResponseHead {
            status: 200,
            headers: (0..n).map(|i| (format!("x-{i}"), "v".into())).collect(),
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn a_head_at_the_header_limit_decodes_and_one_more_does_not() {
        assert_eq!(
            TunnelResponseHead::decode_bounded(&head_with(MAX_HEADERS))
                .unwrap()
                .headers
                .len(),
            MAX_HEADERS
        );
        assert!(matches!(
            TunnelResponseHead::decode_bounded(&head_with(MAX_HEADERS + 1)),
            Err(BoundedDecodeError::TooManyHeaders { count }) if count == MAX_HEADERS + 1
        ));
    }

    #[test]
    fn an_oversized_head_is_refused_without_parsing() {
        // Not even JSON: the size check must come first.
        let junk = "x".repeat(MAX_HEAD_BYTES + 1);
        assert!(matches!(
            TunnelResponseHead::decode_bounded(&junk),
            Err(BoundedDecodeError::TooLarge { max, .. }) if max == MAX_HEAD_BYTES
        ));
        // The unbounded decode would have parsed a megabyte of headers.
        let big = TunnelResponseHead {
            status: 200,
            headers: vec![("x".into(), "v".repeat(1 << 20))],
        }
        .encode()
        .unwrap();
        assert!(TunnelResponseHead::decode(&big).is_ok());
        assert!(matches!(
            TunnelResponseHead::decode_bounded(&big),
            Err(BoundedDecodeError::TooLarge { .. })
        ));
    }

    #[test]
    fn an_oversized_request_is_refused_and_a_normal_one_is_not() {
        let ok =
            TunnelRequest::for_ticket("/Videos/abc/stream", "tick.et", Some("bytes=0-".into()));
        assert_eq!(
            TunnelRequest::decode_bounded(ok.encode().unwrap().as_bytes()).unwrap(),
            ok
        );
        let big = TunnelRequest::for_ticket(&"a".repeat(MAX_REQUEST_BYTES), "t", None);
        assert!(TunnelRequest::decode(big.encode().unwrap().as_bytes()).is_ok());
        assert!(matches!(
            TunnelRequest::decode_bounded(big.encode().unwrap().as_bytes()),
            Err(BoundedDecodeError::TooLarge { max, .. }) if max == MAX_REQUEST_BYTES
        ));
    }

    #[test]
    fn malformed_json_is_reported_as_malformed() {
        assert!(matches!(
            TunnelRequest::decode_bounded(b"{"),
            Err(BoundedDecodeError::Malformed(_))
        ));
        assert!(matches!(
            TunnelResponseHead::decode_bounded("[]"),
            Err(BoundedDecodeError::Malformed(_))
        ));
    }

    fn head(status: u16, headers: &[(&str, &str)]) -> TunnelResponseHead {
        TunnelResponseHead {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn body_check_passes_a_complete_body_and_flags_a_short_or_long_one() {
        let h = head(200, &[("Content-Length", "10")]);
        let mut ok = BodyCheck::for_head(&h);
        ok.add(4).unwrap();
        ok.add(6).unwrap();
        assert_eq!(ok.finish(), Ok(()));

        let mut short = BodyCheck::for_head(&h);
        short.add(4).unwrap();
        assert_eq!(
            short.finish(),
            Err(BodyMismatch::Short {
                expected: 10,
                got: 4
            })
        );

        let mut long = BodyCheck::for_head(&h);
        long.add(8).unwrap();
        assert_eq!(
            long.add(8),
            Err(BodyMismatch::Long {
                expected: 10,
                got: 16
            })
        );
    }

    #[test]
    fn body_check_is_silent_when_there_is_nothing_to_check() {
        for h in [
            head(200, &[]),
            head(200, &[("content-length", "nope")]),
            head(304, &[("content-length", "10")]),
            head(204, &[("content-length", "10")]),
        ] {
            let mut c = BodyCheck::for_head(&h);
            c.add(3).unwrap();
            assert_eq!(c.finish(), Ok(()), "{h:?}");
        }
    }
}
