//! The provider's own envelope, inside the signed plaintext (XREVIEW-6 F3).
//!
//! The sealed plaintext of every provider frame is
//!
//! ```text
//! offset  size  field
//!    0      1   version        1
//!    1      1   kind           0 = request or delivery, 1 = reply
//!    2     16   request_id     random per outbound request; a reply echoes it
//!   18      R   frame          the message-kit frame, byte for byte
//! ```
//!
//! It exists so a reply is bound to **one** request by something that is signed
//! and sealed. The message-kit tag alone is not enough: a `Router`'s remote tag
//! counter starts at 1 for every new `Router` (so after a reconnect the tags
//! repeat), and the hub-assigned `message_id` is the hub's to change. A reply is
//! accepted only when `(tag, peer, request_id)` all match a request this
//! process sent and has not yet seen answered, so a reply captured from before a
//! restart or reconnect cannot answer a different question that reused the tag.
//!
//! ## Layout version (XREVIEW-7 R6)
//!
//! This is **layout version 1** and it is **not specified anywhere yet**: it is
//! defined by this module and by nothing else. An old node (no header) and a new
//! one (this header) drop each other's frames as malformed and the caller sees
//! its own timeout; the sealed inner type does not change, so nothing tells the
//! two apart on the wire. That is acceptable only while the provider is
//! unreleased. **Before a release this needs either a spec section** (the
//! provider's sealed-plaintext layout, owned by messaging-architect) **or a
//! version bump that the peers can see** (for example the reply type
//! `hearth.reply/2`, and a distinct service-type suffix for requests), and a
//! decision on whether version 1 stays readable. `version` is the first byte and
//! an unknown value is refused, never guessed, so a later layout can be told
//! from this one; `kind` has two values and any other is refused.
//!
//! The header is inside the signature (the S1c signed `rest` covers the inner
//! type and the whole plaintext), so a hub cannot rewrite it.

/// Layout version of this envelope: **1**, unspecified outside this module. See
/// the module docs ("Layout version") for what must happen before a release.
pub const VERSION: u8 = 1;
/// Bytes the header adds to every provider frame.
pub const HEADER_LEN: usize = 18;
/// Length of a request id.
pub const REQUEST_ID_LEN: usize = 16;

/// A request id.
pub type RequestId = [u8; REQUEST_ID_LEN];

/// What the frame is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A `TPublish` request or a `DDeliver` delivery.
    Request,
    /// A terminal reply.
    Reply,
}

/// A fresh random request id.
pub fn new_request_id() -> RequestId {
    use rand::RngCore;
    let mut id = [0u8; REQUEST_ID_LEN];
    rand::rngs::OsRng.fill_bytes(&mut id);
    id
}

/// Prepend the header to a message-kit frame.
pub fn wrap(kind: Kind, id: &RequestId, frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + frame.len());
    out.push(VERSION);
    out.push(match kind {
        Kind::Request => 0,
        Kind::Reply => 1,
    });
    out.extend_from_slice(id);
    out.extend_from_slice(frame);
    out
}

/// Split a plaintext into `(kind, request id, message-kit frame)`. `None` for
/// an unknown version, an unknown kind or a short buffer: refused, never
/// guessed.
pub fn unwrap(plaintext: &[u8]) -> Option<(Kind, RequestId, &[u8])> {
    if plaintext.len() < HEADER_LEN || plaintext[0] != VERSION {
        return None;
    }
    let kind = match plaintext[1] {
        0 => Kind::Request,
        1 => Kind::Reply,
        _ => return None,
    };
    let id: RequestId = plaintext[2..HEADER_LEN].try_into().ok()?;
    Some((kind, id, &plaintext[HEADER_LEN..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_both_kinds() {
        let id = new_request_id();
        for kind in [Kind::Request, Kind::Reply] {
            let w = wrap(kind, &id, b"frame");
            assert_eq!(w.len(), HEADER_LEN + 5);
            let (k, i, f) = unwrap(&w).unwrap();
            assert_eq!((k, i, f), (kind, id, &b"frame"[..]));
        }
    }

    #[test]
    fn ids_are_random_per_request() {
        assert_ne!(new_request_id(), new_request_id());
    }

    #[test]
    fn unknown_version_unknown_kind_and_short_input_are_refused() {
        let id = [7u8; REQUEST_ID_LEN];
        let mut w = wrap(Kind::Request, &id, b"x");
        w[0] = 2;
        assert!(unwrap(&w).is_none());
        let mut w = wrap(Kind::Request, &id, b"x");
        w[1] = 2;
        assert!(unwrap(&w).is_none());
        assert!(unwrap(&w[..HEADER_LEN - 1]).is_none());
        assert!(unwrap(&[]).is_none());
        // An empty frame after a good header parses (the router will refuse it).
        let w = wrap(Kind::Reply, &id, b"");
        assert_eq!(unwrap(&w).unwrap().2, b"");
    }
}
