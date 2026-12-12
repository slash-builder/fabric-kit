//! §5.6 — admitting a device to the content-key set: the `qr.view/invoke
//! /keys/request` / `qr.view/reply` exchange (`quickring.me:
//! docs/encryption.md` §5.6, §5.7).
//!
//! ## What this module is
//!
//! [`crate::content_key`] builds and verifies the §5.7 `ContentKeyGrant`
//! record; it does not move the bytes between two devices. This module is
//! the wire-integration layer that does: it defines the JSON shapes
//! carried inside step 1 (`qr.view/invoke`, `path = "/keys/request"`) and
//! step 2 (`qr.view/reply`), and — via
//! [`crate::client::FabricClient::request_content_key_admission`] /
//! [`crate::client::FabricClient::reply_to_key_request`] — the functions
//! that publish and parse them.
//!
//! There is no new envelope variant and no new payload family, per §5.6:
//! this rides the existing `qr.view/invoke`/`qr.view/reply` `payload_type`
//! convention already established for remote invoke
//! (`slash-builder/gateway`'s `qr-gateway/src/hub.rs`, which this module's
//! `{path, args}` JSON shape mirrors exactly — see that file's own inbound
//! handling for the live precedent this was checked against, not invented
//! independently of it).
//!
//! ## Wire encoding: hex, not base64
//!
//! Every binary field in the JSON bodies below (`key_id`,
//! `requester_sealing_pubkey`, `sealing_binding_sig`, the serialized
//! `ContentKeyGrant`) is hex-encoded, not base64. This crate already
//! depends on `hex` (`content_key.rs`'s own `RosterSealResult::key_id`
//! uses it) and does not depend on any base64 crate; hex avoids adding a
//! new dependency for a purely cosmetic choice — either encoding is a
//! content-neutral judgment call, and this repo's own precedent decided it.
//!
//! ## Authorization: the type closes the easy failure modes, not the whole rule
//!
//! §5.6 is explicit that an automatic reply defeats admission-by-pairing
//! being distinct from admission-to-the-content-key-set. [`GrantAuthorization`]
//! closes the failure modes code *can* close: there is no bare `bool`, no
//! "just send it" third variant, and [`GrantAuthorization::RecentSelfApproval`]'s
//! window is checked against the wall clock unconditionally, not left to the
//! caller to remember.
//!
//! **Corrected 2026-09-05, per security review**: an earlier version of this
//! doc (and the CHANGELOG entry) claimed §5.6's "not automatic" rule is
//! "enforced structurally, not just in prose" — that overstates what the
//! type actually guarantees. [`GrantAuthorization::HumanConfirmed`] carries
//! no fields and its `validate()` is unconditionally `Ok(())`: **nothing in
//! this crate verifies a human confirmation ever happened.** Constructing
//! that variant *is* the caller's assertion that it did, checked by no one.
//! The type prevents an *accidental* bypass (a stray `true`, a convenience
//! third variant); it does not and cannot prevent a caller who chooses to
//! construct `HumanConfirmed` without a real confirmation behind it — see
//! [`GrantAuthorization`]'s own doc comment for the exact, honest boundary.
//!
//! ## Idempotency is the grantor's caller's job, not this crate's
//!
//! §5.6: "a replayed key request resolves to the original grant instead of
//! producing a second wrap." This module has no server-side dedup — it is
//! client-side SDK code, not the hub — and cannot enforce that a given
//! `request_id` is only ever granted once; there is no state here to check
//! against. A grantor's own caller MUST remember which `request_id`s it has
//! already granted before calling
//! [`crate::client::FabricClient::reply_to_key_request`] again for the same
//! id, exactly the same "state ownership is the caller's job" rule
//! [`crate::sealing`]'s module docs already state for key custody, and
//! [`crate::roster`]'s docs state for fetch-before-wrap. This is named here
//! plainly rather than silently assumed solved.
//!
//! ## `sealing_binding_sig` in the step-1 request is not independently
//! re-verified by this module
//!
//! §5.6's `args` list includes `sealing_binding_sig` alongside
//! `requester_sealing_pubkey`, but does not include the `created_at_ms` the
//! signature actually covers (`sealing.rs`'s `qr-sealing-binding-v1`
//! construction needs it to reconstruct the signed message). Without it, a
//! grantor cannot reconstruct and check that signature from the request
//! alone. This module carries the field on the wire, verbatim, because
//! §5.6 names it — but the actual trust decision routes through
//! [`crate::client::FabricClient::fetch_roster`]'s stronger, chain-verified
//! check (§5.4.5, which the caller MUST have just run — see
//! [`crate::client::FabricClient::reply_to_key_request`]'s docs), not
//! through re-deriving this signature. Flagged as a real judgment call, not
//! silently decided.

//! ## Rotation (epoch bump): what a grantor does and what every client must do
//!
//! A household rotates its content key when a device is removed, so the removed
//! device cannot read what is sent after the removal. A rotation is a **new
//! key**: fresh `key_id` (16 CSPRNG bytes), `epoch` one greater than the key it
//! replaces. There is no new payload type: the grants travel as `qr.view/reply`
//! bodies whose `in_reply_to` is [`ROTATION_IN_REPLY_TO`] instead of a request's
//! message id.
//!
//! **Grantor** (an operator action, never automatic):
//! [`crate::client::FabricClient::push_rotated_content_key`] after the removed
//! device is gone from the hub and from the freshly fetched roster it passes.
//! Each grant is published **retained** to its device's own topic.
//!
//! **Every client** holding a content key:
//! 1. On connect, after subscribing to its own device topic, read that topic's
//!    retained deliveries ([`crate::client::FabricClient::catch_up`]) and, live,
//!    every delivery: [`parse_rotation_grant`] picks out rotation grants.
//! 2. Open a grant with [`crate::client::FabricClient::unwrap_content_key`], the
//!    grantor resolved exactly as for a requested grant (for a household whose
//!    rotations are signed by its authority root:
//!    [`crate::content_key::GrantorAuthority::AuthorityRoot`] with the root this
//!    device already trusts). A grant that does not verify is ignored.
//! 3. Accept it only if its `epoch` is **greater** than the epoch of the key held
//!    (an equal epoch with a different key is the §5.8 split-brain case and is
//!    denied; a lower epoch is a rollback and is ignored). Store it, then **send
//!    only with the new key** from then on. The old key may be kept to read
//!    frames already sealed with it; it is never used to send again.
//! 4. A frame sealed under a `key_id` this device does not hold means it missed
//!    a rotation: repeat step 1, and if nothing newer is retained, ask again with
//!    [`crate::client::FabricClient::request_content_key_admission`] naming that
//!    `key_id`, and wait for a person on a key-holding device to answer.
//!
//! There is no overlap window in which both keys are accepted for *sending*: a
//! device that has not picked up the new key yet is, to its peers, a device whose
//! frames do not open, until it does steps 1-4.

use serde::{Deserialize, Serialize};

use crate::client::Delivery;
use crate::error::FabricError;

/// `payload_type` for §5.6 step 1 — an existing `qr.view/*` family member,
/// not a new payload type (§5.6: "nothing on the envelope").
pub const KEY_REQUEST_PAYLOAD_TYPE: &str = "qr.view/invoke";
/// The `path` inside a step-1 body that identifies it as a §5.6
/// key-admission request, as opposed to any other `qr.view/invoke` traffic
/// sharing the same broadcast topic (e.g. `qr-gateway`'s own remote-invoke
/// use of the same payload_type family, for an entirely different `path`).
pub const KEY_REQUEST_PATH: &str = "/keys/request";
/// `payload_type` for §5.6 step 2.
pub const KEY_REPLY_PAYLOAD_TYPE: &str = "qr.view/reply";

/// RECOMMENDED bound (§5.6 case (a)) on how long after this device's own
/// pairing approval it may treat that approval alone as authorization to
/// grant, with no second human confirmation. Five minutes, per the doc's
/// own recommendation.
pub const SELF_APPROVAL_WINDOW_MS: i64 = 5 * 60 * 1000;

/// §5.6 step 1's `args` object, verbatim:
/// `{ request_id, key_id?, requester_device_id, requester_sealing_pubkey,
/// sealing_binding_sig }`. All binary fields are hex-encoded — see this
/// module's docs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRequestArgs {
    /// Caller-chosen identifier for this request. §5.6: idempotency keys
    /// off this value, but enforcing that a replay resolves to the
    /// original grant rather than a second wrap is the grantor's own
    /// caller's job — see this module's docs.
    pub request_id: String,
    /// Which content key is being requested, hex-encoded (16 bytes, §3.5).
    /// `None` requests "the" household content key for households that
    /// only ever have one live epoch's worth outstanding — this module
    /// does not interpret the absence any further than relaying it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub requester_device_id: String,
    /// Hex-encoded 32-byte X25519 sealing public key.
    pub requester_sealing_pubkey: String,
    /// Hex-encoded 64-byte Ed25519 signature — the `qr-sealing-binding-v1`
    /// cross-signature ([`crate::sealing::cross_sign_sealing_key`]) this
    /// device produced when its sealing key was minted. See this module's
    /// docs for why a grantor does not re-verify this directly.
    pub sealing_binding_sig: String,
}

/// The step-1 wire envelope: `{ path, args }`, matching the shape
/// `qr-gateway/src/hub.rs` already parses for other `qr.view/invoke`
/// traffic.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyRequestInvoke {
    path: String,
    args: KeyRequestArgs,
}

/// The step-2 wire body: `in_reply_to` (the step-1 message's
/// `message_id`) plus the hex-encoded §5.7 `ContentKeyGrant` bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyReplyBody {
    in_reply_to: String,
    /// Hex-encoded [`crate::content_key::ContentKeyGrant::to_bytes`] output.
    grant: String,
}

/// Returned by
/// [`crate::client::FabricClient::request_content_key_admission`]: enough
/// for the caller to correlate a later `qr.view/reply` — the `request_id`
/// this call generated, and the real `message_id` the hub's
/// [`crate::client::PublishReceipt`] assigned to the step-1 frame (what a
/// step-2 reply's `in_reply_to` will equal).
#[derive(Debug, Clone)]
pub struct KeyRequestSent {
    pub request_id: String,
    pub message_id: String,
}

/// A parsed §5.6 step-2 reply: **shape-valid only**, not yet
/// cryptographically checked. Pass `grant_bytes` to
/// [`crate::client::FabricClient::unwrap_content_key`] (or
/// [`crate::content_key::verify_content_key_grant`] directly) to actually
/// verify and open it — this type carries no guarantee beyond "this
/// `Delivery` decoded as a step-2 reply."
#[derive(Debug, Clone)]
pub struct ParsedKeyGrantReply {
    /// The `message_id` of the step-1 request this claims to answer.
    /// **Advisory only** — matching it against the `message_id` the
    /// requester's own [`KeyRequestSent`] recorded is the caller's job;
    /// this module does not (and structurally cannot, from one `Delivery`
    /// alone) confirm the correlation.
    pub in_reply_to: String,
    pub grant_bytes: Vec<u8>,
}

/// Build the step-1 `qr.view/invoke` JSON payload bytes.
pub(crate) fn encode_key_request(args: &KeyRequestArgs) -> Result<Vec<u8>, FabricError> {
    let invoke = KeyRequestInvoke {
        path: KEY_REQUEST_PATH.to_string(),
        args: args.clone(),
    };
    serde_json::to_vec(&invoke)
        .map_err(|e| FabricError::Protocol(format!("failed to encode §5.6 key request: {e}")))
}

/// Build the step-2 `qr.view/reply` JSON payload bytes.
pub(crate) fn encode_key_reply(
    in_reply_to: &str,
    grant_bytes: &[u8],
) -> Result<Vec<u8>, FabricError> {
    let body = KeyReplyBody {
        in_reply_to: in_reply_to.to_string(),
        grant: hex::encode(grant_bytes),
    };
    serde_json::to_vec(&body)
        .map_err(|e| FabricError::Protocol(format!("failed to encode §5.6 key reply: {e}")))
}

/// Grantor side: parse an inbound [`Delivery`] as a §5.6 step-1 key
/// request. Returns `None` — never an error, never a panic — for anything
/// that is not one: a subscription on the account broadcast topic sees
/// every other `qr.view/invoke` (and non-`qr.view` traffic) too, and this
/// must not choke on any of it.
///
/// Deliberately does not check `sender_device_id` against
/// `args.requester_device_id` — a mismatch there is a roster-verification
/// concern the caller resolves via [`crate::client::FabricClient::fetch_roster`],
/// not a parse-time rejection this function should silently make on the
/// caller's behalf.
pub fn parse_key_request(delivery: &Delivery) -> Option<KeyRequestArgs> {
    if delivery.payload_type.as_deref() != Some(KEY_REQUEST_PAYLOAD_TYPE) {
        return None;
    }
    let invoke: KeyRequestInvoke = serde_json::from_slice(&delivery.payload).ok()?;
    if invoke.path != KEY_REQUEST_PATH {
        return None;
    }
    Some(invoke.args)
}

/// Requester side: parse an inbound [`Delivery`] as a §5.6 step-2 reply.
/// Returns `None` for anything that is not one, same reasoning as
/// [`parse_key_request`] — a subscription on this device's own device
/// topic sees other traffic too.
/// `in_reply_to` of a rotation grant (see the module docs, "Rotation"). A grant
/// that answers a request carries the request's hub `message_id` instead, which
/// is never this value.
pub const ROTATION_IN_REPLY_TO: &str = "qr-key-rotation";

/// A rotation grant: a `qr.view/reply` whose `in_reply_to` is
/// [`ROTATION_IN_REPLY_TO`]. Parsing is not verifying: open the grant with
/// [`crate::client::FabricClient::unwrap_content_key`] and apply the epoch rule
/// in the module docs before using it.
pub fn parse_rotation_grant(delivery: &Delivery) -> Option<ParsedKeyGrantReply> {
    parse_key_grant_reply(delivery).filter(|r| r.in_reply_to == ROTATION_IN_REPLY_TO)
}

pub fn parse_key_grant_reply(delivery: &Delivery) -> Option<ParsedKeyGrantReply> {
    if delivery.payload_type.as_deref() != Some(KEY_REPLY_PAYLOAD_TYPE) {
        return None;
    }
    let body: KeyReplyBody = serde_json::from_slice(&delivery.payload).ok()?;
    let grant_bytes = hex::decode(&body.grant).ok()?;
    Some(ParsedKeyGrantReply {
        in_reply_to: body.in_reply_to,
        grant_bytes,
    })
}

/// How a grantor established that a §5.6 `ContentKeyGrant` reply is
/// authorized to be sent — §5.6's **load-bearing, normative** rule:
/// "the reply MUST NOT be automatic."
///
/// There are exactly two ways that can hold, matching §5.6's (a) and (b),
/// and this enum is the only way to assert either — a caller cannot
/// construct a "just send it" bypass, because there is no third variant
/// and no way to build one from a bare `bool`.
///
/// - [`Self::RecentSelfApproval`] is checked against the wall clock by
///   [`Self::validate`] (called internally by
///   [`crate::client::FabricClient::reply_to_key_request`], not left to the
///   caller to remember): a stale timestamp is rejected and no reply is
///   built, regardless of what the caller believed. Constructing this
///   variant IS the assertion that `approved_at_ms` is the real wall-clock
///   time this device's own `pair_approve` call actually completed —
///   fabricating a value here to game the window check defeats the whole
///   point of the check existing.
/// - [`Self::HumanConfirmed`] carries no fields, on purpose: there is
///   nothing about a human tapping "confirm" on a screen that this crate
///   could verify computationally, so there is nothing to check here. That
///   is exactly why constructing this variant **is** the confirmation
///   act, and it must never be constructed except in direct response to a
///   human confirming, on a screen that named the requesting device and
///   showed its fingerprint (§5.5's `device_fingerprint`/
///   `identity_only_fingerprint`), that this specific admission should
///   proceed. A caller that constructs this to skip a UI prompt has
///   defeated §5.6's whole rule while this crate's own check trivially
///   passes — this doc comment is the loudest warning this module can give
///   against doing that.
pub enum GrantAuthorization {
    /// §5.6 case (a): automatic, within [`SELF_APPROVAL_WINDOW_MS`] of an
    /// approval **this same device** performed.
    RecentSelfApproval { approved_at_ms: i64 },
    /// §5.6 case (b): an explicit human confirmation naming the requesting
    /// device and showing its fingerprint. See this enum's docs — the act
    /// of constructing this variant must already have been that
    /// confirmation.
    HumanConfirmed,
}

impl GrantAuthorization {
    /// Reject building a reply at all if a [`Self::RecentSelfApproval`]'s
    /// window has lapsed, checked against `now_ms` (the caller's own clock
    /// read, not trusted from anywhere on the wire). Never relies on the
    /// caller having already checked this themselves — see
    /// [`crate::client::FabricClient::reply_to_key_request`], which calls
    /// this before doing anything else.
    pub(crate) fn validate(&self, now_ms: i64) -> Result<(), FabricError> {
        match self {
            Self::RecentSelfApproval { approved_at_ms } => {
                let age_ms = now_ms - *approved_at_ms;
                if !(0..=SELF_APPROVAL_WINDOW_MS).contains(&age_ms) {
                    return Err(FabricError::Protocol(format!(
                        "GrantAuthorization::RecentSelfApproval window lapsed or invalid \
                         (approved_at_ms={approved_at_ms}, now_ms={now_ms}, age_ms={age_ms}, \
                         window={SELF_APPROVAL_WINDOW_MS}ms) — encryption.md §5.6 requires a \
                         fresh self-approval or an explicit human confirmation, never an \
                         automatic reply outside the bounded window"
                    )));
                }
                Ok(())
            }
            Self::HumanConfirmed => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rotation_grant_is_told_apart_from_a_requested_one() {
        let rot = encode_key_reply(ROTATION_IN_REPLY_TO, &[1, 2, 3]).unwrap();
        let req = encode_key_reply("01JREQUESTMESSAGEID", &[1, 2, 3]).unwrap();
        let d = |payload: Vec<u8>| Delivery {
            topic: "account/a/device/d".into(),
            message_id: "m".into(),
            sender_device_id: "device-0".into(),
            sender_account_id: "a".into(),
            server_time_ms: 0,
            payload,
            payload_type: Some(KEY_REPLY_PAYLOAD_TYPE.into()),
        };
        let r = parse_rotation_grant(&d(rot.clone())).expect("a rotation grant");
        assert_eq!(r.grant_bytes, vec![1, 2, 3]);
        assert!(parse_rotation_grant(&d(req.clone())).is_none());
        // it is still a well-formed reply for a reader that only knows requests,
        // which then ignores it because no request has that id
        assert_eq!(
            parse_key_grant_reply(&d(rot)).unwrap().in_reply_to,
            ROTATION_IN_REPLY_TO
        );
        // wrong payload type: not a grant at all
        let mut other = d(req);
        other.payload_type = Some(KEY_REQUEST_PAYLOAD_TYPE.into());
        assert!(parse_rotation_grant(&other).is_none());
    }

    fn sample_args() -> KeyRequestArgs {
        KeyRequestArgs {
            request_id: "req-1".to_string(),
            key_id: Some(hex::encode([0x11; 16])),
            requester_device_id: "dev-b".to_string(),
            requester_sealing_pubkey: hex::encode([0x22; 32]),
            sealing_binding_sig: hex::encode([0x33; 64]),
        }
    }

    fn delivery(payload_type: Option<&str>, payload: Vec<u8>) -> Delivery {
        Delivery {
            topic: "account/acct-1/broadcast".to_string(),
            message_id: "msg-1".to_string(),
            sender_device_id: "dev-b".to_string(),
            sender_account_id: "acct-1".to_string(),
            server_time_ms: 1_755_300_000_000,
            payload,
            payload_type: payload_type.map(str::to_string),
        }
    }

    // ---- step 1: request round-trip and parser rejection --------------

    #[test]
    fn key_request_round_trips_through_encode_and_parse() {
        let args = sample_args();
        let bytes = encode_key_request(&args).expect("encode");
        let d = delivery(Some(KEY_REQUEST_PAYLOAD_TYPE), bytes);

        let parsed = parse_key_request(&d).expect("parses as a key request");
        assert_eq!(parsed, args);
    }

    #[test]
    fn parse_key_request_returns_none_for_unrelated_payload_type() {
        let args = sample_args();
        let bytes = encode_key_request(&args).expect("encode");
        // Same well-formed bytes, but a payload_type this function does not
        // own — must not be mistaken for a key request.
        let d = delivery(Some("qr.view/patch"), bytes);
        assert!(parse_key_request(&d).is_none());
    }

    #[test]
    fn parse_key_request_returns_none_for_absent_payload_type() {
        let args = sample_args();
        let bytes = encode_key_request(&args).expect("encode");
        let d = delivery(None, bytes);
        assert!(parse_key_request(&d).is_none());
    }

    #[test]
    fn parse_key_request_returns_none_for_malformed_json() {
        let d = delivery(
            Some(KEY_REQUEST_PAYLOAD_TYPE),
            b"not valid json at all".to_vec(),
        );
        assert!(
            parse_key_request(&d).is_none(),
            "malformed JSON under the right payload_type must not panic or error, just miss"
        );
    }

    #[test]
    fn parse_key_request_returns_none_for_the_right_payload_type_but_wrong_path() {
        // Same payload_type family, a real qr.view/invoke frame, but a
        // different op — e.g. qr-gateway's own remote-invoke traffic on the
        // same broadcast topic.
        let other = serde_json::json!({
            "path": "/some/other/op",
            "args": {"whatever": "value"}
        });
        let d = delivery(
            Some(KEY_REQUEST_PAYLOAD_TYPE),
            serde_json::to_vec(&other).unwrap(),
        );
        assert!(parse_key_request(&d).is_none());
    }

    #[test]
    fn key_request_key_id_is_omitted_from_the_wire_when_none() {
        let mut args = sample_args();
        args.key_id = None;
        let bytes = encode_key_request(&args).expect("encode");
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            !json["args"].as_object().unwrap().contains_key("key_id"),
            "an absent key_id must not serialize as a literal null field"
        );
    }

    // ---- step 2: reply round-trip and parser rejection -----------------

    #[test]
    fn key_reply_round_trips_through_encode_and_parse() {
        let grant_bytes = vec![0xAB; 204];
        let bytes = encode_key_reply("msg-1", &grant_bytes).expect("encode");
        let d = delivery(Some(KEY_REPLY_PAYLOAD_TYPE), bytes);

        let parsed = parse_key_grant_reply(&d).expect("parses as a key grant reply");
        assert_eq!(parsed.in_reply_to, "msg-1");
        assert_eq!(parsed.grant_bytes, grant_bytes);
    }

    #[test]
    fn parse_key_grant_reply_returns_none_for_unrelated_payload_type() {
        let grant_bytes = vec![0xAB; 204];
        let bytes = encode_key_reply("msg-1", &grant_bytes).expect("encode");
        let d = delivery(Some("qr.seal/box"), bytes);
        assert!(parse_key_grant_reply(&d).is_none());
    }

    #[test]
    fn parse_key_grant_reply_returns_none_for_malformed_json() {
        let d = delivery(Some(KEY_REPLY_PAYLOAD_TYPE), b"{not json".to_vec());
        assert!(parse_key_grant_reply(&d).is_none());
    }

    #[test]
    fn parse_key_grant_reply_returns_none_for_non_hex_grant_field() {
        let bad = serde_json::json!({"in_reply_to": "msg-1", "grant": "not-hex-zz"});
        let d = delivery(
            Some(KEY_REPLY_PAYLOAD_TYPE),
            serde_json::to_vec(&bad).unwrap(),
        );
        assert!(parse_key_grant_reply(&d).is_none());
    }

    // ---- GrantAuthorization::validate -----------------------------------

    #[test]
    fn recent_self_approval_within_window_validates() {
        let now = 1_000_000_000_i64;
        let auth = GrantAuthorization::RecentSelfApproval {
            approved_at_ms: now - 1_000, // one second ago
        };
        assert!(auth.validate(now).is_ok());
    }

    #[test]
    fn recent_self_approval_exactly_at_the_window_boundary_validates() {
        let now = 1_000_000_000_i64;
        let auth = GrantAuthorization::RecentSelfApproval {
            approved_at_ms: now - SELF_APPROVAL_WINDOW_MS,
        };
        assert!(auth.validate(now).is_ok());
    }

    #[test]
    fn recent_self_approval_past_the_window_is_rejected() {
        let now = 1_000_000_000_i64;
        let auth = GrantAuthorization::RecentSelfApproval {
            approved_at_ms: now - SELF_APPROVAL_WINDOW_MS - 1,
        };
        assert!(
            auth.validate(now).is_err(),
            "a stale RecentSelfApproval must be rejected, not silently passed through"
        );
    }

    #[test]
    fn recent_self_approval_in_the_future_is_rejected() {
        // Clock skew / a fabricated future timestamp — fail closed rather
        // than treat it as "even fresher than fresh."
        let now = 1_000_000_000_i64;
        let auth = GrantAuthorization::RecentSelfApproval {
            approved_at_ms: now + 1,
        };
        assert!(auth.validate(now).is_err());
    }

    #[test]
    fn human_confirmed_always_validates() {
        assert!(GrantAuthorization::HumanConfirmed.validate(0).is_ok());
        assert!(GrantAuthorization::HumanConfirmed
            .validate(i64::MAX)
            .is_ok());
    }
}
