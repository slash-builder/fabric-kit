//! FabricClient — the SDK protocol core.
//!
//! Hides the wire protocol behind a clean client API: `connect()` performs the
//! Version/Hello handshake; `publish()`/`subscribe()` are tag-correlated
//! request futures that resolve on the matching R-message and fail on RError;
//! deliveries arrive on per-subscription streams. Consumers never see tags or
//! envelopes. A heartbeat `TPing` fires every 30s.
//!
//! Reconnect-with-backoff is deliberately not in this slice (not yet implemented);
//! when the connection drops, pending requests fail with `NotConnected` and
//! subscription streams end.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::error::FabricError;
use crate::frame_sig::{AuthError, AuthenticatedDelivery, DeliveryOrigin, FrameAuthenticator};
use crate::pairing::DeviceKeypair;
use crate::raw::{RawFrame, StrictOpenError, SESSION_TAG_MIN};
use crate::transport::{self, TransportRx, TransportTx};
// the wire types come from message-kit now — this crate no longer
// generates its own copy of `quickring.v1`. `messages` is message-kit's
// hand-curated façade over the generated payload types; it is aliased to
// `v1` here so the ~95 `v1::TPublish`-style references below stay
// untouched, keeping this a mechanical repoint with no semantic diff in
// the protocol core. That façade path is also the one that survives the planned package rename.
use message_kit::messages as v1;
use message_kit::{decode, encode, Body, Envelope, MAX_ENVELOPE_BYTES};

/// The protocol version this client speaks.
pub const PROTOCOL_VERSION: &str = "quickring.v1";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Session facts returned by the hub at Hello.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub session_id: String,
    pub account_id: String,
    pub device_id: String,
    pub server_time_ms: i64,
    /// The account's other devices, from the RHello presence digest.
    pub devices: Vec<DevicePresenceInfo>,
    /// The protocol version negotiated at `RVersion` (Version/Diagnostics
    /// debug surface). Always equal to [`PROTOCOL_VERSION`] on a successful
    /// connect — an unsupported hub version fails the handshake before a
    /// `Session` exists — captured here rather than re-derived from the
    /// constant so a future client speaking more than one dialect can't
    /// silently diverge from what it actually negotiated.
    pub negotiated_protocol_version: String,
    /// The envelope-size ceiling the hub negotiated (`RVersion.
    /// max_envelope_size`) — `min(client offer, server limit)`.
    pub max_envelope_size: u32,
    /// The hub's own build/version string (`RVersion.server_version`,
    /// additive field 4 — not yet ratified by the maintainer, see
    /// `proto/VENDORED.md`'s 2026-08-20 deviation note). Empty on a hub
    /// that predates this field; treat empty as "unknown", not malformed.
    pub server_version: String,
}

#[derive(Debug, Clone)]
pub struct DevicePresenceInfo {
    pub device_id: String,
    pub online: bool,
    pub last_seen_ms: i64,
}

/// Why the hub revoked a session (`DSessionRevoked.reason`).
///
/// [`Self::Unknown`] covers both the wire's explicit
/// `SESSION_REVOKE_REASON_UNKNOWN` and any value this build does not
/// recognize. That collapse is deliberate and fail-closed: an unrecognized
/// reason is still a revocation, and must never be treated as "not a
/// revocation" merely because a newer hub named a cause this client has not
/// heard of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRevokeReason {
    /// Explicitly unknown, or a reason code this build does not recognize.
    Unknown,
    /// An account owner explicitly revoked this device.
    RevokedByOwner,
    /// The device's registration was replaced or removed.
    DeviceRemoved,
    /// Reserved; no active producer in v1.
    SessionExpired,
}

impl SessionRevokeReason {
    fn from_wire(code: i32) -> Self {
        match code {
            1 => Self::RevokedByOwner,
            2 => Self::DeviceRemoved,
            3 => Self::SessionExpired,
            _ => Self::Unknown,
        }
    }

    /// A stable, human-readable name, used in
    /// [`FabricError::SessionRevoked`]'s message.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::RevokedByOwner => "revoked by owner",
            Self::DeviceRemoved => "device removed",
            Self::SessionExpired => "session expired",
        }
    }
}

/// The hub told this client its session is no longer valid
/// (`DSessionRevoked`).
///
/// Observing one of these is terminal for the connection that received it:
/// see [`FabricClient::revocation`] and [`FabricClient::watch_revocation`].
#[derive(Debug, Clone)]
pub struct SessionRevocation {
    /// The device whose session was revoked, as the hub named it. Advisory:
    /// this client applies the revocation to *its own* connection
    /// regardless, because that is the connection the push arrived on.
    pub device_id: String,
    /// The account the revoked device belonged to. Advisory, as above.
    pub account_id: String,
    pub reason: SessionRevokeReason,
    /// Hub clock, milliseconds since epoch.
    pub revoked_at_ms: i64,
}

impl SessionRevocation {
    fn to_error(&self) -> FabricError {
        FabricError::SessionRevoked {
            reason: self.reason.as_str().to_string(),
            revoked_at_ms: self.revoked_at_ms,
        }
    }
}

/// A message delivered on a subscribed topic.
#[derive(Debug, Clone)]
pub struct Delivery {
    pub topic: String,
    pub message_id: String,
    pub sender_device_id: String,
    pub sender_account_id: String,
    pub server_time_ms: i64,
    pub payload: Vec<u8>,
    pub payload_type: Option<String>,
}

/// The hub's acknowledgement of a publish.
#[derive(Debug, Clone)]
pub struct PublishReceipt {
    pub message_id: String,
    pub server_time_ms: i64,
}

/// A live subscription: a stream of [`Delivery`]s. The stream ends when the
/// connection closes.
pub struct Subscription {
    pub subscription_id: String,
    pub topic: String,
    rx: mpsc::Receiver<Inbound>,
}

/// What the read task hands a subscription: the delivery and the one wire
/// fact `Delivery` does not carry (`DDeliver.retained`).
struct Inbound {
    delivery: Delivery,
    retained: bool,
}

impl Subscription {
    /// Receive next delivery from subscription.
    pub async fn next(&mut self) -> Option<Delivery> {
        self.rx.recv().await.map(|i| i.delivery)
    }

    /// [`next`](Self::next), plus how the delivery arrived: a live publish
    /// ([`DeliveryOrigin::Live`]) or a retained last value replayed at
    /// subscribe time ([`DeliveryOrigin::RetainedReplay`], from
    /// `DDeliver.retained`). `Delivery` itself does not carry that bit, so the
    /// authenticated receive path needs this method to tell the two apart
    /// ([`open_authenticated`](Self::open_authenticated), step 3).
    pub async fn next_with_origin(&mut self) -> Option<(Delivery, DeliveryOrigin)> {
        self.rx.recv().await.map(|i| {
            let origin = if i.retained {
                DeliveryOrigin::RetainedReplay
            } else {
                DeliveryOrigin::Live
            };
            (i.delivery, origin)
        })
    }

    /// Decrypt a sealed delivery (E1) if encrypted with qr.seal/box sentinel.
    ///
    /// If the delivery's `payload_type` is "qr.seal/box" (P22 sentinel), this
    /// decrypts the payload using the provided content key and returns the
    /// plaintext in a new Delivery. Otherwise, returns the delivery unchanged.
    ///
    /// # Arguments
    ///
    /// * `delivery` - Delivery from this subscription
    /// * `content_key` - Household content key (unwrapped from sealed copy)
    ///
    /// # Returns
    ///
    /// Decrypted Delivery (if was encrypted) or original Delivery (if not).
    /// The returned `Delivery.payload_type` is the REAL inner `payload_type`
    /// (§6.5) when the frame carried one — set by the sender via
    /// [`FabricClient::publish_encrypted_typed`] — and falls back to the
    /// `qr.seal/box` sentinel unchanged for a legacy frame that carries
    /// none (`flags` bit 0 clear), same as before this method understood
    /// §6.5.
    ///
    /// # Errors
    ///
    /// Returns `FabricError` if decryption fails (tampered payload, wrong key, etc.)
    pub fn decrypt_if_sealed(
        &self,
        delivery: Delivery,
        content_key: &crate::sealing::SymmetricKey,
    ) -> Result<Delivery, FabricError> {
        // P22: Check if this is a sealed frame (sentinel payload_type)
        if delivery.payload_type.as_deref() != Some("qr.seal/box") {
            // Not encrypted; return as-is
            return Ok(delivery);
        }

        // E1: Decrypt using payload framing, recovering the §6.5 inner
        // payload_type when the sender set one.
        let decoded = crate::payload::decode_frame_with_payload_type(
            &delivery.payload,
            content_key,
            &self.topic,
            &delivery.sender_device_id,
        )?;

        // Return a new Delivery with the plaintext payload and the REAL
        // inner payload_type, if any -- falling back to the outer
        // "qr.seal/box" sentinel for a legacy frame that set none, so a
        // caller can still tell "this was sealed" even without an inner
        // marker.
        Ok(Delivery {
            payload: decoded.plaintext,
            payload_type: decoded
                .payload_type
                .or_else(|| Some("qr.seal/box".to_string())),
            ..delivery
        })
    }

    /// Open a sealed delivery, and **refuse anything that is not one**.
    ///
    /// [`decrypt_if_sealed`](Self::decrypt_if_sealed) returns an unsealed
    /// delivery unchanged as `Ok`, which is right for a reader that accepts
    /// both. It is wrong for a gate: the hub lets *any* device on the account
    /// publish to a sibling's device topic, so plaintext from a household
    /// member (or an intruder holding the account token) reaches the topic and
    /// would pass straight through. This variant is the receive side of the
    /// "sealed in both directions" rule: it returns `Ok` only for a delivery
    /// that
    ///
    /// 1. carries the `qr.seal/box` outer `payload_type` (else
    ///    [`StrictOpenError::NotSealed`]),
    /// 2. opens under `content_key`, bound to this subscription's topic and the
    ///    hub-stamped `sender_device_id` (else [`StrictOpenError::Decrypt`]), and
    /// 3. carries a real §6.5 inner `payload_type` (else
    ///    [`StrictOpenError::NoInnerType`]; unlike `decrypt_if_sealed` there is
    ///    no fallback to the sentinel).
    ///
    /// The returned `Delivery.payload_type` is the inner type. `decrypt_if_sealed`
    /// is **unchanged** and keeps its pass-through behaviour.
    ///
    /// # What a successful open does and does not prove
    ///
    /// It proves some holder of the household content key sealed this frame
    /// for this topic and for the sender id the hub stamped. It does **not**
    /// prove *which* household device sent it: the hub does not require
    /// proof-of-possession at Hello, so a paired device can connect under a
    /// sibling's id and the stamp follows. Sender authentication is a
    /// separate piece of work.
    ///
    /// **Sender authentication is
    /// [`open_authenticated`](Self::open_authenticated)** (S1c), a separate
    /// method: this one is unchanged and still proves only "some household
    /// member sealed it". A receiver that acts on *who* sent a frame must use
    /// `open_authenticated`.
    pub fn open_strict(
        &self,
        delivery: Delivery,
        content_key: &crate::sealing::SymmetricKey,
    ) -> Result<Delivery, StrictOpenError> {
        if delivery.payload_type.as_deref() != Some("qr.seal/box") {
            return Err(StrictOpenError::NotSealed {
                outer_payload_type: delivery.payload_type,
            });
        }
        let decoded = crate::payload::decode_frame_with_payload_type(
            &delivery.payload,
            content_key,
            &self.topic,
            &delivery.sender_device_id,
        )
        .map_err(StrictOpenError::Decrypt)?;
        let inner = decoded.payload_type.ok_or(StrictOpenError::NoInnerType)?;
        Ok(Delivery {
            payload: decoded.plaintext,
            payload_type: Some(inner),
            ..delivery
        })
    }

    /// Open a sealed delivery **and authenticate who sent it** (S1c, layer B
    /// of the Hearth sender-authentication design): the sealed frame must
    /// carry an Ed25519 signature by `delivery.sender_device_id` that verifies
    /// against the **verified roster**, inside the freshness window, and not
    /// seen before. Ten checks, in a fixed order, each failing closed with its
    /// own [`AuthError`] variant: see [`crate::frame_sig`] for the table.
    ///
    /// `origin` says how `delivery` arrived: pass what
    /// [`next_with_origin`](Self::next_with_origin) returned, or
    /// [`DeliveryOrigin::CatchUp`] for a member of a
    /// [`FabricClient::catch_up`] page. Anything but `Live` is refused.
    ///
    /// Unlike [`open_strict`](Self::open_strict) this is `async` (a miss in the
    /// roster cache refetches the roster) and needs a
    /// [`FrameAuthenticator`], which owns the roster cache and the replay
    /// memory. Pair it with
    /// [`FabricClient::publish_signed_typed_no_retain`] on the sending side.
    ///
    /// `open_strict` and `decrypt_if_sealed` are unchanged.
    pub async fn open_authenticated(
        &self,
        delivery: Delivery,
        origin: DeliveryOrigin,
        content_key: &crate::sealing::SymmetricKey,
        authenticator: &FrameAuthenticator,
    ) -> Result<AuthenticatedDelivery, AuthError> {
        authenticator
            .authenticate(delivery, origin, &self.topic, content_key)
            .await
    }
}

/// One page of `TCatchUp` results.
///
/// **A catch-up page is never live.** Its deliveries are plain [`Delivery`]
/// values, indistinguishable by type from live ones: to authenticate one, pass
/// [`DeliveryOrigin::CatchUp`] to [`Subscription::open_authenticated`] (which
/// refuses it as `NotLive`). Passing `Live` for a member of a page is a
/// caller error that nothing in the types prevents (review round 6 N1; a distinct
/// type is a breaking change to this struct and to `next_with_origin`, left
/// for a decision).
#[derive(Debug, Clone)]
pub struct CatchUp {
    /// The retained deliveries after `since_ms`, oldest first as the hub
    /// returns them. Same shape as live deliveries; an `EPHEMERAL` publish is
    /// never in here.
    pub deliveries: Vec<Delivery>,
    /// More matched than `limit` allowed; ask again from the last
    /// `server_time_ms`.
    pub has_more: bool,
    /// The hub's clock when it answered; use it as the next `since_ms`.
    pub server_time_ms: i64,
}

fn delivery_from_wire(d: v1::DDeliver) -> Delivery {
    Delivery {
        topic: d.topic,
        message_id: d.message_id,
        sender_device_id: d.sender_device_id,
        sender_account_id: d.sender_account_id,
        server_time_ms: d.server_time_ms,
        payload: d.payload,
        payload_type: d.payload_type,
    }
}

/// The raw-frame side of a hub session (S1a): write caller-framed
/// message-kit envelopes to the WebSocket byte for byte, and read the hub's
/// replies on the caller's tags byte for byte. See [`crate::raw`] for the tag
/// partition, the send allow-list, and why the Hearth provider carries its
/// frames *inside a seal* rather than here.
///
/// Obtained from [`FabricClient::raw_frames`]; one per session.
pub struct RawFrameChannel {
    core: Core,
    max_frame: usize,
    rx: mpsc::Receiver<RawFrame>,
}

impl RawFrameChannel {
    /// Write `frame` to the hub session exactly as supplied. The frame must be
    /// an allow-listed request on a raw-range tag
    /// ([`crate::raw::RAW_SEND_ALLOWED`], [`crate::raw::is_raw_tag`]); anything
    /// else is refused with [`FabricError::Protocol`] without touching the
    /// wire. Returns once the frame is queued; the hub's reply arrives on
    /// [`recv`](Self::recv), and timing out a missing one is the caller's job.
    ///
    /// **The hub reads this frame.** It is not sealed.
    pub async fn send(&self, frame: RawFrame) -> Result<(), FabricError> {
        frame.check_sendable()?;
        if self.max_frame != 0 && frame.as_bytes().len() > self.max_frame {
            return Err(FabricError::Protocol(format!(
                "raw send: frame is {} bytes, the hub's negotiated limit is {}",
                frame.as_bytes().len(),
                self.max_frame
            )));
        }
        if let Some(revocation) = self.core.shared.revocation() {
            return Err(revocation.to_error());
        }
        self.core
            .out_tx
            .send(Outbound::Raw(frame))
            .await
            .map_err(|_| FabricError::NotConnected)
    }

    /// The next hub reply (`R*` / `RError`) on a raw-range tag, as the exact
    /// bytes the hub sent. `None` once the connection ends or is revoked.
    pub async fn recv(&mut self) -> Option<RawFrame> {
        self.rx.recv().await
    }
}

// ---------------------------------------------------------------------------
// Device pairing — TPair/RPair/DPairClaim/DPairResult.
// ---------------------------------------------------------------------------

/// Response to `TPair(INITIATE)`. Render `qr_payload` as a QR code (this
/// SDK does not render images — that's a UI-layer concern, e.g. Courier).
pub struct PairInitiated {
    pub pair_session_id: String,
    pub qr_payload: String,
    pub expires_at_ms: i64,
}

/// A new device claimed this session — prompt the user to approve,
/// typically after displaying a fingerprint derived from
/// `new_device_pubkey` for the user to confirm against what the new
/// device's own screen shows.
#[derive(Debug, Clone)]
pub struct PairClaimNotice {
    pub new_device_pubkey: Vec<u8>,
    pub proposed_device_name: String,
    /// F7 (`encryption.md` §5.3). The device id the hub reserved for this
    /// claim — minted at CLAIM rather than APPROVE because it is *inside*
    /// the v2 attestation material the approver signs. Empty on a v1 claim
    /// (`sealing` is `None` in exactly the same cases — see
    /// `DPairClaim`'s wire doc: "all three [sealing fields] travel
    /// together or none of them do").
    pub new_device_id: String,
    /// `Some` when the claiming device minted an X25519 sealing key at
    /// claim time (a v2 claim); `None` for a pre-F7 (v1) claim. Relayed
    /// verbatim from `DPairClaim` — the hub neither mints nor rewrites
    /// these fields.
    ///
    /// **`None` cannot be approved any more** (S1 ruling 10, 2026-11-26):
    /// [`FabricClient::pair_approve`] returns
    /// [`FabricError::PairingFormatRetired`] for it, and a current hub no
    /// longer relays such a claim at all. The field stays an `Option` because
    /// it mirrors the wire (a hostile or old hub can still send one), so a UI
    /// should check it and tell the user to update the other device rather
    /// than offer an approval that will be refused.
    pub sealing: Option<PairClaimSealing>,
}

/// The F7 sealing material relayed on `DPairClaim` — see [`PairClaimNotice::sealing`].
#[derive(Debug, Clone)]
pub struct PairClaimSealing {
    /// X25519 sealing public key, 32 bytes.
    pub x25519_pubkey: Vec<u8>,
    /// Ed25519 signature over the `qr-sealing-binding-v1` material
    /// (`crate::sealing::cross_sign_sealing_key`), 64 bytes.
    ///
    /// **Verified by [`FabricClient::pair_approve`] before it signs
    /// anything**. It used not to be — nothing in the pairing flow
    /// verified the claim-time binding, and only a roster reader caught it
    /// later (`crate::roster`/`encryption.md` §5.4.5) — which meant the
    /// approver put its own signature on an attestation covering a sealing
    /// key it had never established belonged to the claiming device.
    pub binding_sig: Vec<u8>,
    /// Covered by `binding_sig`.
    pub created_at_ms: i64,
}

impl PairClaimNotice {
    /// The claimed device's Ed25519 identity key as a fixed array, or a
    /// `Protocol` error if the hub relayed something that is not 32 bytes.
    fn ed25519_pubkey(&self) -> Result<[u8; 32], FabricError> {
        self.new_device_pubkey
            .as_slice()
            .try_into()
            .map_err(|_| FabricError::Protocol("new_device_pubkey must be 32 bytes".into()))
    }

    /// Check the claim-time sealing-key binding (§3.2's
    /// `qr-sealing-binding-v1`): does the claiming device's *own identity
    /// key* vouch for the X25519 sealing key travelling with this claim?
    ///
    /// This is what makes sealing-key substitution by a relaying hub
    /// detectable without relying on a human noticing a fingerprint
    /// mismatch. A hub can rewrite `sealing.x25519_pubkey` in transit, but
    /// it cannot produce a matching `binding_sig` without the claiming
    /// device's identity private key, which never leaves that device.
    ///
    /// Returns `Ok(())` for a v1 (pre-F7) claim carrying no sealing
    /// material at all: there is no binding to check, and that absence is
    /// itself visible to the caller as `sealing == None`. It is **not**
    /// treated as a silent pass for a claim that *does* carry sealing
    /// material. (`Ok` here does not make a v1 claim approvable:
    /// [`FabricClient::pair_approve`] refuses it as
    /// [`FabricError::PairingFormatRetired`].)
    ///
    /// [`FabricClient::pair_approve`] calls this itself and refuses to sign
    /// on failure, so callers do not need to invoke it to be safe — only to
    /// reject a bad claim before bothering a human with it.
    pub fn verify_sealing_binding(&self) -> Result<(), FabricError> {
        let Some(sealing) = &self.sealing else {
            return Ok(());
        };
        let ed25519_pubkey = self.ed25519_pubkey()?;
        let x25519_pubkey: [u8; 32] =
            sealing.x25519_pubkey.as_slice().try_into().map_err(|_| {
                FabricError::Protocol("sealing x25519_pubkey must be 32 bytes".into())
            })?;
        let binding_sig: [u8; 64] =
            sealing.binding_sig.as_slice().try_into().map_err(|_| {
                FabricError::Protocol("sealing binding_sig must be 64 bytes".into())
            })?;
        crate::sealing::verify_sealing_key_cross_signature(
            &ed25519_pubkey,
            &x25519_pubkey,
            sealing.created_at_ms,
            &binding_sig,
        )
    }

    /// The fingerprint to show the human during APPROVE (`encryption.md`
    /// §5.5).
    ///
    /// Returns the **v2** fingerprint (over identity *and* sealing key) for
    /// a claim that carries sealing material, and the v1 identity-only
    /// rendering for one that does not — which is the honest thing to show
    /// for a device that genuinely has no sealing key.
    ///
    /// Provided so the approving UI cannot accidentally render a
    /// fingerprint that omits the sealing key (and would therefore compare
    /// equal even if the sealing key had been substituted). Pairs with
    /// [`Self::verify_sealing_binding`]: the signature check is the
    /// machine's defence, this is the human's.
    pub fn fingerprint(&self) -> Result<String, FabricError> {
        let ed25519_pubkey = self.ed25519_pubkey()?;
        match &self.sealing {
            Some(sealing) => {
                let x25519_pubkey: [u8; 32] =
                    sealing.x25519_pubkey.as_slice().try_into().map_err(|_| {
                        FabricError::Protocol("sealing x25519_pubkey must be 32 bytes".into())
                    })?;
                Ok(crate::fingerprint::device_fingerprint(
                    &ed25519_pubkey,
                    &x25519_pubkey,
                ))
            }
            None => Ok(crate::fingerprint::identity_only_fingerprint(
                &ed25519_pubkey,
            )),
        }
    }
}

/// The two-key fingerprint of a claim, computed on the **claiming** side from
/// its own identity public key and the sealing keypair it claims with. Equal to
/// [`PairClaimNotice::fingerprint`] on the approving side for the same claim
/// (a v2 claim always carries a sealing key). Used by
/// [`PendingPairing::fingerprint`]; public so a UI that already holds both keys
/// can render it without a session.
pub fn claim_fingerprint(
    identity_pubkey: &[u8; 32],
    sealing: &crate::sealing::SealingKeypair,
) -> String {
    crate::fingerprint::device_fingerprint(identity_pubkey, &sealing.public_key_bytes())
}

/// Confirms the hub accepted a `TPair(APPROVE)` and has dispatched
/// credentials to the new device via `DPairResult`.
pub struct PairApproved {
    pub new_device_id: String,
    pub new_device_name: String,
}

/// Immediate (synchronous) acknowledgement of `TPair(CLAIM)` — the new
/// device's side. Does NOT carry credentials; those arrive later via
/// [`PendingPairing::wait_for_result`]. Mirrors `RPairClaimed`'s own doc
/// comment on the wire: this split is what keeps "one T, one R" intact.
pub struct ClaimAcknowledged {
    pub pair_session_id: String,
    pub expires_at_ms: i64,
}

/// The final outcome of a claimed pairing, per protocol.md's `PairOutcome`.
#[derive(Debug)]
pub enum PairOutcome {
    Approved(PairCredentials),
    Rejected,
    Timeout,
}

/// What the new device persists (see `pairing.rs`'s docs on key storage
/// being the caller's job — the same applies to `bearer_token`) and uses
/// for its first [`FabricClient::connect`].
///
/// **F7.** `sealing_keypair` is the X25519 [`crate::sealing::SealingKeypair`]
/// `pair_claim`/`pair_claim_over` minted at `TPair(CLAIM)` time and
/// cross-signed with this device's identity key
/// (`crate::sealing::cross_sign_sealing_key`, §3.2). Only its public half
/// and the binding signature ever crossed the wire — the private half never
/// left this process — so it has to travel back to the caller some way, and
/// this is that way: the device needs it persisted (same "caller's job"
/// rule as everything else here) to unwrap content later sealed to it
/// (§5.7-§5.8).
///
/// Does not derive `Debug`/`Clone`: [`crate::sealing::SealingKeypair`]
/// deliberately implements neither (same as [`DeviceKeypair`]), so this
/// type provides hand-written equivalents that redact every secret field
/// (`bearer_token`, `resume_token`, `sealing_keypair`) rather than printing
/// or duplicating them implicitly.
pub struct PairCredentials {
    pub device_id: String,
    pub account_id: String,
    pub bearer_token: String,
    pub resume_token: Vec<u8>,
    pub sealing_keypair: crate::sealing::SealingKeypair,
}

impl std::fmt::Debug for PairCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairCredentials")
            .field("device_id", &self.device_id)
            .field("account_id", &self.account_id)
            .field("bearer_token", &"<redacted>")
            .field("resume_token", &"<redacted>")
            .field("sealing_keypair", &"<redacted>")
            .finish()
    }
}

impl Clone for PairCredentials {
    fn clone(&self) -> Self {
        Self {
            device_id: self.device_id.clone(),
            account_id: self.account_id.clone(),
            bearer_token: self.bearer_token.clone(),
            resume_token: self.resume_token.clone(),
            // Round-trips through the sanctioned serialization boundary
            // (`SealingKeypair::to_bytes`/`from_bytes`) rather than a
            // derived `Clone` the type deliberately doesn't offer.
            sealing_keypair: crate::sealing::SealingKeypair::from_bytes(
                self.sealing_keypair.to_bytes(),
            ),
        }
    }
}

/// The inputs a paired device needs to prove possession of its key at
/// `THello` (Ruling 2): its account, and the [`DeviceKeypair`] it was issued
/// when it paired. Borrowed for the duration of one [`FabricClient::connect_signed`].
struct DeviceSigner<'a> {
    account_id: &'a str,
    keypair: &'a DeviceKeypair,
}

/// Longest id the Hello signer accepts (a UUID is 36; account ids are short).
pub const HELLO_ID_MAX_LEN: usize = 128;

/// May `id` (an account id or a device id) go into a signed Hello?
/// Non-empty, at most [`HELLO_ID_MAX_LEN`] bytes, and only `A-Z a-z 0-9 -`.
///
/// The Hello proof of possession signs `challenge ‖ account_id ‖ device_id`
/// with the device identity key and no context string; the same key signs TLS
/// 1.3 `CertificateVerify` on a household LAN link, whose input always starts
/// with 64 spaces. With no space (or any other byte outside this set) in either
/// id, the two inputs can never coincide (SR-5 (b) of the P0 security review).
/// [`FabricClient::connect_signed`] and its variants refuse an id that fails
/// this before signing; callers can use it to validate configuration early.
pub fn hello_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= HELLO_ID_MAX_LEN
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Returned by [`FabricClient::pair_initiate`] alongside [`PairInitiated`]:
/// a one-shot wait for the `DPairClaim` push (someone scanning the QR).
/// Holds no connection reference of its own — the originating
/// `FabricClient` must stay alive for this to resolve, same as any other
/// pending operation on it.
pub struct PairClaimWaiter {
    rx: oneshot::Receiver<Result<Body, FabricError>>,
}

impl PairClaimWaiter {
    /// Wait for the `DPairClaim` push. `timeout` should generally track
    /// the session's own `expires_at_ms` from [`PairInitiated`] —
    /// protocol.md is explicit that a client may simply give up locally
    /// rather than wait for an active expiry signal (see
    /// the hub's `pairing` module's docs for why no such signal exists on the
    /// wire).
    pub async fn wait(self, timeout: Duration) -> Result<PairClaimNotice, FabricError> {
        match tokio::time::timeout(timeout, self.rx).await {
            Ok(Ok(Ok(Body::DPairClaim(c)))) => {
                // All three F7 sealing fields travel together or none of
                // them do — the hub's own `SealingClaim::from_wire` enforces
                // this before it ever relays a `DPairClaim`, so a non-empty
                // pubkey is sufficient here to detect the v2 case.
                let sealing = if !c.new_device_sealing_pubkey.is_empty() {
                    Some(PairClaimSealing {
                        x25519_pubkey: c.new_device_sealing_pubkey,
                        binding_sig: c.new_device_sealing_binding_sig,
                        created_at_ms: c.sealing_created_at_ms,
                    })
                } else {
                    None
                };
                Ok(PairClaimNotice {
                    new_device_pubkey: c.new_device_pubkey,
                    proposed_device_name: c.proposed_device_name,
                    new_device_id: c.new_device_id,
                    sealing,
                })
            }
            Ok(Ok(Ok(other))) => Err(FabricError::Protocol(format!(
                "expected DPairClaim, got {other:?}"
            ))),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(FabricError::NotConnected), // sender dropped (connection closed)
            Err(_) => Err(FabricError::Timeout),
        }
    }
}

/// A connection made via [`FabricClient::pair_claim`], before pairing has
/// been approved. Deliberately NOT a [`FabricClient`] — there is no
/// account yet, matching the hub's own `State::AwaitingPairResult` (the
/// only thing valid on this connection is waiting for the outcome).
/// Dropping it closes the connection, same as `FabricClient`.
pub struct PendingPairing {
    /// Kept alive so the underlying transport tasks (and thus the
    /// connection) survive for the duration of the wait — this is not
    /// used to send anything further.
    _core: Core,
    rx: oneshot::Receiver<Result<Body, FabricError>>,
    /// Liveness marker for the heartbeat task spawned in
    /// `pair_claim_over`. The heartbeat holds only a `Weak`
    /// clone of this and checks it each tick; once `PendingPairing`
    /// drops (outcome resolved, or the caller abandons the wait), the
    /// next tick's upgrade fails and the heartbeat stops — bounded to at
    /// most one extra `HEARTBEAT_INTERVAL` of overhang, same as
    /// `connect_over`'s heartbeat stops itself when the connection dies.
    _heartbeat_alive: Arc<()>,
    /// The claiming device's Ed25519 identity public key (the key it claimed
    /// with), kept so [`PendingPairing::fingerprint`] can show the same two-key
    /// fingerprint the approver sees.
    identity_pubkey: [u8; 32],
    /// F7. The sealing keypair minted and cross-signed in `pair_claim_over`
    /// before the `TPair(CLAIM)` that carries its public half — carried
    /// here across the approval wait and moved into [`PairCredentials`] on
    /// [`PairOutcome::Approved`]. Dropped (never persisted) on
    /// `Rejected`/`Timeout`.
    sealing_keypair: crate::sealing::SealingKeypair,
}

impl PendingPairing {
    /// The two-key (v2) fingerprint of this claim: identity key **and** the
    /// sealing key minted for it, exactly what the approving device shows from
    /// [`PairClaimNotice::fingerprint`] (`encryption.md` §5.5). Show it on this
    /// device while waiting, so the person approving compares one string that
    /// covers both keys. Available as soon as the claim is acknowledged, before
    /// approval; it reveals only public keys.
    pub fn fingerprint(&self) -> String {
        claim_fingerprint(&self.identity_pubkey, &self.sealing_keypair)
    }

    /// Wait for the `DPairResult` push. Same timeout guidance as
    /// [`PairClaimWaiter::wait`].
    pub async fn wait_for_result(self, timeout: Duration) -> Result<PairOutcome, FabricError> {
        let body = match tokio::time::timeout(timeout, self.rx).await {
            Ok(Ok(Ok(body))) => body,
            Ok(Ok(Err(e))) => return Err(e),
            Ok(Err(_)) => return Err(FabricError::NotConnected),
            Err(_) => return Err(FabricError::Timeout),
        };
        let r = match body {
            Body::DPairResult(r) => r,
            other => {
                return Err(FabricError::Protocol(format!(
                    "expected DPairResult, got {other:?}"
                )))
            }
        };
        if r.outcome == v1::PairOutcome::OutcomeApproved as i32 {
            let creds = r.credentials.ok_or_else(|| {
                FabricError::Protocol("OUTCOME_APPROVED with no credentials".to_string())
            })?;
            Ok(PairOutcome::Approved(PairCredentials {
                device_id: creds.device_id,
                account_id: creds.account_id,
                bearer_token: creds.bearer_token,
                resume_token: creds.resume_token,
                sealing_keypair: self.sealing_keypair,
            }))
        } else if r.outcome == v1::PairOutcome::OutcomeRejected as i32 {
            Ok(PairOutcome::Rejected)
        } else if r.outcome == v1::PairOutcome::OutcomeTimeout as i32 {
            Ok(PairOutcome::Timeout)
        } else {
            Err(FabricError::Protocol(format!(
                "unknown pair outcome {}",
                r.outcome
            )))
        }
    }
}

/// Direction of a wire event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireDirection {
    Outbound,
    Inbound,
}

/// Metadata about one envelope crossing the wire (the debug tap).
/// Diagnostics only — type name, tag, timestamp; never payload bytes.
#[derive(Debug, Clone)]
pub struct WireEvent {
    /// Monotonic per-connection sequence number (starts at 1).
    pub seq: u64,
    pub direction: WireDirection,
    /// Wire type name, e.g. "TPublish", "RHello", "DDeliver".
    pub kind: &'static str,
    pub tag: u32,
    pub time_ms: i64,
}

/// How many of the connection's earliest events are kept for replay so a tap
/// attached after `connect()` still sees the handshake.
const WIRE_BACKLOG_CAP: usize = 64;

/// A live stream of [`WireEvent`]s. Replays the connection's earliest events
/// (the handshake) first, then follows live traffic. Ends when the connection
/// closes. A slow consumer may drop intermediate events (it is a debug tap).
pub struct WireTap {
    backlog: VecDeque<WireEvent>,
    last_replayed_seq: u64,
    rx: broadcast::Receiver<WireEvent>,
}

impl WireTap {
    pub async fn next(&mut self) -> Option<WireEvent> {
        if let Some(event) = self.backlog.pop_front() {
            self.last_replayed_seq = event.seq;
            return Some(event);
        }
        loop {
            match self.rx.recv().await {
                Ok(event) if event.seq <= self.last_replayed_seq => continue, // replayed
                Ok(event) => return Some(event),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

type ReplyTx = oneshot::Sender<Result<Body, FabricError>>;

struct Shared {
    /// Outstanding request tags → reply channels.
    pending: Mutex<HashMap<u32, ReplyTx>>,
    /// Subscribes in flight: tag → the delivery channel to register on RSubscribe.
    pending_subs: Mutex<HashMap<u32, mpsc::Sender<Inbound>>>,
    /// Live subscriptions: subscription_id → delivery channel.
    subs: Mutex<HashMap<String, mpsc::Sender<Inbound>>>,
    /// `TPair(INITIATE)`/`TPair(CLAIM)` in flight: tag → the waiter to
    /// rekey into `pending_pair_events` once the reply reveals the
    /// hub-generated `pair_session_id`. Mirrors `pending_subs`'s
    /// tag-then-id two-step for the same reason: the session id isn't
    /// known until the reply arrives, so it can't be pre-registered by id
    /// the way `pending_subs` is pre-registered by (already-known) tag.
    pending_pair_setup: Mutex<HashMap<u32, ReplyTx>>,
    /// `pair_session_id` → waiter for the eventual `DPairClaim` (after
    /// INITIATE) or `DPairResult` (after CLAIM) push — each session
    /// produces exactly one of these, at most once, so one waiter per id
    /// is always sufficient. **Known gap**: an entry is only ever removed
    /// when its event arrives; a session that's INITIATEd/CLAIMed and then
    /// abandoned (caller drops the waiter without awaiting it, and no
    /// DPairClaim/DPairResult ever follows) leaks its entry for the life
    /// of the connection. Bounded in practice — pair sessions are
    /// short-lived and a given connection only accumulates one entry per
    /// pairing attempt it makes — but not actively swept.
    pending_pair_events: Mutex<HashMap<String, ReplyTx>>,
    /// Wire-tap: sequence counter, handshake backlog, live broadcast.
    wire_seq: AtomicU64,
    wire_backlog: Mutex<Vec<WireEvent>>,
    wire_tx: broadcast::Sender<WireEvent>,
    /// set exactly once, when `DSessionRevoked` arrives. Latching —
    /// never cleared — so a revocation cannot be raced away by a later
    /// frame, and every subsequent request on this connection fails closed.
    /// A `watch` rather than a bare flag so callers can *await* revocation
    /// instead of polling for it ([`FabricClient::watch_revocation`]).
    revoked: watch::Sender<Option<SessionRevocation>>,
    /// S1a: where the read task sends replies on raw-range tags
    /// (`crate::raw`), once [`FabricClient::raw_frames`] has been called.
    raw_tx: Mutex<Option<mpsc::Sender<RawFrame>>>,
    /// Set once by `raw_frames`; there is one raw channel per session.
    raw_claimed: AtomicBool,
}

impl Shared {
    fn new() -> Self {
        let (wire_tx, _) = broadcast::channel(256);
        Self {
            pending: Mutex::new(HashMap::new()),
            pending_subs: Mutex::new(HashMap::new()),
            subs: Mutex::new(HashMap::new()),
            pending_pair_setup: Mutex::new(HashMap::new()),
            pending_pair_events: Mutex::new(HashMap::new()),
            wire_seq: AtomicU64::new(1),
            wire_backlog: Mutex::new(Vec::new()),
            wire_tx,
            revoked: watch::channel(None).0,
            raw_tx: Mutex::new(None),
            raw_claimed: AtomicBool::new(false),
        }
    }

    /// End the raw channel's receive side (connection over or revoked).
    fn close_raw(&self) {
        self.raw_tx.lock().expect("raw_tx lock").take();
    }

    /// The revocation this connection has seen, if any. Latching: once
    /// `Some`, always `Some`.
    fn revocation(&self) -> Option<SessionRevocation> {
        self.revoked.borrow().clone()
    }

    /// Record one envelope crossing the wire: into the early-events backlog
    /// (bounded) and out to live taps.
    fn emit_wire(&self, direction: WireDirection, envelope: &Envelope) {
        self.emit_wire_kind(direction, body_kind(&envelope.body), envelope.tag);
    }

    /// `emit_wire` for a frame that is carried as bytes and never decoded
    /// into an `Envelope` here (the raw channel).
    fn emit_wire_kind(&self, direction: WireDirection, kind: &'static str, tag: u32) {
        let event = {
            // Seq is allocated under the backlog lock so the backlog stays
            // strictly ordered and replay-dedupe by seq is sound.
            let mut backlog = self.wire_backlog.lock().expect("wire backlog lock");
            let event = WireEvent {
                seq: self.wire_seq.fetch_add(1, Ordering::Relaxed),
                direction,
                kind,
                tag,
                time_ms: now_ms(),
            };
            if backlog.len() < WIRE_BACKLOG_CAP {
                backlog.push(event.clone());
            }
            event
        };
        let _ = self.wire_tx.send(event);
    }
}

/// One thing for the write task to put on the wire.
enum Outbound {
    /// An SDK-built request: encoded by the write task.
    Envelope(Box<Envelope>),
    /// A caller-framed envelope: written as is, never re-encoded.
    Raw(RawFrame),
}

#[derive(Clone)]
struct Core {
    out_tx: mpsc::Sender<Outbound>,
    shared: Arc<Shared>,
    next_tag: Arc<AtomicU32>,
}

impl Core {
    /// Allocate a session tag from the SDK's half of the partition
    /// (`crate::raw`): `SESSION_TAG_MIN..=SESSION_TAG_MAX`, wrapping within
    /// it. `next_tag` is a plain counter; the high bit is forced on, so the
    /// result is never 0 (reserved for `D*`) and never in the raw half.
    fn alloc_tag(&self) -> u32 {
        SESSION_TAG_MIN | (self.next_tag.fetch_add(1, Ordering::Relaxed) & !SESSION_TAG_MIN)
    }

    async fn request(&self, body: Body) -> Result<Body, FabricError> {
        self.request_tagged(self.alloc_tag(), body).await
    }

    async fn request_tagged(&self, tag: u32, body: Body) -> Result<Body, FabricError> {
        // a revoked session is closed to *everything*, enforced here
        // — the single choke point every request on this connection passes
        // through — rather than at each caller, so no future method can
        // forget to check.
        if let Some(revocation) = self.shared.revocation() {
            return Err(revocation.to_error());
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        self.shared
            .pending
            .lock()
            .expect("pending lock")
            .insert(tag, reply_tx);

        let env = Envelope {
            tag,
            body: Some(body),
        };
        if self
            .out_tx
            .send(Outbound::Envelope(Box::new(env)))
            .await
            .is_err()
        {
            self.shared
                .pending
                .lock()
                .expect("pending lock")
                .remove(&tag);
            return Err(FabricError::NotConnected);
        }

        match tokio::time::timeout(REQUEST_TIMEOUT, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(FabricError::NotConnected), // read task ended
            Err(_) => {
                self.shared
                    .pending
                    .lock()
                    .expect("pending lock")
                    .remove(&tag);
                Err(FabricError::Timeout)
            }
        }
    }
}

/// Spawn the write/read tasks shared by every connection flavor
/// ([`FabricClient::connect_over`] and [`FabricClient::pair_claim_over`]):
/// one task drains `out_tx` onto the transport, the other decodes inbound
/// frames and hands them to [`dispatch`]. Extracted so `pair_claim_over`
/// doesn't duplicate this plumbing for its Hello-less connection — the two
/// call sites differ only in what they send *after* this point (`THello`
/// vs `TPair(CLAIM)`).
fn spawn_transport_tasks(tx_half: Box<dyn TransportTx>, rx_half: Box<dyn TransportRx>) -> Core {
    let (out_tx, mut out_rx) = mpsc::channel::<Outbound>(32);
    let shared = Arc::new(Shared::new());

    // Write task — the single writer for this connection.
    let mut tx_half = tx_half;
    let write_shared = Arc::clone(&shared);
    tokio::spawn(async move {
        while let Some(out) = out_rx.recv().await {
            let frame = match out {
                Outbound::Envelope(env) => {
                    write_shared.emit_wire(WireDirection::Outbound, &env);
                    // `encode` is infallible in practice (it is a prost
                    // `encode_to_vec` behind a Result); there is no
                    // partial-encode state to recover to, so a failure here
                    // is a panic, not a silently dropped frame.
                    encode(&env).expect("encode envelope").to_vec()
                }
                // S1a: a caller-framed envelope goes out byte for byte.
                Outbound::Raw(raw) => {
                    write_shared.emit_wire_kind(
                        WireDirection::Outbound,
                        raw.type_name(),
                        raw.tag(),
                    );
                    raw.into_bytes()
                }
            };
            if tx_half.send(frame).await.is_err() {
                break;
            }
        }
    });

    // Read task — correlates replies and routes deliveries.
    let mut rx_half = rx_half;
    let read_shared = Arc::clone(&shared);
    tokio::spawn(async move {
        while let Some(frame) = rx_half.recv().await {
            let bytes = match frame {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(error = %e, "transport error");
                    break;
                }
            };
            // Enforces MAX_ENVELOPE_BYTES before parsing. This crate did
            // not check the frame ceiling before the move to message-kit — message-kit's
            // `decode` does, so an oversize inbound frame is now rejected
            // rather than parsed. No conforming peer can hit this: 1 MiB is
            // the protocol's hard limit, not a local policy.
            match decode(bytes.as_slice(), MAX_ENVELOPE_BYTES) {
                Ok(env) => {
                    read_shared.emit_wire(WireDirection::Inbound, &env);
                    // S1a tag partition (`crate::raw`): a reply on a
                    // raw-range tag belongs to the raw channel, byte for
                    // byte, not to the SDK's pending requests. With no raw
                    // channel claimed it falls through to `dispatch`, which
                    // ignores an unknown tag exactly as before.
                    if let Some(body) = &env.body {
                        if RawFrame::routes_to_raw(env.tag, body)
                            && route_raw_reply(&read_shared, bytes)
                        {
                            continue;
                        }
                    }
                    dispatch(env, &read_shared).await
                }
                Err(e) => {
                    tracing::warn!(error = %e, "malformed envelope from hub");
                    break;
                }
            }
        }
        // Connection over: fail every outstanding waiter, end delivery streams.
        for (_, reply) in read_shared.pending.lock().expect("pending lock").drain() {
            let _ = reply.send(Err(FabricError::NotConnected));
        }
        read_shared
            .pending_subs
            .lock()
            .expect("pending_subs lock")
            .clear();
        read_shared.subs.lock().expect("subs lock").clear();
        read_shared.close_raw();
        for (_, reply) in read_shared
            .pending_pair_setup
            .lock()
            .expect("pending_pair_setup lock")
            .drain()
        {
            let _ = reply.send(Err(FabricError::NotConnected));
        }
        for (_, reply) in read_shared
            .pending_pair_events
            .lock()
            .expect("pending_pair_events lock")
            .drain()
        {
            let _ = reply.send(Err(FabricError::NotConnected));
        }
    });

    Core {
        out_tx,
        shared,
        // The SDK's half of the tag partition; see `crate::raw`.
        next_tag: Arc::new(AtomicU32::new(0)),
    }
}

/// The fabric client. Dropping it closes the connection.
pub struct FabricClient {
    core: Core,
    session: SessionInfo,
    /// Device ids this client has seen vouched for in this session: its own,
    /// every id in a verified roster it fetched, every device it approved, and
    /// whatever the application seeded ([`FabricClient::note_known_devices`]).
    /// `pair_approve` refuses to sign an attestation for any of them
    /// (review round 7 R1): it is the approver's own view, which a hub that can
    /// omit a device from one roster reply cannot rewrite.
    known_devices: Mutex<std::collections::HashSet<String>>,
    /// L1 receiver key pinning (`crate::pin_store`): every verified roster this
    /// client fetches is recorded here, and an entry that disagrees with a pin
    /// is refused. An in-memory book unless the application supplies a
    /// persistent one ([`FabricClient::with_pin_book`]).
    pins: Arc<crate::pin_store::PinBook>,
}

impl FabricClient {
    /// Connect to a hub over WebSocket (e.g. `ws://127.0.0.1:8080/v1`) and
    /// complete the Version/Hello handshake.
    pub async fn connect(
        url: &str,
        bearer_token: &str,
        device_id: &str,
    ) -> Result<Self, FabricError> {
        let (tx, rx) = transport::ws_connect(url).await?;
        Self::connect_over(tx, rx, bearer_token, device_id).await
    }

    /// Connect over any transport pair — the local-daemon transport later, and
    /// in-memory mocks in tests.
    pub async fn connect_over(
        tx_half: Box<dyn TransportTx>,
        rx_half: Box<dyn TransportRx>,
        bearer_token: &str,
        device_id: &str,
    ) -> Result<Self, FabricError> {
        Self::connect_over_inner(tx_half, rx_half, bearer_token, device_id, None).await
    }

    /// Connect to a hub, additionally proving possession of this device's
    /// registered key (Ruling 2 of `pairing-enablement.md`). Best-effort by
    /// design: the `bearer_token` still authenticates the account exactly as
    /// [`Self::connect`] does; the signature *binds* `device_id` to a key the
    /// hub can verify. Only a genuinely paired device holds the matching
    /// `DeviceKeypair` and knows its `account_id`, so this is the paired-device
    /// entry point — interim-token / unpaired devices keep using
    /// [`Self::connect`] unchanged. If the hub issues **no** `hello_challenge`
    /// the call fails with [`FabricError::HelloChallengeMissing`] (review round 8
    /// C3): a caller that asked to sign must not be silently authenticated by
    /// its bearer token alone, because it could not tell. (This used to fall
    /// back to bearer-only. Every hub of this protocol issues a 32-byte
    /// challenge; use [`Self::connect`] for a session that is meant to be
    /// bearer-only.) If the hub negotiates an unsupported
    /// `RVersion.hello_pop_format` (anything other than `0`), the call fails
    /// closed with [`FabricError::Protocol`] before signing or sending
    /// `THello`.
    pub async fn connect_signed(
        url: &str,
        bearer_token: &str,
        device_id: &str,
        account_id: &str,
        keypair: &DeviceKeypair,
    ) -> Result<Self, FabricError> {
        let (tx, rx) = transport::ws_connect(url).await?;
        let signer = DeviceSigner {
            account_id,
            keypair,
        };
        Self::connect_over_inner(tx, rx, bearer_token, device_id, Some(signer)).await
    }

    /// [`connect`](Self::connect) (bearer only) to a hub whose `wss://`
    /// certificate is checked against pinned household CAs only. `None` is
    /// `connect`.
    pub async fn connect_with_trust(
        url: &str,
        bearer_token: &str,
        device_id: &str,
        trust: Option<&crate::hub_tls::HubTrust>,
    ) -> Result<Self, FabricError> {
        let (tx, rx) = transport::ws_connect_with_trust(url, trust).await?;
        Self::connect_over(tx, rx, bearer_token, device_id).await
    }

    /// [`connect_signed`](Self::connect_signed) to a hub whose `wss://`
    /// certificate is checked against pinned household CAs only (`trust`, see
    /// [`crate::hub_tls`]); `None` behaves exactly like `connect_signed`.
    pub async fn connect_signed_with_trust(
        url: &str,
        bearer_token: &str,
        device_id: &str,
        account_id: &str,
        keypair: &DeviceKeypair,
        trust: Option<&crate::hub_tls::HubTrust>,
    ) -> Result<Self, FabricError> {
        let (tx, rx) = transport::ws_connect_with_trust(url, trust).await?;
        let signer = DeviceSigner {
            account_id,
            keypair,
        };
        Self::connect_over_inner(tx, rx, bearer_token, device_id, Some(signer)).await
    }

    /// [`connect_signed`](Self::connect_signed) over any transport pair: the
    /// signed counterpart of [`connect_over`](Self::connect_over), for in-memory
    /// mocks and for tests that put a hostile relay between a device and the
    /// hub.
    pub async fn connect_signed_over(
        tx_half: Box<dyn TransportTx>,
        rx_half: Box<dyn TransportRx>,
        bearer_token: &str,
        device_id: &str,
        account_id: &str,
        keypair: &DeviceKeypair,
    ) -> Result<Self, FabricError> {
        let signer = DeviceSigner {
            account_id,
            keypair,
        };
        Self::connect_over_inner(tx_half, rx_half, bearer_token, device_id, Some(signer)).await
    }

    async fn connect_over_inner(
        tx_half: Box<dyn TransportTx>,
        rx_half: Box<dyn TransportRx>,
        bearer_token: &str,
        device_id: &str,
        signer: Option<DeviceSigner<'_>>,
    ) -> Result<Self, FabricError> {
        let core = spawn_transport_tasks(tx_half, rx_half);

        // 1. Version negotiation. Capture the server's proof-of-possession
        //    challenge (empty if the hub does not issue one).
        let body = core
            .request(Body::TVersion(v1::TVersion {
                version: PROTOCOL_VERSION.to_string(),
                max_envelope_size: 0,
            }))
            .await?;
        let (hello_challenge, hello_pop_format, negotiated_max_envelope_size, server_version) =
            match body {
                Body::RVersion(v) if v.version == PROTOCOL_VERSION => (
                    v.hello_challenge,
                    v.hello_pop_format,
                    v.max_envelope_size,
                    v.server_version,
                ),
                Body::RVersion(v) => {
                    return Err(FabricError::Protocol(format!(
                        "hub speaks unsupported version {}",
                        v.version
                    )))
                }
                other => {
                    return Err(FabricError::Protocol(format!(
                        "expected RVersion, got {other:?}"
                    )))
                }
            };

        // Device proof-of-possession: sign (challenge ‖ account_id ‖ device_id)
        // with the device key, when both a signer and a challenge are present.
        // No challenge → refuse (review round 8 C3): this client was asked to sign,
        // and a silent bearer-only fallback is a downgrade it cannot observe.
        // review round 7 R4: a challenge is exactly 32 bytes (what the hub issues).
        // The signed material is `challenge ‖ account ‖ device` with no
        // context string and no length prefix, so a hub that picked a longer
        // or shorter "challenge" would choose how that message divides into
        // fields. Anything but empty (no proof asked for) or 32 bytes is
        // refused when this client is going to sign.
        // SR-5 (b), P0 security review 2026-12-07: the Hello material has no
        // context string, so its separation from a TLS 1.3 CertificateVerify
        // input (which begins with 64 x 0x20) must be structural. An id with
        // any byte outside [A-Za-z0-9-] (a space above all) is refused before
        // anything is signed. Checked before the challenge so a refusal never
        // depends on what the hub sent.
        if let Some(s) = &signer {
            if !hello_id_ok(s.account_id) || !hello_id_ok(device_id) {
                return Err(FabricError::Protocol(
                    "refusing to sign a Hello: the account id and device id must be non-empty \
                     and use only A-Z, a-z, 0-9 and '-' (SR-5)"
                        .into(),
                ));
            }
            // Fail closed on any PoP format this client does not implement
            // (Step 1 of the PoP format rollout): never sign format 0 bytes
            // when the hub asked for another format, and never send THello.
            if hello_pop_format != 0 {
                return Err(FabricError::Protocol(format!(
                    "refusing to sign a Hello: unsupported RVersion.hello_pop_format \
                     {hello_pop_format} (only format 0 is supported)"
                )));
            }
        }
        if signer.is_some() && hello_challenge.is_empty() {
            return Err(FabricError::HelloChallengeMissing);
        }
        if signer.is_some() && !hello_challenge.is_empty() && hello_challenge.len() != 32 {
            return Err(FabricError::Protocol(format!(
                "refusing to sign a Hello challenge of {} bytes (a challenge is 32 bytes)",
                hello_challenge.len()
            )));
        }
        let device_key_signature = match &signer {
            Some(s) if !hello_challenge.is_empty() => {
                let mut msg = Vec::with_capacity(
                    hello_challenge.len() + s.account_id.len() + device_id.len(),
                );
                msg.extend_from_slice(&hello_challenge);
                msg.extend_from_slice(s.account_id.as_bytes());
                msg.extend_from_slice(device_id.as_bytes());
                s.keypair.sign(&msg).to_vec()
            }
            _ => Vec::new(),
        };

        // 2. Hello (authenticate + identify the device).
        let body = core
            .request(Body::THello(v1::THello {
                auth: Some(v1::t_hello::Auth::BearerToken(bearer_token.to_string())),
                device_id: device_id.to_string(),
                resume_token: None,
                client_info: Some(v1::ClientInfo {
                    platform: std::env::consts::OS.to_string(),
                    sdk_name: "fabric-kit".to_string(),
                    sdk_version: crate::VERSION.to_string(),
                    app_name: String::new(),
                }),
                device_key_signature,
            }))
            .await?;
        let session = match body {
            Body::RHello(h) => SessionInfo {
                session_id: h.session_id,
                account_id: h.account_id,
                device_id: device_id.to_string(),
                server_time_ms: h.server_time_ms,
                devices: h
                    .presence_digest
                    .into_iter()
                    .map(|d| DevicePresenceInfo {
                        device_id: d.device_id,
                        online: d.state == v1::PresenceState::PresenceOnline as i32,
                        last_seen_ms: d.last_seen_ms,
                    })
                    .collect(),
                negotiated_protocol_version: PROTOCOL_VERSION.to_string(),
                max_envelope_size: negotiated_max_envelope_size,
                server_version,
            },
            other => {
                return Err(FabricError::Protocol(format!(
                    "expected RHello, got {other:?}"
                )))
            }
        };

        // 3. Heartbeat: TPing every 30s; stops when the connection dies.
        let heartbeat = core.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
            interval.tick().await; // the first tick fires immediately — skip it
            loop {
                interval.tick().await;
                let ping = Body::TPing(v1::TPing {
                    client_time_ms: now_ms(),
                });
                if heartbeat.request(ping).await.is_err() {
                    break;
                }
            }
        });

        let known_devices = Mutex::new(std::collections::HashSet::from([device_id.to_string()]));
        let pins = Arc::new(crate::pin_store::PinBook::in_memory(
            session.account_id.clone(),
        ));
        Ok(Self {
            core,
            session,
            known_devices,
            pins,
        })
    }

    /// Use `book` (typically over a [`FilePinStorage`](crate::pin_store::FilePinStorage)
    /// or the application's own [`PinStorage`](crate::pin_store::PinStorage))
    /// instead of the default **in-memory** pin book.
    ///
    /// A client always pins what it verifies ([`fetch_roster`](Self::fetch_roster),
    /// [`seal_to_devices`](Self::seal_to_devices), [`pair_approve`](Self::pair_approve));
    /// the default book just forgets everything when the process exits, which
    /// restores the review round 7 R1 hole after every restart. Share the same
    /// `Arc` with the [`FrameAuthenticator`] (a
    /// [`ClientRoster`](crate::ClientRoster) already does). Refuses a book for
    /// another account.
    pub fn with_pin_book(
        mut self,
        book: Arc<crate::pin_store::PinBook>,
    ) -> Result<Self, FabricError> {
        if book.account_id() != self.session.account_id {
            return Err(FabricError::PinStore(
                crate::pin_store::PinStoreError::WrongAccount {
                    stored: book.account_id().to_string(),
                    expected: self.session.account_id.clone(),
                },
            ));
        }
        self.pins = book;
        Ok(self)
    }

    /// This client's pin book (the default in-memory one, or what
    /// [`with_pin_book`](Self::with_pin_book) installed).
    pub fn pins(&self) -> &Arc<crate::pin_store::PinBook> {
        &self.pins
    }

    /// Facts about this session (account, other devices' presence at Hello).
    pub fn session(&self) -> &SessionInfo {
        &self.session
    }

    /// The revocation this connection has received, if the hub has pushed
    /// `DSessionRevoked`. `None` means no revocation has been
    /// *observed* — which is not the same as "this session is definitely
    /// still valid", since a revocation the hub has not (or cannot) deliver
    /// is unobservable by construction. Treat `Some` as authoritative and
    /// `None` as merely uncontradicted.
    ///
    /// Latching: once this returns `Some`, it always will. Every request on
    /// this client already fails with [`FabricError::SessionRevoked`] from
    /// the moment the push arrives, so callers do not need to poll this to
    /// *enforce* revocation — only to explain it.
    pub fn revocation(&self) -> Option<SessionRevocation> {
        self.core.shared.revocation()
    }

    /// Await revocation instead of polling for it.
    ///
    /// The returned receiver yields `None` until the hub revokes this
    /// session, then `Some(..)` forever. Typical use is
    /// `rx.wait_for(|r| r.is_some())` in a supervising task that tears down
    /// UI state and drops any held content keys when it fires.
    pub fn watch_revocation(&self) -> watch::Receiver<Option<SessionRevocation>> {
        self.core.shared.revoked.subscribe()
    }

    /// A diagnostics stream of every envelope in and out (type, tag, time —
    /// never payloads). Replays the connection's earliest events first, so a
    /// tap attached after `connect()` still sees the handshake.
    pub fn wire_events(&self) -> WireTap {
        // Subscribe BEFORE snapshotting the backlog so nothing is missed;
        // seq-based dedupe drops the overlap.
        let rx = self.core.shared.wire_tx.subscribe();
        let backlog: VecDeque<WireEvent> = self
            .core
            .shared
            .wire_backlog
            .lock()
            .expect("wire backlog lock")
            .iter()
            .cloned()
            .collect();
        let last_replayed_seq = backlog.back().map(|e| e.seq).unwrap_or(0);
        WireTap {
            backlog,
            last_replayed_seq,
            rx,
        }
    }

    /// Publish opaque payload bytes to a topic. Retained on the hub's 7-day
    /// catch-up store like any other publish — see `publish_no_retain`
    /// (Self::publish_no_retain) for traffic that must NOT be.
    ///
    /// Sends `RETENTION_CLASS_UNKNOWN` (0), which the schema defines as
    /// HISTORY permanently — the backward-compat contract with every
    /// already-deployed publisher.
    pub async fn publish(
        &self,
        topic: &str,
        payload: Vec<u8>,
        payload_type: Option<String>,
    ) -> Result<PublishReceipt, FabricError> {
        self.publish_inner(topic, payload, payload_type, v1::RetentionClass::Unknown)
            .await
    }

    /// `publish`, but with
    /// `TPublish.retention_class = RETENTION_CLASS_EPHEMERAL` (field 5):
    /// the hub still delivers this LIVE to current subscribers exactly as
    /// normal, but MUST NOT write it to the 7-day catch-up store — see
    /// `message-kit`'s `quickring.proto` doc on that field for the full
    /// contract.
    ///
    /// **This is a hard security gate, not a convenience**
    /// (a security-review ruling): any "signal"-typed publish
    /// (WebRTC SDP offers/answers/ICE candidates — the gateway's
    /// stream-relay is the motivating caller) MUST use this method, never
    /// [`publish`](Self::publish). SDP embeds LAN topology (host ICE
    /// candidates, Docker bridge subnets) and the public IP of both peers;
    /// retaining that for 7 days is a needless standing disclosure of
    /// household network shape that a signaling frame has zero catch-up
    /// value for the instant its negotiation window closes.
    ///
    /// Needs the retention-class field of `message-kit`'s `TPublish`. An old hub that predates this field ignores it
    /// and retains regardless — a caller that needs the guarantee enforced
    /// must confirm the hub's negotiated protocol version, exactly as with
    /// any additive field; this SDK cannot itself detect a silently
    /// non-conforming hub.
    pub async fn publish_no_retain(
        &self,
        topic: &str,
        payload: Vec<u8>,
        payload_type: Option<String>,
    ) -> Result<PublishReceipt, FabricError> {
        self.publish_inner(topic, payload, payload_type, v1::RetentionClass::Ephemeral)
            .await
    }

    async fn publish_inner(
        &self,
        topic: &str,
        payload: Vec<u8>,
        payload_type: Option<String>,
        retention_class: v1::RetentionClass,
    ) -> Result<PublishReceipt, FabricError> {
        let body = self
            .core
            .request(Body::TPublish(v1::TPublish {
                topic: topic.to_string(),
                payload,
                client_message_id: None,
                payload_type,
                retention_class: retention_class as i32,
                // Only meaningful for LAST_VALUE, which nothing sets yet.
                retention_key: None,
            }))
            .await?;
        match body {
            Body::RPublish(r) => Ok(PublishReceipt {
                message_id: r.message_id,
                server_time_ms: r.server_time_ms,
            }),
            other => Err(FabricError::Protocol(format!(
                "expected RPublish, got {other:?}"
            ))),
        }
    }

    /// Encrypt plaintext with the household content key and publish it, sealed,
    /// to an ordinary hub topic (E1).
    ///
    /// This is the end-to-end encryption primitive: plaintext is encrypted with
    /// the household's content key, and the ciphertext is published with a constant
    /// sentinel `payload_type` to prevent hub-side traffic analysis.
    ///
    /// The frame carries no inner `payload_type` (`flags` bit 0 clear): every
    /// reader, old or new, decodes it identically. This signature is unchanged
    /// from before §6.5; use
    /// [`publish_encrypted_typed`](Self::publish_encrypted_typed) to also seal
    /// the real inner type (read its mixed-version note first).
    ///
    /// # Arguments
    ///
    /// * `topic` - Any topic valid under the hub's own grammar
    ///   (`account/<id>/{broadcast,feed,device/<dev>}`, `dm/<a>/<b>` —
    ///   the hub's `topic` module, `protocol.md`). E1 sealing is a payload-layer
    ///   property, orthogonal to topic (`encryption.md` §6.4 "Zero envelope
    ///   change", §6.5): there is no separate "sealed topic" namespace, and
    ///   this SDK does not invent one. The hub is the sole topic validator —
    ///   an invalid or unauthorized topic surfaces as its own
    ///   `TOPIC_INVALID`/`TOPIC_UNAUTHORIZED` error, same as [`publish`](Self::publish).
    ///   (the maintainer ruling 2026-08-19: a
    ///   prior `qr.view/*` client-side allow-list here was a namespace
    ///   conflation — `qr.view/*` is a gateway op-set `payload_type` family
    ///   (§5.6/§8), never a hub topic — and mislabelled as "P22", which is
    ///   actually just the sentinel stamp below. That gate made every E1
    ///   publish through this SDK fail `TOPIC_INVALID` against a real hub;
    ///   it has been removed, not narrowed.)
    /// * `content_key` - Household content key (unwrapped from sealed copy via E0)
    /// * `key_id` - Key identifier (16 CSPRNG bytes, same as used in seal_to_devices)
    /// * `plaintext` - Plaintext to encrypt
    ///
    /// # Proof obligations
    ///
    /// - **P22:** Outer `payload_type` is ALWAYS `"qr.seal/box"` (constant sentinel).
    ///   Application code cannot override this. The real type is inside ciphertext.
    ///   This is the entire content of P22 — it is a `payload_type` invariant,
    ///   not a topic boundary.
    /// - **P11:** Caller is responsible for checking KEY_PENDING state before calling.
    ///
    /// # Errors
    ///
    /// Returns `FabricError` if:
    /// - Encryption fails
    /// - The hub rejects the topic or the publish (e.g. `TOPIC_INVALID`,
    ///   `TOPIC_UNAUTHORIZED`) — this SDK performs no topic validation of its
    ///   own; the hub is the sole judge, per the ruling above.
    pub async fn publish_encrypted(
        &self,
        topic: &str,
        content_key: &crate::sealing::SymmetricKey,
        key_id: [u8; 16],
        plaintext: &[u8],
    ) -> Result<PublishReceipt, FabricError> {
        // E1: Encrypt plaintext using payload framing (QRE1 §6.1).
        let encrypted_frame = crate::payload::encode_frame(
            content_key,
            key_id,
            topic,
            &self.session.device_id,
            plaintext,
        )?;

        // P22: UNCONDITIONALLY set payload_type to sentinel.
        // This is load-bearing: no application code override possible.
        let sentinel_type = Some("qr.seal/box".to_string());

        // Publish the encrypted frame with sentinel type
        self.publish(topic, encrypted_frame, sentinel_type).await
    }

    /// Like [`publish_encrypted`](Self::publish_encrypted), but also seals the
    /// REAL inner `payload_type` (§6.5, Q3/D4) inside the ciphertext, so the
    /// receiver ([`Subscription::decrypt_if_sealed`]) can tell what kind of
    /// thing was sent. Sets frame `flags` bit 0 and prefixes the plaintext with
    /// the §6.5 inner header.
    ///
    /// **Mixed-version hazard: do not switch a sender to this method until
    /// every reader understands §6.5.** A reader that predates this change
    /// (published fabric-kit up to 0.1.30) passes the `flags` bit through
    /// without stripping the inner header, so a plain `decode_frame` /
    /// `decrypt_if_sealed` on such a frame returns the plaintext with the
    /// inner header (`len ‖ payload_type`) still prefixed. Because the hub's
    /// 7-day catch-up replays retained frames, such a reader would also show
    /// the garbled prefix on catch-up of frames sent this way. Roll readers
    /// out first; move senders (for example Courier) to this method one
    /// release later.
    ///
    /// Everything below describes the shared encrypt-and-publish behaviour.
    ///
    /// This is the end-to-end encryption primitive: plaintext is encrypted with
    /// the household's content key, and the ciphertext is published with a constant
    /// sentinel `payload_type` to prevent hub-side traffic analysis.
    ///
    /// # Arguments
    ///
    /// * `topic` - Any topic valid under the hub's own grammar
    ///   (`account/<id>/{broadcast,feed,device/<dev>}`, `dm/<a>/<b>` —
    ///   the hub's `topic` module, `protocol.md`). E1 sealing is a payload-layer
    ///   property, orthogonal to topic (`encryption.md` §6.4 "Zero envelope
    ///   change", §6.5): there is no separate "sealed topic" namespace, and
    ///   this SDK does not invent one. The hub is the sole topic validator —
    ///   an invalid or unauthorized topic surfaces as its own
    ///   `TOPIC_INVALID`/`TOPIC_UNAUTHORIZED` error, same as [`publish`](Self::publish).
    ///   (the maintainer ruling 2026-08-19: a
    ///   prior `qr.view/*` client-side allow-list here was a namespace
    ///   conflation — `qr.view/*` is a gateway op-set `payload_type` family
    ///   (§5.6/§8), never a hub topic — and mislabelled as "P22", which is
    ///   actually just the sentinel stamp below. That gate made every E1
    ///   publish through this SDK fail `TOPIC_INVALID` against a real hub;
    ///   it has been removed, not narrowed.)
    /// * `content_key` - Household content key (unwrapped from sealed copy via E0)
    /// * `key_id` - Key identifier (16 CSPRNG bytes, same as used in seal_to_devices)
    /// * `payload_type` - The REAL inner `payload_type` (§6.5) naming what
    ///   kind of thing `plaintext` is (e.g. `qr.msg/text`, `qr.view/invoke`),
    ///   per the `qr.<family>/<verb>` grammar. Sealed inside the ciphertext
    ///   via [`crate::payload::encode_frame_with_payload_type`] — never
    ///   visible to the hub, which only ever sees the outer sentinel below.
    /// * `plaintext` - Plaintext to encrypt
    ///
    /// # Proof obligations
    ///
    /// - **P22:** Outer `payload_type` is ALWAYS `"qr.seal/box"` (constant sentinel).
    ///   Application code cannot override this. The real type is inside ciphertext.
    ///   This is the entire content of P22 — it is a `payload_type` invariant,
    ///   not a topic boundary.
    /// - **P11:** Caller is responsible for checking KEY_PENDING state before calling.
    ///
    /// # Errors
    ///
    /// Returns `FabricError` if:
    /// - Encryption fails (including `payload_type` too long to fit the
    ///   §6.5 inner header's single-byte length prefix — see
    ///   [`crate::payload::encode_frame_with_payload_type`])
    /// - The hub rejects the topic or the publish (e.g. `TOPIC_INVALID`,
    ///   `TOPIC_UNAUTHORIZED`) — this SDK performs no topic validation of its
    ///   own; the hub is the sole judge, per the ruling above.
    pub async fn publish_encrypted_typed(
        &self,
        topic: &str,
        content_key: &crate::sealing::SymmetricKey,
        key_id: [u8; 16],
        payload_type: &str,
        plaintext: &[u8],
    ) -> Result<PublishReceipt, FabricError> {
        // E1: Encrypt plaintext using payload framing (QRE1 §6.1), sealing
        // the REAL payload_type inside the ciphertext per §6.5.
        let encrypted_frame = crate::payload::encode_frame_with_payload_type(
            content_key,
            key_id,
            topic,
            &self.session.device_id,
            payload_type,
            plaintext,
        )?;

        // P22: UNCONDITIONALLY set the OUTER payload_type to the sentinel.
        // This is load-bearing: no application code override possible. The
        // real payload_type traveled inside the ciphertext above instead.
        let sentinel_type = Some("qr.seal/box".to_string());

        // Publish the encrypted frame with sentinel type
        self.publish(topic, encrypted_frame, sentinel_type).await
    }

    /// [`publish_encrypted`](Self::publish_encrypted), published `EPHEMERAL`:
    /// sealed **and** not retained (S1a).
    ///
    /// `publish_encrypted` goes through the retained [`publish`](Self::publish),
    /// so a sealed request sent that way sits in the hub's 7-day catch-up store.
    /// This is the same seal and the same sentinel, over
    /// [`publish_no_retain`](Self::publish_no_retain). Everything said there
    /// applies: live delivery only, an old hub that ignores the field retains
    /// anyway, and a message to a device that is **offline is lost** (the hub
    /// never replays it at `TSubscribe`/`TCatchUp`); the publisher still gets a
    /// receipt, so a request needs its own application-level timeout.
    pub async fn publish_encrypted_no_retain(
        &self,
        topic: &str,
        content_key: &crate::sealing::SymmetricKey,
        key_id: [u8; 16],
        plaintext: &[u8],
    ) -> Result<PublishReceipt, FabricError> {
        let encrypted_frame = crate::payload::encode_frame(
            content_key,
            key_id,
            topic,
            &self.session.device_id,
            plaintext,
        )?;
        // P22: the outer type is always the sentinel; no caller override.
        self.publish_no_retain(topic, encrypted_frame, Some("qr.seal/box".to_string()))
            .await
    }

    /// [`publish_encrypted_typed`](Self::publish_encrypted_typed), published
    /// `EPHEMERAL`: the real inner `payload_type` sealed in the ciphertext, and
    /// nothing written to the catch-up store (S1a). Read
    /// [`publish_encrypted_no_retain`](Self::publish_encrypted_no_retain) for the
    /// offline-target caveat and `publish_encrypted_typed` for the §6.5
    /// mixed-version hazard; both apply here.
    ///
    /// Pair it with [`Subscription::open_strict`] on the receiving side.
    pub async fn publish_encrypted_typed_no_retain(
        &self,
        topic: &str,
        content_key: &crate::sealing::SymmetricKey,
        key_id: [u8; 16],
        payload_type: &str,
        plaintext: &[u8],
    ) -> Result<PublishReceipt, FabricError> {
        let encrypted_frame = crate::payload::encode_frame_with_payload_type(
            content_key,
            key_id,
            topic,
            &self.session.device_id,
            payload_type,
            plaintext,
        )?;
        self.publish_no_retain(topic, encrypted_frame, Some("qr.seal/box".to_string()))
            .await
    }

    /// Sealed, **signed**, and not retained (S1c): the sending half of sender
    /// authentication. Like
    /// [`publish_encrypted_typed_no_retain`](Self::publish_encrypted_typed_no_retain),
    /// but the frame carries `flags` bit 1 and a signature by `identity` over
    /// the header, topic, this session's device id, a timestamp and a digest of
    /// the content (`qr-frame-sig-v1`, [`crate::frame_sig`]). The receiver
    /// checks it with [`Subscription::open_authenticated`].
    ///
    /// `identity` MUST be the key registered for this session's device id.
    /// There is deliberately no retained variant: a signed request is
    /// ephemeral traffic.
    ///
    /// **Never send this toward a reader that has not been upgraded.** An
    /// older `decode_frame` denies bit 1 (fail closed, by design), so such a
    /// reader drops the frame, and the typed/untyped decrypt paths in this
    /// crate that predate S1c do the same.
    pub async fn publish_signed_typed_no_retain(
        &self,
        topic: &str,
        content_key: &crate::sealing::SymmetricKey,
        key_id: [u8; 16],
        identity: &DeviceKeypair,
        payload_type: &str,
        plaintext: &[u8],
    ) -> Result<PublishReceipt, FabricError> {
        let frame = crate::frame_sig::encode_signed_frame(
            content_key,
            key_id,
            topic,
            &crate::frame_sig::FrameSigner::new(&self.session.device_id, identity, now_ms()),
            Some(payload_type),
            plaintext,
        )?;
        self.publish_no_retain(topic, frame, Some("qr.seal/box".to_string()))
            .await
    }

    /// `TCatchUp` for a live subscription: the retained deliveries on its topic
    /// with `server_time_ms > since_ms`, at most `limit` (the hub may return
    /// fewer) (S1a). The subscription is what authorises the topic, so a
    /// device can only catch up on a topic it may subscribe to.
    ///
    /// Deliveries come back undecrypted, as live ones do; open them with
    /// [`Subscription::open_strict`] or
    /// [`Subscription::decrypt_if_sealed`]. An `EPHEMERAL` publish is never in
    /// the result, which is what makes this the way to assert "a device
    /// reconnecting would be replayed nothing".
    pub async fn catch_up(
        &self,
        subscription: &Subscription,
        since_ms: i64,
        limit: u32,
    ) -> Result<CatchUp, FabricError> {
        self.catch_up_by_id(&subscription.subscription_id, since_ms, limit)
            .await
    }

    /// [`catch_up`](Self::catch_up) naming the subscription by its id, for a
    /// caller whose [`Subscription`] is owned by another task (a shared pump).
    /// The hub authorises the topic through the subscription, as before.
    pub async fn catch_up_by_id(
        &self,
        subscription_id: &str,
        since_ms: i64,
        limit: u32,
    ) -> Result<CatchUp, FabricError> {
        let body = self
            .core
            .request(Body::TCatchup(v1::TCatchUp {
                subscription_id: subscription_id.to_string(),
                since_ms,
                limit,
                // No cursor id half: `since_ms` alone, exactly as before message-kit 0.3. `None` (absent) and
                // `Some("")` are different cursors on the wire, so this is deliberately absent, not empty.
                after_message_id: None,
            }))
            .await?;
        match body {
            Body::RCatchup(r) => Ok(CatchUp {
                deliveries: r.deliveries.into_iter().map(delivery_from_wire).collect(),
                has_more: r.has_more,
                server_time_ms: r.server_time_ms,
            }),
            other => Err(FabricError::Protocol(format!(
                "expected RCatchUp, got {other:?}"
            ))),
        }
    }

    /// Claim this session's raw-frame channel (S1a). One per session; a second
    /// call fails with [`FabricError::Protocol`]. See [`crate::raw`] and
    /// [`RawFrameChannel`].
    pub fn raw_frames(&self) -> Result<RawFrameChannel, FabricError> {
        if let Some(revocation) = self.core.shared.revocation() {
            return Err(revocation.to_error());
        }
        if self.core.out_tx.is_closed() {
            return Err(FabricError::NotConnected);
        }
        if self.core.shared.raw_claimed.swap(true, Ordering::SeqCst) {
            return Err(FabricError::Protocol(
                "the raw frame channel for this session is already claimed".into(),
            ));
        }
        let (tx, rx) = mpsc::channel(256);
        *self.core.shared.raw_tx.lock().expect("raw_tx lock") = Some(tx);
        Ok(RawFrameChannel {
            core: self.core.clone(),
            max_frame: self.session.max_envelope_size as usize,
            rx,
        })
    }

    /// Subscribe to a topic; returns a stream of [`Delivery`]s.
    pub async fn subscribe(&self, topic: &str) -> Result<Subscription, FabricError> {
        let (delivery_tx, delivery_rx) = mpsc::channel(32);

        // Register the delivery channel under the request tag BEFORE sending,
        // so the read task can wire it up the instant RSubscribe arrives — no
        // window where an early DDeliver finds no subscription.
        let tag = self.core.alloc_tag();
        self.core
            .shared
            .pending_subs
            .lock()
            .expect("pending_subs lock")
            .insert(tag, delivery_tx);

        let result = self
            .core
            .request_tagged(
                tag,
                // a subscription is ALWAYS forward-only. `since_ms`
                // (field 2) is `reserved` in the canonical schema — catch-up
                // across a gap is `TCatchUp`'s job and `TCatchUp`'s alone,
                // one catch-up path rather than two. This crate's stale
                // vendored copy still declared the field and passed `None`
                // here, so it was never encoded: dropping it is a zero-byte
                // change, pinned by `t_subscribe_encodes_no_since_ms_field`
                // in tests/golden_vectors.rs.
                Body::TSubscribe(v1::TSubscribe {
                    topic: topic.to_string(),
                }),
            )
            .await;

        match result {
            Ok(Body::RSubscribe(r)) => Ok(Subscription {
                subscription_id: r.subscription_id,
                topic: r.topic,
                rx: delivery_rx,
            }),
            Ok(other) => {
                self.core
                    .shared
                    .pending_subs
                    .lock()
                    .expect("pending_subs lock")
                    .remove(&tag);
                Err(FabricError::Protocol(format!(
                    "expected RSubscribe, got {other:?}"
                )))
            }
            Err(e) => {
                self.core
                    .shared
                    .pending_subs
                    .lock()
                    .expect("pending_subs lock")
                    .remove(&tag);
                Err(e)
            }
        }
    }

    /// Fetch and verify roster entries — D3, `hearth:
    /// docs/protocol.md` "Roster read" / `docs/encryption.md` §5.4. This
    /// is the **only** way this SDK exposes a peer's public keys, and
    /// deliberately so: there is no "get the roster I already fetched"
    /// method anywhere in this crate. `encryption.md` §5.4.4's
    /// fetch-before-wrap rule is normative — a roster entry MUST NOT come
    /// from a cache when it is used to produce an HPKE wrap or seal — so
    /// the caller who is about to wrap should call this directly, every
    /// time, right before wrapping. See [`crate::roster`]'s module docs for
    /// the full verification story.
    ///
    /// `device_ids`: empty fetches the **whole roster** — the form
    /// `encryption.md` §5.4.4 recommends when the caller is about to wrap,
    /// so the request itself does not disclose the wrap target to the hub.
    /// Non-empty asks for specific devices, which reveals the target but is
    /// otherwise equivalent (and is the only way to resolve an approver
    /// chain that isn't fully covered by the entries returned — see
    /// [`crate::roster`]'s docs on what whole-roster buys the chain
    /// verifier).
    ///
    /// `known_authority_root_pubkey`: the household authority root this
    /// device already holds and trusts. Verification step 1 checks the
    /// reply against this value, and accepts a different (rotated) root
    /// only through a verified `TransitionAttestation` chaining from it —
    /// never on the hub's word alone.
    ///
    /// **Key pinning (S1 ruling 5, stage L1).** The reply is also run through
    /// this client's [`PinBook`](crate::pin_store::PinBook): every v2 entry
    /// with no pin is pinned (trust on first use against a roster just verified
    /// to the root; see [`crate::pin_store`]) and an entry whose keys differ
    /// from its pin is **removed from the result** and reported through
    /// [`PinBook::mismatches`](crate::pin_store::PinBook::mismatches). So a
    /// wrap target or a content-key grantor taken from this result already
    /// agrees with the pins. If the pin store cannot be read or written the
    /// call fails with [`FabricError::PinStore`].
    ///
    /// **v1-attested entries are dropped from the result** (review round 8 V2): a v1
    /// attestation does not bind the device id, v1 pairing is off, and such a
    /// device is neither a sender, a wrap target nor a content-key grantor.
    ///
    /// Every entry in the returned [`crate::roster::RosterFetch`] has
    /// already passed all seven §5.4.5 checks; an entry that fails any of
    /// them is absent from the result, not present-with-a-warning. A
    /// mismatched, unverifiable authority root is a harder failure and
    /// surfaces as `Err` rather than an empty result — see
    /// `crate::roster::verify_roster`'s docs.
    pub async fn fetch_roster(
        &self,
        device_ids: &[String],
        known_authority_root_pubkey: &[u8; 32],
    ) -> Result<crate::roster::RosterFetch, FabricError> {
        let mut verified = self
            .fetch_roster_unpinned(device_ids, known_authority_root_pubkey)
            .await?;
        // L1 key pinning: record a pin for every v2 entry not seen before and
        // drop every entry that disagrees with its pin (S1 ruling 5). A store
        // that cannot be used is an error, never "no pins".
        let filtered = self
            .pins
            .filter_roster(std::mem::take(&mut verified.entries))?;
        verified.entries = filtered.entries;
        // v1-attested entries are neither wrap targets nor frame senders, and
        // (review round 8 V2) not grantors either; v1 pairing is off. Drop them here
        // so nothing downstream can mistake one for a verified device. They are
        // still *known* (`note_known_devices` ran on the unfiltered roster), so
        // the approver will not reuse their ids.
        verified.entries.retain(|_, e| e.sealing.is_some());
        Ok(verified)
    }

    /// [`fetch_roster`](Self::fetch_roster) under
    /// [`EnrolmentPolicy::RootDirect`](crate::roster::EnrolmentPolicy::RootDirect)
    /// (SR-2, P0 security review 2026-12-07): every check `fetch_roster` makes
    /// (§5.4.5, the pin filter, v1 entries dropped), and in addition an entry is
    /// present only if its own v2 attestation was signed **directly** by the
    /// effective household authority root. A device that another household
    /// member approved is absent, exactly as an unverifiable one is.
    ///
    /// This is the read a household LAN link (`hearth-peer/1`) and a session
    /// broker use to decide who may complete a handshake: reachability on the
    /// link is reserved for devices the owner approved with the root.
    pub async fn fetch_roster_root_direct(
        &self,
        device_ids: &[String],
        known_authority_root_pubkey: &[u8; 32],
    ) -> Result<crate::roster::RosterFetch, FabricError> {
        let mut verified = self
            .fetch_roster_unpinned_with(
                device_ids,
                known_authority_root_pubkey,
                crate::roster::EnrolmentPolicy::RootDirect,
            )
            .await?;
        let filtered = self
            .pins
            .filter_roster(std::mem::take(&mut verified.entries))?;
        verified.entries = filtered.entries;
        verified.entries.retain(|_, e| e.sealing.is_some());
        Ok(verified)
    }

    /// [`fetch_roster`](Self::fetch_roster) without the pin filter: the
    /// verified roster exactly as the hub served it. Crate-private on purpose.
    /// The frame authenticator applies the pins itself, so that it can tell
    /// "refused by a pin" from "not in the roster".
    pub(crate) async fn fetch_roster_unpinned(
        &self,
        device_ids: &[String],
        known_authority_root_pubkey: &[u8; 32],
    ) -> Result<crate::roster::RosterFetch, FabricError> {
        self.fetch_roster_unpinned_with(
            device_ids,
            known_authority_root_pubkey,
            crate::roster::EnrolmentPolicy::ChainToRoot,
        )
        .await
    }

    /// [`fetch_roster_unpinned`](Self::fetch_roster_unpinned) under `policy`.
    pub(crate) async fn fetch_roster_unpinned_with(
        &self,
        device_ids: &[String],
        known_authority_root_pubkey: &[u8; 32],
        policy: crate::roster::EnrolmentPolicy,
    ) -> Result<crate::roster::RosterFetch, FabricError> {
        let body = self
            .core
            .request(Body::TRoster(v1::TRoster {
                device_ids: device_ids.to_vec(),
            }))
            .await?;
        let reply = match body {
            Body::RRoster(r) => r,
            other => {
                return Err(FabricError::Protocol(format!(
                    "expected RRoster, got {other:?}"
                )))
            }
        };
        // Known devices are learned from the chain-policy result even when the
        // caller asked for root-direct: a peer-approved device still exists, and
        // `pair_approve` must never hand its id to a new device (review round 7 R1).
        let all = crate::roster::verify_roster(
            &reply,
            known_authority_root_pubkey,
            &self.session.account_id,
        )?;
        self.note_known_devices(all.entries.keys().cloned());
        if policy == crate::roster::EnrolmentPolicy::ChainToRoot {
            return Ok(all);
        }
        crate::roster::verify_roster_with_policy(
            &reply,
            known_authority_root_pubkey,
            &self.session.account_id,
            policy,
        )
    }

    /// Record device ids this application knows to exist (for example from its
    /// own persisted device list), so [`pair_approve`](Self::pair_approve)
    /// will never sign a v2 attestation that gives a new device one of them.
    /// A client also learns ids by itself: its own, those in a verified
    /// [`fetch_roster`](Self::fetch_roster), and those it approves.
    pub fn note_known_devices<I>(&self, ids: I)
    where
        I: IntoIterator<Item = String>,
    {
        if let Ok(mut known) = self.known_devices.lock() {
            known.extend(ids);
        }
    }

    /// review round 7 R1. The hub mints the new device's id at CLAIM and relays it,
    /// and a v2 attestation binds that id to the claimant's keys. An id the
    /// hub reuses from an existing device would let it later serve only the
    /// new, attacker-held entry for that device, with one copy so no
    /// duplicate-id rule could notice. So before signing, the approver
    /// establishes that the id is unused:
    ///
    /// 1. it is a canonical UUIDv4 (what the hub mints), which rules out the
    ///    fixed ids (`device-0`) and every human-chosen label;
    /// 2. it is not an id this client already knows (its own, a verified roster
    ///    entry seen earlier, a device it approved, a seeded id) and **not an id
    ///    pinned** in this client's [`PinBook`](crate::pin_store::PinBook), which
    ///    is the persistent form of that set (L1; a persistent book carries it
    ///    across sessions and restarts, so a hub that omits the device from this
    ///    session's rosters cannot make it look new);
    /// 3. the hub's roster, asked for that id, serves **no entry for it**,
    ///    verified or not (presence is all that matters: an entry that would
    ///    not verify still means the id is taken). If the roster cannot be
    ///    fetched the approval is refused: fail closed.
    ///
    /// This is not airtight against a hub that **omits** an existing device
    /// from this one reply and whose id this client has never seen; no check
    /// that asks the hub can be, and verifying the entries would not help (it
    /// authenticates what is served, not what is left out). Seeding the
    /// application's own device list with
    /// [`note_known_devices`](Self::note_known_devices) is what closes that.
    async fn ensure_new_device_id_is_unused(&self, new_device_id: &str) -> Result<(), FabricError> {
        let canonical = uuid::Uuid::parse_str(new_device_id)
            .ok()
            .filter(|u| u.get_version_num() == 4 && u.hyphenated().to_string() == new_device_id);
        if canonical.is_none() {
            return Err(FabricError::Protocol(format!(
                "refusing to approve: new_device_id {new_device_id:?} is not a canonical UUIDv4 \
                 (the hub mints these; anything else may be an existing device's id)"
            )));
        }
        let taken = |why: &str| {
            FabricError::Protocol(format!(
                "refusing to approve: new_device_id {new_device_id} is already in use ({why})"
            ))
        };
        if self
            .known_devices
            .lock()
            .map_err(|_| FabricError::Protocol("known-devices lock poisoned".into()))?
            .contains(new_device_id)
        {
            return Err(taken("this device already knows it"));
        }
        // L1: an id pinned by an earlier verified roster, possibly in another
        // session or before a restart. This is the approver's persisted
        // known-id set, which no roster reply a hub chooses can rewrite.
        if self.pins.is_pinned(new_device_id) {
            return Err(FabricError::DeviceIdPinned {
                device_id: new_device_id.to_string(),
            });
        }
        let body = self
            .core
            .request(Body::TRoster(v1::TRoster {
                device_ids: vec![new_device_id.to_string()],
            }))
            .await
            .map_err(|e| {
                FabricError::Protocol(format!(
                    "refusing to approve: could not establish that new_device_id is unused: {e}"
                ))
            })?;
        match body {
            Body::RRoster(r) if r.entries.iter().any(|e| e.device_id == new_device_id) => {
                Err(taken("the roster serves an entry for it"))
            }
            Body::RRoster(_) => Ok(()),
            other => Err(FabricError::Protocol(format!(
                "refusing to approve: expected RRoster, got {other:?}"
            ))),
        }
    }

    /// Seal a household content key to every eligible device on a
    /// freshly-verified roster (E0), producing one signed §5.7
    /// `ContentKeyGrant` per device.
    ///
    /// This is the seal-to-device primitive that enables remote install with
    /// secrets: after a new device pairs, it receives its sealed content key
    /// and can immediately decrypt the household's content stream.
    ///
    /// Each record is authenticated: it carries `grantor_identity`'s
    /// signature over the key material *and* the recipient's device id and
    /// sealing public key, is bound to this session's `account_id` through
    /// the HPKE `aad`, and is bound to `(key_id, epoch)` through the HPKE
    /// `info`. A recipient checks all of that via
    /// [`Self::unwrap_content_key`]. (Before the sealing-binding change this method emitted a
    /// bare `enc ‖ ct` blob with none of those properties, which meant
    /// anyone who could read the roster — public information — could seal a
    /// content key of their choosing onto any device. There is no
    /// compatibility path back to that format, deliberately.)
    ///
    /// # Arguments
    ///
    /// * `grantor_identity` — this device's Ed25519 identity keypair, which
    ///   signs each record. The recipient will only accept it if this key
    ///   resolves, on their side, to a roster-verified device or to the
    ///   household authority root they hold.
    /// * `content_key` — the household content key being distributed.
    /// * `key_id` — 16 CSPRNG bytes minted with the key (§3.5). MUST NOT be
    ///   derived from key material.
    /// * `epoch` — the content-key epoch (§3.6).
    /// * `authority_root_pubkey` — the household authority root, used to
    ///   enforce P12 by key identity. Pass the
    ///   `effective_authority_root_pubkey` from the same
    ///   [`Self::fetch_roster`] call that produced `roster`.
    /// * `roster` — entries from a [`Self::fetch_roster`] call made
    ///   immediately before this one (§5.4.4 fetch-before-wrap).
    ///
    /// # Pins (review round 8 Q1)
    ///
    /// `roster` must have come from [`fetch_roster`](Self::fetch_roster) **on
    /// this client** (that is where pins are recorded and what §5.4.4 already
    /// requires). This method only *checks* the pins and never records one: an
    /// entry for a device this client has no pin for is refused
    /// (`FabricError::Protocol`, "fetch the roster first"), an entry whose keys
    /// disagree with its pin is dropped, and a list that names a device twice is
    /// refused.
    ///
    /// # Proof obligations
    ///
    /// - **P12:** Device-0 (household entity) is never in wrap targets —
    ///   enforced on `ed25519_pubkey == authority_root_pubkey`.
    /// - **P11:** Caller is responsible for checking KEY_PENDING before calling.
    ///
    /// # Errors
    ///
    /// Returns `FabricError` if a record cannot be built (e.g. a recipient
    /// with no usable sealing key is passed through in a way the fan-out
    /// cannot skip) or if signing fails.
    pub fn seal_to_devices(
        &self,
        grantor_identity: &crate::pairing::DeviceKeypair,
        content_key: &crate::sealing::SymmetricKey,
        key_id: [u8; 16],
        epoch: u32,
        authority_root_pubkey: &[u8; 32],
        roster: &[crate::roster::VerifiedRosterEntry],
    ) -> Result<crate::content_key::RosterSealResult, FabricError> {
        // E0 is a synchronous local operation: no wire interaction. The
        // roster has already been verified (§5.4.5); this signs and wraps to
        // it. `account_id` comes from this device's own session, never from
        // anything wire-supplied — that is what binds each record to this
        // household.
        //
        // L1: wrap only to entries that agree with their pins (the same filter
        // `fetch_roster` applied; running it again here covers a roster the
        // caller assembled itself). Wrapping the content key to a substituted
        // sealing key would be a confidentiality break, worse than a forged
        // frame, so a disagreeing target is dropped, not wrapped.
        //
        // The list is refused if it repeats a device id (review round 8 P1): with two
        // entries for one id the filter would have to choose, and `[attacker,
        // genuine]` once kept both. And an entry is kept only if **its own**
        // keys are the ones that agreed, not merely because its id did.
        let mut by_id = std::collections::HashMap::with_capacity(roster.len());
        for e in roster {
            if by_id.insert(e.device_id.clone(), e.clone()).is_some() {
                return Err(FabricError::Protocol(format!(
                    "refusing to seal: the roster list names device {} more than once",
                    e.device_id
                )));
            }
        }
        // Only CHECK the pins here, never record them (review round 8 Q1): a pin is
        // permanent and these entries were not verified by this client. Pins
        // are recorded by `fetch_roster`, so an id with no pin means the
        // roster was not fetched through this client's book.
        let checked = self.pins.check_roster(by_id)?;
        if !checked.unpinned.is_empty() {
            return Err(FabricError::Protocol(format!(
                "refusing to seal: no pin for device(s) {}: fetch the roster with \
                 `fetch_roster` on this client first (pins are recorded there, never here)",
                checked.unpinned.join(", ")
            )));
        }
        let agreeing = checked.entries;
        let roster: Vec<_> = roster
            .iter()
            .filter(|e| {
                agreeing.get(&e.device_id).is_some_and(|a| {
                    a.ed25519_pubkey == e.ed25519_pubkey
                        && a.sealing.map(|s| s.x25519_pubkey) == e.sealing.map(|s| s.x25519_pubkey)
                })
            })
            .cloned()
            .collect();
        crate::content_key::seal_content_key_to_roster(
            grantor_identity,
            content_key,
            key_id,
            epoch,
            &self.session.account_id,
            authority_root_pubkey,
            &roster,
        )
    }

    /// Verify and open a sealed content key addressed to this device (E0),
    /// running every one of `encryption.md` §5.8's seven checks and failing
    /// closed on any of them.
    ///
    /// After pairing, a device receives a §5.7 `ContentKeyGrant` and must
    /// open it before it can decrypt household content. Opening it is not
    /// merely a decrypt: the record must be signed by a grantor this device
    /// has independently established as entitled to grant, must be bound to
    /// this device's own id and sealing key, and must be bound to this
    /// device's own `account_id`. None of those come from `grant_bytes` —
    /// they are supplied from this session and this device's own state,
    /// which is exactly what makes replay to a different device, household,
    /// key, or epoch fail rather than merely go unnoticed.
    ///
    /// # Arguments
    ///
    /// * `grant_bytes` — the §5.7 record as received.
    /// * `recipient_sealing` — this device's own sealing keypair, minted at
    ///   pairing time ([`PairCredentials::sealing_keypair`]).
    /// * `grantor` — how this device established the signer's authority; see
    ///   [`crate::content_key::GrantorAuthority`]. `None` denies (§5.8 step
    ///   3), and is the correct value to pass when the claimed signer could
    ///   not be resolved.
    /// * `already_held` — the content key this device already holds for the
    ///   record's `(key_id, epoch)`, if any. Supplying it enables §5.8 step
    ///   7's split-brain check, which denies rather than overwriting.
    ///
    /// # Errors
    ///
    /// Returns `FabricError` on any §5.8 failure: unrecognized magic,
    /// version or suite; unresolvable or mismatched grantor; bad signature;
    /// HPKE open failure (wrong sealing key, wrong household, wrong device,
    /// tampered ciphertext); or a split-brain key mismatch. The caller MUST
    /// treat any error as "no key" and remain `KEY_PENDING`.
    pub fn unwrap_content_key(
        &self,
        grant_bytes: &[u8],
        recipient_sealing: &crate::sealing::SealingKeypair,
        grantor: Option<crate::content_key::GrantorAuthority<'_>>,
        already_held: Option<&crate::sealing::SymmetricKey>,
    ) -> Result<crate::sealing::SymmetricKey, FabricError> {
        crate::content_key::verify_content_key_grant(
            grant_bytes,
            &self.session.account_id,
            &self.session.device_id,
            recipient_sealing,
            grantor,
            already_held,
        )
    }

    /// Requester side of `encryption.md` §5.6, step 1: publish a
    /// `qr.view/invoke /keys/request` frame to this account's broadcast
    /// topic, asking any online key-holder to admit this device to the
    /// content-key set. See [`crate::key_admission`] for the wire shape and
    /// what this exchange does and doesn't guarantee.
    ///
    /// `account_id`/`requester_device_id` come from this session, not a
    /// caller-supplied parameter — the same rule every other method here
    /// that touches identity follows.
    ///
    /// # Arguments
    ///
    /// * `key_id` — which content key is being requested (§3.5's 16 CSPRNG
    ///   bytes), or `None` to ask for whatever key(s) the answering device
    ///   holds.
    /// * `requester_sealing_pubkey` — this device's own X25519 sealing
    ///   public key ([`crate::sealing::SealingKeypair::public_key_bytes`]),
    ///   the key any resulting grant will be wrapped to.
    /// * `sealing_binding_sig` — the `qr-sealing-binding-v1` cross-signature
    ///   over that sealing key ([`crate::sealing::cross_sign_sealing_key`]),
    ///   produced when it was minted. See [`crate::key_admission`]'s module
    ///   docs for why this crate does not recompute it here: the
    ///   `created_at_ms` it covers is state the caller already owns.
    ///
    /// # Returns
    ///
    /// The generated `request_id` and the real `message_id` the hub
    /// assigned this publish — a later `qr.view/reply`'s `in_reply_to`
    /// will equal it. Correlating a reply against these is the caller's
    /// job; see [`crate::key_admission::parse_key_grant_reply`].
    pub async fn request_content_key_admission(
        &self,
        key_id: Option<[u8; 16]>,
        requester_sealing_pubkey: [u8; 32],
        sealing_binding_sig: [u8; 64],
    ) -> Result<crate::key_admission::KeyRequestSent, FabricError> {
        let request_id = uuid::Uuid::new_v4().to_string();
        let args = crate::key_admission::KeyRequestArgs {
            request_id: request_id.clone(),
            key_id: key_id.map(hex::encode),
            requester_device_id: self.session.device_id.clone(),
            requester_sealing_pubkey: hex::encode(requester_sealing_pubkey),
            sealing_binding_sig: hex::encode(sealing_binding_sig),
        };
        let payload = crate::key_admission::encode_key_request(&args)?;
        let topic = format!("account/{}/broadcast", self.session.account_id);
        let receipt = self
            .publish(
                &topic,
                payload,
                Some(crate::key_admission::KEY_REQUEST_PAYLOAD_TYPE.to_string()),
            )
            .await?;
        Ok(crate::key_admission::KeyRequestSent {
            request_id,
            message_id: receipt.message_id,
        })
    }

    /// Grantor side of `encryption.md` §5.6, step 2: given a step-1 request
    /// this device has decided to answer, build the §5.7 `ContentKeyGrant`
    /// and publish it to the requester's device topic.
    ///
    /// # Preconditions this function does not, and cannot, enforce itself
    ///
    /// * `requester` MUST be a **freshly fetched, roster-verified** entry
    ///   for `request.requester_device_id` (§5.4.4 fetch-before-wrap — call
    ///   [`Self::fetch_roster`] immediately before this, same "one act"
    ///   rule as [`Self::seal_to_devices`]). This function does not fetch
    ///   or re-verify a roster; that would violate the one-act rule this
    ///   crate already enforces everywhere else a wrap happens.
    /// * **Idempotency is the caller's job.** If this device has already
    ///   answered `request.request_id`, the caller must not call this
    ///   again for it — see [`crate::key_admission`]'s module docs for why
    ///   this crate has no state to check that against itself.
    ///
    /// What this function DOES enforce, itself, before building anything:
    ///
    /// * `authorization` — §5.6's "not automatic" rule. A
    ///   [`crate::key_admission::GrantAuthorization::RecentSelfApproval`]
    ///   outside its bounded window is rejected here, against this
    ///   device's own clock, rather than trusting the caller to have
    ///   checked. See that type's docs for why
    ///   [`crate::key_admission::GrantAuthorization::HumanConfirmed`] has
    ///   no field to check and must never be constructed except as the
    ///   confirmation act itself.
    /// * `requester.device_id == request.requester_device_id` — refuses to
    ///   build a grant for a roster entry that does not match the request
    ///   it is supposedly answering.
    ///
    /// # Arguments
    ///
    /// * `request` — the parsed step-1 args
    ///   ([`crate::key_admission::parse_key_request`]).
    /// * `request_message_id` — the `message_id` of the [`Delivery`] that
    ///   carried `request`; becomes the reply's `in_reply_to`.
    /// * `grantor_identity`, `content_key`, `key_id`, `epoch` — as
    ///   [`Self::seal_to_devices`]; this is the same [`crate::content_key::grant_content_key`]
    ///   primitive, addressed to one device instead of fanned out to a
    ///   whole roster.
    // Nine parameters, each independently meaningful and each coming from
    // a genuinely different source (this device's own identity, the
    // wire-parsed request, a freshly-fetched roster entry, the content key
    // being granted, and the authorization proof) — bundling them into a
    // struct would add ceremony without a natural grouping. Same call as
    // this repo's existing `qr-cap/src/pop.rs` precedent for a
    // security-sign-off-shaped parameter list.
    #[allow(clippy::too_many_arguments)]
    pub async fn reply_to_key_request(
        &self,
        request: &crate::key_admission::KeyRequestArgs,
        request_message_id: &str,
        grantor_identity: &DeviceKeypair,
        content_key: &crate::sealing::SymmetricKey,
        key_id: [u8; 16],
        epoch: u32,
        requester: &crate::roster::VerifiedRosterEntry,
        authorization: crate::key_admission::GrantAuthorization,
    ) -> Result<PublishReceipt, FabricError> {
        // §5.6's load-bearing rule, checked here rather than trusted from
        // the caller: a stale RecentSelfApproval must not produce a grant.
        authorization.validate(now_ms())?;

        if requester.device_id != request.requester_device_id {
            return Err(FabricError::Protocol(
                "requester roster entry device_id does not match the key request's \
                 requester_device_id"
                    .into(),
            ));
        }

        let grant = crate::content_key::grant_content_key(
            grantor_identity,
            content_key,
            key_id,
            epoch,
            &self.session.account_id,
            requester,
        )?;
        let payload =
            crate::key_admission::encode_key_reply(request_message_id, &grant.to_bytes()?)?;
        let topic = format!(
            "account/{}/device/{}",
            self.session.account_id, requester.device_id
        );
        self.publish(
            &topic,
            payload,
            Some(crate::key_admission::KEY_REPLY_PAYLOAD_TYPE.to_string()),
        )
        .await
    }

    /// **Content-key rotation, grantor side** (key_admission module docs,
    /// "Rotation"). Seal `content_key` (a NEW key: fresh `key_id`, `epoch`
    /// greater than the one it replaces) to every eligible entry of `roster`
    /// via [`Self::seal_to_devices`] (same pin, P12 and fetch-before-wrap
    /// rules: `roster` must come from [`Self::fetch_roster`] on this client,
    /// just before this call, and must already exclude every device that is
    /// being removed), then publish each grant to its device's own topic as a
    /// **retained** `qr.view/reply` whose `in_reply_to` is
    /// [`crate::key_admission::ROTATION_IN_REPLY_TO`], so a device that is
    /// offline now finds it with `catch_up` when it next connects.
    ///
    /// Returns the device ids a grant was published for. A device that is not
    /// in the result (no verified sealing key, pin disagreement, publish
    /// failure) did not get the new key and must re-request it (§5.6).
    ///
    /// The person running the rotation is the authorization (§5.6's "not
    /// automatic" rule): call this only from an explicit operator action.
    pub async fn push_rotated_content_key(
        &self,
        grantor_identity: &DeviceKeypair,
        content_key: &crate::sealing::SymmetricKey,
        key_id: [u8; 16],
        epoch: u32,
        authority_root_pubkey: &[u8; 32],
        roster: &[crate::roster::VerifiedRosterEntry],
    ) -> Result<Vec<String>, FabricError> {
        let sealed = self.seal_to_devices(
            grantor_identity,
            content_key,
            key_id,
            epoch,
            authority_root_pubkey,
            roster,
        )?;
        let mut done = Vec::with_capacity(sealed.sealed.len());
        for s in sealed.sealed {
            let payload = crate::key_admission::encode_key_reply(
                crate::key_admission::ROTATION_IN_REPLY_TO,
                &s.grant_bytes,
            )?;
            let topic = format!(
                "account/{}/device/{}",
                self.session.account_id, s.target_device_id
            );
            match self
                .publish(
                    &topic,
                    payload,
                    Some(crate::key_admission::KEY_REPLY_PAYLOAD_TYPE.to_string()),
                )
                .await
            {
                Ok(_) => done.push(s.target_device_id),
                Err(e) => tracing::warn!(
                    device_id = %s.target_device_id,
                    error = %e,
                    "rotation grant not published; the device must re-request the key"
                ),
            }
        }
        Ok(done)
    }

    /// Existing-device side: start a pairing session. Returns immediately;
    /// the caller renders `qr_payload` (in the returned [`PairInitiated`])
    /// as a QR code and awaits the returned [`PairClaimWaiter`] for someone
    /// to scan it.
    pub async fn pair_initiate(
        &self,
        label: &str,
    ) -> Result<(PairInitiated, PairClaimWaiter), FabricError> {
        let (event_tx, event_rx) = oneshot::channel();
        let tag = self.core.alloc_tag();
        self.core
            .shared
            .pending_pair_setup
            .lock()
            .expect("pending_pair_setup lock")
            .insert(tag, event_tx);

        let result = self
            .core
            .request_tagged(
                tag,
                Body::TPair(v1::TPair {
                    step: v1::PairStep::Initiate as i32,
                    step_body: Some(v1::t_pair::StepBody::Initiate(v1::TPairInitiate {
                        label: label.to_string(),
                    })),
                }),
            )
            .await;

        match result {
            Ok(Body::RPair(v1::RPair {
                step_body: Some(v1::r_pair::StepBody::Initiated(r)),
                ..
            })) => Ok((
                PairInitiated {
                    pair_session_id: r.pair_session_id,
                    qr_payload: r.qr_payload,
                    expires_at_ms: r.expires_at_ms,
                },
                PairClaimWaiter { rx: event_rx },
            )),
            Ok(other) => {
                self.core
                    .shared
                    .pending_pair_setup
                    .lock()
                    .expect("pending_pair_setup lock")
                    .remove(&tag);
                Err(FabricError::Protocol(format!(
                    "expected RPair(Initiated), got {other:?}"
                )))
            }
            Err(e) => {
                self.core
                    .shared
                    .pending_pair_setup
                    .lock()
                    .expect("pending_pair_setup lock")
                    .remove(&tag);
                Err(e)
            }
        }
    }

    /// Existing-device side: approve a claimed session, signing the claimed
    /// device's key material (from the [`PairClaimNotice`] a
    /// [`PairClaimWaiter`] resolved to) with this device's own
    /// [`DeviceKeypair`] — the one from when *this* device was itself
    /// paired. See `DeviceKeypair`'s docs for why a device with no key of
    /// its own (never itself paired) cannot approve anything.
    ///
    /// **v2 only.** The signature is always the F7 v2 attestation
    /// ([`crate::attestation::sign_attestation_v2`]), covering
    /// `notice.new_device_id`, the claimed Ed25519 identity key, and the
    /// claimed X25519 sealing key. A claim with **no sealing key** (the
    /// retired v1 format: a bare-key signature, no context string, no device
    /// id) is refused with [`FabricError::PairingFormatRetired`] before
    /// anything is signed or sent (S1 ruling 10, 2026-11-26; review round 6 F1/F2
    /// are where the v1 path's holes came from). A hub that strips the sealing
    /// key from `DPairClaim` therefore gets a refusal, never a v1 signature.
    ///
    /// **Refused before anything is signed** (review round 6 F1, review round 7 R1): a
    /// `new_device_pubkey` that is not 32 bytes, and a `new_device_id` that
    /// is not a canonical UUIDv4 or that is already in use (see
    /// [`note_known_devices`](Self::note_known_devices); the roster is asked,
    /// and an unanswered question is a refusal).
    pub async fn pair_approve(
        &self,
        pair_session_id: &str,
        keypair: &DeviceKeypair,
        notice: &PairClaimNotice,
    ) -> Result<PairApproved, FabricError> {
        // S1 ruling 10: the v1 format is off. Checked first: it is the
        // cheapest refusal and the one a caller most needs to read.
        let Some(sealing) = &notice.sealing else {
            return Err(FabricError::PairingFormatRetired);
        };

        // review round 8 P3. The approver is the role the R1 omission attack targets,
        // and an in-memory pin book is empty again after a restart. Refuse to
        // sign on one unless the caller opted in by name
        // (`PinBook::in_memory_unsafe_for_approvals`).
        if !self.pins.approvals_allowed() {
            return Err(FabricError::PinStore(
                crate::pin_store::PinStoreError::NotDurable,
            ));
        }

        // Before signing anything, establish that the sealing key
        // travelling with this claim is actually vouched for by the
        // claiming device's own identity key. Approving is the moment this
        // device puts its signature on an attestation that becomes a
        // durable credential in the household's chain — signing a binding
        // we have not checked is exactly the thing not to do, and a
        // relaying hub can rewrite `x25519_pubkey` in transit but cannot
        // forge `binding_sig` without the claimant's identity private key.
        //
        // Fail closed: a claim whose binding does not verify is refused
        // here, not passed through for a roster reader to reject later.
        notice.verify_sealing_binding()?;

        // review round 6 F1. A device identity key is 32 bytes; anything else is
        // refused before anything is signed or sent.
        if notice.new_device_pubkey.len() != 32 {
            return Err(FabricError::Protocol(format!(
                "refusing to approve: new_device_pubkey is {} bytes, not a 32-byte Ed25519 key",
                notice.new_device_pubkey.len()
            )));
        }

        // review round 7 R1: a v2 attestation binds `new_device_id`; make sure it is
        // not an existing device's.
        self.ensure_new_device_id_is_unused(&notice.new_device_id)
            .await?;

        let signed_at_ms = now_ms();
        let ed25519_pubkey: [u8; 32] =
            notice
                .new_device_pubkey
                .as_slice()
                .try_into()
                .map_err(|_| {
                    FabricError::Protocol(
                        "new_device_pubkey must be 32 bytes for a v2 attestation".into(),
                    )
                })?;
        let x25519_pubkey: [u8; 32] =
            sealing.x25519_pubkey.as_slice().try_into().map_err(|_| {
                FabricError::Protocol(
                    "new_device_sealing_pubkey must be 32 bytes for a v2 attestation".into(),
                )
            })?;
        let signature = crate::attestation::sign_attestation_v2(
            keypair,
            &notice.new_device_id,
            &ed25519_pubkey,
            &x25519_pubkey,
            signed_at_ms,
        )
        .ok_or_else(|| {
            FabricError::Protocol(
                "failed to build v2 attestation material (new_device_id too long)".into(),
            )
        })?
        .to_vec();
        let body = self
            .core
            .request(Body::TPair(v1::TPair {
                step: v1::PairStep::Approve as i32,
                step_body: Some(v1::t_pair::StepBody::Approve(v1::TPairApprove {
                    pair_session_id: pair_session_id.to_string(),
                    signature,
                    signed_at_ms,
                })),
            }))
            .await?;
        match body {
            Body::RPair(v1::RPair {
                step_body: Some(v1::r_pair::StepBody::Complete(c)),
                ..
            }) => {
                self.note_known_devices([c.new_device_id.clone()]);
                Ok(PairApproved {
                    new_device_id: c.new_device_id,
                    new_device_name: c.new_device_name,
                })
            }
            other => Err(FabricError::Protocol(format!(
                "expected RPair(Complete), got {other:?}"
            ))),
        }
    }

    /// New-device side: connect and claim a pairing session — the one
    /// pre-Hello path in the whole protocol. Not a method on an existing
    /// `FabricClient` (there is no account yet); returns a
    /// [`PendingPairing`] instead, which can only wait for the outcome.
    /// `pair_session_id` and the endpoint embedded in `url` both come from
    /// the scanned QR payload (parsing `quickring://pair?...` is left to
    /// the caller — a URL query string, not something this SDK needs to
    /// own parsing for).
    pub async fn pair_claim(
        url: &str,
        pair_session_id: &str,
        keypair: &DeviceKeypair,
        proposed_device_name: &str,
    ) -> Result<(ClaimAcknowledged, PendingPairing), FabricError> {
        let (tx, rx) = transport::ws_connect(url).await?;
        Self::pair_claim_over(tx, rx, pair_session_id, keypair, proposed_device_name).await
    }

    /// [`pair_claim`](Self::pair_claim) to a hub whose `wss://` certificate is
    /// checked against pinned household CAs only. Pass the pins that came in
    /// the pairing payload ([`crate::pairing::PairPayload::hub_trust`]), so a
    /// new device trusts the household hub from its first byte (never on first
    /// use). `None` behaves exactly like `pair_claim`.
    pub async fn pair_claim_with_trust(
        url: &str,
        pair_session_id: &str,
        keypair: &DeviceKeypair,
        proposed_device_name: &str,
        trust: Option<&crate::hub_tls::HubTrust>,
    ) -> Result<(ClaimAcknowledged, PendingPairing), FabricError> {
        let (tx, rx) = transport::ws_connect_with_trust(url, trust).await?;
        Self::pair_claim_over(tx, rx, pair_session_id, keypair, proposed_device_name).await
    }

    /// [`pair_claim`](Self::pair_claim) over any transport pair — the
    /// pairing-flow counterpart to [`connect_over`](Self::connect_over).
    pub async fn pair_claim_over(
        tx_half: Box<dyn TransportTx>,
        rx_half: Box<dyn TransportRx>,
        pair_session_id: &str,
        keypair: &DeviceKeypair,
        proposed_device_name: &str,
    ) -> Result<(ClaimAcknowledged, PendingPairing), FabricError> {
        let core = spawn_transport_tasks(tx_half, rx_half);

        // 1. Version negotiation — identical to connect_over.
        let body = core
            .request(Body::TVersion(v1::TVersion {
                version: PROTOCOL_VERSION.to_string(),
                max_envelope_size: 0,
            }))
            .await?;
        match body {
            Body::RVersion(v) if v.version == PROTOCOL_VERSION => {}
            Body::RVersion(v) => {
                return Err(FabricError::Protocol(format!(
                    "hub speaks unsupported version {}",
                    v.version
                )))
            }
            other => {
                return Err(FabricError::Protocol(format!(
                    "expected RVersion, got {other:?}"
                )))
            }
        }

        // 2. Claim — no THello. There is no account yet; the hub accepts
        // exactly this one message type pre-Hello.
        //
        // F7 (protocol.md/encryption.md §5.3): mint a fresh sealing keypair
        // and cross-sign its public half with this device's identity key
        // (§3.2's `qr-sealing-binding-v1` binding, corrected per the
        // 2026-08-18 security sign-off to cover the identity key rather
        // than `device_id` — see `crate::sealing::cross_sign_sealing_key`'s
        // docs for why: this device has no `device_id` yet, so a binding
        // that covered one could not be produced here). Every claim made
        // through this SDK is therefore a v2 claim; there is no toggle to
        // send a v1 (sealing-less) claim on purpose.
        let sealing_keypair = crate::sealing::SealingKeypair::generate();
        let sealing_pubkey = sealing_keypair.public_key_bytes();
        let sealing_created_at_ms = now_ms();
        let sealing_binding_sig =
            crate::sealing::cross_sign_sealing_key(keypair, &sealing_pubkey, sealing_created_at_ms);

        let (event_tx, event_rx) = oneshot::channel();
        let tag = core.alloc_tag();
        core.shared
            .pending_pair_setup
            .lock()
            .expect("pending_pair_setup lock")
            .insert(tag, event_tx);

        let result = core
            .request_tagged(
                tag,
                Body::TPair(v1::TPair {
                    step: v1::PairStep::Claim as i32,
                    step_body: Some(v1::t_pair::StepBody::Claim(v1::TPairClaim {
                        pair_session_id: pair_session_id.to_string(),
                        new_device_pubkey: keypair.public_key_bytes().to_vec(),
                        client_info: Some(v1::ClientInfo {
                            platform: std::env::consts::OS.to_string(),
                            sdk_name: "fabric-kit".to_string(),
                            sdk_version: crate::VERSION.to_string(),
                            app_name: String::new(),
                        }),
                        proposed_device_name: proposed_device_name.to_string(),
                        // F7's sealing-key fields on the wire
                        // (protocol.md/encryption.md §5.3). All three
                        // travel together — the hub rejects a claim that
                        // sets some but not all (`SealingClaim::from_wire`).
                        new_device_sealing_pubkey: sealing_pubkey.to_vec(),
                        new_device_sealing_binding_sig: sealing_binding_sig.to_vec(),
                        sealing_created_at_ms,
                    })),
                }),
            )
            .await;

        match result {
            Ok(Body::RPair(v1::RPair {
                step_body: Some(v1::r_pair::StepBody::Claimed(r)),
                ..
            })) => {
                // Heartbeat: TPing every 30s, same as connect_over's step 3
                // (client.rs:633-647), started here because this path never
                // reaches connect_over_inner (it's pre-Hello). Without this,
                // a claimed pairing session sits idle waiting on a human's
                // approval — often well past the hub's idle-close — and gets
                // killed before wait_for_result ever sees an outcome. Stops when the connection dies (request fails,
                // matching connect_over) or when PendingPairing drops
                // (heartbeat_alive upgrade fails).
                let heartbeat = core.clone();
                let heartbeat_alive = Arc::new(());
                let heartbeat_alive_weak = Arc::downgrade(&heartbeat_alive);
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
                    interval.tick().await; // the first tick fires immediately — skip it
                    loop {
                        interval.tick().await;
                        if heartbeat_alive_weak.upgrade().is_none() {
                            break; // PendingPairing dropped — outcome resolved or abandoned
                        }
                        let ping = Body::TPing(v1::TPing {
                            client_time_ms: now_ms(),
                        });
                        if heartbeat.request(ping).await.is_err() {
                            break;
                        }
                    }
                });

                Ok((
                    ClaimAcknowledged {
                        pair_session_id: r.pair_session_id,
                        expires_at_ms: r.expires_at_ms,
                    },
                    PendingPairing {
                        _core: core,
                        rx: event_rx,
                        _heartbeat_alive: heartbeat_alive,
                        identity_pubkey: keypair.public_key_bytes(),
                        sealing_keypair,
                    },
                ))
            }
            Ok(other) => {
                core.shared
                    .pending_pair_setup
                    .lock()
                    .expect("pending_pair_setup lock")
                    .remove(&tag);
                Err(FabricError::Protocol(format!(
                    "expected RPair(Claimed), got {other:?}"
                )))
            }
            Err(e) => {
                core.shared
                    .pending_pair_setup
                    .lock()
                    .expect("pending_pair_setup lock")
                    .remove(&tag);
                Err(e)
            }
        }
    }
}

/// Hand one inbound reply to the raw channel. Returns `false` when no raw
/// channel is claimed (so the caller falls back to normal dispatch). A full
/// channel drops the frame with a warning rather than stall the read task,
/// which would block every other request and subscription on the session; the
/// raw caller's own request timeout covers the loss.
fn route_raw_reply(shared: &Shared, bytes: Vec<u8>) -> bool {
    let tx = shared.raw_tx.lock().expect("raw_tx lock").clone();
    let Some(tx) = tx else { return false };
    match RawFrame::parse(bytes) {
        Ok(frame) => {
            if let Err(e) = tx.try_send(frame) {
                tracing::warn!(error = %e, "raw channel full or closed; reply dropped");
            }
        }
        Err(e) => tracing::warn!(error = %e, "inbound reply was not a valid raw frame"),
    }
    true
}

/// Route one inbound envelope: replies to their pending request, deliveries to
/// their subscription stream.
async fn dispatch(env: Envelope, shared: &Arc<Shared>) {
    use Body;
    match env.body {
        Some(Body::DDeliver(d)) => {
            let tx = {
                shared
                    .subs
                    .lock()
                    .expect("subs lock")
                    .get(&d.subscription_id)
                    .cloned()
            };
            if let Some(tx) = tx {
                let retained = d.retained;
                let delivery = delivery_from_wire(d);
                let _ = tx.send(Inbound { delivery, retained }).await;
            } else {
                tracing::debug!("delivery for unknown subscription (ignored)");
            }
        }
        // v0 does not surface presence pushes.
        Some(Body::DPresence(_)) => {}
        // the hub is telling us this device's credentials are dead.
        // Previously this fell through to the generic tagged-reply arm
        // below, matched no pending tag (it is an untagged push), and was
        // dropped with a `debug!` — so a revoked client carried on
        // publishing, subscribing, and holding content keys as if nothing
        // had happened. Revocation has to *propagate*, and the only
        // fail-closed reading of "propagate" is: stop using this session,
        // now, and tell the caller.
        Some(Body::DSessionRevoked(r)) => {
            let revocation = SessionRevocation {
                device_id: r.device_id,
                account_id: r.account_id,
                reason: SessionRevokeReason::from_wire(r.reason),
                revoked_at_ms: r.revoked_at_ms,
            };
            tracing::warn!(
                device_id = %revocation.device_id,
                account_id = %revocation.account_id,
                reason = revocation.reason.as_str(),
                revoked_at_ms = revocation.revoked_at_ms,
                "hub revoked this session; failing all in-flight and future requests"
            );

            // Latch first, so anything racing us into `request_tagged`
            // already sees the revocation and never reaches the wire.
            let already_revoked = shared.revoked.borrow().is_some();
            if !already_revoked {
                shared.revoked.send_replace(Some(revocation.clone()));
            }

            // Fail every waiter that is already in flight. These would
            // otherwise sit until the 10s request timeout and then report a
            // misleading `Timeout`.
            let err = || revocation.to_error();
            for (_, reply) in shared.pending.lock().expect("pending lock").drain() {
                let _ = reply.send(Err(err()));
            }
            for (_, reply) in shared
                .pending_pair_setup
                .lock()
                .expect("pending_pair_setup lock")
                .drain()
            {
                let _ = reply.send(Err(err()));
            }
            for (_, reply) in shared
                .pending_pair_events
                .lock()
                .expect("pending_pair_events lock")
                .drain()
            {
                let _ = reply.send(Err(err()));
            }

            // End every delivery stream. Dropping the senders is what makes
            // a subscriber's `recv()` return `None` rather than block
            // forever on a session that will never deliver again.
            shared
                .pending_subs
                .lock()
                .expect("pending_subs lock")
                .clear();
            shared.subs.lock().expect("subs lock").clear();
            shared.close_raw();
        }
        // route by pair_session_id to whichever
        // PairClaimWaiter/PendingPairing registered for it (see
        // `pending_pair_events`'s docs) — the counterpart to DDeliver's
        // routing by subscription_id above.
        Some(Body::DPairClaim(c)) => {
            let waiter = shared
                .pending_pair_events
                .lock()
                .expect("pending_pair_events lock")
                .remove(&c.pair_session_id);
            match waiter {
                Some(reply) => {
                    let _ = reply.send(Ok(Body::DPairClaim(c)));
                }
                None => tracing::debug!(
                    pair_session_id = %c.pair_session_id,
                    "DPairClaim for unknown/unregistered session (ignored)"
                ),
            }
        }
        Some(Body::DPairResult(r)) => {
            let waiter = shared
                .pending_pair_events
                .lock()
                .expect("pending_pair_events lock")
                .remove(&r.pair_session_id);
            match waiter {
                Some(reply) => {
                    let _ = reply.send(Ok(Body::DPairResult(r)));
                }
                None => tracing::debug!(
                    pair_session_id = %r.pair_session_id,
                    "DPairResult for unknown/unregistered session (ignored)"
                ),
            }
        }
        Some(Body::RError(e)) => {
            if let Some(reply) = shared
                .pending
                .lock()
                .expect("pending lock")
                .remove(&env.tag)
            {
                let _ = reply.send(Err(FabricError::Hub {
                    code: e.code,
                    message: e.message,
                }));
            }
            shared
                .pending_subs
                .lock()
                .expect("pending_subs lock")
                .remove(&env.tag);
            // In case this RError answers a TPair(INITIATE)/TPair(CLAIM)
            // that never got as far as producing a pair_session_id to
            // rekey into `pending_pair_events` — see the RPair arm below.
            shared
                .pending_pair_setup
                .lock()
                .expect("pending_pair_setup lock")
                .remove(&env.tag);
        }
        Some(Body::RPair(rp)) => {
            // INITIATE/CLAIM replies carry the hub-generated
            // pair_session_id, which couldn't be known (and thus
            // pre-registered by id) before now — rekey the tag-keyed
            // setup waiter into the id-keyed event map, same two-step
            // RSubscribe uses below for subscription_id. APPROVE's reply
            // (Complete) carries no session id to rekey — it's an
            // ordinary tagged reply with no further push to wait for, so
            // it just falls through to the generic resolution below.
            let pair_session_id = match &rp.step_body {
                Some(v1::r_pair::StepBody::Initiated(r)) => Some(r.pair_session_id.clone()),
                Some(v1::r_pair::StepBody::Claimed(r)) => Some(r.pair_session_id.clone()),
                _ => None,
            };
            if let Some(session_id) = pair_session_id {
                if let Some(tx) = shared
                    .pending_pair_setup
                    .lock()
                    .expect("pending_pair_setup lock")
                    .remove(&env.tag)
                {
                    shared
                        .pending_pair_events
                        .lock()
                        .expect("pending_pair_events lock")
                        .insert(session_id, tx);
                }
            }
            if let Some(reply) = shared
                .pending
                .lock()
                .expect("pending lock")
                .remove(&env.tag)
            {
                let _ = reply.send(Ok(Body::RPair(rp)));
            }
        }
        Some(Body::RSubscribe(r)) => {
            // Wire the delivery channel up before resolving the caller, so a
            // DDeliver in the very next frame is routable.
            if let Some(tx) = shared
                .pending_subs
                .lock()
                .expect("pending_subs lock")
                .remove(&env.tag)
            {
                shared
                    .subs
                    .lock()
                    .expect("subs lock")
                    .insert(r.subscription_id.clone(), tx);
            }
            if let Some(reply) = shared
                .pending
                .lock()
                .expect("pending lock")
                .remove(&env.tag)
            {
                let _ = reply.send(Ok(Body::RSubscribe(r)));
            }
        }
        Some(body) => {
            if let Some(reply) = shared
                .pending
                .lock()
                .expect("pending lock")
                .remove(&env.tag)
            {
                let _ = reply.send(Ok(body));
            } else {
                tracing::debug!(tag = env.tag, "reply for unknown tag (ignored)");
            }
        }
        None => tracing::warn!("envelope with empty body"),
    }
}

/// The wire type name of an envelope body (for the tap).
fn body_kind(body: &Option<Body>) -> &'static str {
    use Body;
    match body {
        Some(Body::TVersion(_)) => "TVersion",
        Some(Body::RVersion(_)) => "RVersion",
        Some(Body::THello(_)) => "THello",
        Some(Body::RHello(_)) => "RHello",
        Some(Body::TPing(_)) => "TPing",
        Some(Body::RPing(_)) => "RPing",
        Some(Body::TSubscribe(_)) => "TSubscribe",
        Some(Body::RSubscribe(_)) => "RSubscribe",
        Some(Body::TUnsubscribe(_)) => "TUnsubscribe",
        Some(Body::RUnsubscribe(_)) => "RUnsubscribe",
        Some(Body::TPublish(_)) => "TPublish",
        Some(Body::RPublish(_)) => "RPublish",
        Some(Body::TCatchup(_)) => "TCatchUp",
        Some(Body::RCatchup(_)) => "RCatchUp",
        Some(Body::TPair(_)) => "TPair",
        Some(Body::RPair(_)) => "RPair",
        // D3 (roster.rs) — sent/received by `FabricClient::fetch_roster`.
        Some(Body::TRoster(_)) => "TRoster",
        Some(Body::RRoster(_)) => "RRoster",
        Some(Body::RError(_)) => "RError",
        Some(Body::DDeliver(_)) => "DDeliver",
        Some(Body::DPresence(_)) => "DPresence",
        Some(Body::DPairClaim(_)) => "DPairClaim",
        Some(Body::DPairResult(_)) => "DPairResult",
        Some(Body::DSessionRevoked(_)) => "DSessionRevoked",
        None => "(empty)",
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use Body;

    // ---- in-memory mock transport + scripted mock hub ----------------------

    struct MockTx {
        tx: mpsc::Sender<Vec<u8>>,
    }
    #[async_trait]
    impl TransportTx for MockTx {
        async fn send(&mut self, frame: Vec<u8>) -> Result<(), FabricError> {
            self.tx
                .send(frame)
                .await
                .map_err(|_| FabricError::NotConnected)
        }
    }

    struct MockRx {
        rx: mpsc::Receiver<Vec<u8>>,
    }
    #[async_trait]
    impl TransportRx for MockRx {
        async fn recv(&mut self) -> Option<Result<Vec<u8>, FabricError>> {
            self.rx.recv().await.map(Ok)
        }
    }

    fn env_of(tag: u32, body: Body) -> Vec<u8> {
        encode(&Envelope {
            tag,
            body: Some(body),
        })
        .expect("encode")
        .to_vec()
    }

    /// Spawn a scripted hub; returns the client-side transport halves.
    /// `reorder_publishes`: buffer two TPublish requests, answer in reverse.
    fn spawn_mock_hub(reorder_publishes: bool) -> (Box<dyn TransportTx>, Box<dyn TransportRx>) {
        let (client_out_tx, mut client_out_rx) = mpsc::channel::<Vec<u8>>(32);
        let (hub_out_tx, hub_out_rx) = mpsc::channel::<Vec<u8>>(32);

        tokio::spawn(async move {
            let mut held: Vec<(u32, v1::TPublish)> = Vec::new();
            while let Some(frame) = client_out_rx.recv().await {
                let env = decode(frame.as_slice(), MAX_ENVELOPE_BYTES).expect("decode");
                let tag = env.tag;
                match env.body.expect("body") {
                    Body::TVersion(_) => {
                        let r = env_of(
                            tag,
                            Body::RVersion(v1::RVersion {
                                version: PROTOCOL_VERSION.to_string(),
                                max_envelope_size: 1024 * 1024,
                                hello_challenge: Vec::new(),
                                server_version: "mock-hub-test".to_string(),
                                hello_pop_format: 0,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::THello(_) => {
                        let r = env_of(
                            tag,
                            Body::RHello(v1::RHello {
                                session_id: "sess-mock".to_string(),
                                account_id: "acct-mock".to_string(),
                                resume_token: Vec::new(),
                                presence_digest: Vec::new(),
                                server_time_ms: 1,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::TPing(p) => {
                        let r = env_of(
                            tag,
                            Body::RPing(v1::RPing {
                                server_time_ms: 1,
                                client_time_ms: p.client_time_ms,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::TSubscribe(ts) => {
                        let r = env_of(
                            tag,
                            Body::RSubscribe(v1::RSubscribe {
                                subscription_id: "sub-1".to_string(),
                                topic: ts.topic.clone(),
                                server_time_ms: 1,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                        // Push a delivery in the very next frame — exercises the
                        // race-free registration path.
                        // A topic containing "retained-replay" gets a retained
                        // last-value delivery, so the origin bit can be tested.
                        let retained = ts.topic.contains("retained-replay");
                        let d = env_of(
                            0,
                            Body::DDeliver(v1::DDeliver {
                                subscription_id: "sub-1".to_string(),
                                topic: ts.topic,
                                message_id: "m-1".to_string(),
                                sender_device_id: "dev-peer".to_string(),
                                sender_account_id: "acct-mock".to_string(),
                                retained,
                                server_time_ms: 2,
                                payload: b"pushed".to_vec(),
                                payload_type: None,
                            }),
                        );
                        let _ = hub_out_tx.send(d).await;
                    }
                    Body::TPublish(tp) => {
                        if tp.topic.contains("unauthorized") {
                            let r = env_of(
                                tag,
                                Body::RError(v1::RError {
                                    code: v1::ErrorCode::TopicUnauthorized as i32,
                                    message: "nope".to_string(),
                                    details: Vec::new(),
                                }),
                            );
                            let _ = hub_out_tx.send(r).await;
                        } else if reorder_publishes {
                            held.push((tag, tp));
                            if held.len() == 2 {
                                // Reply in REVERSE order: correlation must
                                // still match each future to its own reply.
                                for (htag, htp) in held.drain(..).rev() {
                                    let r = env_of(
                                        htag,
                                        Body::RPublish(v1::RPublish {
                                            message_id: format!("id-{}", htp.topic),
                                            server_time_ms: 3,
                                        }),
                                    );
                                    let _ = hub_out_tx.send(r).await;
                                }
                            }
                        } else {
                            let r = env_of(
                                tag,
                                Body::RPublish(v1::RPublish {
                                    message_id: format!("id-{}", tp.topic),
                                    server_time_ms: 3,
                                }),
                            );
                            let _ = hub_out_tx.send(r).await;
                        }
                    }
                    _ => {}
                }
            }
        });

        (
            Box::new(MockTx { tx: client_out_tx }),
            Box::new(MockRx { rx: hub_out_rx }),
        )
    }

    async fn mock_client(reorder: bool) -> FabricClient {
        let (tx, rx) = spawn_mock_hub(reorder);
        FabricClient::connect_over(tx, rx, "dev-token", "dev-test")
            .await
            .expect("connect")
    }

    /// Version/Diagnostics debug surface (QR — DJ-requested, 2026-08-20):
    /// `SessionInfo` must surface exactly what `RVersion` sent, not the
    /// client's own compiled-in constants — proves the client reads the
    /// wire values rather than assuming them.
    #[tokio::test]
    async fn session_info_captures_negotiated_version_facts_from_rversion() {
        let client = mock_client(false).await;
        let session = client.session();
        assert_eq!(session.negotiated_protocol_version, PROTOCOL_VERSION);
        assert_eq!(session.max_envelope_size, 1024 * 1024);
        assert_eq!(session.server_version, "mock-hub-test");
    }

    /// A minimal hub that issues a `hello_challenge` in `RVersion`, then, on
    /// `THello`, reports back (over `report`) the challenge it issued and the
    /// `device_key_signature` the client sent — so a test can verify the
    /// client signed exactly `challenge ‖ account ‖ device` (Ruling 2).
    fn spawn_challenge_hub(
        challenge: Vec<u8>,
        report: mpsc::Sender<(Vec<u8>, Vec<u8>)>,
    ) -> (Box<dyn TransportTx>, Box<dyn TransportRx>) {
        spawn_challenge_hub_with_pop_format(challenge, 0, report)
    }

    fn spawn_challenge_hub_with_pop_format(
        challenge: Vec<u8>,
        hello_pop_format: u32,
        report: mpsc::Sender<(Vec<u8>, Vec<u8>)>,
    ) -> (Box<dyn TransportTx>, Box<dyn TransportRx>) {
        let (client_out_tx, mut client_out_rx) = mpsc::channel::<Vec<u8>>(32);
        let (hub_out_tx, hub_out_rx) = mpsc::channel::<Vec<u8>>(32);
        tokio::spawn(async move {
            while let Some(frame) = client_out_rx.recv().await {
                let env = decode(frame.as_slice(), MAX_ENVELOPE_BYTES).expect("decode");
                let tag = env.tag;
                match env.body.expect("body") {
                    Body::TVersion(_) => {
                        let r = env_of(
                            tag,
                            Body::RVersion(v1::RVersion {
                                version: PROTOCOL_VERSION.to_string(),
                                max_envelope_size: 1024 * 1024,
                                hello_challenge: challenge.clone(),
                                server_version: "mock-hub-test".to_string(),
                                hello_pop_format,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::THello(h) => {
                        let _ = report
                            .send((challenge.clone(), h.device_key_signature.clone()))
                            .await;
                        let r = env_of(
                            tag,
                            Body::RHello(v1::RHello {
                                session_id: "sess".into(),
                                account_id: "acct-paired".into(),
                                resume_token: Vec::new(),
                                presence_digest: Vec::new(),
                                server_time_ms: 1,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    _ => {}
                }
            }
        });
        (
            Box::new(MockTx { tx: client_out_tx }),
            Box::new(MockRx { rx: hub_out_rx }),
        )
    }

    #[tokio::test]
    async fn connect_signed_signs_challenge_account_device() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let kp = DeviceKeypair::generate();
        let pubkey = kp.public_key_bytes();
        let challenge = b"server-issued-nonce-0123456789ab".to_vec();
        let (report_tx, mut report_rx) = mpsc::channel(1);
        let (tx, rx) = spawn_challenge_hub(challenge.clone(), report_tx);

        let signer = DeviceSigner {
            account_id: "acct-paired",
            keypair: &kp,
        };
        let client = FabricClient::connect_over_inner(tx, rx, "tok", "dev-42", Some(signer))
            .await
            .expect("connect_signed");
        assert_eq!(client.session().account_id, "acct-paired");

        let (got_challenge, sig) = report_rx.recv().await.expect("hub saw THello");
        assert!(!sig.is_empty(), "a signature must be sent");

        // The signature must verify over exactly challenge ‖ account ‖ device.
        let mut expected_msg = got_challenge;
        expected_msg.extend_from_slice(b"acct-paired");
        expected_msg.extend_from_slice(b"dev-42");
        let vk = VerifyingKey::from_bytes(&pubkey).unwrap();
        let sig = Signature::from_bytes(&sig.try_into().expect("64-byte sig"));
        vk.verify(&expected_msg, &sig)
            .expect("client signed the right bytes with its device key");
    }

    /// review round 7 R4. The signed Hello message is `challenge ‖ account ‖ device`
    /// with no length prefixes and no context, so a client that is about to
    /// sign refuses a challenge that is not the 32 bytes a hub issues, before
    /// anything is signed or sent. (The hub needs no matching check: it signs
    /// nothing and verifies against the challenge it issued itself.) An empty
    /// challenge (no proof asked for) still falls back to bearer-only, and a
    /// client that is not signing does not care what the challenge is.
    #[tokio::test]
    async fn connect_signed_refuses_a_challenge_that_is_not_32_bytes() {
        for len in [1usize, 31, 33, 64] {
            let kp = DeviceKeypair::generate();
            let (report_tx, mut report_rx) = mpsc::channel(1);
            let (tx, rx) = spawn_challenge_hub(vec![0x5A; len], report_tx);
            let signer = DeviceSigner {
                account_id: "acct-paired",
                keypair: &kp,
            };
            match FabricClient::connect_over_inner(tx, rx, "tok", "dev-42", Some(signer)).await {
                Err(FabricError::Protocol(_)) => {}
                Err(other) => panic!("{len} bytes: expected a Protocol refusal, got {other:?}"),
                Ok(_) => panic!("{len} bytes: a client signed against an odd-length challenge"),
            }
            assert!(
                report_rx.try_recv().is_err(),
                "{len} bytes: THello must never have been sent"
            );
        }
        // A plain (non-signing) connect ignores the challenge's length.
        let (report_tx, _report_rx) = mpsc::channel(1);
        let (tx, rx) = spawn_challenge_hub(vec![0x5A; 7], report_tx);
        FabricClient::connect_over_inner(tx, rx, "tok", "dev-42", None)
            .await
            .expect("plain connect");
    }

    #[tokio::test]
    async fn connect_signed_refuses_when_the_hub_sends_no_challenge() {
        // review round 8 C3. A hub that issues an EMPTY challenge used to make a
        // signing client silently fall back to bearer-only: the caller could not
        // tell it had not been signed. It now fails with a typed error and never
        // sends THello.
        let kp = DeviceKeypair::generate();
        let (report_tx, mut report_rx) = mpsc::channel(1);
        let (tx, rx) = spawn_challenge_hub(Vec::new(), report_tx);
        let signer = DeviceSigner {
            account_id: "acct-paired",
            keypair: &kp,
        };
        match FabricClient::connect_over_inner(tx, rx, "tok", "dev-42", Some(signer)).await {
            Err(FabricError::HelloChallengeMissing) => {}
            Err(other) => panic!("expected HelloChallengeMissing, got {other:?}"),
            Ok(_) => panic!("a signing client carried on without a challenge"),
        }
        assert!(
            report_rx.try_recv().is_err(),
            "no THello (and so no bearer token) was sent"
        );
        // The same hub is fine for a client that did not ask to sign.
        let (report_tx, mut report_rx) = mpsc::channel(1);
        let (tx, rx) = spawn_challenge_hub(Vec::new(), report_tx);
        let _plain = FabricClient::connect_over(tx, rx, "tok", "dev-42")
            .await
            .expect("a plain connect never needed a challenge");
        let (_c, sig) = report_rx.recv().await.expect("hub saw THello");
        assert!(sig.is_empty());
    }

    /// SR-5 (b), P1 acceptance test 7: the Hello signer refuses an account id or
    /// a device id with a space or any byte outside `[A-Za-z0-9-]`, before
    /// anything is signed or THello is sent, whatever challenge the hub sent.
    #[tokio::test]
    async fn connect_signed_refuses_ids_outside_the_hello_charset() {
        let bad: [(&str, &str); 9] = [
            ("acct paired", "dev-42"),
            ("acct-paired", "dev 42"),
            ("                                ", "dev-42"),
            ("acct_paired", "dev-42"),
            ("acct.paired", "dev-42"),
            ("acct-paired", "dev/42"),
            ("", "dev-42"),
            ("acct-paired", ""),
            ("acct-pairé", "dev-42"),
        ];
        for (account, device) in bad {
            let kp = DeviceKeypair::generate();
            let (report_tx, mut report_rx) = mpsc::channel(1);
            let (tx, rx) = spawn_challenge_hub(vec![0x20; 32], report_tx);
            let signer = DeviceSigner {
                account_id: account,
                keypair: &kp,
            };
            match FabricClient::connect_over_inner(tx, rx, "tok", device, Some(signer)).await {
                Err(FabricError::Protocol(m)) => assert!(m.contains("SR-5"), "{m}"),
                Err(other) => panic!("{account:?}/{device:?}: expected a refusal, got {other:?}"),
                Ok(_) => panic!("{account:?}/{device:?}: a Hello was signed"),
            }
            assert!(
                report_rx.try_recv().is_err(),
                "{account:?}/{device:?}: THello must never have been sent"
            );
        }
        // The ids real households use pass: a hub-minted UUID and short account ids.
        for id in [
            "lab-1",
            "home-1",
            "c348cd37-9fc7-4185-8b2f-07617a818531",
            "A1-b2",
        ] {
            assert!(hello_id_ok(id), "{id}");
        }
        assert!(!hello_id_ok(&"a".repeat(HELLO_ID_MAX_LEN + 1)));
        // A client that does not sign is not affected (it signs nothing).
        let (report_tx, _r) = mpsc::channel(1);
        let (tx, rx) = spawn_challenge_hub(vec![0x5A; 32], report_tx);
        FabricClient::connect_over_inner(tx, rx, "tok", "dev 42", None)
            .await
            .expect("plain connect is unchanged");
    }

    #[tokio::test]
    async fn plain_connect_sends_no_signature() {
        // The unsigned path (interim-token / unpaired device) is unchanged.
        let challenge = b"a-challenge".to_vec();
        let (report_tx, mut report_rx) = mpsc::channel(1);
        let (tx, rx) = spawn_challenge_hub(challenge, report_tx);
        let _client = FabricClient::connect_over(tx, rx, "tok", "dev-42")
            .await
            .expect("connect");
        let (_challenge, sig) = report_rx.recv().await.expect("hub saw THello");
        assert!(sig.is_empty(), "plain connect never signs");
    }

    #[tokio::test]
    async fn connect_signed_succeeds_with_hello_pop_format_0() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let kp = DeviceKeypair::generate();
        let pubkey = kp.public_key_bytes();
        let challenge = vec![0x42; 32];
        let (report_tx, mut report_rx) = mpsc::channel(1);
        let (tx, rx) = spawn_challenge_hub_with_pop_format(challenge.clone(), 0, report_tx);

        let client = FabricClient::connect_signed_over(tx, rx, "tok", "dev-42", "acct-paired", &kp)
            .await
            .expect("connect_signed with hello_pop_format == 0 must succeed");
        assert_eq!(client.session().account_id, "acct-paired");

        let (got_challenge, sig) = report_rx.recv().await.expect("hub saw THello");
        assert_eq!(got_challenge, challenge);
        let mut expected_msg = got_challenge;
        expected_msg.extend_from_slice(b"acct-paired");
        expected_msg.extend_from_slice(b"dev-42");
        let vk = VerifyingKey::from_bytes(&pubkey).unwrap();
        let sig = Signature::from_bytes(&sig.try_into().expect("64-byte sig"));
        vk.verify(&expected_msg, &sig)
            .expect("format 0 signature must still verify over challenge || account || device");
    }

    #[tokio::test]
    async fn connect_signed_refuses_hello_pop_format_1_without_sending_hello() {
        let kp = DeviceKeypair::generate();
        let challenge = vec![0x5A; 32];
        let (report_tx, mut report_rx) = mpsc::channel(1);
        let (tx, rx) = spawn_challenge_hub_with_pop_format(challenge, 1, report_tx);

        match FabricClient::connect_signed_over(tx, rx, "tok", "dev-42", "acct-paired", &kp).await {
            Err(FabricError::Protocol(msg)) => {
                assert!(
                    msg.contains("hello_pop_format") && msg.contains('1'),
                    "unexpected error message: {msg}"
                );
            }
            Err(other) => panic!("expected Protocol refusal, got {other:?}"),
            Ok(_) => panic!("connect_signed must fail closed on hello_pop_format == 1"),
        }

        // Waiting for the channel to close ensures the hub task drained every
        // outbound frame before exiting; None proves zero THello frames arrived.
        assert!(
            report_rx.recv().await.is_none(),
            "hub must receive zero THello frames when hello_pop_format == 1 is refused"
        );
    }

    #[tokio::test]
    async fn connect_signed_refuses_unknown_hello_pop_format_without_sending_hello() {
        for format in [2u32, 99, u32::MAX] {
            let kp = DeviceKeypair::generate();
            let challenge = vec![0x5A; 32];
            let (report_tx, mut report_rx) = mpsc::channel(1);
            let (tx, rx) = spawn_challenge_hub_with_pop_format(challenge, format, report_tx);

            match FabricClient::connect_signed_over(tx, rx, "tok", "dev-42", "acct-paired", &kp)
                .await
            {
                Err(FabricError::Protocol(msg)) => {
                    assert!(
                        msg.contains("hello_pop_format") && msg.contains(&format.to_string()),
                        "format {format}: unexpected error message: {msg}"
                    );
                }
                Err(other) => panic!("format {format}: expected Protocol refusal, got {other:?}"),
                Ok(_) => panic!("format {format}: connect_signed must fail closed"),
            }

            assert!(
                report_rx.recv().await.is_none(),
                "format {format}: hub must receive zero THello frames"
            );
        }
    }

    #[tokio::test]
    async fn plain_connect_succeeds_with_nonzero_hello_pop_format() {
        // Unsigned connects hold no signer and never sign a PoP, so a nonzero
        // hello_pop_format must not break them.
        for format in [1u32, 99] {
            let challenge = vec![0x5A; 32];
            let (report_tx, mut report_rx) = mpsc::channel(1);
            let (tx, rx) = spawn_challenge_hub_with_pop_format(challenge, format, report_tx);

            let client = FabricClient::connect_over(tx, rx, "tok", "dev-42")
                .await
                .unwrap_or_else(|e| {
                    panic!("unsigned connect must succeed for hello_pop_format == {format}: {e:?}")
                });
            assert_eq!(client.session().account_id, "acct-paired");

            let (_challenge, sig) = report_rx.recv().await.expect("hub saw THello");
            assert!(
                sig.is_empty(),
                "format {format}: unsigned connect must not send a device_key_signature"
            );
        }
    }

    #[tokio::test]
    async fn handshake_and_publish_resolve() {
        let client = mock_client(false).await;
        assert_eq!(client.session().account_id, "acct-mock");

        let receipt = client
            .publish("account/acct-mock/broadcast", b"hi".to_vec(), None)
            .await
            .expect("publish");
        assert_eq!(receipt.message_id, "id-account/acct-mock/broadcast");
    }

    #[tokio::test]
    async fn publish_rejects_on_rerror() {
        let client = mock_client(false).await;
        let err = client
            .publish("account/unauthorized/broadcast", b"x".to_vec(), None)
            .await
            .expect_err("should be rejected");
        match err {
            FabricError::Hub { code, .. } => {
                assert_eq!(code, v1::ErrorCode::TopicUnauthorized as i32);
            }
            other => panic!("expected Hub error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn tag_correlation_survives_reordered_replies() {
        let client = mock_client(true).await;
        let (ra, rb) = tokio::join!(
            client.publish("account/acct-mock/a", b"1".to_vec(), None),
            client.publish("account/acct-mock/b", b"2".to_vec(), None),
        );
        // Replies arrived in reverse order; each future must still get ITS reply.
        assert_eq!(ra.expect("a").message_id, "id-account/acct-mock/a");
        assert_eq!(rb.expect("b").message_id, "id-account/acct-mock/b");
    }

    #[tokio::test]
    async fn wire_tap_sees_handshake_and_publish() {
        let client = mock_client(false).await;
        // Tap attached AFTER connect: the handshake must come from the replay.
        let mut tap = client.wire_events();

        client
            .publish("account/acct-mock/broadcast", b"x".to_vec(), None)
            .await
            .expect("publish");

        let mut seen = Vec::new();
        loop {
            let event = tokio::time::timeout(Duration::from_secs(2), tap.next())
                .await
                .expect("event in time")
                .expect("tap open");
            seen.push((event.direction, event.kind));
            if event.direction == WireDirection::Inbound && event.kind == "RPublish" {
                break;
            }
        }
        assert!(seen.contains(&(WireDirection::Outbound, "TVersion"))); // replayed
        assert!(seen.contains(&(WireDirection::Inbound, "RHello"))); // replayed
        assert!(seen.contains(&(WireDirection::Outbound, "TPublish"))); // live
    }

    // ---- pair_claim_over heartbeat (regression) ----------------------

    /// Scripted hub for the pairing-claim path: answers `TVersion` and
    /// `TPair(CLAIM)`, reports every `TPing` it receives on `ping_tx` (and
    /// answers with `RPing`), and pushes a `DPairResult` only when the test
    /// sends one on `result_rx` — so a test controls exactly when the
    /// pairing outcome resolves, independent of the heartbeat.
    fn spawn_pair_hub(
        ping_tx: mpsc::Sender<()>,
        mut result_rx: mpsc::Receiver<v1::DPairResult>,
    ) -> (Box<dyn TransportTx>, Box<dyn TransportRx>) {
        let (client_out_tx, mut client_out_rx) = mpsc::channel::<Vec<u8>>(32);
        let (hub_out_tx, hub_out_rx) = mpsc::channel::<Vec<u8>>(32);
        let push_tx = hub_out_tx.clone();

        tokio::spawn(async move {
            while let Some(frame) = client_out_rx.recv().await {
                let env = decode(frame.as_slice(), MAX_ENVELOPE_BYTES).expect("decode");
                let tag = env.tag;
                match env.body.expect("body") {
                    Body::TVersion(_) => {
                        let r = env_of(
                            tag,
                            Body::RVersion(v1::RVersion {
                                version: PROTOCOL_VERSION.to_string(),
                                max_envelope_size: 1024 * 1024,
                                hello_challenge: Vec::new(),
                                server_version: "mock-hub-test".to_string(),
                                hello_pop_format: 0,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::TPair(p) if p.step == v1::PairStep::Claim as i32 => {
                        if let Some(v1::t_pair::StepBody::Claim(c)) = p.step_body {
                            let r = env_of(
                                tag,
                                Body::RPair(v1::RPair {
                                    step: v1::PairStep::Claim as i32,
                                    step_body: Some(v1::r_pair::StepBody::Claimed(
                                        v1::RPairClaimed {
                                            pair_session_id: c.pair_session_id,
                                            expires_at_ms: 60_000,
                                        },
                                    )),
                                }),
                            );
                            let _ = hub_out_tx.send(r).await;
                        }
                    }
                    Body::TPing(p) => {
                        let _ = ping_tx.send(()).await;
                        let r = env_of(
                            tag,
                            Body::RPing(v1::RPing {
                                server_time_ms: 1,
                                client_time_ms: p.client_time_ms,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    _ => {}
                }
            }
        });

        // A second task forwards whatever DPairResult the test schedules,
        // at whatever moment the test chooses to schedule it.
        tokio::spawn(async move {
            while let Some(result) = result_rx.recv().await {
                let d = env_of(0, Body::DPairResult(result));
                let _ = push_tx.send(d).await;
            }
        });

        (
            Box::new(MockTx { tx: client_out_tx }),
            Box::new(MockRx { rx: hub_out_rx }),
        )
    }

    /// Regression test for the production bug found 2026-08-14: a claimed
    /// pairing session (`pair_claim_over`) had no heartbeat at all, so it
    /// relied on the hub's idle-close *not* firing before a human approved
    /// on another device — structurally impossible once the approval wait
    /// (120s in `quickring/gateway`) exceeds the hub's idle timeout (90s,
    /// confirmed live). This proves a `TPing` goes out well inside that
    /// window; before the fix this test hangs until its own timeout fires,
    /// because nothing on the wire ever produces a `TPing`.
    #[tokio::test(start_paused = true)]
    async fn pair_claim_over_sends_heartbeat_before_approval_window_elapses() {
        let (ping_tx, mut ping_rx) = mpsc::channel(4);
        let (_result_tx, result_rx) = mpsc::channel(1);
        let (tx, rx) = spawn_pair_hub(ping_tx, result_rx);

        let kp = DeviceKeypair::generate();
        let (ack, _pending) =
            FabricClient::pair_claim_over(tx, rx, "pair-sess-1", &kp, "New Device")
                .await
                .expect("claim");
        assert_eq!(ack.pair_session_id, "pair-sess-1");

        // `start_paused` auto-advances virtual time to the next pending
        // timer once nothing else is runnable — i.e. straight to the 30s
        // heartbeat tick, deterministically and without real wall-clock
        // waiting. Bound with a 120s timeout to mirror the real
        // APPROVAL_TIMEOUT / hub-idle-close race this bug produced.
        tokio::time::timeout(Duration::from_secs(120), ping_rx.recv())
            .await
            .expect("a TPing must fire before a 120s approval wait elapses")
            .expect("hub channel open");
    }

    /// S1 ruling 10 (v1 off), claimant side. Every claim this SDK sends is a v2
    /// claim: all three sealing fields set, sized, and the binding signature
    /// verifies under the claimant's own identity key. There is no code path
    /// (and no toggle) that sends a sealing-less claim, so a build of this SDK
    /// cannot be the source of a v1 claim.
    #[tokio::test]
    async fn pair_claim_over_sends_only_v2_claims() {
        let (client_out_tx, mut client_out_rx) = mpsc::channel::<Vec<u8>>(32);
        let (hub_out_tx, hub_out_rx) = mpsc::channel::<Vec<u8>>(32);
        let (seen_tx, mut seen_rx) = mpsc::channel::<v1::TPairClaim>(4);
        tokio::spawn(async move {
            while let Some(frame) = client_out_rx.recv().await {
                let env = decode(frame.as_slice(), MAX_ENVELOPE_BYTES).expect("decode");
                let tag = env.tag;
                match env.body.expect("body") {
                    Body::TVersion(_) => {
                        let _ = hub_out_tx
                            .send(env_of(
                                tag,
                                Body::RVersion(v1::RVersion {
                                    version: PROTOCOL_VERSION.to_string(),
                                    max_envelope_size: 1024 * 1024,
                                    hello_challenge: Vec::new(),
                                    server_version: "mock-hub-test".to_string(),
                                    hello_pop_format: 0,
                                }),
                            ))
                            .await;
                    }
                    Body::TPair(v1::TPair {
                        step_body: Some(v1::t_pair::StepBody::Claim(c)),
                        ..
                    }) => {
                        let _ = hub_out_tx
                            .send(env_of(
                                tag,
                                Body::RPair(v1::RPair {
                                    step: v1::PairStep::Claim as i32,
                                    step_body: Some(v1::r_pair::StepBody::Claimed(
                                        v1::RPairClaimed {
                                            pair_session_id: c.pair_session_id.clone(),
                                            expires_at_ms: 60_000,
                                        },
                                    )),
                                }),
                            ))
                            .await;
                        let _ = seen_tx.send(c).await;
                    }
                    _ => {}
                }
            }
        });

        let kp = DeviceKeypair::generate();
        let (_ack, _pending) = FabricClient::pair_claim_over(
            Box::new(MockTx { tx: client_out_tx }),
            Box::new(MockRx { rx: hub_out_rx }),
            "pair-sess-v2",
            &kp,
            "New Device",
        )
        .await
        .expect("claim");
        let claim = seen_rx.recv().await.expect("the hub saw a claim");

        assert_eq!(claim.new_device_sealing_pubkey.len(), 32);
        assert_eq!(claim.new_device_sealing_binding_sig.len(), 64);
        assert_ne!(claim.sealing_created_at_ms, 0);
        // And the notice an approver would build from it verifies and carries
        // `sealing`, so `pair_approve` would not refuse it as v1.
        let notice = PairClaimNotice {
            new_device_pubkey: claim.new_device_pubkey,
            proposed_device_name: claim.proposed_device_name,
            new_device_id: String::new(),
            sealing: Some(PairClaimSealing {
                x25519_pubkey: claim.new_device_sealing_pubkey,
                binding_sig: claim.new_device_sealing_binding_sig,
                created_at_ms: claim.sealing_created_at_ms,
            }),
        };
        notice.verify_sealing_binding().expect("binding verifies");
    }

    /// The heartbeat must stop once the pairing outcome resolves and
    /// `PendingPairing` drops — it must not keep pinging (and thus keep the
    /// connection alive) forever after the caller is done with it.
    #[tokio::test(start_paused = true)]
    async fn pair_claim_over_heartbeat_stops_once_pairing_resolves() {
        let (ping_tx, mut ping_rx) = mpsc::channel(8);
        let (result_tx, result_rx) = mpsc::channel(1);
        let (tx, rx) = spawn_pair_hub(ping_tx, result_rx);

        let kp = DeviceKeypair::generate();
        let (_ack, pending) =
            FabricClient::pair_claim_over(tx, rx, "pair-sess-2", &kp, "New Device")
                .await
                .expect("claim");

        // Resolve almost immediately — well before the first 30s heartbeat
        // tick would otherwise fire.
        result_tx
            .send(v1::DPairResult {
                pair_session_id: "pair-sess-2".to_string(),
                outcome: v1::PairOutcome::OutcomeApproved as i32,
                credentials: Some(v1::PairCredentials {
                    device_id: "dev-new".to_string(),
                    account_id: "acct-mock".to_string(),
                    bearer_token: "tok".to_string(),
                    resume_token: Vec::new(),
                }),
            })
            .await
            .expect("hub can push result");

        let outcome = pending
            .wait_for_result(Duration::from_secs(120))
            .await
            .expect("resolves");
        assert!(matches!(outcome, PairOutcome::Approved(_)));
        // `pending` (and its heartbeat liveness marker) is dropped here.

        // Advance well past several heartbeat intervals; a leaked heartbeat
        // would show up here as an unexpected TPing.
        tokio::time::advance(HEARTBEAT_INTERVAL * 3).await;
        assert!(
            ping_rx.try_recv().is_err(),
            "heartbeat kept sending TPing after PendingPairing dropped"
        );
    }

    // ---- the claim-time sealing binding ------------------------

    /// A claim exactly as an honest device produces it: the claimant mints
    /// its own sealing key and cross-signs it with its own identity key.
    fn honest_claim(
        claimant: &DeviceKeypair,
        sealing: &crate::sealing::SealingKeypair,
    ) -> PairClaimNotice {
        let created_at_ms = 1_755_300_000_000;
        let sealing_pubkey = sealing.public_key_bytes();
        let binding_sig =
            crate::sealing::cross_sign_sealing_key(claimant, &sealing_pubkey, created_at_ms);
        PairClaimNotice {
            new_device_pubkey: claimant.public_key_bytes().to_vec(),
            proposed_device_name: "new-phone".to_string(),
            new_device_id: "dev-new".to_string(),
            sealing: Some(PairClaimSealing {
                x25519_pubkey: sealing_pubkey.to_vec(),
                binding_sig: binding_sig.to_vec(),
                created_at_ms,
            }),
        }
    }

    #[test]
    fn an_honest_claim_binding_verifies() {
        let claimant = DeviceKeypair::generate();
        let sealing = crate::sealing::SealingKeypair::generate();
        honest_claim(&claimant, &sealing)
            .verify_sealing_binding()
            .expect("an honestly cross-signed claim must verify");
    }

    /// The attack this guards against: a relaying hub swaps in **its own**
    /// X25519 sealing key so that content later sealed to this device is
    /// readable by the hub. It cannot forge `binding_sig` (that needs the
    /// claimant's identity private key), so the substitution is detectable
    /// — but before this fix nothing in the pairing flow looked.
    #[test]
    fn a_hub_substituted_sealing_key_fails_the_binding_check() {
        let claimant = DeviceKeypair::generate();
        let honest_sealing = crate::sealing::SealingKeypair::generate();
        let mut notice = honest_claim(&claimant, &honest_sealing);

        let hub_sealing = crate::sealing::SealingKeypair::generate();
        notice.sealing.as_mut().expect("sealing").x25519_pubkey =
            hub_sealing.public_key_bytes().to_vec();

        assert!(
            notice.verify_sealing_binding().is_err(),
            "a substituted sealing key must fail the claim-time binding check"
        );
    }

    #[test]
    fn a_tampered_created_at_ms_fails_the_binding_check() {
        let claimant = DeviceKeypair::generate();
        let sealing = crate::sealing::SealingKeypair::generate();
        let mut notice = honest_claim(&claimant, &sealing);
        notice.sealing.as_mut().expect("sealing").created_at_ms += 1;
        assert!(notice.verify_sealing_binding().is_err());
    }

    /// A binding signed by some *other* identity — i.e. the relayed
    /// identity key and the key that actually signed the binding disagree.
    #[test]
    fn a_binding_signed_by_a_different_identity_fails() {
        let claimant = DeviceKeypair::generate();
        let impostor = DeviceKeypair::generate();
        let sealing = crate::sealing::SealingKeypair::generate();
        let mut notice = honest_claim(&claimant, &sealing);
        notice.new_device_pubkey = impostor.public_key_bytes().to_vec();
        assert!(notice.verify_sealing_binding().is_err());
    }

    /// Malformed relayed material denies rather than being coerced or
    /// skipped.
    #[test]
    fn malformed_binding_material_denies() {
        let claimant = DeviceKeypair::generate();
        let sealing = crate::sealing::SealingKeypair::generate();

        let mut short_sig = honest_claim(&claimant, &sealing);
        short_sig
            .sealing
            .as_mut()
            .expect("sealing")
            .binding_sig
            .truncate(63);
        assert!(short_sig.verify_sealing_binding().is_err());

        let mut short_key = honest_claim(&claimant, &sealing);
        short_key
            .sealing
            .as_mut()
            .expect("sealing")
            .x25519_pubkey
            .truncate(31);
        assert!(short_key.verify_sealing_binding().is_err());
    }

    /// A v1 (pre-F7) claim carries no sealing material, so there is no
    /// binding to check — and that absence is visible to the caller as
    /// `sealing == None` rather than being papered over.
    #[test]
    fn a_v1_claim_with_no_sealing_material_has_no_binding_to_check() {
        let claimant = DeviceKeypair::generate();
        let notice = PairClaimNotice {
            new_device_pubkey: claimant.public_key_bytes().to_vec(),
            proposed_device_name: "old-phone".to_string(),
            new_device_id: String::new(),
            sealing: None,
        };
        assert!(notice.verify_sealing_binding().is_ok());
        assert!(notice.sealing.is_none());
    }

    /// `pair_approve` must refuse to sign a claim whose binding does not
    /// verify — the enforcement point, not merely an advisory helper the
    /// caller might skip. The mock hub here would answer an APPROVE
    /// happily, so reaching the wire at all would look like success.
    #[tokio::test]
    async fn pair_approve_refuses_to_sign_an_unverifiable_binding() {
        let client = mock_client(false)
            .await
            .with_pin_book(Arc::new(
                crate::pin_store::PinBook::in_memory_unsafe_for_approvals("acct-mock"),
            ))
            .expect("book");
        let approver = DeviceKeypair::generate();
        let claimant = DeviceKeypair::generate();
        let honest_sealing = crate::sealing::SealingKeypair::generate();

        let mut notice = honest_claim(&claimant, &honest_sealing);
        let hub_sealing = crate::sealing::SealingKeypair::generate();
        notice.sealing.as_mut().expect("sealing").x25519_pubkey =
            hub_sealing.public_key_bytes().to_vec();

        // (`PairApproved` deliberately isn't `Debug`, so match rather than
        // `expect_err`.)
        match client.pair_approve("sess-1", &approver, &notice).await {
            Err(FabricError::Protocol(_)) => {}
            Err(other) => panic!("expected a Protocol denial, got {other:?}"),
            Ok(_) => panic!("approving a substituted sealing key must be refused"),
        }
    }

    /// The fingerprint shown to the human covers the sealing key, so a
    /// substitution changes what the two screens display. Pairs with the
    /// signature check above: this is the human's defence, that is the
    /// machine's.
    #[test]
    fn the_approve_fingerprint_covers_the_sealing_key() {
        let claimant = DeviceKeypair::generate();
        let honest_sealing = crate::sealing::SealingKeypair::generate();
        let notice = honest_claim(&claimant, &honest_sealing);
        let honest_fp = notice.fingerprint().expect("fingerprint");

        let mut substituted = honest_claim(&claimant, &honest_sealing);
        let hub_sealing = crate::sealing::SealingKeypair::generate();
        substituted.sealing.as_mut().expect("sealing").x25519_pubkey =
            hub_sealing.public_key_bytes().to_vec();
        let substituted_fp = substituted.fingerprint().expect("fingerprint");

        assert_ne!(
            honest_fp, substituted_fp,
            "a substituted sealing key must change the fingerprint the human compares"
        );

        // And a v1 claim renders the identity-only form rather than
        // pretending to say something about a sealing key it does not have.
        let v1 = PairClaimNotice {
            new_device_pubkey: claimant.public_key_bytes().to_vec(),
            proposed_device_name: "old".to_string(),
            new_device_id: String::new(),
            sealing: None,
        };
        assert_eq!(
            v1.fingerprint().expect("fingerprint"),
            crate::fingerprint::identity_only_fingerprint(&claimant.public_key_bytes())
        );
    }

    #[tokio::test]
    async fn deliveries_route_to_the_subscription_stream() {
        let client = mock_client(false).await;
        let mut sub = client
            .subscribe("account/acct-mock/broadcast")
            .await
            .expect("subscribe");
        assert_eq!(sub.subscription_id, "sub-1");

        let delivery = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("delivery in time")
            .expect("stream open");
        assert_eq!(delivery.payload, b"pushed");
        assert_eq!(delivery.sender_device_id, "dev-peer");
    }

    // ---- DSessionRevoked ---------------------------------------

    /// A hub that handshakes and subscribes normally, but answers a publish
    /// to `"revoke-me"` by pushing an **untagged** `DSessionRevoked` and
    /// never replying to the publish itself — the realistic shape, since a
    /// hub that has just revoked the session has no reason to also answer
    /// the request that tripped it.
    fn spawn_revoking_hub() -> (Box<dyn TransportTx>, Box<dyn TransportRx>) {
        let (client_out_tx, mut client_out_rx) = mpsc::channel::<Vec<u8>>(32);
        let (hub_out_tx, hub_out_rx) = mpsc::channel::<Vec<u8>>(32);

        tokio::spawn(async move {
            while let Some(frame) = client_out_rx.recv().await {
                let env = decode(frame.as_slice(), MAX_ENVELOPE_BYTES).expect("decode");
                let tag = env.tag;
                match env.body.expect("body") {
                    Body::TVersion(_) => {
                        let r = env_of(
                            tag,
                            Body::RVersion(v1::RVersion {
                                version: PROTOCOL_VERSION.to_string(),
                                max_envelope_size: 1024 * 1024,
                                hello_challenge: Vec::new(),
                                server_version: "mock-hub-test".to_string(),
                                hello_pop_format: 0,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::THello(_) => {
                        let r = env_of(
                            tag,
                            Body::RHello(v1::RHello {
                                session_id: "sess-mock".to_string(),
                                account_id: "acct-mock".to_string(),
                                resume_token: Vec::new(),
                                presence_digest: Vec::new(),
                                server_time_ms: 1,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::TSubscribe(ts) => {
                        let r = env_of(
                            tag,
                            Body::RSubscribe(v1::RSubscribe {
                                subscription_id: "sub-1".to_string(),
                                topic: ts.topic.clone(),
                                server_time_ms: 1,
                            }),
                        );
                        let _ = hub_out_tx.send(r).await;
                    }
                    Body::TPublish(tp) => {
                        if tp.topic == "revoke-me" {
                            // Untagged push (tag 0), exactly as a real hub
                            // sends it — this is what used to fall into the
                            // generic tagged-reply arm and get dropped.
                            let d = env_of(
                                0,
                                Body::DSessionRevoked(v1::DSessionRevoked {
                                    device_id: "dev-test".to_string(),
                                    account_id: "acct-mock".to_string(),
                                    reason: v1::SessionRevokeReason::RevokedByOwner as i32,
                                    revoked_at_ms: 1_755_300_000_000,
                                }),
                            );
                            let _ = hub_out_tx.send(d).await;
                            // Deliberately no RPublish for `tag`.
                        } else {
                            let r = env_of(
                                tag,
                                Body::RPublish(v1::RPublish {
                                    message_id: "id-1".to_string(),
                                    server_time_ms: 3,
                                }),
                            );
                            let _ = hub_out_tx.send(r).await;
                        }
                    }
                    _ => {}
                }
            }
        });

        (
            Box::new(MockTx { tx: client_out_tx }),
            Box::new(MockRx { rx: hub_out_rx }),
        )
    }

    async fn revoking_client() -> FabricClient {
        let (tx, rx) = spawn_revoking_hub();
        FabricClient::connect_over(tx, rx, "dev-token", "dev-test")
            .await
            .expect("connect")
    }

    /// The core regression. Before the fix, `DSessionRevoked` matched
    /// no pending tag, was logged at `debug!` and dropped, and the client
    /// carried on as if nothing had happened — the in-flight publish sat
    /// until the 10s timeout and reported a misleading `Timeout`, and every
    /// later request succeeded normally.
    #[tokio::test]
    async fn session_revoked_fails_the_in_flight_request_and_is_observable() {
        let client = revoking_client().await;

        let err = client
            .publish("revoke-me", b"x".to_vec(), None)
            .await
            .expect_err("a revoked session must fail the request that tripped it");
        match err {
            FabricError::SessionRevoked {
                ref reason,
                revoked_at_ms,
            } => {
                assert_eq!(reason, "revoked by owner");
                assert_eq!(revoked_at_ms, 1_755_300_000_000);
            }
            other => panic!("expected SessionRevoked, got {other:?}"),
        }

        let revocation = client.revocation().expect("revocation is observable");
        assert_eq!(revocation.reason, SessionRevokeReason::RevokedByOwner);
        assert_eq!(revocation.device_id, "dev-test");
        assert_eq!(revocation.account_id, "acct-mock");
    }

    /// Fail closed, and keep failing. A revoked session is not a transient
    /// error to retry through: every subsequent request must be refused at
    /// the client, without ever reaching the wire.
    #[tokio::test]
    async fn every_request_after_revocation_fails_closed() {
        let client = revoking_client().await;
        let _ = client.publish("revoke-me", b"x".to_vec(), None).await;

        // `ordinary-topic` is one the mock hub answers happily — so if this
        // reached the wire at all, it would succeed. It must not.
        for attempt in 0..3 {
            let err = client
                .publish("ordinary-topic", b"y".to_vec(), None)
                .await
                .expect_err("attempt {attempt} must be refused");
            assert!(
                matches!(err, FabricError::SessionRevoked { .. }),
                "attempt {attempt}: expected SessionRevoked, got {err:?}"
            );
        }

        // Not just publish: the gate is at the single request choke point,
        // so every other request-shaped method is covered by construction.
        // (`Subscription` deliberately isn't `Debug`, so match rather than
        // `expect_err`.)
        match client.subscribe("account/acct-mock/broadcast").await {
            Err(FabricError::SessionRevoked { .. }) => {}
            Err(other) => panic!("expected SessionRevoked, got {other:?}"),
            Ok(_) => panic!("subscribe must be refused on a revoked session"),
        }
    }

    /// Revocation must end delivery streams, not leave a subscriber blocked
    /// forever on a session the hub will never deliver on again.
    #[tokio::test]
    async fn revocation_ends_open_subscription_streams() {
        let client = revoking_client().await;
        let mut sub = client
            .subscribe("account/acct-mock/broadcast")
            .await
            .expect("subscribe");

        let _ = client.publish("revoke-me", b"x".to_vec(), None).await;

        let next = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("the stream must resolve, not hang");
        assert!(
            next.is_none(),
            "a revoked session's subscription stream must end"
        );
    }

    /// Callers can await revocation rather than polling for it — the shape a
    /// supervising task uses to drop held content keys the moment the
    /// session dies.
    #[tokio::test]
    async fn watch_revocation_fires_on_revocation() {
        let client = revoking_client().await;
        let mut rx = client.watch_revocation();
        assert!(rx.borrow().is_none(), "not revoked at connect");

        let _ = client.publish("revoke-me", b"x".to_vec(), None).await;

        let observed = tokio::time::timeout(Duration::from_secs(2), rx.wait_for(|r| r.is_some()))
            .await
            .expect("watch must fire")
            .expect("sender outlives the client");
        assert_eq!(
            observed.as_ref().expect("some").reason,
            SessionRevokeReason::RevokedByOwner
        );
    }

    /// An unrecognized reason code is still a revocation. Fail closed: a
    /// newer hub naming a cause this build has never heard of must not read
    /// as "not revoked".
    #[test]
    fn an_unrecognized_revoke_reason_is_still_a_revocation() {
        assert_eq!(
            SessionRevokeReason::from_wire(9999),
            SessionRevokeReason::Unknown
        );
        assert_eq!(
            SessionRevokeReason::from_wire(0),
            SessionRevokeReason::Unknown
        );
        assert_eq!(
            SessionRevokeReason::from_wire(2),
            SessionRevokeReason::DeviceRemoved
        );
    }

    // ---- S1a: tag partition, raw frames, catch-up, strict open --------------

    type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

    /// Field 4000, varint, value 1: unknown to `Envelope`, so prost drops it.
    const UNKNOWN_TRAILER: [u8; 4] = [0x80, 0xFA, 0x01, 0x01];

    /// Bytes that decode to the same `Envelope` but are NOT what `encode`
    /// would produce: an unknown varint field (4000) is appended. prost drops
    /// unknown fields on decode, so any decode-then-encode round trip changes
    /// these bytes, which is how the tests prove "never re-encoded".
    fn with_unknown_trailer(mut frame: Vec<u8>) -> Vec<u8> {
        frame.extend_from_slice(&UNKNOWN_TRAILER);
        frame
    }

    fn t_publish_body(topic: &str) -> Body {
        Body::TPublish(v1::TPublish {
            topic: topic.to_string(),
            payload: b"p".to_vec(),
            client_message_id: None,
            payload_type: None,
            retention_class: v1::RetentionClass::Ephemeral as i32,
            retention_key: None,
        })
    }

    /// A hub that records every frame it receives verbatim and answers the
    /// handshake, `TSubscribe`, `TPublish`, and `TCatchUp`. A reply to a
    /// raw-range tag carries the unknown trailer (see above). A publish to
    /// topic `hangup` ends the hub (the connection drops).
    fn spawn_recording_hub() -> (Box<dyn TransportTx>, Box<dyn TransportRx>, Seen) {
        let (client_out_tx, mut client_out_rx) = mpsc::channel::<Vec<u8>>(32);
        let (hub_out_tx, hub_out_rx) = mpsc::channel::<Vec<u8>>(32);
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let seen_hub = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Some(frame) = client_out_rx.recv().await {
                seen_hub.lock().unwrap().push(frame.clone());
                let env = decode(frame.as_slice(), MAX_ENVELOPE_BYTES).expect("decode");
                let tag = env.tag;
                let reply = match env.body.expect("body") {
                    Body::TVersion(_) => Some(Body::RVersion(v1::RVersion {
                        version: PROTOCOL_VERSION.to_string(),
                        max_envelope_size: 1024 * 1024,
                        hello_challenge: Vec::new(),
                        server_version: "mock-recording".to_string(),
                        hello_pop_format: 0,
                    })),
                    Body::THello(_) => Some(Body::RHello(v1::RHello {
                        session_id: "sess".to_string(),
                        account_id: "acct".to_string(),
                        resume_token: Vec::new(),
                        presence_digest: Vec::new(),
                        server_time_ms: 1,
                    })),
                    Body::TSubscribe(ts) => Some(Body::RSubscribe(v1::RSubscribe {
                        subscription_id: "sub-1".to_string(),
                        topic: ts.topic,
                        server_time_ms: 1,
                    })),
                    Body::TPublish(tp) => {
                        if tp.topic == "hangup" {
                            return;
                        }
                        Some(Body::RPublish(v1::RPublish {
                            message_id: format!("id-{}", tp.topic),
                            server_time_ms: 3,
                        }))
                    }
                    Body::TCatchup(c) => Some(Body::RCatchup(v1::RCatchUp {
                        deliveries: vec![v1::DDeliver {
                            subscription_id: c.subscription_id,
                            topic: "t".to_string(),
                            message_id: format!("since-{}-limit-{}", c.since_ms, c.limit),
                            sender_device_id: "dev-peer".to_string(),
                            sender_account_id: "acct".to_string(),
                            retained: true,
                            server_time_ms: 9,
                            payload: b"old".to_vec(),
                            payload_type: Some("x/1".to_string()),
                        }],
                        has_more: true,
                        server_time_ms: 42,
                        cursor_applied: false,
                    })),
                    _ => None,
                };
                if let Some(body) = reply {
                    let mut bytes = env_of(tag, body);
                    if crate::raw::is_raw_tag(tag) {
                        bytes = with_unknown_trailer(bytes);
                    }
                    if hub_out_tx.send(bytes).await.is_err() {
                        return;
                    }
                }
            }
        });
        (
            Box::new(MockTx { tx: client_out_tx }),
            Box::new(MockRx { rx: hub_out_rx }),
            seen,
        )
    }

    async fn recording_client() -> (FabricClient, Seen) {
        let (tx, rx, seen) = spawn_recording_hub();
        let c = FabricClient::connect_over(tx, rx, "dev-token", "dev-test")
            .await
            .expect("connect");
        (c, seen)
    }

    fn tags_seen(seen: &Seen) -> Vec<u32> {
        seen.lock()
            .unwrap()
            .iter()
            .map(|f| decode(f.as_slice(), MAX_ENVELOPE_BYTES).unwrap().tag)
            .collect()
    }

    #[tokio::test]
    async fn sdk_session_tags_live_in_the_upper_half_and_never_in_the_raw_half() {
        let (c, seen) = recording_client().await;
        c.publish("a", b"x".to_vec(), None).await.unwrap();
        c.publish("b", b"x".to_vec(), None).await.unwrap();
        let _sub = c.subscribe("t").await.unwrap();
        let tags = tags_seen(&seen);
        assert!(tags.len() >= 5, "version, hello, 2 publishes, subscribe");
        for t in &tags {
            assert!(
                *t >= crate::raw::SESSION_TAG_MIN,
                "SDK request used tag {t}, which is in the raw half"
            );
        }
        let mut uniq = tags.clone();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(uniq.len(), tags.len(), "tags are distinct");
    }

    #[test]
    fn session_tag_allocator_wraps_inside_its_half_and_skips_zero() {
        let (tx, _rx) = mpsc::channel::<Outbound>(1);
        let core = Core {
            out_tx: tx,
            shared: Arc::new(Shared::new()),
            next_tag: Arc::new(AtomicU32::new(u32::MAX - 1)),
        };
        // Counter values just before and across the u32 wrap: the high bit is
        // forced on, so the half is never left and 0 is never produced.
        let got: Vec<u32> = (0..4).map(|_| core.alloc_tag()).collect();
        assert_eq!(
            got,
            vec![u32::MAX - 1, u32::MAX, SESSION_TAG_MIN, SESSION_TAG_MIN | 1]
        );
        // Far across the half's own wrap point (counter at 2^31 - 1, then 2^31).
        core.next_tag.store(0x7FFF_FFFF, Ordering::Relaxed);
        assert_eq!(core.alloc_tag(), u32::MAX);
        assert_eq!(core.alloc_tag(), SESSION_TAG_MIN);
        assert!(core.alloc_tag() != 0);
    }

    #[tokio::test]
    async fn raw_frame_goes_out_and_comes_back_byte_for_byte_beside_sdk_requests() {
        let (c, seen) = recording_client().await;
        let mut raw = c.raw_frames().unwrap();

        let sent = with_unknown_trailer(env_of(5, t_publish_body("raw-topic")));
        let frame = RawFrame::parse(sent.clone()).unwrap();
        // An SDK request in flight at the same time must resolve on its own
        // reply, not on the raw one, and vice versa.
        let (_, sdk) = tokio::join!(
            async { raw.send(frame).await.unwrap() },
            c.publish("sdk-topic", b"x".to_vec(), None)
        );
        assert_eq!(sdk.unwrap().message_id, "id-sdk-topic");

        let reply = tokio::time::timeout(Duration::from_secs(2), raw.recv())
            .await
            .expect("reply in time")
            .expect("channel open");
        assert_eq!(reply.tag(), 5);
        assert_eq!(reply.type_name(), "RPublish");
        // The hub appended an unknown trailer; the SDK handed it back intact.
        assert!(reply.as_bytes().ends_with(&UNKNOWN_TRAILER));

        // The hub received our frame exactly, trailer and all.
        assert!(
            seen.lock().unwrap().iter().any(|f| f == &sent),
            "the raw frame was re-encoded on the way out"
        );
    }

    #[tokio::test]
    async fn raw_send_refusals_never_reach_the_wire() {
        let (c, seen) = recording_client().await;
        let raw = c.raw_frames().unwrap();
        let before = seen.lock().unwrap().len();
        for bytes in [
            // upper half
            env_of(SESSION_TAG_MIN, t_publish_body("t")),
            // session control
            env_of(3, Body::THello(v1::THello::default())),
            // a reply
            env_of(3, Body::RPublish(v1::RPublish::default())),
        ] {
            let f = RawFrame::parse(bytes).unwrap();
            assert!(matches!(raw.send(f).await, Err(FabricError::Protocol(_))));
        }
        // Oversized for the negotiated limit (1 MiB in this mock).
        let big = Body::TPublish(v1::TPublish {
            topic: "t".into(),
            payload: vec![0u8; 1024 * 1024],
            client_message_id: None,
            payload_type: None,
            retention_class: 0,
            retention_key: None,
        });
        // Over the codec ceiling, so it cannot even be parsed.
        assert!(RawFrame::parse(env_of(3, big)).is_err());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(seen.lock().unwrap().len(), before, "nothing was written");
    }

    #[tokio::test]
    async fn the_raw_channel_is_claimed_once_and_ends_with_the_connection() {
        let (c, _seen) = recording_client().await;
        let mut raw = c.raw_frames().unwrap();
        assert!(matches!(c.raw_frames(), Err(FabricError::Protocol(_))));
        // The mock hub hangs up on a publish to "hangup".
        raw.send(RawFrame::parse(env_of(1, t_publish_body("hangup"))).unwrap())
            .await
            .unwrap();
        let end = tokio::time::timeout(Duration::from_secs(2), raw.recv())
            .await
            .expect("recv must not hang once the connection is gone");
        assert!(end.is_none());
    }

    #[tokio::test]
    async fn a_raw_range_reply_with_no_channel_claimed_is_left_to_dispatch() {
        let (c, _seen) = recording_client().await;
        // No channel claimed: the read task's raw route declines, so the
        // frame falls through to `dispatch`, which ignores an unknown tag.
        let reply = env_of(4, Body::RPublish(v1::RPublish::default()));
        assert!(!route_raw_reply(&c.core.shared, reply));
        c.publish("still-works", b"x".to_vec(), None).await.unwrap();
    }

    #[tokio::test]
    async fn catch_up_sends_tcatchup_for_the_subscription_and_maps_the_page() {
        let (c, seen) = recording_client().await;
        let sub = c.subscribe("t").await.unwrap();
        let page = c.catch_up(&sub, 1234, 50).await.unwrap();
        assert_eq!(page.deliveries.len(), 1);
        assert_eq!(page.deliveries[0].message_id, "since-1234-limit-50");
        assert_eq!(page.deliveries[0].payload, b"old");
        assert_eq!(page.deliveries[0].payload_type.as_deref(), Some("x/1"));
        assert!(page.has_more);
        assert_eq!(page.server_time_ms, 42);
        let sent: Vec<_> = seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(
                |f| match decode(f.as_slice(), MAX_ENVELOPE_BYTES).unwrap().body {
                    Some(Body::TCatchup(t)) => Some(t),
                    _ => None,
                },
            )
            .collect();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].subscription_id, "sub-1");
        assert_eq!((sent[0].since_ms, sent[0].limit), (1234, 50));
    }

    fn sealed_delivery(
        key: &crate::sealing::SymmetricKey,
        topic: &str,
        sender: &str,
        typed: Option<&str>,
        plaintext: &[u8],
    ) -> Delivery {
        let payload = match typed {
            Some(t) => crate::payload::encode_frame_with_payload_type(
                key, [7; 16], topic, sender, t, plaintext,
            ),
            None => crate::payload::encode_frame(key, [7; 16], topic, sender, plaintext),
        }
        .unwrap();
        Delivery {
            topic: topic.to_string(),
            message_id: "m".into(),
            sender_device_id: sender.to_string(),
            sender_account_id: "acct".into(),
            server_time_ms: 1,
            payload,
            payload_type: Some("qr.seal/box".into()),
        }
    }

    /// `Delivery` has no `retained` field, so `next_with_origin` is how a
    /// receiver learns that a delivery was a retained replay (S1c step 3).
    #[tokio::test]
    async fn next_with_origin_carries_the_wire_retained_bit() {
        let c = mock_client(false).await;
        let mut live = c.subscribe("account/acct-mock/device/x").await.unwrap();
        let (d, origin) = live.next_with_origin().await.expect("delivery");
        assert_eq!(d.payload, b"pushed");
        assert_eq!(origin, DeliveryOrigin::Live);

        let mut kept = c
            .subscribe("account/acct-mock/device/retained-replay")
            .await
            .unwrap();
        let (_, origin) = kept.next_with_origin().await.expect("delivery");
        assert_eq!(origin, DeliveryOrigin::RetainedReplay);
        // `next()` is unchanged and still yields the bare delivery.
        let mut again = c.subscribe("account/acct-mock/device/y").await.unwrap();
        assert_eq!(again.next().await.expect("delivery").payload, b"pushed");
    }

    /// The signing publish puts a bit-1 frame on an EPHEMERAL publish with
    /// the sentinel type and this session's device id bound in the signature.
    #[tokio::test]
    async fn publish_signed_typed_no_retain_sends_an_ephemeral_signed_sealed_frame() {
        let (c, seen) = recording_client().await;
        let key = crate::sealing::SymmetricKey::from_bytes([3; 32]);
        let kp = DeviceKeypair::generate();
        c.publish_signed_typed_no_retain("account/a/device/z", &key, [4; 16], &kp, "svc/1", b"hi")
            .await
            .expect("publish");
        let pubs: Vec<v1::TPublish> = seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(
                |f| match decode(f.as_slice(), MAX_ENVELOPE_BYTES).unwrap().body {
                    Some(Body::TPublish(t)) => Some(t),
                    _ => None,
                },
            )
            .collect();
        assert_eq!(pubs.len(), 1);
        let p = &pubs[0];
        assert_eq!(
            p.retention_class,
            v1::RetentionClass::Ephemeral as i32,
            "never retained"
        );
        assert_eq!(p.payload_type.as_deref(), Some("qr.seal/box"));
        // bits 0 and 1 set, and the older decode path refuses it.
        assert_eq!(&p.payload[6..8], &3u16.to_be_bytes());
        assert!(
            crate::payload::decode_frame(&p.payload, &key, "account/a/device/z", "dev-test")
                .is_err()
        );
        let opened =
            crate::payload::open_frame(&p.payload, &key, "account/a/device/z", "dev-test", 0x0003)
                .expect("opens for this session's device id");
        let now = now_ms();
        let signed_at = i64::from_be_bytes(opened.plaintext[0..8].try_into().unwrap());
        assert!(
            (now - signed_at).abs() < 5_000,
            "stamped with the current time"
        );
    }

    fn bare_subscription(topic: &str) -> Subscription {
        let (_tx, rx) = mpsc::channel(1);
        Subscription {
            subscription_id: "s".into(),
            topic: topic.to_string(),
            rx,
        }
    }

    #[test]
    fn open_strict_refuses_what_decrypt_if_sealed_waves_through() {
        let key = crate::sealing::SymmetricKey::from_bytes([1; 32]);
        let other = crate::sealing::SymmetricKey::from_bytes([2; 32]);
        let topic = "account/a/device/b";
        let sub = bare_subscription(topic);

        // 1. Unsealed plaintext: the old call passes it, the strict one refuses.
        let plain = Delivery {
            topic: topic.into(),
            message_id: "m".into(),
            sender_device_id: "intruder".into(),
            sender_account_id: "acct".into(),
            server_time_ms: 1,
            payload: b"gimme".to_vec(),
            payload_type: Some("example.strip-board/1".into()),
        };
        let passed = sub.decrypt_if_sealed(plain.clone(), &key).unwrap();
        assert_eq!(passed.payload, b"gimme", "decrypt_if_sealed is unchanged");
        assert!(matches!(
            sub.open_strict(plain.clone(), &key),
            Err(StrictOpenError::NotSealed { outer_payload_type: Some(t) })
                if t == "example.strip-board/1"
        ));
        let mut no_type = plain;
        no_type.payload_type = None;
        assert!(matches!(
            sub.open_strict(no_type, &key),
            Err(StrictOpenError::NotSealed {
                outer_payload_type: None
            })
        ));

        // 2. A sealed, typed frame opens, with the INNER type.
        let good = sealed_delivery(&key, topic, "dev-a", Some("example.strip-board/1"), b"hi");
        let opened = sub.open_strict(good.clone(), &key).unwrap();
        assert_eq!(opened.payload, b"hi");
        assert_eq!(
            opened.payload_type.as_deref(),
            Some("example.strip-board/1")
        );
        assert_eq!(opened.sender_device_id, "dev-a");

        // 3. Wrong key, wrong sender stamp, wrong topic: all Decrypt.
        assert!(matches!(
            sub.open_strict(good.clone(), &other),
            Err(StrictOpenError::Decrypt(_))
        ));
        let mut restamped = good.clone();
        restamped.sender_device_id = "dev-c".into();
        assert!(matches!(
            sub.open_strict(restamped, &key),
            Err(StrictOpenError::Decrypt(_))
        ));
        assert!(matches!(
            bare_subscription("account/a/device/other").open_strict(good, &key),
            Err(StrictOpenError::Decrypt(_))
        ));

        // 4. A legacy sealed frame with no inner type is refused by strict,
        //    and still opens (as the sentinel) under decrypt_if_sealed.
        let legacy = sealed_delivery(&key, topic, "dev-a", None, b"old");
        assert!(matches!(
            sub.open_strict(legacy.clone(), &key),
            Err(StrictOpenError::NoInnerType)
        ));
        assert_eq!(
            sub.decrypt_if_sealed(legacy, &key)
                .unwrap()
                .payload_type
                .as_deref(),
            Some("qr.seal/box")
        );
    }

    #[tokio::test]
    async fn sealed_no_retain_publishes_are_ephemeral_sealed_and_open_with_the_key() {
        let (c, seen) = recording_client().await;
        let key = crate::sealing::SymmetricKey::from_bytes([3; 32]);
        let topic = "account/acct/device/peer";
        c.publish_encrypted_typed_no_retain(
            topic,
            &key,
            [9; 16],
            "example.strip-board/1",
            b"typed",
        )
        .await
        .unwrap();
        c.publish_encrypted_no_retain(topic, &key, [9; 16], b"untyped")
            .await
            .unwrap();
        // The retained variant stays retained (unchanged behaviour).
        c.publish_encrypted_typed(topic, &key, [9; 16], "example.strip-board/1", b"kept")
            .await
            .unwrap();

        let pubs: Vec<v1::TPublish> = seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(
                |f| match decode(f.as_slice(), MAX_ENVELOPE_BYTES).unwrap().body {
                    Some(Body::TPublish(t)) => Some(t),
                    _ => None,
                },
            )
            .collect();
        assert_eq!(pubs.len(), 3);
        let eph = v1::RetentionClass::Ephemeral as i32;
        assert_eq!(pubs[0].retention_class, eph);
        assert_eq!(pubs[1].retention_class, eph);
        assert_ne!(pubs[2].retention_class, eph, "retained path unchanged");
        for p in &pubs {
            assert_eq!(p.payload_type.as_deref(), Some("qr.seal/box"));
            assert!(!p.payload.windows(5).any(|w| w == b"typed"));
        }
        let d = crate::payload::decode_frame_with_payload_type(
            &pubs[0].payload,
            &key,
            topic,
            "dev-test",
        )
        .unwrap();
        assert_eq!(d.plaintext, b"typed");
        assert_eq!(d.payload_type.as_deref(), Some("example.strip-board/1"));
        let u = crate::payload::decode_frame_with_payload_type(
            &pubs[1].payload,
            &key,
            topic,
            "dev-test",
        )
        .unwrap();
        assert_eq!(u.plaintext, b"untyped");
        assert_eq!(u.payload_type, None);
    }
}

#[cfg(test)]
mod claim_fingerprint_tests {
    use super::*;

    #[test]
    fn the_claimer_and_the_approver_show_the_same_two_key_fingerprint() {
        let identity = DeviceKeypair::generate();
        let sealing = crate::sealing::SealingKeypair::generate();
        let created_at_ms = 1_765_000_000_000;
        let binding = crate::sealing::cross_sign_sealing_key(
            &identity,
            &sealing.public_key_bytes(),
            created_at_ms,
        );
        let notice = PairClaimNotice {
            new_device_pubkey: identity.public_key_bytes().to_vec(),
            proposed_device_name: "phone".into(),
            new_device_id: uuid::Uuid::new_v4().to_string(),
            sealing: Some(PairClaimSealing {
                x25519_pubkey: sealing.public_key_bytes().to_vec(),
                binding_sig: binding.to_vec(),
                created_at_ms,
            }),
        };
        notice.verify_sealing_binding().unwrap();
        let claimer = claim_fingerprint(&identity.public_key_bytes(), &sealing);
        assert_eq!(claimer, notice.fingerprint().unwrap());
        // and it is not the identity-only rendering, which a substituted sealing key would not change
        assert_ne!(
            claimer,
            crate::fingerprint::identity_only_fingerprint(&identity.public_key_bytes())
        );
        let other = crate::sealing::SealingKeypair::generate();
        assert_ne!(
            claimer,
            claim_fingerprint(&identity.public_key_bytes(), &other)
        );
    }
}
