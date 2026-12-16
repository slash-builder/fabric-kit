//! Sender authentication for sealed frames (S1c, layer B of the Hearth
//! sender-authentication design): the sender **signs inside the seal**, the
//! receiver **verifies against the verified roster**.
//!
//! ## Why this exists
//!
//! The E1 seal (`payload`, §6.1-§6.3) is keyed household-wide, so it proves
//! "some holder of the household content key sealed this for this topic and
//! for the sender id the hub stamped" and nothing more. The hub only checks a
//! Hello proof-of-possession when a client chooses to send one, so a paired
//! device can connect under a sibling's id and its frames open as "from the
//! sibling" (S0, test 4). This module closes that at the receiver, without
//! trusting the hub: the sender's device identity key signs the frame, and the
//! receiver checks the signature against a key it got from the §5.4.5-verified
//! roster. The hub stays a directory, never an authority.
//!
//! ## Wire format
//!
//! `flags` bit 1 ([`FLAG_SENDER_SIGNATURE`]) in the QRE1 header. When set, a
//! 72-byte signature block sits at the front of the inner plaintext, in front
//! of the §6.5 layout:
//!
//! ```text
//! offset  size  field
//!    0      8   signed_at_ms   be64, unix ms UTC
//!    8     64   sender_sig     Ed25519
//!   72      R   rest           §6.5 layout if bit 0 is set (type_len u8 ‖ type ‖ payload),
//!                              else the payload
//! ```
//!
//! The signed material (`qr-frame-sig-v1`, every variable-length field
//! length-prefixed, ASCII context followed by `0x00`):
//!
//! ```text
//! "qr-frame-sig-v1" ‖ 0x00
//!   ‖ header[0..52]                      magic, version, suite, flags (bit 1 set), key_id, epoch, nonce
//!   ‖ len16(topic)            ‖ topic_utf8
//!   ‖ len16(sender_device_id) ‖ sender_device_id_utf8
//!   ‖ be64(signed_at_ms)
//!   ‖ sha256(rest)
//! ```
//!
//! That is the §6.3 AAD with a context prefix and a timestamp-and-digest
//! suffix. The per-frame nonce (header bytes 28..52) is the replay key.
//!
//! ## What the receiver checks, in this order, failing closed
//!
//! [`FrameAuthenticator::authenticate`] (reached through
//! [`crate::Subscription::open_authenticated`]) runs these steps, and returns
//! the typed [`AuthError`] variant named for the step that refused:
//!
//! | # | Check | Error |
//! |---|-------|-------|
//! | 1 | outer `payload_type` is `qr.seal/box` | [`AuthError::NotSealed`] |
//! | 2 | delivery topic and subscription topic are this device's own `account/<a>/device/<d>`, and `sender_account_id` is the own account | [`AuthError::WrongAudience`] |
//! | 3 | the delivery arrived live (`DeliveryOrigin::Live`) | [`AuthError::NotLive`] |
//! | 4 | the seal opens (§6.3 AAD) | [`AuthError::Decrypt`] |
//! | 5 | `flags` bit 1 is set | [`AuthError::Unsigned`] |
//! | 6 | `sender_device_id` is not this device | [`AuthError::Reflection`] |
//! | 7 | the sender is in the **verified** roster **with a v2 attestation** (a sealing key), **and its keys agree with the pin** this device made for that id (L1) | [`AuthError::UnknownSender`], [`AuthError::RosterUnavailable`], [`AuthError::PinMismatch`], [`AuthError::PinStore`] |
//! | 8 | the signature verifies (`verify_strict`) under that entry's key | [`AuthError::BadSignature`] |
//! | 9 | `\|now - signed_at_ms\| <= 120 s`, and the hub's own clock agrees with ours to the same bound | [`AuthError::TimestampOutsideWindow`], [`AuthError::ClockSkew`] |
//! | 10 | `(sender, nonce)` not seen; recorded only here, after 8 and 9 | [`AuthError::Replay`], [`AuthError::SenderReplayQuota`], [`AuthError::ReplayCacheFull`] |
//!
//! Step 9 needs no roster, so it **runs before 7**: a stale, future-dated or
//! clock-skewed frame is refused before any roster fetch or signature work.
//! (A frame that fails several checks is reported under whichever check runs
//! first; that is the only effect of the order.) Step 7 asks for a **v2**
//! attestation because a v1 attestation covers only the identity key, never
//! the device id, so it cannot say that a key belongs to *this* device id
//! (review round 6 F2). A v1-attested device is therefore not a frame sender; it has
//! no sealing key, so it could not hold the content key in any case.
//!
//! **Key pinning (S1 ruling 5, device-lifecycle stage L1).** Every verified
//! roster this authenticator fetches is recorded in a [`PinBook`]: the first
//! keys verified for a device id are pinned, and a later roster that serves
//! different keys for that id is refused ([`AuthError::PinMismatch`], naming
//! the device), whatever else the hub omits or serves. This closes review round 7's
//! R1-bis (a hub that omits an existing device from the roster an approver sees)
//! for every receiver that verified the honest entry once, **provided the
//! book is persistent**: [`FrameAuthenticator::new`] defaults to an in-memory
//! book, which restores the hole after every restart
//! ([`FrameAuthenticator::with_pins`]). A pin only narrows trust and never
//! admits a device the roster does not serve; there is no rotation in L1, so a
//! legitimately changed key is refused too. The exact rule, the storage trait,
//! the file format and what pinning does not close are in [`crate::pin_store`].
//!
//! Only then is an [`AuthenticatedDelivery`] returned. Its `sender_device_id`
//! is the id the **signature** was verified for, not merely the id the hub
//! stamped.
//!
//! ## Limits that are stated rather than hidden
//!
//! - **Identity is not authority.** A verified sender id says who signed, not
//!   what that device may do; the op allowlist and grants stay with the
//!   caller (message-kit's Router, S2/S4).
//! - **B stops a device speaking as another, not reading.** The content key
//!   is household-wide, so a sibling can still read frames addressed to a
//!   device. Hub-enforced subscribe identity (layer A) or per-recipient
//!   sealing closes that.
//! - **A big household cuts the whole-roster reply.** The hub caps it (256
//!   entries) and flags `truncated`, and absence from a cut reply proves
//!   nothing (§5.4.4). So when the sender is not in a truncated reply the
//!   authenticator asks for that one device by name, once. A scoped reply only
//!   verifies a device whose approver chain resolves inside it (a device the
//!   authority root approved directly always does); one whose chain does not
//!   stays absent, and absent is a refusal.
//! - **Revocation means removal, and nothing user-facing removes a key yet.**
//!   Once a device's key is *removed* from the roster, an honest hub stops
//!   serving it and this receiver stops honouring it within 30 s (the roster
//!   cache TTL). `revoke_session` does **not** remove the key: it ends the
//!   hub session and leaves the device in the roster, so a "revoked" device
//!   keeps passing frame authentication indefinitely, and in required-PoP mode
//!   reconnects with a valid proof. The only function that removes a key
//!   (`remove_device_key` on the hub) has no user-facing caller. Anything that
//!   relies on revocation is blocked on design decision 8.3 (a real remove
//!   operation). Against a hostile hub that serves a stale roster, nothing is
//!   bounded: only an authority-signed revocation record would fix that.
//! - **The hub's EPHEMERAL/HISTORY choice is invisible to a live receiver.**
//!   A signed request the sender (wrongly) published retained still arrives
//!   live as an ordinary delivery. What the receiver can refuse is the
//!   *replay* of it: the catch-up copy fails step 3, and the nonce and
//!   timestamp checks fail it live.
//! - **Replay memory is per process.** A restart empties the nonce cache, so a
//!   frame captured shortly before the restart and still inside the 120 s
//!   window can be admitted once more. A provider that cares should not serve
//!   until one window has passed since it started.
//! - **The replay memory is shared, with a per-sender share.** The global bound
//!   is [`DEFAULT_REPLAY_CAPACITY`] (65 536 entries, on the order of 16 MB when full) and one sender
//!   may hold at most a quarter of it, 16 384 ([`AuthConfig::replay_per_sender`]);
//!   a flood past a share is refused as [`AuthError::SenderReplayQuota`].
//!   Entries live 240 s. **The argument that this is enough** (review round 7 R2):
//!   an entry is recorded only for a frame that already verified, and a hub
//!   with the default publish caps (50 per second per account, shared by every
//!   device, replies included) cannot deliver more than 12 000 frames in 240 s
//!   to anyone. That is below one sender's share and far below the global
//!   bound, so on such a hub neither one device nor all of them together can
//!   fill the memory, and a busy honest sender is never refused. Past that
//!   (a self-hosted hub with relaxed caps) it takes **four colluding roster
//!   members** to fill it, because a share is a quarter; any one or two cannot.
//!   Tune `replay_capacity` and `replay_per_sender` together if a hub's caps
//!   are higher, and keep the share at or below a quarter of the bound.
//! - **Roster refetches are single-flight.** Concurrent misses wait for the one
//!   fetch in progress and use its result, so a flood of frames from unknown
//!   ids costs one `TRoster` per interval, whether the frames arrive one after
//!   another or at once.
//!
//! The roster cache here holds only `device_id -> ed25519_pubkey` of entries
//! that already passed §5.4.5, for at most 30 s, and only for checking a
//! signature. It is **not** the cache §5.4.4 forbids: a wrap or a seal still
//! goes through [`crate::FabricClient::fetch_roster`] every time.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::client::{Delivery, FabricClient};
use crate::error::FabricError;
use crate::pairing::DeviceKeypair;
use crate::payload::{
    join_inner_payload_type, open_frame, seal_frame_with, split_inner_payload_type,
    FLAG_INNER_PAYLOAD_TYPE, FLAG_SENDER_SIGNATURE, HEADER_LEN, NONCE_LEN,
};
use crate::pin_store::{PinBook, PinCheck, PinStoreError};
use crate::roster::RosterFetch;
use crate::sealing::SymmetricKey;

/// Domain-separation context for the frame signature (Appendix A,
/// `qr-frame-sig-v1`). Followed by a `0x00` terminator in the signed material.
pub const FRAME_SIG_CONTEXT: &[u8] = b"qr-frame-sig-v1";
/// The signature block in front of the inner content: `be64(signed_at_ms)`
/// (8) plus the Ed25519 signature (64).
pub const SIGNATURE_BLOCK_LEN: usize = 8 + 64;
/// The freshness window, in ms. The qr-cap ruling (±120 s). Deliberately not
/// configurable: a node whose clock is off refuses to serve rather than widen
/// it.
pub const FRAME_SIG_WINDOW_MS: i64 = 120_000;
/// The longest a verified roster may be reused to check signatures (30 s).
pub const ROSTER_CACHE_TTL_MS: i64 = 30_000;
/// After a roster fetch fails, further misses are refused with the same error,
/// without another fetch, for this long (review round 7 R3). Without it every task
/// that was waiting behind the failed fetch would run its own, one after
/// another, each up to the 10 s request timeout.
pub const DEFAULT_ROSTER_FAILURE_BACKOFF_MS: i64 = 2_000;
/// By default a roster fetched less than this long ago is treated as already
/// fresh, so a flood of frames from unknown ids costs at most one `TRoster`
/// per interval rather than one per frame.
pub const DEFAULT_REFETCH_MIN_INTERVAL_MS: i64 = 1_000;
/// Default bound on remembered `(sender, nonce)` pairs. See "The replay memory
/// is shared" in the module docs for why this number and the per-sender share.
pub const DEFAULT_REPLAY_CAPACITY: usize = 65_536;
/// How long a `(sender, nonce)` is remembered: 2 x the window **plus one**
/// millisecond. A frame stamped the full window ahead stays acceptable until
/// `signed_at + window`, i.e. `2 x window` after it was first accepted, and
/// the entry is purged when `expires <= now`; the extra millisecond keeps it
/// alive through that last acceptable millisecond (review round 6 F12).
const REPLAY_RETENTION_MS: i64 = 2 * FRAME_SIG_WINDOW_MS + 1;

/// The outer `payload_type` of every sealed frame (P22).
const SEAL_SENTINEL: &str = "qr.seal/box";

// ---------------------------------------------------------------------------
// Send side.
// ---------------------------------------------------------------------------

/// The exact `qr-frame-sig-v1` signed material.
///
/// `header` is the 52-byte QRE1 header exactly as it appears on the wire (so
/// it already carries `flags` bit 1 and the nonce).
pub(crate) fn frame_sig_material(
    header: &[u8],
    topic: &str,
    sender_device_id: &str,
    signed_at_ms: i64,
    rest: &[u8],
) -> Result<Vec<u8>, FabricError> {
    if header.len() != HEADER_LEN {
        return Err(FabricError::Protocol(
            "frame signature: header is not 52 bytes".into(),
        ));
    }
    let topic_len: u16 = topic
        .len()
        .try_into()
        .map_err(|_| FabricError::Protocol("topic too long to length-prefix".into()))?;
    let sender_len: u16 = sender_device_id
        .len()
        .try_into()
        .map_err(|_| FabricError::Protocol("sender_device_id too long to length-prefix".into()))?;

    let mut m = Vec::with_capacity(
        FRAME_SIG_CONTEXT.len()
            + 1
            + HEADER_LEN
            + 2
            + topic.len()
            + 2
            + sender_device_id.len()
            + 8
            + 32,
    );
    m.extend_from_slice(FRAME_SIG_CONTEXT);
    m.push(0x00);
    m.extend_from_slice(header);
    m.extend_from_slice(&topic_len.to_be_bytes());
    m.extend_from_slice(topic.as_bytes());
    m.extend_from_slice(&sender_len.to_be_bytes());
    m.extend_from_slice(sender_device_id.as_bytes());
    m.extend_from_slice(&signed_at_ms.to_be_bytes());
    m.extend_from_slice(&Sha256::digest(rest));
    Ok(m)
}

/// Who signs a frame, as what, and when: the sender id the hub will stamp, the
/// identity key registered for it, and the timestamp that goes in the signed
/// block.
#[derive(Clone, Copy)]
pub struct FrameSigner<'a> {
    sender_device_id: &'a str,
    identity: &'a DeviceKeypair,
    signed_at_ms: i64,
}

impl<'a> FrameSigner<'a> {
    /// `sender_device_id` MUST be the id the hub will stamp (the session's
    /// device id) and `identity` the key registered for it; a mismatch
    /// produces a frame every receiver refuses. `signed_at_ms` is unix ms UTC;
    /// callers use the current time.
    pub fn new(sender_device_id: &'a str, identity: &'a DeviceKeypair, signed_at_ms: i64) -> Self {
        Self {
            sender_device_id,
            identity,
            signed_at_ms,
        }
    }
}

/// Seal `payload` as a `QRE1` frame carrying a sender signature (`flags` bit 1)
/// made by `signer`'s identity key, bound to `topic` and the signer's sender id.
///
/// `payload_type` is the §6.5 inner type; `Some` also sets `flags` bit 0 and
/// puts the type inside the signed `rest`, so the signature covers it. A
/// provider frame should always be typed (the strict receive path refuses an
/// untyped one).
///
/// [`FabricClient::publish_signed_typed_no_retain`] builds the signer from the
/// session. The nonce in the header is drawn fresh from the OS CSPRNG and is
/// the replay key.
pub fn encode_signed_frame(
    content_key: &SymmetricKey,
    key_id: [u8; 16],
    topic: &str,
    signer: &FrameSigner<'_>,
    payload_type: Option<&str>,
    payload: &[u8],
) -> Result<Vec<u8>, FabricError> {
    let FrameSigner {
        sender_device_id,
        identity,
        signed_at_ms,
    } = *signer;
    let (flags, rest) = match payload_type {
        Some(t) => (
            FLAG_SENDER_SIGNATURE | FLAG_INNER_PAYLOAD_TYPE,
            join_inner_payload_type(t, payload)?,
        ),
        None => (FLAG_SENDER_SIGNATURE, payload.to_vec()),
    };
    seal_frame_with(
        content_key,
        key_id,
        topic,
        sender_device_id,
        flags,
        |header| {
            let material =
                frame_sig_material(header, topic, sender_device_id, signed_at_ms, &rest)?;
            let signature = identity.sign(&material);
            let mut inner = Vec::with_capacity(SIGNATURE_BLOCK_LEN + rest.len());
            inner.extend_from_slice(&signed_at_ms.to_be_bytes());
            inner.extend_from_slice(&signature);
            inner.extend_from_slice(&rest);
            Ok(inner)
        },
    )
}

// ---------------------------------------------------------------------------
// Receive side.
// ---------------------------------------------------------------------------

/// How a delivery reached the receiver. Only [`Live`](Self::Live) is
/// acceptable to the authenticated path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOrigin {
    /// A live `DDeliver` published after the subscription was established.
    Live,
    /// A retained last value (`DDeliver.retained == true`), replayed at
    /// subscribe time: possibly arbitrarily old.
    RetainedReplay,
    /// A member of an `RCatchUp` page ([`crate::FabricClient::catch_up`]).
    CatchUp,
}

/// Why [`FrameAuthenticator::authenticate`] refused a delivery. One variant per
/// step; see the module docs for the order. Never a boolean.
#[derive(Debug)]
#[non_exhaustive]
pub enum AuthError {
    /// Step 1: the outer `payload_type` is not `qr.seal/box`.
    NotSealed { outer_payload_type: Option<String> },
    /// Step 2: the delivery is not addressed to this device's own topic, or
    /// not from this device's account. The provider never serves
    /// `broadcast`, `feed` or `dm`.
    WrongAudience {
        topic: String,
        sender_account_id: String,
    },
    /// Step 3: a retained replay or a catch-up page member, not a live frame.
    NotLive { origin: DeliveryOrigin },
    /// Step 4: the seal did not open (wrong key, a changed byte, a different
    /// topic or stamped sender, or a reserved flag bit).
    Decrypt(FabricError),
    /// Step 5: sealed and opened, but `flags` bit 1 is clear.
    Unsigned,
    /// Step 6: the frame names this very device as its sender.
    Reflection,
    /// Between 5 and 7: the opened plaintext is too short for a signature
    /// block, or the inner layout is malformed.
    Malformed(String),
    /// Step 7: the sender is not in the verified roster (after one refetch).
    /// `roster_truncated` is `true` when the hub cut the reply short; absence
    /// is still a refusal (§5.4.4), the flag only explains it.
    UnknownSender {
        sender_device_id: String,
        roster_truncated: bool,
    },
    /// Step 7: the roster could not be fetched or verified. Fail closed: a
    /// stale entry is never used in its place.
    RosterUnavailable(FabricError),
    /// Step 7 (L1 key pinning): the verified roster serves this sender with
    /// keys that differ from the ones this device pinned for that id the first
    /// time it verified them (or the id is conflicted). The hub is serving a
    /// different key than it did, or two stores disagree. Not retryable: the
    /// frame stays refused for as long as the roster serves the different
    /// key. The detail (both fingerprints) is in
    /// [`PinBook::mismatches`](crate::pin_store::PinBook::mismatches).
    PinMismatch { sender_device_id: String },
    /// Step 7 (L1 key pinning): the pin store could not be read or written, so
    /// whether this sender agrees with its pin is unknown. Fail closed.
    PinStore(PinStoreError),
    /// Step 8: the signature does not verify under the roster key (checked a
    /// second time against freshly fetched data when the first key failed).
    BadSignature { sender_device_id: String },
    /// Step 9: `signed_at_ms` is more than 120 s from now. `age_ms` is
    /// `now - signed_at_ms` (positive: old; negative: from the future).
    TimestampOutsideWindow { age_ms: i64 },
    /// Step 9: the hub's own timestamp on this live delivery differs from this
    /// node's clock by more than the window. This node's clock (or the hub's)
    /// is wrong; it refuses to serve rather than widen the window.
    ClockSkew {
        hub_time_ms: i64,
        local_time_ms: i64,
    },
    /// Step 10: this `(sender, nonce)` was already accepted.
    Replay,
    /// Step 10: the replay memory is full of entries still inside their
    /// retention. Refused rather than evicting one that could be replayed.
    ReplayCacheFull,
    /// Step 10: this sender already holds its whole share of the replay memory
    /// ([`AuthConfig::replay_per_sender`]). Its frames are refused; every
    /// other sender is unaffected.
    SenderReplayQuota { sender_device_id: String },
    /// A signed, authentic frame with no §6.5 inner `payload_type` (bit 0
    /// clear); the strict path routes on the inner type.
    NoInnerType,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSealed { outer_payload_type } => {
                write!(f, "refused: not sealed (outer payload_type {outer_payload_type:?})")
            }
            Self::WrongAudience {
                topic,
                sender_account_id,
            } => write!(
                f,
                "refused: not addressed to this device (topic {topic:?}, account {sender_account_id:?})"
            ),
            Self::NotLive { origin } => write!(f, "refused: not a live delivery ({origin:?})"),
            Self::Decrypt(e) => write!(f, "refused: seal did not open: {e}"),
            Self::Unsigned => write!(f, "refused: frame carries no sender signature"),
            Self::Reflection => write!(f, "refused: frame names this device as its sender"),
            Self::Malformed(why) => write!(f, "refused: malformed signed frame: {why}"),
            Self::UnknownSender {
                sender_device_id,
                roster_truncated,
            } => write!(
                f,
                "refused: sender {sender_device_id:?} is not in the verified roster \
                 (roster truncated: {roster_truncated})"
            ),
            Self::RosterUnavailable(e) => write!(f, "refused: verified roster unavailable: {e}"),
            Self::PinMismatch { sender_device_id } => write!(
                f,
                "refused: the roster serves a different key for sender {sender_device_id:?} \
                 than the one pinned for it"
            ),
            Self::PinStore(e) => write!(f, "refused: pin store unavailable: {e}"),
            Self::BadSignature { sender_device_id } => write!(
                f,
                "refused: signature does not verify for sender {sender_device_id:?}"
            ),
            Self::TimestampOutsideWindow { age_ms } => {
                write!(f, "refused: signed_at is {age_ms} ms from now (window {FRAME_SIG_WINDOW_MS} ms)")
            }
            Self::ClockSkew {
                hub_time_ms,
                local_time_ms,
            } => write!(
                f,
                "refused: hub time {hub_time_ms} and local time {local_time_ms} differ by more \
                 than the {FRAME_SIG_WINDOW_MS} ms window"
            ),
            Self::Replay => write!(f, "refused: replayed frame (sender and nonce already seen)"),
            Self::ReplayCacheFull => write!(f, "refused: replay cache full"),
            Self::SenderReplayQuota { sender_device_id } => write!(
                f,
                "refused: sender {sender_device_id:?} has used its share of the replay cache"
            ),
            Self::NoInnerType => write!(f, "refused: frame carries no inner payload_type"),
        }
    }
}

impl std::error::Error for AuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decrypt(e) | Self::RosterUnavailable(e) => Some(e),
            Self::PinStore(e) => Some(e),
            _ => None,
        }
    }
}

/// A delivery that passed every check. Constructible only by
/// [`FrameAuthenticator::authenticate`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthenticatedDelivery {
    /// The opened delivery: `payload` is the inner payload (signature block
    /// and §6.5 header stripped) and `payload_type` the inner type.
    pub delivery: Delivery,
    /// The device whose signature verified. Equal to
    /// `delivery.sender_device_id`: the AEAD binds that id (step 4) and the
    /// signature binds it again (step 8).
    pub sender_device_id: String,
    /// The roster key the signature verified under.
    pub sender_public_key: [u8; 32],
    /// The sender's signed timestamp, unix ms.
    pub signed_at_ms: i64,
    /// The frame's nonce: with the sender id, the replay key.
    pub nonce: [u8; 24],
}

/// Where the authenticator gets the verified roster. The one implementation
/// the SDK ships is [`ClientRoster`]; the trait exists so the receive path can
/// be tested against a roster that rotates, truncates and fails.
///
/// An implementation MUST return only entries that passed §5.4.5
/// ([`crate::roster`]); that is what `RosterFetch.entries` already means.
#[async_trait]
pub trait RosterSource: Send + Sync {
    /// Fetch and verify roster entries. `device_ids` empty is the **whole**
    /// roster (so the approver chain can be walked), which the hub cuts at a
    /// cap and flags `truncated`; non-empty asks for those devices only. The
    /// authenticator asks for the whole roster first and, only if that comes
    /// back truncated without the sender, once more for the sender alone.
    async fn fetch_verified_roster(
        &self,
        device_ids: &[String],
    ) -> Result<RosterFetch, FabricError>;

    /// The pin book this source's owner already uses (L1), if any, so the
    /// authenticator shares it instead of keeping a second, separate memory
    /// of the same devices. [`ClientRoster`] returns its client's book.
    fn pins(&self) -> Option<Arc<PinBook>> {
        None
    }
}

/// A [`RosterSource`] backed by a live session: [`FabricClient::fetch_roster`]
/// against the household authority root this device already holds.
pub struct ClientRoster {
    client: Arc<FabricClient>,
    authority_root: [u8; 32],
    policy: crate::roster::EnrolmentPolicy,
}

impl ClientRoster {
    pub fn new(client: Arc<FabricClient>, authority_root: [u8; 32]) -> Self {
        Self {
            client,
            authority_root,
            policy: crate::roster::EnrolmentPolicy::ChainToRoot,
        }
    }

    /// A source that serves only **root-direct** entries
    /// ([`EnrolmentPolicy::RootDirect`](crate::roster::EnrolmentPolicy::RootDirect),
    /// SR-2): an authenticator over it refuses a frame from a device that
    /// another member approved, as [`AuthError::UnknownSender`]. For a
    /// household session broker, whose callers must be able to complete a
    /// `hearth-peer/1` handshake anyway.
    pub fn root_direct(client: Arc<FabricClient>, authority_root: [u8; 32]) -> Self {
        Self {
            client,
            authority_root,
            policy: crate::roster::EnrolmentPolicy::RootDirect,
        }
    }
}

#[async_trait]
impl RosterSource for ClientRoster {
    async fn fetch_verified_roster(
        &self,
        device_ids: &[String],
    ) -> Result<RosterFetch, FabricError> {
        // Not `fetch_roster`: the authenticator applies the pins itself so it
        // can tell "refused by a pin" from "absent from the roster".
        self.client
            .fetch_roster_unpinned_with(device_ids, &self.authority_root, self.policy)
            .await
    }

    fn pins(&self) -> Option<Arc<PinBook>> {
        Some(self.client.pins().clone())
    }
}

/// Tuning for [`FrameAuthenticator`]. The freshness window is not here on
/// purpose (see [`FRAME_SIG_WINDOW_MS`]).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthConfig {
    roster_ttl_ms: i64,
    refetch_min_interval_ms: i64,
    replay_capacity: usize,
    replay_per_sender: Option<usize>,
    roster_failure_backoff_ms: i64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            roster_ttl_ms: ROSTER_CACHE_TTL_MS,
            refetch_min_interval_ms: DEFAULT_REFETCH_MIN_INTERVAL_MS,
            replay_capacity: DEFAULT_REPLAY_CAPACITY,
            replay_per_sender: None,
            roster_failure_backoff_ms: DEFAULT_ROSTER_FAILURE_BACKOFF_MS,
        }
    }
}

impl AuthConfig {
    /// How long a fetched roster may be reused. Clamped to
    /// [`ROSTER_CACHE_TTL_MS`]: it can be shortened, never lengthened.
    pub fn roster_ttl_ms(mut self, ms: i64) -> Self {
        self.roster_ttl_ms = ms.clamp(0, ROSTER_CACHE_TTL_MS);
        self
    }

    /// A roster fetched less than this long ago counts as already fresh, so a
    /// miss or a bad signature does not trigger another `TRoster`. `0`
    /// refetches on every miss.
    pub fn refetch_min_interval_ms(mut self, ms: i64) -> Self {
        self.refetch_min_interval_ms = ms.max(0);
        self
    }

    /// Bound on remembered `(sender, nonce)` pairs. Must be at least 1.
    pub fn replay_capacity(mut self, n: usize) -> Self {
        self.replay_capacity = n.max(1);
        self
    }

    /// How long after a failed roster fetch further misses share its error
    /// instead of fetching again. `0` disables the negative cache (every miss
    /// fetches, serialised by the single-flight gate).
    pub fn roster_failure_backoff_ms(mut self, ms: i64) -> Self {
        self.roster_failure_backoff_ms = ms.max(0);
        self
    }

    /// Bound on remembered nonces **per sender**, under the global
    /// [`replay_capacity`](Self::replay_capacity). Default: a quarter of the global
    /// bound (at least 1), so no fewer than four devices can fill the memory
    /// and starve the rest (review round 6 F7, review round 7 R2). Must be at least 1.
    pub fn replay_per_sender(mut self, n: usize) -> Self {
        self.replay_per_sender = Some(n.max(1));
        self
    }

    #[cfg(test)]
    pub(crate) fn effective_per_sender_for_tests(&self) -> usize {
        self.effective_per_sender()
    }

    fn effective_per_sender(&self) -> usize {
        self.replay_per_sender
            .unwrap_or_else(|| (self.replay_capacity / 4).max(1))
    }
}

type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

struct CachedRoster {
    fetched_at_ms: i64,
    keys: HashMap<String, [u8; 32]>,
    /// Ids the roster served that the pins refused (L1), so a sender that is
    /// missing from `keys` can be told apart from one the roster never served.
    pin_refused: HashSet<String>,
    truncated: bool,
}

/// What [`FrameAuthenticator::refresh`] learned about one sender.
struct Refreshed {
    key: Option<[u8; 32]>,
    truncated: bool,
    /// The roster served the sender, but with keys that disagree with its pin.
    pin_refused: bool,
}

#[derive(Default)]
struct State {
    roster: Option<CachedRoster>,
    /// Incremented each time a roster fetch completes; lets a task that waited
    /// for the fetch gate see that someone else fetched while it waited.
    roster_gen: u64,
    /// The last failed roster fetch: when it failed (this clock), its text, and
    /// a counter so a task that waited behind it can tell it happened.
    last_failure: Option<(i64, String)>,
    failure_gen: u64,
    replay: ReplayCache,
}

/// Bounded `(sender, nonce)` memory with expiry. Entries are inserted only
/// for frames that already passed signature and freshness, so a stranger
/// cannot fill it; at capacity it refuses instead of evicting.
#[derive(Default)]
struct ReplayCache {
    seen: HashMap<(String, [u8; NONCE_LEN]), i64>,
    order: VecDeque<((String, [u8; NONCE_LEN]), i64)>,
    /// Entries currently held per sender (for the per-sender share).
    per_sender: HashMap<String, usize>,
}

impl ReplayCache {
    fn insert_if_new(
        &mut self,
        sender: &str,
        nonce: [u8; NONCE_LEN],
        now_ms: i64,
        retain_ms: i64,
        capacity: usize,
        per_sender_capacity: usize,
    ) -> Result<(), AuthError> {
        while let Some((key, expires)) = self.order.front() {
            if *expires > now_ms {
                break;
            }
            if let Some(n) = self.per_sender.get_mut(&key.0) {
                *n -= 1;
                if *n == 0 {
                    self.per_sender.remove(&key.0);
                }
            }
            self.seen.remove(key);
            self.order.pop_front();
        }
        let key = (sender.to_string(), nonce);
        if self.seen.contains_key(&key) {
            return Err(AuthError::Replay);
        }
        if self.per_sender.get(sender).copied().unwrap_or(0) >= per_sender_capacity {
            return Err(AuthError::SenderReplayQuota {
                sender_device_id: sender.to_string(),
            });
        }
        if self.seen.len() >= capacity {
            return Err(AuthError::ReplayCacheFull);
        }
        let expires = now_ms.saturating_add(retain_ms);
        self.seen.insert(key.clone(), expires);
        self.order.push_back((key, expires));
        *self.per_sender.entry(sender.to_string()).or_insert(0) += 1;
        Ok(())
    }
}

/// The receiving half of layer B: holds this device's identity, the roster
/// source, the short roster cache and the replay memory.
///
/// One per device topic served. It is `Send + Sync`; its `authenticate` may be
/// called concurrently, and two concurrent copies of the same frame cannot
/// both pass (step 10 checks and records under one lock).
pub struct FrameAuthenticator {
    own_account_id: String,
    own_device_id: String,
    own_topic: String,
    roster: Box<dyn RosterSource>,
    /// L1 key pinning (`crate::pin_store`): the same filter every roster the
    /// authenticator fetches goes through before a key is cached or used.
    pins: Arc<PinBook>,
    cfg: AuthConfig,
    clock: ClockFn,
    state: Mutex<State>,
    /// Single-flight gate for roster refetches (review round 6 F11): held across
    /// the fetch, so concurrent misses wait for the one in progress.
    fetch_gate: tokio::sync::Mutex<()>,
}

impl FrameAuthenticator {
    /// `account_id` and `device_id` are this device's own, from the session
    /// ([`crate::FabricClient::session`]), never from a delivery.
    pub fn new(
        account_id: impl Into<String>,
        device_id: impl Into<String>,
        roster: Box<dyn RosterSource>,
    ) -> Self {
        let own_account_id = account_id.into();
        let own_device_id = device_id.into();
        let own_topic = format!("account/{own_account_id}/device/{own_device_id}");
        // Pinning is always on. Share the roster source's book when it has one
        // (so a client and its authenticator agree); otherwise keep an
        // in-memory book, which forgets everything on restart
        // ([`with_pins`](Self::with_pins) installs a persistent one).
        let pins = roster
            .pins()
            .unwrap_or_else(|| Arc::new(PinBook::in_memory(own_account_id.clone())));
        Self {
            own_account_id,
            own_device_id,
            own_topic,
            roster,
            pins,
            cfg: AuthConfig::default(),
            clock: Arc::new(system_now_ms),
            state: Mutex::new(State::default()),
            fetch_gate: tokio::sync::Mutex::new(()),
        }
    }

    /// Use `book` for key pinning (L1) instead of the default **in-memory**
    /// one. A persistent book is what keeps the R1 protection across restarts.
    /// Refuses a book for another account, and **a book that is not the roster
    /// source's own** ([`PinStoreError::BookMismatch`]): when the source is a
    /// [`ClientRoster`], install the book on the client first
    /// ([`crate::FabricClient::with_pin_book`]) and build the authenticator over
    /// that client, so the client's approvals and wraps and the authenticator
    /// share one book.
    pub fn with_pins(mut self, book: Arc<PinBook>) -> Result<Self, PinStoreError> {
        if book.account_id() != self.own_account_id {
            return Err(PinStoreError::WrongAccount {
                stored: book.account_id().to_string(),
                expected: self.own_account_id.clone(),
            });
        }
        // The ordering trap (review round 8 P3): if the roster source already has a
        // book (a client's), a different one here would leave that client's
        // `fetch_roster`, approvals and wraps on a book this authenticator's
        // persistence does not cover. One book, or an error.
        if let Some(source_book) = self.roster.pins() {
            if !Arc::ptr_eq(&source_book, &book) {
                return Err(PinStoreError::BookMismatch);
            }
        }
        self.pins = book;
        Ok(self)
    }

    /// The pin book in use: read [`PinBook::mismatches`](crate::pin_store::PinBook::mismatches)
    /// to show the user that a hub served a different key.
    pub fn pins(&self) -> &Arc<PinBook> {
        &self.pins
    }

    /// Replace the tuning. Does not touch any state already collected.
    pub fn with_config(mut self, cfg: AuthConfig) -> Self {
        self.cfg = cfg;
        self
    }

    /// Replace the clock (unix ms UTC). For deterministic tests, or a node
    /// with a better time source than the system clock.
    pub fn with_clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// The only topic this authenticator accepts: `account/<a>/device/<d>`.
    pub fn own_topic(&self) -> &str {
        &self.own_topic
    }

    /// Run the ten checks (module docs) on `delivery`, which arrived on the
    /// subscription for `subscription_topic` by way of `origin`.
    pub async fn authenticate(
        &self,
        delivery: Delivery,
        origin: DeliveryOrigin,
        subscription_topic: &str,
        content_key: &SymmetricKey,
    ) -> Result<AuthenticatedDelivery, AuthError> {
        // 1. Sealed. (`decrypt_if_sealed`'s pass-through is not on this path.)
        if delivery.payload_type.as_deref() != Some(SEAL_SENTINEL) {
            return Err(AuthError::NotSealed {
                outer_payload_type: delivery.payload_type,
            });
        }
        // 2. Audience binding: this device's own topic, own account.
        if delivery.topic != self.own_topic
            || subscription_topic != self.own_topic
            || delivery.sender_account_id != self.own_account_id
        {
            return Err(AuthError::WrongAudience {
                topic: delivery.topic,
                sender_account_id: delivery.sender_account_id,
            });
        }
        // 3. Live, not retained and not catch-up.
        if origin != DeliveryOrigin::Live {
            return Err(AuthError::NotLive { origin });
        }
        // 4. The seal opens: §6.3 AAD over (header, topic, hub-stamped sender).
        //    Bit 1 is allowed here, and only here; every other reserved bit
        //    still denies.
        let opened = open_frame(
            &delivery.payload,
            content_key,
            &delivery.topic,
            &delivery.sender_device_id,
            FLAG_INNER_PAYLOAD_TYPE | FLAG_SENDER_SIGNATURE,
        )
        .map_err(AuthError::Decrypt)?;
        // 5. Signed. Provider traffic without a signature is denied.
        if opened.flags & FLAG_SENDER_SIGNATURE == 0 {
            return Err(AuthError::Unsigned);
        }
        // 6. Not from myself (reflection, self-addressed tricks).
        if delivery.sender_device_id == self.own_device_id {
            return Err(AuthError::Reflection);
        }
        if opened.plaintext.len() < SIGNATURE_BLOCK_LEN {
            return Err(AuthError::Malformed(
                "plaintext shorter than the 72-byte signature block".into(),
            ));
        }
        let signed_at_ms = i64::from_be_bytes(
            opened.plaintext[0..8]
                .try_into()
                .expect("slice of exactly 8 bytes"),
        );
        let signature: [u8; 64] = opened.plaintext[8..SIGNATURE_BLOCK_LEN]
            .try_into()
            .expect("slice of exactly 64 bytes");
        let rest = &opened.plaintext[SIGNATURE_BLOCK_LEN..];
        let material = frame_sig_material(
            &opened.header,
            &delivery.topic,
            &delivery.sender_device_id,
            signed_at_ms,
            rest,
        )
        .map_err(|e| AuthError::Malformed(e.to_string()))?;

        // 9 (run before 7: it needs no roster). Freshness. The hub stamps
        //    `server_time_ms` on a live delivery, so a gap there means a clock
        //    is wrong; refuse rather than widen. Both timestamps are
        //    attacker-controlled i64s (the hub's, the signer's): compare with
        //    `abs_diff`, never a subtraction that can overflow (review round 6 F9).
        let now = (self.clock)();
        if now.abs_diff(delivery.server_time_ms) > FRAME_SIG_WINDOW_MS as u64 {
            return Err(AuthError::ClockSkew {
                hub_time_ms: delivery.server_time_ms,
                local_time_ms: now,
            });
        }
        if now.abs_diff(signed_at_ms) > FRAME_SIG_WINDOW_MS as u64 {
            return Err(AuthError::TimestampOutsideWindow {
                age_ms: now.saturating_sub(signed_at_ms),
            });
        }

        // 7 + 8. Roster key, then the signature, with one refetch on a miss
        //        or a failure.
        let sender_public_key = self
            .verify_against_roster(&delivery.sender_device_id, &material, &signature)
            .await?;

        // The signed rest, parsed only after the signature has vouched for it.
        if opened.flags & FLAG_INNER_PAYLOAD_TYPE == 0 {
            return Err(AuthError::NoInnerType);
        }
        let (inner_type, inner_payload) =
            split_inner_payload_type(rest).map_err(|e| AuthError::Malformed(e.to_string()))?;

        // 10. Replay: check and record in one critical section, last, so a
        //     nonce is only ever consumed by a frame that is being returned.
        {
            let mut state = self.state.lock().expect("frame auth state lock");
            state.replay.insert_if_new(
                &delivery.sender_device_id,
                opened.nonce,
                now,
                REPLAY_RETENTION_MS,
                self.cfg.replay_capacity,
                self.cfg.effective_per_sender(),
            )?;
        }

        Ok(AuthenticatedDelivery {
            sender_device_id: delivery.sender_device_id.clone(),
            sender_public_key,
            signed_at_ms,
            nonce: opened.nonce,
            delivery: Delivery {
                payload: inner_payload,
                payload_type: Some(inner_type),
                ..delivery
            },
        })
    }

    /// Steps 7 and 8. The cache is consulted first (at most `roster_ttl_ms`
    /// old). On a miss, or when the cached key does not verify, the roster is
    /// refetched once and the same check is made on the fresh data, never a
    /// relaxed one. Every key used, cached or fresh, agrees with its pin (L1).
    async fn verify_against_roster(
        &self,
        sender: &str,
        material: &[u8],
        signature: &[u8; 64],
    ) -> Result<[u8; 32], AuthError> {
        let now = (self.clock)();
        let mut fresh = false;
        let mut key = self.cached_key(sender, now);
        if key.is_none() {
            let r = self.refresh(sender).await?;
            fresh = true;
            key = r.key;
            if key.is_none() {
                return Err(r.absent(sender));
            }
        }
        let key = key.expect("checked above");
        if verify_signature(&key, material, signature) {
            return Ok(key);
        }
        if fresh {
            return Err(AuthError::BadSignature {
                sender_device_id: sender.to_string(),
            });
        }
        // The cached key failed: the device's key may have rotated.
        let r = self.refresh(sender).await?;
        match r.key {
            None => Err(r.absent(sender)),
            Some(k) if verify_signature(&k, material, signature) => Ok(k),
            Some(_) => Err(AuthError::BadSignature {
                sender_device_id: sender.to_string(),
            }),
        }
    }

    /// The sender's key from the cache, if the cache is within its TTL and the
    /// key still agrees with the pin (a pin another process merged since the
    /// fetch takes effect here without waiting for the next fetch).
    fn cached_key(&self, sender: &str, now: i64) -> Option<[u8; 32]> {
        let state = self.state.lock().expect("frame auth state lock");
        let cached = state.roster.as_ref()?;
        let age = now.saturating_sub(cached.fetched_at_ms);
        if !(0..=self.cfg.roster_ttl_ms).contains(&age) {
            return None;
        }
        let key = cached.keys.get(sender).copied()?;
        match self.pins.check(sender, &key) {
            PinCheck::Mismatch => None,
            PinCheck::Match | PinCheck::Unpinned => Some(key),
        }
    }

    /// Run a fetched roster through the pins and keep the frame-sender keys.
    /// Ids the pins refused are added to `refused`. A store failure is an
    /// error (and a fetch failure for the backoff: a broken store must not make
    /// every frame cost a roster fetch).
    fn pinned_sender_keys(
        &self,
        entries: HashMap<String, crate::roster::VerifiedRosterEntry>,
        refused: &mut HashSet<String>,
    ) -> Result<HashMap<String, [u8; 32]>, AuthError> {
        match self.pins.filter_roster(entries) {
            Ok(filtered) => {
                refused.extend(filtered.refused.into_iter().map(|m| m.device_id));
                Ok(frame_sender_keys(filtered.entries))
            }
            Err(e) => {
                let mut state = self.state.lock().expect("frame auth state lock");
                state.last_failure = Some(((self.clock)(), format!("pin store: {e}")));
                state.failure_gen += 1;
                Err(AuthError::PinStore(e))
            }
        }
    }

    /// Refetch the verified roster and look `sender` up. **Single-flight**
    /// (review round 6 F11): the fetch gate is held across the fetch, so N
    /// concurrent misses cost one fetch. A task that waited for the gate
    /// reuses what the task ahead of it fetched (the generation counter moved),
    /// and so does one that arrives within `refetch_min_interval_ms` of the
    /// last fetch (that roster counts as already fresh). Fails closed on a
    /// fetch error. Only entries with a **v2** attestation (a verified
    /// sealing key) are kept: a v1 attestation does not bind the device id
    /// (review round 6 F2). Entries are filtered through the pins first (L1): a
    /// device that is served with keys other than its pinned ones is not a
    /// sender.
    async fn refresh(&self, sender: &str) -> Result<Refreshed, AuthError> {
        let (gen_before, failure_gen_before) = {
            let state = self.state.lock().expect("frame auth state lock");
            (state.roster_gen, state.failure_gen)
        };
        let _single_flight = self.fetch_gate.lock().await;
        {
            let state = self.state.lock().expect("frame auth state lock");
            // A fetch that failed while this task waited, or within the
            // backoff window, is this task's answer too (review round 7 R3): the
            // waiters must not each retry in turn.
            if let Some((failed_at, why)) = state.last_failure.as_ref() {
                let age = (self.clock)().saturating_sub(*failed_at);
                if state.failure_gen != failure_gen_before
                    || (0..self.cfg.roster_failure_backoff_ms).contains(&age)
                {
                    return Err(AuthError::RosterUnavailable(FabricError::Transport(
                        format!("roster fetch failed {age} ms ago, not retried yet: {why}"),
                    )));
                }
            }
            if let Some(cached) = state.roster.as_ref() {
                let age = (self.clock)().saturating_sub(cached.fetched_at_ms);
                if state.roster_gen != gen_before
                    || (0..self.cfg.refetch_min_interval_ms).contains(&age)
                {
                    // Still re-check the pin: it may have changed (a conflict
                    // merged from another process) since this roster was fetched.
                    let key = cached.keys.get(sender).copied();
                    let key_ok =
                        key.is_some_and(|k| self.pins.check(sender, &k) != PinCheck::Mismatch);
                    return Ok(Refreshed {
                        key: if key_ok { key } else { None },
                        truncated: cached.truncated,
                        pin_refused: cached.pin_refused.contains(sender)
                            || (key.is_some() && !key_ok),
                    });
                }
            }
        }
        let started_at_ms = (self.clock)();
        let fetched = match self.roster.fetch_verified_roster(&[]).await {
            Ok(f) => f,
            Err(e) => return Err(self.record_fetch_failure(e)),
        };
        let truncated = fetched.truncated;
        let mut pin_refused = HashSet::new();
        let mut keys = self.pinned_sender_keys(fetched.entries, &mut pin_refused)?;
        // The hub cuts a whole-roster reply at a cap. Absence from a cut reply
        // proves nothing (§5.4.4), so ask for the sender by name. A scoped
        // reply verifies only the entries whose approver chain resolves inside
        // it; anything else stays absent, and absent is a refusal.
        if truncated && !keys.contains_key(sender) && !pin_refused.contains(sender) {
            let scoped = match self
                .roster
                .fetch_verified_roster(&[sender.to_string()])
                .await
            {
                Ok(f) => f,
                Err(e) => return Err(self.record_fetch_failure(e)),
            };
            let more = self.pinned_sender_keys(scoped.entries, &mut pin_refused)?;
            keys.extend(more);
        }
        let result = Refreshed {
            key: keys.get(sender).copied(),
            truncated,
            pin_refused: pin_refused.contains(sender),
        };
        let mut state = self.state.lock().expect("frame auth state lock");
        state.roster = Some(CachedRoster {
            fetched_at_ms: started_at_ms,
            keys,
            pin_refused,
            truncated,
        });
        state.roster_gen += 1;
        state.last_failure = None;
        Ok(result)
    }
}

impl Refreshed {
    /// The refusal for a sender that has no usable key: a pin mismatch when the
    /// roster did serve the sender but with other keys, otherwise unknown.
    fn absent(&self, sender: &str) -> AuthError {
        if self.pin_refused {
            AuthError::PinMismatch {
                sender_device_id: sender.to_string(),
            }
        } else {
            AuthError::UnknownSender {
                sender_device_id: sender.to_string(),
                roster_truncated: self.truncated,
            }
        }
    }
}

impl FrameAuthenticator {
    /// Remember that a roster fetch failed, for the tasks waiting behind it and
    /// for the backoff window, and return the error for the task that ran it.
    fn record_fetch_failure(&self, e: FabricError) -> AuthError {
        let mut state = self.state.lock().expect("frame auth state lock");
        state.last_failure = Some(((self.clock)(), e.to_string()));
        state.failure_gen += 1;
        AuthError::RosterUnavailable(e)
    }
}

/// The keys a frame may be verified under: roster entries that passed §5.4.5
/// **and** carry a v2 attestation (`sealing.is_some()`; the roster verifier
/// only ever yields a sealing key under a v2 attestation). A v1 attestation
/// signs the bare identity key, so it does not bind the `device_id` the hub
/// served it under; accepting it would let a hostile hub serve any v1-attested
/// device's key under another device's id (review round 6 F2).
fn frame_sender_keys(
    entries: HashMap<String, crate::roster::VerifiedRosterEntry>,
) -> HashMap<String, [u8; 32]> {
    entries
        .into_iter()
        .filter_map(|(id, e)| {
            if e.sealing.is_some() {
                Some((id, e.ed25519_pubkey))
            } else {
                tracing::debug!(
                    device_id = %id,
                    "roster entry has no v2-attested sealing key; not a frame sender"
                );
                None
            }
        })
        .collect()
}

/// `verify_strict`: also rejects small-order keys and non-canonical encodings.
fn verify_signature(public_key: &[u8; 32], material: &[u8], signature: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(public_key)
        .map(|vk| {
            vk.verify_strict(material, &Signature::from_bytes(signature))
                .is_ok()
        })
        .unwrap_or(false)
}

fn system_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payload::{frame_aad, FLAG_SENDER_SIGNATURE as SIG};
    use crate::sealing;
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};

    const ACCT: &str = "acct-1";
    const OWN: &str = "dev-c";
    const A: &str = "dev-a";
    const B: &str = "dev-b";
    const T0: i64 = 1_700_000_000_000;
    const KEY_ID: [u8; 16] = [0x22; 16];

    // ---- a roster that rotates, truncates, fails and counts fetches -------

    struct MockRoster {
        keys: Mutex<HashMap<String, [u8; 32]>>,
        /// When `truncated`, a whole-roster reply omits these ids (the hub's
        /// cap cut them); a reply scoped to an id still returns it.
        cut: Mutex<Vec<String>>,
        truncated: AtomicBool,
        fail: AtomicBool,
        fetches: AtomicUsize,
    }

    struct SharedRoster(Arc<MockRoster>);

    #[async_trait]
    impl RosterSource for SharedRoster {
        async fn fetch_verified_roster(
            &self,
            device_ids: &[String],
        ) -> Result<RosterFetch, FabricError> {
            self.0.fetches.fetch_add(1, Ordering::SeqCst);
            if self.0.fail.load(Ordering::SeqCst) {
                return Err(FabricError::Transport("roster unreachable".into()));
            }
            let whole = device_ids.is_empty();
            let truncated = whole && self.0.truncated.load(Ordering::SeqCst);
            let cut = self.0.cut.lock().unwrap().clone();
            let entries = self
                .0
                .keys
                .lock()
                .unwrap()
                .iter()
                .filter(|(id, _)| {
                    if whole {
                        !(truncated && cut.contains(id))
                    } else {
                        device_ids.contains(id)
                    }
                })
                .map(|(id, pk)| {
                    (
                        id.clone(),
                        crate::roster::VerifiedRosterEntry {
                            device_id: id.clone(),
                            ed25519_pubkey: *pk,
                            // A frame sender must be v2-attested (F2).
                            sealing: Some(crate::roster::VerifiedSealingKey {
                                x25519_pubkey: [0x55; 32],
                                created_at_ms: 1,
                            }),
                        },
                    )
                })
                .collect();
            Ok(RosterFetch {
                entries,
                truncated,
                server_time_ms: 0,
                effective_authority_root_pubkey: [0; 32],
            })
        }
    }

    struct Fx {
        key: SymmetricKey,
        roster: Arc<MockRoster>,
        clock: Arc<AtomicI64>,
        auth: FrameAuthenticator,
        a: DeviceKeypair,
        b: DeviceKeypair,
    }

    fn fx_with(cfg: AuthConfig) -> Fx {
        let a = DeviceKeypair::generate();
        let b = DeviceKeypair::generate();
        let roster = Arc::new(MockRoster {
            keys: Mutex::new(HashMap::from([
                (A.to_string(), a.public_key_bytes()),
                (B.to_string(), b.public_key_bytes()),
            ])),
            cut: Mutex::new(Vec::new()),
            truncated: AtomicBool::new(false),
            fail: AtomicBool::new(false),
            fetches: AtomicUsize::new(0),
        });
        let clock = Arc::new(AtomicI64::new(T0));
        let c = clock.clone();
        let auth = FrameAuthenticator::new(ACCT, OWN, Box::new(SharedRoster(roster.clone())))
            .with_config(cfg)
            .with_clock(move || c.load(Ordering::SeqCst));
        Fx {
            key: SymmetricKey::from_bytes([9; 32]),
            roster,
            clock,
            auth,
            a,
            b,
        }
    }

    /// Default fixture: refetch on every miss, so the tests count fetches
    /// exactly.
    fn fx() -> Fx {
        fx_with(AuthConfig::default().refetch_min_interval_ms(0))
    }

    impl Fx {
        fn now(&self) -> i64 {
            self.clock.load(Ordering::SeqCst)
        }
        fn advance(&self, ms: i64) {
            self.clock.fetch_add(ms, Ordering::SeqCst);
        }
        fn own_topic(&self) -> String {
            format!("account/{ACCT}/device/{OWN}")
        }
        fn fetches(&self) -> usize {
            self.roster.fetches.load(Ordering::SeqCst)
        }
        fn replay_len(&self) -> usize {
            self.auth.state.lock().unwrap().replay.seen.len()
        }
        /// A signed, typed frame sealed for `topic` as `sender`.
        fn frame(&self, kp: &DeviceKeypair, sender: &str, topic: &str, signed_at: i64) -> Vec<u8> {
            encode_signed_frame(
                &self.key,
                KEY_ID,
                topic,
                &FrameSigner::new(sender, kp, signed_at),
                Some("svc/1"),
                b"hello",
            )
            .unwrap()
        }
        /// What a live subscription would hand over for `frame`.
        fn delivery(&self, frame: Vec<u8>, topic: &str, stamped_sender: &str) -> Delivery {
            Delivery {
                topic: topic.to_string(),
                message_id: "m".into(),
                sender_device_id: stamped_sender.to_string(),
                sender_account_id: ACCT.into(),
                server_time_ms: self.now(),
                payload: frame,
                payload_type: Some("qr.seal/box".into()),
            }
        }
        /// The honest path: A signs a frame for the own topic, now.
        fn good(&self) -> Delivery {
            let t = self.own_topic();
            self.delivery(self.frame(&self.a, A, &t, self.now()), &t, A)
        }
        async fn live(&self, d: Delivery) -> Result<AuthenticatedDelivery, AuthError> {
            self.auth
                .authenticate(d, DeliveryOrigin::Live, &self.own_topic(), &self.key)
                .await
        }
        /// A key holder rewrites a frame: open it, mutate header and
        /// plaintext, seal again under the (possibly changed) nonce.
        fn reseal(
            &self,
            frame: &[u8],
            topic: &str,
            sender: &str,
            mutate: impl FnOnce(&mut [u8; HEADER_LEN], &mut Vec<u8>),
        ) -> Vec<u8> {
            let opened = open_frame(frame, &self.key, topic, sender, 0xFFFF).unwrap();
            let mut header = opened.header;
            let mut plaintext = opened.plaintext;
            mutate(&mut header, &mut plaintext);
            let nonce: [u8; NONCE_LEN] = header[28..52].try_into().unwrap();
            let aad = frame_aad(&header, topic, sender).unwrap();
            let ct = sealing::encrypt_with_nonce(&self.key, &nonce, &plaintext, &aad).unwrap();
            let mut out = header.to_vec();
            out.extend_from_slice(&ct);
            out
        }
    }

    macro_rules! assert_err {
        ($res:expr, $pat:pat) => {{
            let r = $res;
            match r {
                Err($pat) => {}
                other => panic!("expected {}, got {:?}", stringify!($pat), other),
            }
        }};
    }

    // ---- known answer -----------------------------------------------------

    /// The signed material and the signature, computed independently (Python
    /// `hashlib` + `cryptography` Ed25519) from the layout in the module docs.
    #[test]
    fn known_answer_material_and_signature() {
        let mut header = Vec::new();
        header.extend_from_slice(b"QRE1");
        header.extend_from_slice(&[1, 1]);
        header.extend_from_slice(&3u16.to_be_bytes()); // bits 0 and 1
        header.extend_from_slice(&[0x22; 16]);
        header.extend_from_slice(&0u32.to_be_bytes());
        header.extend_from_slice(&[0x33; 24]);
        let rest = join_inner_payload_type("x/1", b"hi").unwrap();
        let material = frame_sig_material(
            &header,
            "account/a/device/b",
            "dev-a",
            1_700_000_000_000,
            &rest,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&material),
            "71722d6672616d652d7369672d7631005152453101010003222222222222222222222222222222220000000033333333333333333333333333333333333333333333333300126163636f756e742f612f6465766963652f6200056465762d610000018bcfe56800bc3909760e9e0a0b9c8d30d3f4249130580c28978dcac73d1dfe3a518ca29876"
        );
        let kp = DeviceKeypair::from_bytes([7; 32]);
        assert_eq!(
            hex::encode(kp.public_key_bytes()),
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
        );
        assert_eq!(
            hex::encode(kp.sign(&material)),
            "edb267990519b2f56e2ad5865b4ad87ed563c5d26bb7544cfe587aaa761dab138890d4c77c624f2e175164261aba37965faa005a47c0a28ac82a0c71fff24502"
        );
    }

    #[test]
    fn frame_layout_header_flags_and_72_byte_block() {
        let f = fx();
        let t = f.own_topic();
        let frame = f.frame(&f.a, A, &t, T0);
        assert_eq!(&frame[6..8], &3u16.to_be_bytes(), "bits 0 and 1");
        let opened = open_frame(&frame, &f.key, &t, A, 0xFFFF).unwrap();
        assert_eq!(&opened.plaintext[0..8], &T0.to_be_bytes());
        // 72-byte block, then the §6.5 layout (len 5, "svc/1", "hello").
        assert_eq!(opened.plaintext.len(), 72 + 1 + 5 + 5);
        assert_eq!(opened.plaintext[72], 5);
        assert_eq!(&opened.plaintext[73..78], b"svc/1");
        assert_eq!(&opened.plaintext[78..], b"hello");
        // 68 bytes of QRE1 overhead plus the 72-byte block: 140.
        assert_eq!(frame.len(), 68 + 72 + 11);
    }

    #[test]
    fn the_pre_change_decode_paths_deny_a_signed_frame() {
        let f = fx();
        let t = f.own_topic();
        let frame = f.frame(&f.a, A, &t, T0);
        assert!(crate::payload::decode_frame(&frame, &f.key, &t, A).is_err());
        assert!(crate::payload::decode_frame_with_payload_type(&frame, &f.key, &t, A).is_err());
    }

    #[test]
    fn a_hello_pop_never_verifies_as_a_frame_signature_and_back() {
        let f = fx();
        let t = f.own_topic();
        let frame = f.frame(&f.a, A, &t, T0);
        let opened = open_frame(&frame, &f.key, &t, A, 0xFFFF).unwrap();
        let rest = &opened.plaintext[72..];
        let material = frame_sig_material(&opened.header, &t, A, T0, rest).unwrap();

        // A Hello PoP over (challenge ‖ account ‖ device) by the same key.
        let challenge = [0x5Au8; 32];
        let mut hello = Vec::new();
        hello.extend_from_slice(&challenge);
        hello.extend_from_slice(ACCT.as_bytes());
        hello.extend_from_slice(A.as_bytes());
        let hello_sig = f.a.sign(&hello);
        let frame_sig: [u8; 64] = opened.plaintext[8..72].try_into().unwrap();
        let pk = f.a.public_key_bytes();

        assert!(verify_signature(&pk, &material, &frame_sig), "control");
        assert!(verify_signature(&pk, &hello, &hello_sig), "control");
        assert!(!verify_signature(&pk, &material, &hello_sig));
        assert!(!verify_signature(&pk, &hello, &frame_sig));
    }

    // ---- the happy path ---------------------------------------------------

    #[tokio::test]
    async fn an_honest_frame_returns_the_verified_sender_and_the_inner_payload() {
        let f = fx();
        let ok = f.live(f.good()).await.expect("authenticates");
        assert_eq!(ok.sender_device_id, A);
        assert_eq!(ok.sender_public_key, f.a.public_key_bytes());
        assert_eq!(ok.signed_at_ms, T0);
        assert_eq!(ok.delivery.payload, b"hello");
        assert_eq!(ok.delivery.payload_type.as_deref(), Some("svc/1"));
        assert_eq!(f.replay_len(), 1);
    }

    // ---- the hostile cases -----------------------------------------------

    /// B holds the household key and its own identity key. It seals as A and
    /// signs with B's key. The seal opens; the signature does not verify.
    #[tokio::test]
    async fn forged_sender_id_inside_a_valid_seal_is_refused() {
        let f = fx();
        let t = f.own_topic();
        // The hub stamps A (a bearer-only session claimed A's id).
        let frame = f.frame(&f.b, A, &t, f.now());
        let d = f.delivery(frame, &t, A);
        assert_err!(f.live(d).await, AuthError::BadSignature { .. });
        assert_eq!(f.replay_len(), 0, "a refused frame consumes no nonce");
    }

    #[tokio::test]
    async fn a_replayed_frame_is_refused_the_second_time() {
        let f = fx();
        let d = f.good();
        f.live(d.clone()).await.expect("first delivery");
        f.advance(2_000);
        let mut again = d;
        again.server_time_ms = f.now();
        assert_err!(f.live(again).await, AuthError::Replay);
    }

    #[tokio::test]
    async fn a_replay_after_the_window_is_refused_as_stale() {
        let f = fx();
        let d = f.good();
        f.live(d.clone()).await.expect("first delivery");
        f.advance(125_000);
        let mut again = d;
        again.server_time_ms = f.now();
        assert_err!(
            f.live(again).await,
            AuthError::TimestampOutsideWindow { .. }
        );
    }

    #[tokio::test]
    async fn a_concurrent_duplicate_cannot_pass_twice() {
        let f = fx();
        let d = f.good();
        let (r1, r2) = tokio::join!(f.live(d.clone()), f.live(d));
        let oks = [r1.is_ok(), r2.is_ok()];
        assert_eq!(oks.iter().filter(|b| **b).count(), 1, "{oks:?}");
        assert!(matches!(
            if r1.is_err() { r1 } else { r2 },
            Err(AuthError::Replay)
        ));
    }

    #[tokio::test]
    async fn wrong_audience_topic_is_refused() {
        let f = fx();
        let other = format!("account/{ACCT}/device/dev-x");
        // A frame honestly sealed and signed for ANOTHER device, delivered on
        // that device's topic (the hub lets a sibling subscribe as it).
        let d = f.delivery(f.frame(&f.a, A, &other, f.now()), &other, A);
        assert_err!(f.live(d).await, AuthError::WrongAudience { .. });

        // The broadcast topic.
        let bc = format!("account/{ACCT}/broadcast");
        let d = f.delivery(f.frame(&f.a, A, &bc, f.now()), &bc, A);
        assert_err!(f.live(d).await, AuthError::WrongAudience { .. });

        // Another account's id on the own-shaped topic.
        let mut d = f.good();
        d.sender_account_id = "acct-evil".into();
        assert_err!(f.live(d).await, AuthError::WrongAudience { .. });

        // A subscription on a different topic than the own one.
        let d = f.good();
        let r = f
            .auth
            .authenticate(d, DeliveryOrigin::Live, "account/acct-1/feed", &f.key)
            .await;
        assert_err!(r, AuthError::WrongAudience { .. });
    }

    /// A frame moved onto the own topic (re-labelled by the hub) after being
    /// sealed for another one: the AEAD refuses it at step 4.
    #[tokio::test]
    async fn a_frame_sealed_for_another_topic_but_delivered_here_fails_the_seal() {
        let f = fx();
        let other = format!("account/{ACCT}/device/dev-x");
        let frame = f.frame(&f.a, A, &other, f.now());
        let d = f.delivery(frame, &f.own_topic(), A);
        assert_err!(f.live(d).await, AuthError::Decrypt(_));
    }

    #[tokio::test]
    async fn the_window_is_exactly_120_seconds_either_side() {
        let f = fx();
        let t = f.own_topic();
        for (offset, ok) in [
            (-119_000, true),
            (119_000, true),
            (-121_000, false),
            (121_000, false),
        ] {
            let signed_at = f.now() + offset;
            let d = f.delivery(f.frame(&f.a, A, &t, signed_at), &t, A);
            let r = f.live(d).await;
            if ok {
                assert!(r.is_ok(), "offset {offset}: {r:?}");
            } else {
                assert_err!(r, AuthError::TimestampOutsideWindow { .. });
            }
        }
    }

    #[tokio::test]
    async fn a_hub_clock_far_from_ours_refuses_to_serve() {
        let f = fx();
        let mut d = f.good();
        d.server_time_ms = f.now() + 200_000;
        assert_err!(f.live(d).await, AuthError::ClockSkew { .. });
    }

    #[tokio::test]
    async fn a_sender_not_in_the_roster_is_refused_after_one_refetch() {
        let f = fx();
        let t = f.own_topic();
        let ghost = DeviceKeypair::generate();
        let d = f.delivery(f.frame(&ghost, "ghost", &t, f.now()), &t, "ghost");
        assert_err!(f.live(d).await, AuthError::UnknownSender { .. });
        assert_eq!(f.fetches(), 1);
    }

    /// A truncated whole-roster reply that lacks the sender: the sender is
    /// not proven absent, so it is asked for by name. Absent from that too is
    /// a refusal that says why.
    #[tokio::test]
    async fn a_truncated_roster_is_not_taken_as_proof_either_way() {
        let f = fx();
        let t = f.own_topic();
        f.roster.truncated.store(true, Ordering::SeqCst);
        f.roster.keys.lock().unwrap().remove(B);
        let d = f.delivery(f.frame(&f.b, B, &t, f.now()), &t, B);
        match f.live(d).await {
            Err(AuthError::UnknownSender {
                roster_truncated, ..
            }) => assert!(roster_truncated),
            other => panic!("{other:?}"),
        }
        assert_eq!(f.fetches(), 2, "whole roster, then the sender by name");
    }

    #[tokio::test]
    async fn a_sender_cut_by_the_roster_cap_is_found_by_asking_for_it_by_name() {
        let f = fx();
        let t = f.own_topic();
        f.roster.truncated.store(true, Ordering::SeqCst);
        f.roster.cut.lock().unwrap().push(B.to_string());
        let d = f.delivery(f.frame(&f.b, B, &t, f.now()), &t, B);
        let ok = f.live(d).await.expect("found by name");
        assert_eq!(ok.sender_device_id, B);
        assert_eq!(f.fetches(), 2);
        // A forged one claiming the cut id still fails on the signature.
        let d = f.delivery(f.frame(&f.a, B, &t, f.now()), &t, B);
        assert_err!(f.live(d).await, AuthError::BadSignature { .. });
    }

    #[tokio::test]
    async fn an_unreachable_roster_fails_closed_and_a_stale_cache_is_not_used() {
        let f = fx();
        f.live(f.good()).await.expect("primes the cache");
        assert_eq!(f.fetches(), 1);

        // Within the TTL the cache answers without a fetch.
        f.advance(10_000);
        f.live(f.good()).await.expect("cache hit");
        assert_eq!(f.fetches(), 1);

        // Past the TTL the roster must be refetched; it is down, so refuse
        // even though the old key would have verified.
        f.advance(25_000);
        f.roster.fail.store(true, Ordering::SeqCst);
        assert_err!(f.live(f.good()).await, AuthError::RosterUnavailable(_));
    }

    /// The roster key for A changes while the cache still holds the old one.
    /// Before L1 key pinning this was "rotation": one refetch and the new key
    /// was accepted. A hub cannot be told apart from a rotation, and a hostile
    /// one could use it to substitute a key (review round 7 R1-bis), so with pins
    /// (S1 ruling 5) the new key is **refused** until an authorised rotation
    /// exists (stage L2 and later). The refusal costs exactly one refetch.
    #[tokio::test]
    async fn a_changed_roster_key_is_refused_by_the_pin_after_exactly_one_refetch() {
        let f = fx();
        f.live(f.good())
            .await
            .expect("primes the cache with A's key, and pins it");
        assert_eq!(f.fetches(), 1);

        let new_a = DeviceKeypair::generate();
        f.roster
            .keys
            .lock()
            .unwrap()
            .insert(A.to_string(), new_a.public_key_bytes());
        let t = f.own_topic();

        // A frame signed with the NEW key: the cached (pinned) key fails the
        // signature, one refetch serves the new key, and the pin refuses it.
        let d = f.delivery(f.frame(&new_a, A, &t, f.now()), &t, A);
        assert_err!(f.live(d).await, AuthError::PinMismatch { .. });
        assert_eq!(f.fetches(), 2);

        // The pinned key's frames are refused too while the roster serves the
        // other key (the denial of service the design names).
        let d = f.delivery(f.frame(&f.a, A, &t, f.now()), &t, A);
        assert_err!(f.live(d).await, AuthError::PinMismatch { .. });
    }

    #[tokio::test]
    async fn a_removed_device_is_refused_once_the_roster_stops_listing_it() {
        let f = fx();
        f.live(f.good()).await.expect("listed");
        f.roster.keys.lock().unwrap().remove(A);
        f.advance(31_000);
        assert_err!(f.live(f.good()).await, AuthError::UnknownSender { .. });
    }

    #[tokio::test]
    async fn a_flood_of_unknown_senders_costs_one_fetch_per_interval() {
        let f = fx_with(AuthConfig::default()); // 1 s minimum interval
        let t = f.own_topic();
        let ghost = DeviceKeypair::generate();
        for i in 0..10 {
            let id = format!("ghost-{i}");
            let d = f.delivery(f.frame(&ghost, &id, &t, f.now()), &t, &id);
            assert_err!(f.live(d).await, AuthError::UnknownSender { .. });
        }
        assert_eq!(f.fetches(), 1);
        f.advance(1_500);
        let d = f.delivery(f.frame(&ghost, "ghost-x", &t, f.now()), &t, "ghost-x");
        assert_err!(f.live(d).await, AuthError::UnknownSender { .. });
        assert_eq!(f.fetches(), 2);
    }

    /// Signed by A, but the hub stamps B on the delivery: the sender id in the
    /// AAD no longer matches, so the seal does not open.
    #[tokio::test]
    async fn a_frame_signed_by_x_and_delivered_claiming_y_fails_the_seal() {
        let f = fx();
        let t = f.own_topic();
        let frame = f.frame(&f.a, A, &t, f.now());
        let d = f.delivery(frame, &t, B);
        assert_err!(f.live(d).await, AuthError::Decrypt(_));
    }

    /// X (a key holder) seals the frame as Y so the AEAD passes, but only
    /// holds X's identity key.
    #[tokio::test]
    async fn a_frame_signed_by_x_and_sealed_as_y_fails_the_signature() {
        let f = fx();
        let t = f.own_topic();
        let frame = f.frame(&f.a, B, &t, f.now()); // A's key, B's id
        let d = f.delivery(frame, &t, B);
        assert_err!(f.live(d).await, AuthError::BadSignature { .. });
    }

    /// The hub re-delivers a frame the own device sent, to the own device.
    #[tokio::test]
    async fn a_reflection_is_refused_before_the_roster_is_consulted() {
        let f = fx();
        let t = f.own_topic();
        let own = DeviceKeypair::generate();
        let d = f.delivery(f.frame(&own, OWN, &t, f.now()), &t, OWN);
        assert_err!(f.live(d).await, AuthError::Reflection);
        assert_eq!(f.fetches(), 0);
    }

    #[tokio::test]
    async fn one_changed_byte_anywhere_in_the_frame_is_refused() {
        let f = fx();
        let good = f.good();
        let len = good.payload.len();
        // Every byte offset, one at a time: header, nonce, ciphertext, tag.
        for i in 0..len {
            let mut d = good.clone();
            d.payload[i] ^= 0x01;
            let r = f.live(d).await;
            assert!(r.is_err(), "byte {i} of {len} changed but the frame passed");
        }
        assert_eq!(f.replay_len(), 0);
        // And the control still passes.
        f.live(good).await.expect("untouched frame");
    }

    #[tokio::test]
    async fn clearing_bit_1_breaks_the_seal_not_just_the_check() {
        let f = fx();
        let mut d = f.good();
        d.payload[7] &= !(SIG as u8);
        assert_err!(f.live(d).await, AuthError::Decrypt(_));
    }

    /// A key holder can re-encrypt under the same header and nonce, so the
    /// AEAD alone cannot catch a changed content byte, timestamp or signature
    /// byte. The signature does.
    #[tokio::test]
    async fn a_key_holder_who_edits_the_content_the_timestamp_or_the_header_fails_the_signature() {
        let f = fx();
        let t = f.own_topic();
        let frame = f.frame(&f.a, A, &t, f.now());

        type Mutation = Box<dyn Fn(&mut [u8; HEADER_LEN], &mut Vec<u8>)>;
        let cases: Vec<(&str, Mutation)> = vec![
            ("content byte", Box::new(|_, p| *p.last_mut().unwrap() ^= 1)),
            ("inner type byte", Box::new(|_, p| p[73] ^= 1)),
            ("timestamp", Box::new(|_, p| p[7] ^= 1)),
            ("signature byte", Box::new(|_, p| p[8] ^= 1)),
            ("key_id", Box::new(|h, _| h[10] ^= 1)),
            ("epoch", Box::new(|h, _| h[27] ^= 1)),
            ("nonce", Box::new(|h, _| h[30] ^= 1)),
        ];
        for (name, mutate) in cases {
            let edited = f.reseal(&frame, &t, A, |h, p| mutate(h, p));
            let d = f.delivery(edited, &t, A);
            match f.live(d).await {
                Err(AuthError::BadSignature { .. }) => {}
                other => panic!("{name}: expected BadSignature, got {other:?}"),
            }
        }
        assert_eq!(f.replay_len(), 0);
    }

    #[tokio::test]
    async fn a_retained_replay_and_a_catch_up_copy_are_refused_and_do_not_consume_the_nonce() {
        let f = fx();
        let d = f.good();
        for origin in [DeliveryOrigin::RetainedReplay, DeliveryOrigin::CatchUp] {
            let r = f
                .auth
                .authenticate(d.clone(), origin, &f.own_topic(), &f.key)
                .await;
            match r {
                Err(AuthError::NotLive { origin: o }) => assert_eq!(o, origin),
                other => panic!("{origin:?}: {other:?}"),
            }
        }
        assert_eq!(f.fetches(), 0, "refused before any roster work");
        f.live(d).await.expect("the live copy is still first");
    }

    #[tokio::test]
    async fn plaintext_unsigned_and_untyped_frames_are_refused_at_their_own_step() {
        let f = fx();
        let t = f.own_topic();

        // Plaintext with the right topic and sender.
        let mut d = f.good();
        d.payload_type = Some("svc/1".into());
        assert_err!(f.live(d).await, AuthError::NotSealed { .. });
        let mut d = f.good();
        d.payload_type = None;
        assert_err!(f.live(d).await, AuthError::NotSealed { .. });

        // Sealed with the household key and sender-bound, but not signed.
        let unsigned = crate::payload::encode_frame_with_payload_type(
            &f.key, KEY_ID, &t, A, "svc/1", b"hello",
        )
        .unwrap();
        assert_err!(
            f.live(f.delivery(unsigned, &t, A)).await,
            AuthError::Unsigned
        );

        // Signed but untyped (bit 0 clear): the strict path routes on the type.
        let untyped = encode_signed_frame(
            &f.key,
            KEY_ID,
            &t,
            &FrameSigner::new(A, &f.a, f.now()),
            None,
            b"hello",
        )
        .unwrap();
        assert_err!(
            f.live(f.delivery(untyped, &t, A)).await,
            AuthError::NoInnerType
        );
    }

    #[tokio::test]
    async fn a_reserved_flag_bit_still_denies() {
        let f = fx();
        let t = f.own_topic();
        let frame = seal_frame_with(&f.key, KEY_ID, &t, A, 0x0007, |_| Ok(vec![0; 80])).unwrap();
        assert_err!(
            f.live(f.delivery(frame, &t, A)).await,
            AuthError::Decrypt(_)
        );
    }

    #[tokio::test]
    async fn a_signed_frame_too_short_for_the_block_is_malformed() {
        let f = fx();
        let t = f.own_topic();
        let frame = seal_frame_with(&f.key, KEY_ID, &t, A, SIG, |_| Ok(vec![0; 10])).unwrap();
        assert_err!(
            f.live(f.delivery(frame, &t, A)).await,
            AuthError::Malformed(_)
        );
    }

    #[tokio::test]
    async fn the_wrong_content_key_is_a_decrypt_refusal() {
        let f = fx();
        let d = f.good();
        let other = SymmetricKey::from_bytes([1; 32]);
        let r = f
            .auth
            .authenticate(d, DeliveryOrigin::Live, &f.own_topic(), &other)
            .await;
        assert_err!(r, AuthError::Decrypt(_));
    }

    // ---- replay memory ----------------------------------------------------

    #[tokio::test]
    async fn replay_memory_is_bounded_and_forgets_after_two_windows() {
        let f = fx_with(
            AuthConfig::default()
                .refetch_min_interval_ms(0)
                .replay_capacity(2)
                .replay_per_sender(10),
        );
        f.live(f.good()).await.expect("1");
        f.live(f.good()).await.expect("2");
        // Full, and both entries are still inside their retention: refuse
        // rather than evict one that could still be replayed.
        assert_err!(f.live(f.good()).await, AuthError::ReplayCacheFull);
        assert_eq!(f.replay_len(), 2);

        // After 2x the window the entries are forgotten.
        f.advance(2 * FRAME_SIG_WINDOW_MS + 1);
        f.live(f.good()).await.expect("room again");
        assert_eq!(f.replay_len(), 1);
    }

    #[tokio::test]
    async fn the_same_nonce_from_two_different_senders_is_two_different_keys() {
        // (sender, nonce) is the key, so one sender cannot burn another's.
        let mut c = ReplayCache::default();
        let n = [7u8; NONCE_LEN];
        c.insert_if_new(A, n, 0, 100, 10, 10).unwrap();
        c.insert_if_new(B, n, 0, 100, 10, 10).unwrap();
        assert!(matches!(
            c.insert_if_new(A, n, 1, 100, 10, 10),
            Err(AuthError::Replay)
        ));
    }

    #[test]
    fn config_cannot_lengthen_the_roster_ttl() {
        let cfg = AuthConfig::default().roster_ttl_ms(10 * ROSTER_CACHE_TTL_MS);
        assert_eq!(cfg.roster_ttl_ms, ROSTER_CACHE_TTL_MS);
        assert_eq!(AuthConfig::default().replay_capacity(0).replay_capacity, 1);
    }
}
