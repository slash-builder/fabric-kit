//! WebRTC peer-connection lifecycle for the Courier<->household-terminator
//! media-plane (QR-206 addendum:
//! `dlockamy/vault: wiki/decisions/qr-206-media-kit-ruling-2026-08-27.md`,
//! second half — "should Courier and Jellyfin get a real framework, using
//! WebRTC"). Gated behind the `webrtc` feature (off by default): only
//! Courier and the gateway terminator crate need this, not every
//! `fabric-kit` consumer.
//!
//! ## What this module is
//!
//! [`PeerSession`] owns exactly two things: offer/answer creation, and
//! trickle-ICE candidate handling as data. That's it.
//!
//! ## What this module is deliberately NOT
//!
//! **This module does not own the signal transport.** The household-side
//! terminator (built separately, in `slash-builder/gateway`) is an
//! unprivileged sibling process with no hub session — it never calls
//! `FabricClient::publish`. [`PeerSession`] never holds a `FabricClient`
//! and never publishes anything itself. Every signal frame this type
//! produces ([`SignalMessage::Offer`], [`SignalMessage::Answer`],
//! [`SignalMessage::IceCandidate`]) is handed to the caller as plain,
//! serializable data — via a caller-supplied `tokio::sync::mpsc` sender for
//! frames this session produces asynchronously (trickled local ICE
//! candidates), and via ordinary return values / method arguments for
//! frames produced or consumed synchronously (the initial offer/answer).
//! This mirrors the seam [`crate::transport`] already uses for the
//! envelope transport itself: the protocol core doesn't know or care how
//! its bytes actually move.
//!
//! Whatever carries a [`SignalMessage`] across the wire — a real
//! `fabric-kit` publish, or the terminator's own channel to the gateway's
//! signaling relay — MUST publish with
//! `TPublish.retention_class = RETENTION_CLASS_EPHEMERAL` (QR-210). SDP
//! leaks LAN topology, Docker bridge subnets, and public IP; the hub's
//! catch-up store otherwise retains it for 7 days unconditionally. **This
//! module cannot set that field itself** — it has no publish call to set it
//! on — so this is a hard obligation on whichever caller does the
//! publishing, not a claim this module enforces. See this module's
//! `CHANGELOG`-equivalent note below for the current state of that field.
//!
//! Reuses the existing `qr.view/reply`-style `in_reply_to` correlation
//! convention (`crate::key_admission`) for matching an answer/candidate
//! back to the offer it responds to — the caller's job, since this module
//! doesn't see the envelope, only the [`SignalMessage`] payload.
//!
//! ## EPHEMERAL is real now — it was not always
//!
//! This obligation was unenforceable when this module landed, twice over,
//! and both halves are fixed as of 2026-09-20:
//!
//! 1. **The field was colliding.** `message-kit` vendored its schema from an
//!    unmerged hearth branch that put `optional bool no_retain` on field 5,
//!    while canonical had already assigned that number to
//!    `RetentionClass retention_class`. Both sides decoded without error and
//!    inverted for values 2 and 3 (CLUS-87). Re-vendored from canonical
//!    `037a81b8`; `message-kit` 0.1.16 carries the correct field.
//! 2. **The hub ignored it.** `catchup::record` ran unconditionally — there
//!    was no retention branch in the delivery path at all, so EPHEMERAL was
//!    declared-but-inert and every frame was retained for 7 days regardless
//!    (CLUS-88). The hub now branches on it.
//!
//! So [`FabricClient::publish_no_retain`] now genuinely delivers the
//! guarantee its name claims. Before those two fixes it did not, and the
//! gateway's `/stream/mint-ticket` reply — which carries a **bearer
//! credential** — was being written to a replayable store while its own
//! comment asserted otherwise.
//!
//! ## Data channels only — no media tracks
//!
//! Per the addendum and
//! `wiki/decisions/host-peripheral-resource-sharing-scouting.md`'s SCTP
//! finding: media tracks need renegotiation on quality change, which blows
//! through the hub's publish rate limits; a data channel is one
//! offer/answer, no renegotiation, ever. [`PeerSession`] never creates or
//! accepts a media track — the underlying `RTCPeerConnection` has no codec
//! registered to do so anyway (see [`build_api`]).
//!
//! **Two data channels, two reliability profiles, opened in the same
//! offer/answer** (no renegotiation either way):
//!
//! - [`DATA_CHANNEL_LABEL`] (`"hearth-media"`) — partial reliability,
//!   `max_retransmits: 0` (`maxRetransmits: 0`-style SCTP config): drop a
//!   stale frame rather than retransmit it. Correct for low-latency
//!   signaling-class traffic that's fine to lose (a superseded offer/ICE
//!   candidate), wrong for anything that needs every byte.
//! - [`TUNNEL_DATA_CHANNEL_LABEL`] (`"tunnel-data"`) — fully reliable,
//!   ordered, no `max_retransmits`/`max_packet_life_time` limit. Added for
//!   QR-211's tunneled-HTTP-response-body traffic
//!   (`slash-builder/gateway`'s `qr-stream-bridge::tunnel`): a dropped SCTP
//!   chunk under partial reliability is lost *by design, permanently* —
//!   fine for a stale ICE candidate, silent corruption for an HTTP
//!   response body. A live test against a real terminator (venus,
//!   2026-09-08/09) reproduced exactly this: sustained bulk transfer over
//!   the single `max_retransmits: 0` channel stalled at 64KiB-multiple
//!   boundaries every run, never reaching the stream's end sentinel, while
//!   a control fetch over plain HTTP (same ticket, same bytes, no WebRTC)
//!   streamed the full 71.7MB with zero issues. This is the standard
//!   multi-data-channel WebRTC pattern (independent reliability config per
//!   channel on one peer connection), not a novel design.
//!
//! ## TURN credentials
//!
//! Come from `quickring/api`, never the hub — this module accepts
//! `RTCIceServer`s (including any TURN entries) as caller-supplied
//! [`PeerSessionConfig::ice_servers`]; it does not fetch them.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::Mutex;
use webrtc::api::interceptor_registry::register_default_interceptors;
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::{APIBuilder, API};
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_candidate::{RTCIceCandidate, RTCIceCandidateInit};
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;

use crate::error::FabricError;

/// The label of the partially-reliable (`max_retransmits: 0`)
/// signaling-class data channel a [`PeerSession`] creates or accepts. Not
/// caller-configurable. See this module's docs for which traffic belongs
/// here vs. [`TUNNEL_DATA_CHANNEL_LABEL`].
pub const DATA_CHANNEL_LABEL: &str = "hearth-media";

/// The label of the fully-reliable, ordered data channel a [`PeerSession`]
/// creates or accepts, dedicated to tunneled HTTP response bytes
/// (QR-211/`qr-stream-bridge::tunnel`). Not caller-configurable. See this
/// module's docs for why this needs different reliability semantics than
/// [`DATA_CHANNEL_LABEL`].
pub const TUNNEL_DATA_CHANNEL_LABEL: &str = "tunnel-data";

/// A signal frame [`PeerSession`] produces or consumes. This is the entire
/// wire vocabulary WebRTC negotiation needs — the caller is responsible
/// for actually moving these bytes (see this module's docs on the
/// transport boundary).
///
/// `#[serde(tag = "kind")]` gives a stable, explicit wire shape rather than
/// serde's untagged-enum guessing — deliberate, since this crosses a
/// process boundary (Courier<->terminator) this crate does not control the
/// other end of.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum SignalMessage {
    /// The initial SDP offer. Always produced by [`PeerSession::new_offerer`]
    /// and consumed by [`PeerSession::new_answerer`].
    Offer { sdp: String },
    /// The SDP answer. Always produced by [`PeerSession::new_answerer`] and
    /// consumed by [`PeerSession::set_remote_answer`].
    Answer { sdp: String },
    /// One trickled ICE candidate, either direction. Consumed by
    /// [`PeerSession::add_remote_ice_candidate`].
    IceCandidate {
        candidate: String,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u16>,
        username_fragment: Option<String>,
    },
}

impl From<RTCIceCandidate> for SignalMessage {
    fn from(c: RTCIceCandidate) -> Self {
        // RTCIceCandidate -> RTCIceCandidateInit is fallible only in the
        // sense of malformed candidate strings this crate never
        // constructs itself (webrtc-rs always hands us well-formed ones
        // here), so a default-on-error is the pragmatic call, not a
        // silent-data-loss one: worst case is a dropped trickle candidate,
        // which ICE is designed to tolerate (more will follow).
        let init = c.to_json().unwrap_or_default();
        SignalMessage::IceCandidate {
            candidate: init.candidate,
            sdp_mid: init.sdp_mid,
            sdp_mline_index: init.sdp_mline_index,
            username_fragment: init.username_fragment,
        }
    }
}

impl From<SignalMessage> for RTCIceCandidateInit {
    fn from(m: SignalMessage) -> Self {
        match m {
            SignalMessage::IceCandidate {
                candidate,
                sdp_mid,
                sdp_mline_index,
                username_fragment,
            } => RTCIceCandidateInit {
                candidate,
                sdp_mid,
                sdp_mline_index,
                username_fragment,
            },
            // Callers are expected to only pass IceCandidate variants to
            // add_remote_ice_candidate; see that method's own validation,
            // which never reaches this arm on a well-behaved caller. This
            // exists only to make the From impl total.
            _ => RTCIceCandidateInit::default(),
        }
    }
}

/// Caller-supplied configuration a [`PeerSession`] needs to build its
/// underlying `RTCPeerConnection`. Deliberately narrow: everything else
/// (media engine, interceptors, codecs) is this module's own fixed,
/// data-channel-only setup — see [`build_api`].
#[derive(Debug, Clone, Default)]
pub struct PeerSessionConfig {
    /// STUN/TURN servers. TURN credentials come from `quickring/api`,
    /// never the hub — see this module's docs. Empty is valid for a pure
    /// LAN/loopback test.
    pub ice_servers: Vec<RTCIceServer>,
}

/// Build a data-channel-only `webrtc-rs` [`API`]: a bare [`MediaEngine`]
/// with no codecs registered (this module never creates or accepts a
/// media track — see module docs) plus the default interceptor set.
fn build_api() -> Result<API, FabricError> {
    let mut media_engine = MediaEngine::default();
    let mut registry = Registry::new();
    registry = register_default_interceptors(registry, &mut media_engine)
        .map_err(|e| FabricError::Protocol(format!("webrtc: interceptor setup: {e}")))?;
    Ok(APIBuilder::new()
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build())
}

/// Partial reliability per this module's docs: drop a stale frame rather
/// than retransmit it. `max_retransmits: 0` is the SCTP config this maps
/// to (`maxRetransmits: 0` in the browser-facing WebRTC API this mirrors).
fn data_channel_init() -> RTCDataChannelInit {
    RTCDataChannelInit {
        ordered: Some(false),
        max_retransmits: Some(0),
        ..Default::default()
    }
}

/// Full reliability for [`TUNNEL_DATA_CHANNEL_LABEL`]: ordered, and no
/// `max_retransmits`/`max_packet_life_time` limit set at all (leaving both
/// `None` is what `webrtc-rs`/SCTP treats as "retransmit until delivered or
/// the connection dies" — the reliable default), matching a browser's
/// default `RTCDataChannelInit` when neither field is set. Every byte of a
/// tunneled HTTP response has to arrive, in order, for `tunnel.rs`'s
/// framing (head, then body chunks, then the `"end"` sentinel) to mean
/// anything.
fn reliable_data_channel_init() -> RTCDataChannelInit {
    RTCDataChannelInit {
        ordered: Some(true),
        ..Default::default()
    }
}

/// One WebRTC peer connection's offer/answer lifecycle and trickle-ICE
/// handling. See this module's docs for what it does and does not own.
pub struct PeerSession {
    pc: Arc<RTCPeerConnection>,
    data_channel: Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
    tunnel_data_channel: Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
}

// Manual, not `#[derive(Debug)]`: `RTCDataChannel` (`webrtc-rs`) doesn't
// implement `Debug`, only `RTCPeerConnection` does. Delegates to it and
// shows only whether each data channel currently exists, which is all a
// caller debugging this type actually needs.
impl std::fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSession")
            .field("pc", &self.pc)
            .field(
                "data_channel_present",
                &self.data_channel.try_lock().map(|g| g.is_some()),
            )
            .field(
                "tunnel_data_channel_present",
                &self.tunnel_data_channel.try_lock().map(|g| g.is_some()),
            )
            .finish()
    }
}

impl PeerSession {
    /// Create a session as the **offerer**: opens both data channels this
    /// module ever creates (see this module's docs — [`DATA_CHANNEL_LABEL`]
    /// partially-reliable, [`TUNNEL_DATA_CHANNEL_LABEL`] fully reliable),
    /// produces the initial SDP offer, and sets it as the local
    /// description. Returns the session and the [`SignalMessage::Offer`]
    /// for the caller to carry to the remote peer over whatever transport
    /// it owns.
    ///
    /// `local_ice_tx` receives every [`SignalMessage::IceCandidate`] this
    /// session gathers locally, as they trickle in — asynchronously, after
    /// this call returns. A closed/dropped receiver is not an error here;
    /// a candidate that can't be delivered is simply dropped, same as a
    /// candidate lost on the wire (ICE is designed to tolerate this).
    pub async fn new_offerer(
        config: PeerSessionConfig,
        local_ice_tx: UnboundedSender<SignalMessage>,
    ) -> Result<(Self, SignalMessage), FabricError> {
        let pc = new_peer_connection(config).await?;
        let session = Self {
            pc: Arc::clone(&pc),
            data_channel: Arc::new(Mutex::new(None)),
            tunnel_data_channel: Arc::new(Mutex::new(None)),
        };
        wire_local_ice_candidates(&pc, local_ice_tx);

        let dc = pc
            .create_data_channel(DATA_CHANNEL_LABEL, Some(data_channel_init()))
            .await
            .map_err(|e| FabricError::Protocol(format!("webrtc: create_data_channel: {e}")))?;
        *session.data_channel.lock().await = Some(dc);

        let tunnel_dc = pc
            .create_data_channel(
                TUNNEL_DATA_CHANNEL_LABEL,
                Some(reliable_data_channel_init()),
            )
            .await
            .map_err(|e| FabricError::Protocol(format!("webrtc: create_data_channel: {e}")))?;
        *session.tunnel_data_channel.lock().await = Some(tunnel_dc);

        let offer = pc
            .create_offer(None)
            .await
            .map_err(|e| FabricError::Protocol(format!("webrtc: create_offer: {e}")))?;
        pc.set_local_description(offer.clone())
            .await
            .map_err(|e| FabricError::Protocol(format!("webrtc: set_local_description: {e}")))?;

        Ok((session, SignalMessage::Offer { sdp: offer.sdp }))
    }

    /// Create a session as the **answerer**, from the remote's
    /// [`SignalMessage::Offer`]. Accepts both of the offerer's data
    /// channels via `on_data_channel`, routed to the matching slot by
    /// label (never creates its own — data-channel-only, per this module's
    /// docs). Returns the session and the [`SignalMessage::Answer`] for the
    /// caller to carry back.
    ///
    /// `local_ice_tx` is the same trickle-ICE-out channel as
    /// [`new_offerer`](Self::new_offerer).
    pub async fn new_answerer(
        config: PeerSessionConfig,
        offer: SignalMessage,
        local_ice_tx: UnboundedSender<SignalMessage>,
    ) -> Result<(Self, SignalMessage), FabricError> {
        let SignalMessage::Offer { sdp } = offer else {
            return Err(FabricError::Protocol(
                "webrtc: new_answerer requires a SignalMessage::Offer".into(),
            ));
        };
        let pc = new_peer_connection(config).await?;
        let session = Self {
            pc: Arc::clone(&pc),
            data_channel: Arc::new(Mutex::new(None)),
            tunnel_data_channel: Arc::new(Mutex::new(None)),
        };
        wire_local_ice_candidates(&pc, local_ice_tx);

        let dc_slot = Arc::clone(&session.data_channel);
        let tunnel_dc_slot = Arc::clone(&session.tunnel_data_channel);
        pc.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
            let dc_slot = Arc::clone(&dc_slot);
            let tunnel_dc_slot = Arc::clone(&tunnel_dc_slot);
            Box::pin(async move {
                match dc.label() {
                    TUNNEL_DATA_CHANNEL_LABEL => *tunnel_dc_slot.lock().await = Some(dc),
                    // Also the fallback for any future/unexpected label —
                    // this module only ever negotiates these two, so
                    // anything else lands here rather than being silently
                    // dropped.
                    _ => *dc_slot.lock().await = Some(dc),
                }
            })
        }));

        let remote_offer = RTCSessionDescription::offer(sdp)
            .map_err(|e| FabricError::Protocol(format!("webrtc: parse offer sdp: {e}")))?;
        pc.set_remote_description(remote_offer)
            .await
            .map_err(|e| FabricError::Protocol(format!("webrtc: set_remote_description: {e}")))?;

        let answer = pc
            .create_answer(None)
            .await
            .map_err(|e| FabricError::Protocol(format!("webrtc: create_answer: {e}")))?;
        pc.set_local_description(answer.clone())
            .await
            .map_err(|e| FabricError::Protocol(format!("webrtc: set_local_description: {e}")))?;

        Ok((session, SignalMessage::Answer { sdp: answer.sdp }))
    }

    /// Offerer side only: feed in the remote's [`SignalMessage::Answer`]
    /// once the caller's transport delivers it.
    pub async fn set_remote_answer(&self, answer: SignalMessage) -> Result<(), FabricError> {
        let SignalMessage::Answer { sdp } = answer else {
            return Err(FabricError::Protocol(
                "webrtc: set_remote_answer requires a SignalMessage::Answer".into(),
            ));
        };
        let remote_answer = RTCSessionDescription::answer(sdp)
            .map_err(|e| FabricError::Protocol(format!("webrtc: parse answer sdp: {e}")))?;
        self.pc
            .set_remote_description(remote_answer)
            .await
            .map_err(|e| FabricError::Protocol(format!("webrtc: set_remote_description: {e}")))
    }

    /// Either side: feed in one trickled [`SignalMessage::IceCandidate`]
    /// from the remote peer, as the caller's transport delivers it.
    pub async fn add_remote_ice_candidate(
        &self,
        candidate: SignalMessage,
    ) -> Result<(), FabricError> {
        let SignalMessage::IceCandidate { .. } = &candidate else {
            return Err(FabricError::Protocol(
                "webrtc: add_remote_ice_candidate requires a SignalMessage::IceCandidate".into(),
            ));
        };
        self.pc
            .add_ice_candidate(candidate.into())
            .await
            .map_err(|e| FabricError::Protocol(format!("webrtc: add_ice_candidate: {e}")))
    }

    /// The negotiated [`DATA_CHANNEL_LABEL`] (partially-reliable) data
    /// channel, once it exists. `None` before
    /// [`new_offerer`](Self::new_offerer)'s data channel is created, or
    /// before [`new_answerer`](Self::new_answerer)'s `on_data_channel`
    /// callback has fired for it (i.e. before the offerer's channel has
    /// actually reached this side — asynchronous relative to
    /// `new_answerer` returning).
    pub async fn data_channel(&self) -> Option<Arc<RTCDataChannel>> {
        self.data_channel.lock().await.clone()
    }

    /// The negotiated [`TUNNEL_DATA_CHANNEL_LABEL`] (fully reliable) data
    /// channel, once it exists. Same asynchronous-relative-to-construction
    /// caveat as [`data_channel`](Self::data_channel). This is the channel
    /// `qr-stream-bridge::tunnel::drive` should be handed.
    pub async fn tunnel_data_channel(&self) -> Option<Arc<RTCDataChannel>> {
        self.tunnel_data_channel.lock().await.clone()
    }

    /// Tear down the underlying peer connection. Idempotent per
    /// `webrtc-rs`'s own `close()`.
    pub async fn close(&self) -> Result<(), FabricError> {
        self.pc
            .close()
            .await
            .map_err(|e| FabricError::Protocol(format!("webrtc: close: {e}")))
    }
}

async fn new_peer_connection(
    config: PeerSessionConfig,
) -> Result<Arc<RTCPeerConnection>, FabricError> {
    let api = build_api()?;
    let rtc_config = RTCConfiguration {
        ice_servers: config.ice_servers,
        ..Default::default()
    };
    let pc = api
        .new_peer_connection(rtc_config)
        .await
        .map_err(|e| FabricError::Protocol(format!("webrtc: new_peer_connection: {e}")))?;
    Ok(Arc::new(pc))
}

/// Wire `pc`'s local-ICE-candidate callback to forward every gathered
/// candidate to `tx` as a [`SignalMessage::IceCandidate`]. `webrtc-rs`
/// calls the handler once more with `None` when gathering finishes — that
/// call is silently dropped, not forwarded, since there is no
/// [`SignalMessage`] variant for "gathering complete" (trickle ICE has no
/// required end-of-candidates signal; the caller times out or proceeds on
/// what it has, same as any other trickle-ICE consumer).
fn wire_local_ice_candidates(pc: &Arc<RTCPeerConnection>, tx: UnboundedSender<SignalMessage>) {
    pc.on_ice_candidate(Box::new(
        move |candidate: Option<RTCIceCandidate>| -> Pin<Box<dyn Future<Output = ()> + Send>> {
            let tx = tx.clone();
            Box::pin(async move {
                if let Some(candidate) = candidate {
                    let _ = tx.send(SignalMessage::from(candidate));
                }
            })
        },
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc::unbounded_channel;
    use tokio::time::{timeout, Duration};

    /// Drains a candidate channel into the peer session on the other side
    /// until `dc_ready` fires, feeding trickle ICE across in the standard
    /// local-loopback two-`PeerSession` pattern for this class of crate.
    async fn pump_candidates(
        mut rx: tokio::sync::mpsc::UnboundedReceiver<SignalMessage>,
        into: Arc<PeerSession>,
    ) {
        while let Some(msg) = rx.recv().await {
            let _ = into.add_remote_ice_candidate(msg).await;
        }
    }

    #[tokio::test]
    async fn offer_answer_and_trickle_ice_establish_a_data_channel_over_loopback() {
        let (offerer_ice_tx, offerer_ice_rx) = unbounded_channel();
        let (answerer_ice_tx, answerer_ice_rx) = unbounded_channel();

        let (offerer, offer) =
            PeerSession::new_offerer(PeerSessionConfig::default(), offerer_ice_tx)
                .await
                .expect("new_offerer");
        let (answerer, answer) =
            PeerSession::new_answerer(PeerSessionConfig::default(), offer, answerer_ice_tx)
                .await
                .expect("new_answerer");

        offerer
            .set_remote_answer(answer)
            .await
            .expect("set_remote_answer");

        let offerer = Arc::new(offerer);
        let answerer = Arc::new(answerer);

        // Cross-wire trickle ICE: each side's locally-gathered candidates
        // feed the other side's add_remote_ice_candidate, exactly the shape
        // a real caller (the terminator) would build around this module.
        tokio::spawn(pump_candidates(offerer_ice_rx, Arc::clone(&answerer)));
        tokio::spawn(pump_candidates(answerer_ice_rx, Arc::clone(&offerer)));

        let dc = timeout(Duration::from_secs(10), async {
            loop {
                if let Some(dc) = offerer.data_channel().await {
                    return dc;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("offerer data channel did not appear in time");
        assert_eq!(dc.label(), DATA_CHANNEL_LABEL);

        let remote_dc = timeout(Duration::from_secs(10), async {
            loop {
                if let Some(dc) = answerer.data_channel().await {
                    return dc;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("answerer data channel did not appear in time");
        assert_eq!(remote_dc.label(), DATA_CHANNEL_LABEL);

        // The second, fully-reliable channel must also appear on both
        // sides, with the reliability semantics QR-211's tunnel traffic
        // needs (ordered, no retransmit cap) rather than the first
        // channel's partial-reliability config.
        let tunnel_dc = timeout(Duration::from_secs(10), async {
            loop {
                if let Some(dc) = offerer.tunnel_data_channel().await {
                    return dc;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("offerer tunnel data channel did not appear in time");
        assert_eq!(tunnel_dc.label(), TUNNEL_DATA_CHANNEL_LABEL);
        assert!(tunnel_dc.ordered());
        assert_eq!(tunnel_dc.max_retransmits(), 0);
        assert_eq!(tunnel_dc.max_packet_lifetime(), 0);

        let remote_tunnel_dc = timeout(Duration::from_secs(10), async {
            loop {
                if let Some(dc) = answerer.tunnel_data_channel().await {
                    return dc;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("answerer tunnel data channel did not appear in time");
        assert_eq!(remote_tunnel_dc.label(), TUNNEL_DATA_CHANNEL_LABEL);
        assert!(remote_tunnel_dc.ordered());

        offerer.close().await.expect("close offerer");
        answerer.close().await.expect("close answerer");
    }

    #[test]
    fn signal_message_round_trips_through_json() {
        let msgs = [
            SignalMessage::Offer {
                sdp: "v=0...".to_string(),
            },
            SignalMessage::Answer {
                sdp: "v=0...".to_string(),
            },
            SignalMessage::IceCandidate {
                candidate: "candidate:1 1 UDP 2130706431 127.0.0.1 12345 typ host".to_string(),
                sdp_mid: Some("0".to_string()),
                sdp_mline_index: Some(0),
                username_fragment: None,
            },
        ];
        for msg in msgs {
            let json = serde_json::to_string(&msg).expect("serialize");
            let back: SignalMessage = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(msg, back);
        }
    }

    #[tokio::test]
    async fn new_answerer_rejects_a_non_offer_signal() {
        let (tx, _rx) = unbounded_channel();
        let not_an_offer = SignalMessage::Answer {
            sdp: "v=0...".to_string(),
        };
        let err = PeerSession::new_answerer(PeerSessionConfig::default(), not_an_offer, tx)
            .await
            .expect_err("must reject a non-Offer signal");
        assert!(matches!(err, FabricError::Protocol(_)));
    }

    #[tokio::test]
    async fn set_remote_answer_rejects_a_non_answer_signal() {
        let (tx, _rx) = unbounded_channel();
        let (offerer, _offer) = PeerSession::new_offerer(PeerSessionConfig::default(), tx)
            .await
            .expect("new_offerer");
        let not_an_answer = SignalMessage::Offer {
            sdp: "v=0...".to_string(),
        };
        let err = offerer
            .set_remote_answer(not_an_answer)
            .await
            .expect_err("must reject a non-Answer signal");
        assert!(matches!(err, FabricError::Protocol(_)));
    }
}
