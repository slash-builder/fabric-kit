//! Which WebRTC data channel carries the tunnel, and how the two ends agree.
//!
//! Fabric Kit's `PeerSession` opens **two** data channels in every offer: the
//! lossy `hearth-media` channel (`max_retransmits: 0`, unordered) and the
//! reliable `tunnel-data` channel (ordered, fully reliable). Until QR-276 both
//! ends tunneled over the lossy one, which is wrong for a response body (a
//! dropped SCTP chunk is lost for good). Switching one end alone breaks the
//! tunnel: the request goes out on a channel the other end is not reading. So
//! the choice is negotiated, in the signalling the two ends already exchange.
//!
//! # Protocol
//!
//! A tunnel version is a small integer. `0` ([`TUNNEL_V_LEGACY`]) is the
//! lossy channel and is **never written on the wire**: a peer that predates
//! this module simply omits the field, which reads as `0`. `1`
//! ([`TUNNEL_V_RELIABLE`]) is the `tunnel-data` channel.
//!
//! 1. The offerer puts [`SignalEnvelope::tunnel_v`](crate::fabric::SignalEnvelope::tunnel_v)
//!    = the highest version it supports on its `Offer` envelope.
//! 2. The answering side serves **every** channel it supports, whatever was
//!    offered (so an old offerer is served on the lossy channel), and reports
//!    the highest version it supports in the answer. Between the terminator
//!    and the relay that report is the [`ANSWER_CAP_KEY`] key on the `Answer`
//!    line; the relay lifts it into the `Answer` envelope's `tunnel_v` as
//!    `min(offered, supported)` ([`relay_outbound`]).
//! 3. The offerer uses the channel for the version in the answer
//!    ([`choose_from_answer`]). An answer without the field means the answerer
//!    predates the capability: the offerer falls back to the lossy channel and
//!    **must log it** ([`ChannelChoice::fallback`] says why).
//!
//! Either end may be upgraded first; the pair uses the best channel both
//! support. The fallback is a rollout aid, not a feature: once no old peer
//! remains it should be removed (and with it the lossy channel's service on the
//! terminator).

use serde_json::Value;

/// Label of the lossy, unordered `max_retransmits: 0` channel (Fabric Kit's
/// `webrtc::DATA_CHANNEL_LABEL`). Tunnel version `0`.
pub const LEGACY_CHANNEL_LABEL: &str = "hearth-media";

/// Label of the ordered, fully reliable channel (Fabric Kit's
/// `webrtc::TUNNEL_DATA_CHANNEL_LABEL`). Tunnel version `1`.
pub const RELIABLE_CHANNEL_LABEL: &str = "tunnel-data";

/// Tunnel version of the lossy channel. Never put on the wire; absent = 0.
pub const TUNNEL_V_LEGACY: u8 = 0;

/// Tunnel version of the reliable channel.
pub const TUNNEL_V_RELIABLE: u8 = 1;

/// The highest tunnel version this crate knows. A new offerer asks for it; a
/// new answerer supports it.
pub const TUNNEL_V_SUPPORTED: u8 = TUNNEL_V_RELIABLE;

/// The key a terminator adds to its `Answer` line to report the highest tunnel
/// version it serves. The relay removes it again before publishing, so the
/// published `signal` is a plain `SignalMessage::Answer`.
pub const ANSWER_CAP_KEY: &str = "tunnel_v";

/// A data channel the tunnel can run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelChannel {
    /// `hearth-media`: lossy, unordered. Only for a peer that cannot do better.
    Legacy,
    /// `tunnel-data`: ordered and fully reliable.
    Reliable,
}

impl TunnelChannel {
    /// The channel for a tunnel version. A version above [`TUNNEL_V_SUPPORTED`]
    /// is clamped to the best channel this crate knows.
    pub fn from_version(version: u8) -> Self {
        if version >= TUNNEL_V_RELIABLE {
            Self::Reliable
        } else {
            Self::Legacy
        }
    }

    /// The tunnel version of this channel.
    pub fn version(self) -> u8 {
        match self {
            Self::Legacy => TUNNEL_V_LEGACY,
            Self::Reliable => TUNNEL_V_RELIABLE,
        }
    }

    /// The WebRTC label of this channel.
    pub fn label(self) -> &'static str {
        match self {
            Self::Legacy => LEGACY_CHANNEL_LABEL,
            Self::Reliable => RELIABLE_CHANNEL_LABEL,
        }
    }
}

/// The version an answerer agrees to: the highest both sides support, where an
/// absent offer means a peer that predates the capability (`0`).
pub fn negotiate(offered: Option<u8>, supported: u8) -> u8 {
    offered.unwrap_or(TUNNEL_V_LEGACY).min(supported)
}

/// The value to put in an envelope's `tunnel_v`: `None` for `0`, because the
/// legacy version is never written (an old peer's bytes stay byte-identical).
pub fn wire_version(version: u8) -> Option<u8> {
    (version > TUNNEL_V_LEGACY).then_some(version)
}

/// Why an offerer did not get the channel it asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackReason {
    /// The answer carried no `tunnel_v` (or `0`): the answerer is an older
    /// gateway that only tunnels over the lossy channel.
    PeerDidNotAdvertise,
}

impl std::fmt::Display for FallbackReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PeerDidNotAdvertise => f.write_str(
                "the gateway's answer did not advertise the reliable tunnel channel (older gateway)",
            ),
        }
    }
}

/// An offerer's decision, with the reason when it settled for less.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelChoice {
    /// The channel to run the tunnel on.
    pub channel: TunnelChannel,
    /// `Some` when `channel` is worse than what was asked for. The caller logs
    /// it at warn level.
    pub fallback: Option<FallbackReason>,
}

/// Offerer side. `wanted` is the version the offer asked for; `advertised` is
/// the `tunnel_v` of the answer envelope. Never returns a channel above
/// `wanted`, whatever the peer claims.
pub fn choose_from_answer(wanted: u8, advertised: Option<u8>) -> ChannelChoice {
    let version = advertised.unwrap_or(TUNNEL_V_LEGACY).min(wanted);
    ChannelChoice {
        channel: TunnelChannel::from_version(version),
        fallback: (version < wanted).then_some(FallbackReason::PeerDidNotAdvertise),
    }
}

/// Terminator side: mark an outgoing `Answer` line with the highest version
/// this terminator serves. Other kinds of line are left alone.
pub fn stamp_answer_line(signal: &mut Value, supported: u8) {
    if is_kind(signal, "Answer") {
        if let Some(obj) = signal.as_object_mut() {
            obj.insert(ANSWER_CAP_KEY.to_string(), Value::from(supported));
        }
    }
}

/// Relay side: take the terminator's report off an `Answer` line, leaving a
/// plain `SignalMessage::Answer`. `None` for any other line or an unreadable
/// value.
pub fn take_answer_cap(signal: &mut Value) -> Option<u8> {
    if !is_kind(signal, "Answer") {
        return None;
    }
    let value = signal.as_object_mut()?.remove(ANSWER_CAP_KEY)?;
    value.as_u64().map(|v| u8::try_from(v).unwrap_or(u8::MAX))
}

/// What the relay publishes for one line from the terminator: the signal with
/// the capability key removed, and the `tunnel_v` for its envelope.
///
/// `offered` is the `tunnel_v` of the session's `Offer` envelope. Only an
/// `Answer` ever gets a `tunnel_v`, and only when the offerer asked (an old
/// offerer's answer is byte-identical to what it always was).
pub fn relay_outbound(offered: Option<u8>, mut signal: Value) -> (Value, Option<u8>) {
    if !is_kind(&signal, "Answer") {
        return (signal, None);
    }
    let reported = take_answer_cap(&mut signal);
    let agreed = negotiate(offered, reported.unwrap_or(TUNNEL_V_LEGACY));
    (signal, wire_version(agreed))
}

fn is_kind(signal: &Value, kind: &str) -> bool {
    signal.get("kind").and_then(Value::as_str) == Some(kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn labels_and_versions_are_the_deployed_ones() {
        assert_eq!(LEGACY_CHANNEL_LABEL, "hearth-media");
        assert_eq!(RELIABLE_CHANNEL_LABEL, "tunnel-data");
        assert_eq!(TunnelChannel::Legacy.version(), 0);
        assert_eq!(TunnelChannel::Reliable.version(), 1);
        assert_eq!(TunnelChannel::from_version(0), TunnelChannel::Legacy);
        assert_eq!(TunnelChannel::from_version(1), TunnelChannel::Reliable);
        assert_eq!(TunnelChannel::from_version(9), TunnelChannel::Reliable);
    }

    #[test]
    fn negotiation_picks_the_highest_both_support() {
        assert_eq!(negotiate(Some(1), 1), 1);
        assert_eq!(
            negotiate(None, 1),
            0,
            "an old offerer gets the lossy channel"
        );
        assert_eq!(negotiate(Some(1), 0), 0, "an old answerer cannot do better");
        assert_eq!(negotiate(Some(7), 1), 1, "never above what we support");
    }

    #[test]
    fn the_legacy_version_is_never_written() {
        assert_eq!(wire_version(0), None);
        assert_eq!(wire_version(1), Some(1));
    }

    #[test]
    fn an_offerer_falls_back_only_when_the_answer_lacks_the_capability() {
        let ok = choose_from_answer(1, Some(1));
        assert_eq!(ok.channel, TunnelChannel::Reliable);
        assert_eq!(ok.fallback, None);

        for advertised in [None, Some(0)] {
            let c = choose_from_answer(1, advertised);
            assert_eq!(c.channel, TunnelChannel::Legacy);
            assert_eq!(c.fallback, Some(FallbackReason::PeerDidNotAdvertise));
        }

        // An offerer that asked for nothing better is not "falling back".
        let c = choose_from_answer(0, None);
        assert_eq!(c.channel, TunnelChannel::Legacy);
        assert_eq!(c.fallback, None);

        // A peer cannot talk an offerer up.
        assert_eq!(
            choose_from_answer(1, Some(9)).channel,
            TunnelChannel::Reliable
        );
        assert_eq!(
            choose_from_answer(0, Some(1)).channel,
            TunnelChannel::Legacy
        );
    }

    #[test]
    fn the_relay_lifts_the_terminators_report_into_the_envelope() {
        let answer = json!({"kind": "Answer", "sdp": "v=0", "tunnel_v": 1});
        let (signal, v) = relay_outbound(Some(1), answer.clone());
        assert_eq!(signal, json!({"kind": "Answer", "sdp": "v=0"}));
        assert_eq!(v, Some(1));

        // Old offerer: the key is still removed, nothing is advertised.
        let (signal, v) = relay_outbound(None, answer.clone());
        assert_eq!(signal, json!({"kind": "Answer", "sdp": "v=0"}));
        assert_eq!(v, None);

        // Old terminator (no report): nothing is advertised.
        let (signal, v) = relay_outbound(Some(1), json!({"kind": "Answer", "sdp": "v=0"}));
        assert_eq!(signal, json!({"kind": "Answer", "sdp": "v=0"}));
        assert_eq!(v, None);
    }

    #[test]
    fn only_an_answer_carries_or_loses_the_key() {
        let ice = json!({"kind": "IceCandidate", "candidate": "c", "tunnel_v": 1});
        let (signal, v) = relay_outbound(Some(1), ice.clone());
        assert_eq!(signal, ice, "a non-Answer is relayed untouched");
        assert_eq!(v, None);

        let mut offer = json!({"kind": "Offer", "sdp": "v=0"});
        stamp_answer_line(&mut offer, 1);
        assert_eq!(offer, json!({"kind": "Offer", "sdp": "v=0"}));

        let mut answer = json!({"kind": "Answer", "sdp": "v=0"});
        stamp_answer_line(&mut answer, 1);
        assert_eq!(take_answer_cap(&mut answer), Some(1));
        assert_eq!(answer, json!({"kind": "Answer", "sdp": "v=0"}));
    }

    #[test]
    fn a_garbled_report_is_clamped_not_trusted() {
        let mut a = json!({"kind": "Answer", "sdp": "x", "tunnel_v": 100000});
        assert_eq!(take_answer_cap(&mut a), Some(u8::MAX));
        let mut a = json!({"kind": "Answer", "sdp": "x", "tunnel_v": "one"});
        assert_eq!(take_answer_cap(&mut a), None);
        assert_eq!(
            a,
            json!({"kind": "Answer", "sdp": "x"}),
            "bad key still removed"
        );
    }
}
