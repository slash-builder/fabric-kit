//! Reference reader for `vectors/wire-v1.json` (QR-276), plus the two
//! compatibility proofs the vectors exist for: a v0 (old) peer's bytes still
//! parse and re-encode unchanged, and a v1 envelope still parses in a v0 peer.

use serde::Deserialize;
use serde_json::Value;
use stream_kit::channel::{
    choose_from_answer, negotiate, relay_outbound, TunnelChannel, ANSWER_CAP_KEY,
    LEGACY_CHANNEL_LABEL, RELIABLE_CHANNEL_LABEL,
};
use stream_kit::fabric::SignalEnvelope;

fn doc() -> Value {
    let v: Value = serde_json::from_str(stream_kit::GOLDEN_VECTORS_V1).expect("v1 vectors parse");
    assert_eq!(v["version"], 1);
    v
}

fn opt_u8(v: &Value) -> Option<u8> {
    v.as_u64().map(|n| u8::try_from(n).expect("small"))
}

#[test]
fn the_channel_table_matches_the_constants() {
    let d = doc();
    assert_eq!(d["channels"]["legacy"]["label"], LEGACY_CHANNEL_LABEL);
    assert_eq!(d["channels"]["reliable"]["label"], RELIABLE_CHANNEL_LABEL);
    assert_eq!(
        d["channels"]["legacy"]["version"],
        TunnelChannel::Legacy.version()
    );
    assert_eq!(
        d["channels"]["reliable"]["version"],
        TunnelChannel::Reliable.version()
    );
    assert_eq!(d["channels"]["answer_cap_key"], ANSWER_CAP_KEY);
}

#[test]
fn every_v1_case_is_reproduced_by_this_crate() {
    let mut seen = 0;
    for c in doc()["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        match c["kind"].as_str().unwrap() {
            "signal_envelope" => {
                let wire = c["wire"].as_str().unwrap();
                let e: SignalEnvelope = serde_json::from_str(wire).unwrap();
                assert_eq!(e.tunnel_v, opt_u8(&c["tunnel_v"]), "{name}");
                assert_eq!(serde_json::to_string(&e).unwrap(), wire, "{name}");
            }
            "negotiate" => {
                for r in c["rows"].as_array().unwrap() {
                    let supported = opt_u8(&r["supported"]).unwrap();
                    assert_eq!(
                        negotiate(opt_u8(&r["offered"]), supported),
                        opt_u8(&r["version"]).unwrap(),
                        "{name}: {r}"
                    );
                }
            }
            "choose_from_answer" => {
                for r in c["rows"].as_array().unwrap() {
                    let got =
                        choose_from_answer(opt_u8(&r["wanted"]).unwrap(), opt_u8(&r["advertised"]));
                    assert_eq!(got.channel.label(), r["label"].as_str().unwrap(), "{r}");
                    assert_eq!(
                        got.fallback.is_some(),
                        r["fallback"].as_bool().unwrap(),
                        "{r}"
                    );
                }
            }
            "relay_outbound" => {
                for r in c["rows"].as_array().unwrap() {
                    let (signal, v) = relay_outbound(opt_u8(&r["offered"]), r["line"].clone());
                    assert_eq!(signal, r["signal"], "{r}");
                    assert_eq!(v, opt_u8(&r["tunnel_v"]), "{r}");
                }
            }
            other => panic!("unknown v1 vector kind {other}"),
        }
        seen += 1;
    }
    assert_eq!(
        seen, 6,
        "the v1 vector file changed size: update every consumer"
    );
}

/// What `SignalEnvelope` was before QR-276, as an old peer still has it.
#[derive(Debug, Deserialize, serde::Serialize, PartialEq)]
struct OldSignalEnvelope {
    session_id: String,
    from_device_id: String,
    to_device_id: String,
    signal: Value,
}

#[test]
fn an_old_peers_v0_envelopes_parse_and_re_encode_unchanged() {
    let v0: Value = serde_json::from_str(stream_kit::GOLDEN_VECTORS).unwrap();
    let mut checked = 0;
    for c in v0["cases"].as_array().unwrap() {
        if c["kind"] == "signal_envelope" {
            let wire = c["wire"].as_str().unwrap();
            let e: SignalEnvelope = serde_json::from_str(wire).unwrap();
            assert_eq!(e.tunnel_v, None, "an old peer says nothing about tunnels");
            assert_eq!(serde_json::to_string(&e).unwrap(), wire);
            checked += 1;
        }
    }
    assert_eq!(checked, 2);
}

#[test]
fn a_v1_envelope_still_parses_in_an_old_peer() {
    for c in doc()["cases"].as_array().unwrap() {
        if c["kind"] == "signal_envelope" {
            let old: OldSignalEnvelope = serde_json::from_str(c["wire"].as_str().unwrap())
                .expect("old struct ignores tunnel_v");
            assert!(old.signal.get("kind").is_some());
        }
    }
}
