//! Reference reader for `vectors/wire-v0.json`: runs every case through this
//! crate's own types. Consumers run the same file through their own
//! production code paths; see the consumer-side tests in `qr-stream-bridge`,
//! `qr-gateway` and Courier's `rust/src/api/stream_tunnel.rs`.

use serde_json::Value;
use stream_kit::fabric::{self, ReplyEnvelope, SignalEnvelope};
use stream_kit::tunnel::{TunnelRequest, TunnelResponseHead, END};

fn cases() -> Vec<Value> {
    let v: Value = serde_json::from_str(stream_kit::GOLDEN_VECTORS).expect("vectors parse");
    assert_eq!(v["version"], 0);
    v["cases"].as_array().expect("cases array").clone()
}

fn s(v: &Value) -> &str {
    v.as_str().expect("string")
}

#[test]
fn every_case_is_reproduced_by_this_crate() {
    let mut seen = 0;
    for c in cases() {
        let name = s(&c["name"]).to_string();
        let value = &c["value"];
        let exact = c["exact"].as_bool().expect("exact flag");
        match s(&c["kind"]) {
            "tunnel_request" => {
                let a = &c["args"];
                let built = TunnelRequest::for_ticket(
                    s(&a["resource"]),
                    s(&a["ticket"]),
                    a["range"].as_str().map(str::to_string),
                );
                assert_eq!(serde_json::to_value(&built).unwrap(), *value, "{name}");
                assert_eq!(built.encode().unwrap(), s(&c["wire"]), "{name}");
                assert_eq!(
                    TunnelRequest::decode(s(&c["wire"]).as_bytes()).unwrap(),
                    built,
                    "{name}"
                );
                assert_eq!(
                    TunnelRequest::decode_bounded(s(&c["wire"]).as_bytes()).unwrap(),
                    built,
                    "{name}: the bounded decode must accept every golden request"
                );
            }
            "tunnel_response_head" => {
                let h = TunnelResponseHead::decode(s(&c["wire"])).unwrap();
                assert_eq!(serde_json::to_value(&h).unwrap(), *value, "{name}");
                assert_eq!(h.encode().unwrap(), s(&c["wire"]), "{name}");
                assert_eq!(
                    TunnelResponseHead::decode_bounded(s(&c["wire"])).unwrap(),
                    h,
                    "{name}: the bounded decode must accept every golden head"
                );
            }
            "tunnel_end" => assert_eq!(END, s(&c["wire"]), "{name}"),
            "signal_envelope" => {
                let e: SignalEnvelope = serde_json::from_str(s(&c["wire"])).unwrap();
                assert_eq!(serde_json::to_value(&e).unwrap(), *value, "{name}");
                assert_eq!(serde_json::to_string(&e).unwrap(), s(&c["wire"]), "{name}");
            }
            "reply_envelope" => {
                assert!(
                    !exact,
                    "{name}: reply key order is not fixed by the gateway"
                );
                let e: ReplyEnvelope = serde_json::from_str(s(&c["wire"])).unwrap();
                assert_eq!(serde_json::to_value(&e).unwrap(), *value, "{name}");
            }
            "topics" => {
                assert_eq!(
                    fabric::broadcast_topic(s(&value["account"])),
                    s(&value["broadcast"])
                );
                assert_eq!(
                    fabric::device_topic(s(&value["account"]), s(&value["device"])),
                    s(&value["device_topic"])
                );
            }
            "payload_types" => {
                assert_eq!(fabric::SIGNAL_PAYLOAD_TYPE, s(&value["signal"]));
                assert_eq!(fabric::INVOKE_PAYLOAD_TYPE, s(&value["invoke"]));
                assert_eq!(
                    fabric::INVOKE_RESULT_PAYLOAD_TYPE,
                    s(&value["invoke_result"])
                );
                assert_eq!(fabric::VIEW_PAYLOAD_TYPE, s(&value["view"]));
                assert_eq!(fabric::VIEW_RESULT_PAYLOAD_TYPE, s(&value["view_result"]));
            }
            other => panic!("unknown vector kind {other}"),
        }
        seen += 1;
    }
    assert_eq!(
        seen, 11,
        "the vector file changed size: update every consumer"
    );
}
