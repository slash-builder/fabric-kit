# Stream Kit (provisional name; now `stream/` inside Fabric Kit)

> Folded into `slash-builder/fabric-kit` on 2026-11-07 (kit consolidation). This directory is the old
> `slash-builder/stream-kit` repository with its history. It stays a separate Cargo package (own `Cargo.lock`,
> `serde` and `serde_json` only); the Fabric Kit crate at the repository root does not depend on it.
> Build and test it with `cd stream && cargo test --locked`.

The wire shapes two programs must agree on when a household service (today: Jellyfin) is streamed to a
device through a gateway. Defined once, with golden vectors that every consumer runs against its own code.

Status: `alpha`. Extracted 2026-11-04 from two private duplicates that each claimed to match the other.

## What it owns

- `stream_kit::tunnel`: the framing of one ticket-gated HTTP request over a WebRTC data channel
  (`TunnelRequest`, `TunnelResponseHead`, the `end` sentinel, the `/stream/<resource>?ticket=` path).
- `stream_kit::fabric` (staging module, see below): `SignalEnvelope` (WebRTC signaling around an opaque
  Fabric Kit `SignalMessage`), `ReplyEnvelope` (the addressed `qr.view/*` reply), the `account/<id>/broadcast`
  and `account/<id>/device/<id>` topic builders, and the `payload_type` strings.
- `stream_kit::channel`: which data channel carries the tunnel (`hearth-media` lossy = version 0,
  `tunnel-data` reliable = version 1) and how two ends agree on it, with a logged fallback for an old peer
  (QR-276). The labels are the same strings as Fabric Kit's `webrtc::DATA_CHANNEL_LABEL` /
  `TUNNEL_DATA_CHANNEL_LABEL`; each consumer asserts the equality in its own tests (this crate has no
  Fabric Kit dependency).
- `vectors/wire-v0.json` (the original wire, still what an old peer speaks) and `vectors/wire-v1.json` (the
  negotiation). Changing one is a wire change.

## What it refuses

- WebRTC itself and `SignalMessage`: Fabric Kit owns them (the channel labels are mirrored in `channel`, see above).
- The gateway op grammar (`walk`/`read`/`invoke`, `Response`): `qr-proto` owns it and it stays gateway-local.
- Tickets (mint and verify), HTTP proxying, any I/O, any async runtime. Two dependencies: `serde`, `serde_json`.

## Staging note

`stream_kit::fabric` is here so one spike could re-point both ends. The recommendation is that the topic
builders and `SignalEnvelope` move to Fabric Kit (topic pub/sub and the WebRTC signal transport are in its
scope) and that `ReplyEnvelope` and the `qr.view/*` names go to `qr-proto`'s published surface. Only
`tunnel` has no other home.

## Conformance

`tests/golden.rs` is the reference reader. A consumer must run `stream_kit::GOLDEN_VECTORS` through its own
production send and receive paths (see Courier `rust/src/api/stream_tunnel.rs` and the gateway's
`qr-stream-bridge/src/tunnel.rs`, `qr-gateway/src/{hub,stream_relay}.rs`).

## Licence

Apache-2.0. Contributions are accepted under DCO 1.1 (`git commit -s`); see `CONTRIBUTING.md`.
