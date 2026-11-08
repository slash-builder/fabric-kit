# Changelog

All notable changes to this project are documented here. Format: Keep a Changelog.

## [0.1.0] - unreleased

### Added
- QR-276, reliable tunnel channel by negotiation. `channel` module (labels, tunnel versions, `negotiate`,
  `choose_from_answer`, `relay_outbound`, the `Answer` line key `tunnel_v`); `SignalEnvelope::tunnel_v`
  (optional, omitted when absent, never `0`); `tunnel::BodyCheck` (Content-Length accounting, so a body that
  lost chunks is not mistaken for a clean end); vectors `vectors/wire-v1.json`. `wire-v0.json` is unchanged and
  still passes. **Breaking for struct-literal construction of `SignalEnvelope`** (new field); the wire is
  backward compatible both ways.
- `tunnel` module: `TunnelRequest`, `TunnelResponseHead`, `END`, `STREAM_PATH_PREFIX`, moved without wire change
  from `qr-stream-bridge` and Courier's `stream_tunnel.rs`.
- `fabric` module: `SignalEnvelope`, `ReplyEnvelope`, topic builders, `payload_type` constants.
- Golden vectors `vectors/wire-v0.json` and a reference reader.
- `TunnelRequest::decode_bounded`, `TunnelResponseHead::decode_bounded`, `MAX_REQUEST_BYTES`, `MAX_HEAD_BYTES`,
  `MAX_HEADERS`, `INBOUND_QUEUE_DEPTH` and `BoundedDecodeError` (security review 15, F4): receivers refuse an oversized
  control frame before parsing it and use a bounded inbound queue. Additive; the wire and the vectors are unchanged.
