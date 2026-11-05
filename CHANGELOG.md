# Changelog

All notable changes to this project are documented here. Format: Keep a Changelog.

## [0.1.0] - unreleased

### Added
- `tunnel` module: `TunnelRequest`, `TunnelResponseHead`, `END`, `STREAM_PATH_PREFIX`, moved without wire change
  from `qr-stream-bridge` and Courier's `stream_tunnel.rs`.
- `fabric` module: `SignalEnvelope`, `ReplyEnvelope`, topic builders, `payload_type` constants.
- Golden vectors `vectors/wire-v0.json` and a reference reader.
