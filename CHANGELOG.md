# Changelog

All notable changes to **fabric-kit** will be documented in this file.

The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- ADR-0001 & ADR-0002: the wire contract — not the SDK — is Quickring's
  portability boundary, and Quickring is a single self-contained open standard
  that implementations conform to. See `docs/adr/`.
- `proto` module: generated Quickring protocol types for the **full v1 wire
  standard** — the self-describing `Envelope` oneof plus session lifecycle,
  topic ops, catch-up, the pairing flow, presence, and the complete `RError`
  set. Generated from the **vendored canonical schema**
  `proto/quickring/v1/quickring.proto` (a pinned copy of the standard in
  `quickring/quickring.me`; see `proto/VENDORED.md`).
- Build-time protobuf codegen via `build.rs` (`protox` + `prost-build`,
  pure-Rust — no system `protoc` required). New `[build-dependencies]`:
  `prost-build`, `protox`.
- Round-trip tests over the `Envelope` oneof and nested pairing oneof, plus
  enum-stability guards (QR-2 acceptance).

### Changed

- QR-2 now consumes the **canonical** Quickring schema rather than a local
  subset. Replaced the earlier hand-rolled fabric subset and the placeholder
  `proto::wire` (message-kit envelope stub) with the single vendored canonical
  `.proto`; the `Envelope` is part of the standard, so a message rides in its
  `body` oneof rather than an opaque payload. No `message-kit` crate dependency.
- Initial scaffold: `fabric-kit` Rust crate (the brand-neutral
  Quickring SDK).
- Public module surface: `client`, `topic`, `scene`, `family`,
  `pairing`, `capability`, `error`.
- `FabricClient::connect()` stub against the local Current daemon
  socket.
- `pairing::PAIRING_TOKEN_TTL_SECONDS = 60` (Quickring protocol-spec
  value).
- `PairingToken` type (session id + creation timestamp).
- `CapabilityDeclaration` for subscribe-time declarations (the
  runtime gate lives in App Store Kit).
- `FabricError` with `NotConnected`, `InvalidPairing`, `Transport`,
  `NotImplemented`, `Io` variants.
- `Jenkinsfile` for the studio's internal Jenkins (build → test →
  publish to Nexus cargo-hosted on tagged releases).
- `Makefile` with `all`, `build`, `lint`, `test`, `fmt`, `check`,
  `publish` targets.
- Project documentation: `README.md`, `AGENT.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, `.github/CODEOWNERS`, this `CHANGELOG.md`.

### Notes

- Cross-kit Cargo dependencies on `message-kit` and `identity-kit` are
  commented out until first Nexus releases land.
- Dart bindings (via `flutter_rust_bridge`) follow when the first
  Flutter consumer is ready.

[Unreleased]: https://github.com/quickring/fabric-kit/commits/main
