# Changelog

All notable changes to **fabric-kit** will be documented in this file.

The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- ADR-0001: the wire contract — not the SDK — is Quickring's portability
  boundary. The message-kit seam is a shared `.proto` wire spec, not a crate
  dependency. See `docs/adr/0001-wire-contract-as-portability-boundary.md`.
- `proto::wire` module: the shared message-kit envelope wire-spec
  (`messagekit.v1`), consumed as a generated artifact (tracked stub until
  message-kit publishes the canonical one). Fabric messages ride in its
  payload; no `message-kit` crate dependency.
- `proto` module: generated Quickring protocol types for the v0 wire
  subset (QR-2) — session lifecycle (`TVersion`/`RVersion`,
  `THello`/`RHello`, `TPing`/`RPing`), pub/sub (`TSubscribe`/`RSubscribe`,
  `TPublish`/`RPublish`, `DDeliver`), `RError`, and shared types. Defined
  in `proto/quickring/v1/quickring.proto` (post-v0 message identities are
  reserved for additivity).
- Build-time protobuf codegen via `build.rs` (`protox` + `prost-build`,
  pure-Rust — no system `protoc` required). New `[build-dependencies]`:
  `prost-build`, `protox`.
- Round-trip tests for the generated protocol types (QR-2 acceptance).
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
