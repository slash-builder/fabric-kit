# Changelog

All notable changes to **fabric-kit** will be documented in this file.

The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **QR-141 — `publish_encrypted` gated on a `qr.view/*` topic prefix that
  `quickring/hub`'s own topic grammar (`hub/src/topic.rs`) does not
  recognize, so every E1 publish through this SDK failed `TOPIC_INVALID`
  against a real hub, live-confirmed.** The gate was also mislabelled as
  "P22" — P22 is only the unconditional `qr.seal/box` `payload_type`
  sentinel stamp, which is unchanged and correct. Per messaging-architect's
  ruling (`dlockamy/vault: wiki/decisions/qr-e1-topic-scope-ruling.md`): E1
  sealing is payload-layer and topic-orthogonal, so `publish_encrypted` now
  performs no topic validation of its own — a sealed frame rides any topic
  the hub's own grammar accepts (`account/<id>/{broadcast,feed,device/<dev>}`,
  `dm/<a>/<b>`), and the hub remains the sole topic validator. Breaking:
  `publish_encrypted` no longer returns `FabricError::Protocol` for a
  non-`qr.view/*` topic (it now attempts the publish and surfaces whatever
  the hub itself decides, same as `publish`). Proven live:
  `tests/live_e1.rs`'s `e0_then_e1_round_trip_over_the_live_hub` now
  exercises the real, high-level `publish_encrypted` → `decrypt_if_sealed`
  path end to end between two independently connected devices over a real
  hub (previously it could only prove the lower-level primitives, since the
  high-level entry point could not reach the wire at all).

- **QR-137 — `pair_claim`/`pair_approve` were sending empty F7 sealing-key
  fields and signing only v1 attestation material, so no live-paired device
  could ever be an E0 seal target.** `pair_claim`/`pair_claim_over` now mint
  an X25519 [`SealingKeypair`] at `TPair(CLAIM)` time and cross-sign it with
  the device's own identity key (`sealing::cross_sign_sealing_key`,
  §3.2's `qr-sealing-binding-v1`); `pair_approve` now signs
  `attestation::sign_attestation_v2` whenever the claim it is approving
  carried a sealing key — which, through this SDK, every claim now does.
  `PairCredentials` gained a `sealing_keypair` field so the claiming device
  can persist and later use the key it minted (breaking: `PairCredentials`
  no longer derives `Debug`/`Clone` — it hand-implements both, redacting
  every secret field, since `SealingKeypair` deliberately implements
  neither). `pair_approve`'s signature changed from taking a bare
  `claimed_pubkey: &[u8]` to the full `&PairClaimNotice`, which now also
  carries `new_device_id` and the relayed sealing material — both needed to
  decide and build the correct (v1 or v2) attestation.
  Also corrects `sealing::cross_sign_sealing_key`'s signed material per the
  2026-08-18 security sign-off §4 ruling: it now binds
  `identity_pubkey ‖ sealing_pubkey ‖ created_at_ms` and drops `device_id`
  (which the claiming device cannot have at `TPair(CLAIM)` time — the hub
  mints it in response to that very message). Proven live against a real
  hub: `tests/live_pairing.rs`'s `full_pairing_flow_via_the_sdk` pairs a
  real device and verifies the wire-relayed binding signature under
  `sealing::verify_sealing_key_cross_signature`.

- **QR-53 — `pair_claim_over` had no heartbeat, so a claimed pairing session
  could be idle-closed by the hub before a human approved it.** Confirmed
  live 2026-08-14 against production (`dlockamy@gmail.com`'s account): the
  hub's idle-close is 90s, but `quickring/gateway`'s `enroll.rs` waits up to
  `APPROVAL_TIMEOUT` (120s) for approval on `PendingPairing::wait_for_result`
  — and unlike `connect_over`, `pair_claim_over` never spawned the 30s
  `TPing` heartbeat that keeps every other connection flavor alive, so any
  approval taking longer than 90s was structurally guaranteed to be killed
  out from under the waiting claimant. `pair_claim_over` now spawns the same
  heartbeat right after the claim succeeds, and stops it cleanly (a
  `Weak`-checked liveness marker on `PendingPairing`) once the pairing
  outcome resolves or the connection drops — it does not outlive the pairing
  attempt. Regression tests:
  `pair_claim_over_sends_heartbeat_before_approval_window_elapses` and
  `pair_claim_over_heartbeat_stops_once_pairing_resolves`.

### Added

- **QR-9 — the SDK wire-tap + the debug pane's envelope log.**
  `FabricClient::wire_events()` returns a `WireTap`: a diagnostics stream of
  every envelope in and out as `WireEvent { seq, direction, kind, tag, time_ms }`
  — metadata only, never payload bytes, so the no-wire-types-in-the-API rule
  holds. The tap **replays the connection's earliest events** (the handshake)
  from a bounded backlog before following live traffic, with seq-based dedupe.
  Bridged to Dart as `Agent::wire_log` (StreamSink) and rendered in the agent's
  debug pane as the raw envelope log (direction arrow, type, tag, timestamp,
  newest at bottom). Unit test covers handshake replay + live publish events.

- **QR-8 — the v0 agent app shell** at `examples/agent/`: a Flutter macOS app
  (Material 3, go_router, provider, shared_preferences) over a
  `flutter_rust_bridge` glue crate (`examples/agent/rust/`, `rust_lib_agent`)
  that wraps the fabric-kit `FabricClient`. Config screen (hub URL / static
  dev creds / device id, `--dart-define=QR_DEVICE_ID` per-instance override),
  connect-on-start lifecycle, broadcast subscription streaming into the debug
  pane (publish control + received list; the QR-9 raw envelope log is the
  remaining slice). Bootstrap: `examples/agent/BOOTSTRAP.md` (flutter create +
  FRB integrate/generate run locally). Root crate sets `autoexamples = false`.

- **QR-7 — the SDK protocol core.** `FabricClient` is real: `connect()` runs
  the Version/Hello handshake over WebSocket (the portable path per ADR-0001/2);
  `publish()`/`subscribe()` are **tag-correlated request futures** that resolve
  on the matching R-message and fail with `FabricError::Hub` on RError;
  deliveries arrive on per-subscription `Delivery` streams (registration is
  race-free against an immediately-following DDeliver); heartbeat `TPing` every
  30s; 10s request timeout. The public API exposes **zero protobuf/tag types**
  (`SessionInfo`, `Delivery`, `PublishReceipt`, `Subscription`).
- `transport` module: `TransportTx`/`TransportRx` traits with the WebSocket
  implementation — the future DeviceNix local-daemon transport and the test
  mocks plug in behind the same seam.
- `FabricError` gains `Timeout`, `Hub { code, message }`, and `Protocol`.
- Tests: mock-transport unit tests (handshake, RError rejection, out-of-order
  reply correlation, delivery routing) + `tests/live_hub.rs` against a running
  hub (skip-with-notice when absent): pub/sub round-trip incl. own-echo + peer
  delivery, presence digest, unauthorized publish.
- New dependencies: `tokio-tungstenite`, `futures-util`.

### Deferred (tracked on QR-7)

- Reconnect with backoff. On disconnect, pending requests fail with
  `NotConnected` and subscription streams end.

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
