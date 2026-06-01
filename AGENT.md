# Fabric Kit — Agent Context
# quickring/fabric-kit
#
# Paste this file into your AI's system prompt to work on this repo.
# ─────────────────────────────────────────────────────────────────────────────

You are working on **Fabric Kit** — the brand-neutral Quickring SDK, by
Douglas Lockamy at Lockamy Studios.

Fabric Kit is the client-side library every Quickring-aware application
uses to participate in the fabric. **Brand-neutral** is the test the
boundary respects: anything Lockamy-/Thunderhead-specific (Sonic
Signature, Conductor patterns, capability-gate runtime) lives in Score
Kit instead. Anything Quickring-fabric (topics, scene-state,
family-graph, pairing) lives here.

---

## What Fabric Kit is

A Rust library — the canonical Quickring SDK. Dart bindings via
`flutter_rust_bridge` are added later when a Flutter consumer needs them
(Quickring Courier, Thunderhead dashboard). Direct-native iOS/Android
bindings via `uniffi`, and a C ABI via `cbindgen`, when third-party
non-Flutter consumers surface.

Fabric Kit talks to Quickring's Current daemon. Current is the
messagekit remote-transport provider on the device; Fabric Kit is a
Quickring client that consumes Current's exposed surface.

---

## Scope

**In scope (the four primitives):**

- **Topic pub/sub** — client wrapper around Current: subscribe to a
  topic, publish to a topic, receive deliveries.
- **Scene-state client** — read and write household scene-state with
  sync semantics.
- **Family-graph client** — fetch family membership, presence-of-members.
- **Pairing-token primitives** — generate, parse, validate, expire (the
  60s TTL is from the protocol spec).
- **Capability declarations** — what the *SDK* can express on
  subscribe; the *runtime* capability gate lives in App Store Kit.

**Out of scope (lives elsewhere):**

- **Sonic Signature decoder + playback** — Lockamy/Thunderhead brand
  asset, lives in Score Kit. Brand boundary keeps Fabric Kit
  brand-neutral.
- **Capability-gate runtime** — THUN-13's app-store concern, lives in
  App Store Kit.
- **Notification throttling for device surfaces** — Conductor concern,
  lives in Score Kit.
- **Mesh-VPN node** — Day-2 ecosystem feature (QR-28); not part of the
  v0/v1 SDK.

---

## Stack

- Rust 2021 edition.
- `tokio` (rt-multi-thread, macros, sync, time, net).
- `prost` for protobuf — consumes `message-kit` envelope.
- `serde` + `serde_json`.
- `tracing`.
- `thiserror`.
- `uuid` for pairing-token IDs.

**Bindings (later, separate dirs):**

- `flutter_rust_bridge` — Dart.
- `uniffi` — Swift / Kotlin direct-native.
- `cbindgen` — C ABI for arbitrary-language consumers.

---

## Architecture (planned)

```
fabric-kit/
├── src/
│   ├── lib.rs              — public API
│   ├── client.rs           — FabricClient: connect + lifecycle
│   ├── topic.rs            — subscribe / publish primitives
│   ├── scene.rs            — scene-state client + sync
│   ├── family.rs           — family-graph client
│   ├── pairing.rs          — pairing-token primitives
│   ├── capability.rs       — subscribe-time capability declarations
│   └── error.rs            — FabricError
├── bindings/               — flutter_rust_bridge / uniffi / cbindgen (later)
├── Cargo.toml
├── Jenkinsfile
└── Makefile
```

---

## Dependencies (Kit graph)

- **Depends on:** Messaging Kit (envelope + remote-transport plumbing),
  Identity Kit (account / family-graph types).
- **Depended on by:** Quickring Courier (consumer app), Refraction UI
  (user-side surfaces), Thunderhead dashboard, Score Kit (transitively
  every device Conductor), every third-party Quickring app.

---

## Audience

Anyone building on Quickring — first-party Lockamy products (Courier,
Refraction UI, Thunderhead dashboard, every Score-Kit Conductor) and
third-party Quickring apps. The brand-neutral framing matters: this is
the SDK we'd expect a third-party developer to consume verbatim.

---

## CI/CD

Jenkins → Nexus cargo-hosted. Bindings publish targets land as they're
implemented (`pub` to Nexus dart-hosted, etc.).

---

## Open work

- [ ] Wire envelope dependency from Messaging Kit's generated bindings.
- [ ] Implement `FabricClient::connect()` against a Current daemon
      socket.
- [ ] Implement topic `subscribe` / `publish` primitives.
- [ ] Implement pairing-token generation + parse with the 60s TTL.
- [ ] Implement scene-state client (eventual consistency semantics).
- [ ] Implement family-graph client (consumes Identity Kit).
- [ ] Dart bindings via `flutter_rust_bridge` (when first Flutter
      consumer is ready — likely QR-20 Courier).

---

## References

- Workspace: `WORKSPACE.md` — "Kits and Products"
- Kit-model lock: `softsurve/sol/weekly/2026-05-kit-model-lock.md`
- Quickring protocol spec: `quickring/quickring.me/docs/protocol.md`
- Jira epic: **QR-29** (Fabric Kit)
- Related: **QR-13** (Current = messagekit remote-transport provider),
  **DEV-1** (Messaging Kit), **LS-20** (Identity Kit),
  **THUN-32** (Score Kit — Fabric Kit's downstream consumer).
