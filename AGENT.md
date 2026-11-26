# Fabric Kit — Agent Context
# slash-builder/fabric-kit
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

Fabric Kit's primary path is a **WebSocket connection to a Quickring
hub** — the transport every platform can speak. On a DeviceNix box it can
*also* talk to the local Current daemon (the message-kit remote-transport
provider) over `AF_UNIX`; that is an optimization behind the same client
API, not the assumed default. Nothing in the portable path requires
DeviceNix.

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
- **`message-kit` for the wire types** (QR-220 / ADR-0007). This crate no
  longer vendors the `quickring.v1` schema and no longer generates its own
  envelope types — message-kit owns the one canonical copy and this crate
  consumes it via `message_kit::messages::*`, `Envelope`, `Body`, and
  `{encode, decode}`. There is no `build.rs`, no protobuf toolchain, and no
  direct `prost` dependency. `fabric_kit::proto::v1` remains as a deprecated
  re-export shim, removed at QR-33.
  *Wire-compat gate:* `tests/golden_vectors.rs` — 35 vectors pinned
  byte-for-byte against message-kit's canonical corpus.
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
├── crates/
│   └── hearth-provider/    — S1d: message-kit RemoteTransport over a hub session
│                             (separate workspace crate, publish = false; the SDK
│                             above stays a plain library). See its README.
├── bindings/               — flutter_rust_bridge / uniffi / cbindgen (later)
├── Cargo.toml
├── Jenkinsfile
└── Makefile
```

---

## Dependencies (Kit graph)

The seam to other Kits is a **wire contract, not a crate** (ADR-0001).
The wire contract is the **Quickring open standard** — a single
self-contained spec (envelope + fabric) owned by Quickring and published
in `quickring/quickring.me`; message-kit and Fabric Kit are *conforming
implementations*, not owners (ADR-0002; DeviceNix signed off 2026-06-05).
Fabric Kit must stay buildable and shippable on every target platform,
including ones that cannot run a Rust crate (Roku, arbitrary languages).

- **Depends on:**
  - **`message-kit`**, for the canonical `quickring.v1` envelope types only
    (ADR-0007 amends ADR-0001 §1 here — the crate dependency is no longer
    excluded, because a vendored second copy of the schema had already
    drifted from canonical twice). Portability is unaffected: the `.proto`
    is still language-neutral and non-Rust clients (Roku, BrightScript, JS)
    still owe nothing to any crate.
    *Known cost:* message-kit currently ships the wire layer and the
    `AF_UNIX` local-bus runtime in one crate, so `tokio-seqpacket` is in
    this tree unused. A default-off feature split is the owed mitigation —
    see ADR-0007.
  - **Identity types** (account / family-graph shapes) as proto/types —
    NOT the Identity Kit server crate (which pulls Auth0).
- **Depended on by:** Quickring Courier (consumer app), Refraction UI
  (user-side surfaces), Thunderhead dashboard, Score Kit (transitively
  every device Conductor), every third-party Quickring app.

## Portability boundary

The **wire protocol is the portability boundary**, not this SDK. Fabric
Kit is the reference, first-class client for platforms that run native
code (macOS, Windows, Linux, iOS, Android — via the Rust core and its
`flutter_rust_bridge` / `uniffi` / `cbindgen` bindings). Platforms that
cannot run native code (Roku/BrightScript, web, embedded) implement the
published protocol directly over WebSocket. Conformance is defined at the
protocol level so those clients are first-class, not second-class.

**Planned (QR-31):** a **JSON wire profile** for constrained platforms
without native protobuf (BrightScript/Roku, web prototypes). Protobuf
stays canonical; JSON is a profile of it, not a fork. Locked 2026-06-05.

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

- [x] Canonical schema adopted, then **de-vendored** (QR-220, ADR-0007):
      this crate no longer keeps a copy of the standard `.proto` at all.
      message-kit holds the one canonical copy and generates the types once;
      this crate consumes them. `proto/` and `build.rs` are deleted.
- [x] Envelope proto/spec home: canonical schema in `slash-builder/hearth`
      (prose spec: `quickring/quickring.me` `docs/protocol.md`), generated
      into Rust by `slash-builder/message-kit`.
- [ ] **Owed:** a default-off feature split in message-kit so the wire layer
      is consumable without the `AF_UNIX` local-bus runtime, then
      `default-features = false` here (ADR-0007). Do this before relying on
      Courier's Apple targets.
- [x] DeviceNix signed off (2026-06-05) to adopt the Quickring envelope as
      message-kit's canonical bus format — DEV-1, DEV-2 reframed.
- [ ] Quickring standard's versioning/compatibility policy + cross-impl
      conformance suite (ADR-0002).
- [x] Reframe mirrored into the devicenix repo docs
      (`os-messaging-architecture.md`, `messagekit-protocol.md`, 2026-06-06).
- [x] `FabricClient::connect()` implemented over the **WebSocket-to-hub**
      transport (the primary portable path, ADR-0001/2). The local Current
      daemon (`AF_UNIX`) transport plugs in later behind the same
      `transport::TransportTx/Rx` seam.
- [x] Topic `subscribe` / `publish` primitives (tag-correlated futures,
      per-subscription delivery streams, heartbeat).
- [ ] Reconnect with backoff (deferred from QR-7).
- [ ] Implement pairing-token generation + parse with the 60s TTL.
- [ ] Implement scene-state client (eventual consistency semantics).
- [ ] Implement family-graph client (consumes Identity Kit).
- [~] Dart bindings via `flutter_rust_bridge`: first surface shipped with the
      v0 agent (`examples/agent/rust`, QR-8/9 — connect, publish, subscribe,
      wire-log). A reusable published Dart package waits on QR-20 Courier.

---

## References

- ADR-0001: the wire contract is Quickring's portability boundary —
  `docs/adr/0001-wire-contract-as-portability-boundary.md`
- ADR-0002: Quickring is a single, self-contained open standard —
  `docs/adr/0002-quickring-as-self-contained-open-standard.md`
- ADR-0003: Flutter presentation, Rust shared core —
  `docs/adr/0003-ui-architecture-flutter-presentation-with-rust-core.md`
- ADR-0004: first-account bootstrap via an operator-held "device 0" —
  `docs/adr/0004-first-account-bootstrap-via-device-zero.md`
- ADR-0005: the operator console is a separate, VPN-only surface —
  `docs/adr/0005-admin-console-separate-vpn-surface.md`
- Workspace: `WORKSPACE.md` — "Kits and Products"
- Kit-model lock: `softsurve/sol/weekly/2026-05-kit-model-lock.md`
- Quickring protocol spec: `quickring/quickring.me/docs/protocol.md`
- Jira epic: **QR-29** (Fabric Kit)
- Related: **QR-13** (Current = messagekit remote-transport provider),
  **DEV-1** (Messaging Kit), **LS-20** (Identity Kit),
  **THUN-32** (Score Kit — Fabric Kit's downstream consumer).
