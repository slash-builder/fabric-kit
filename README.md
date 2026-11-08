# Fabric Kit

> The **Quickring SDK**. Topic pub/sub, scene-state sync,
> family-graph presence, and pairing-token primitives for any
> Quickring-aware application.

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange.svg)

Fabric Kit is the official SDK for **Quickring**, an opinionated
household / small-group messaging fabric. It's the library any
application uses to participate in the fabric — to subscribe to a
topic, publish an event, read or write household scene state, fetch
family-graph presence, or mint a pairing token.

Brand-neutral by design — anything Quickring-fabric lives here, but
anything specific to a particular product family (audio identity,
device-side capability runtime, household-surface UI patterns) lives
in a separate kit.

## Status

Pre-1.0. The four-primitive surface (topics, scene state,
family-graph, pairing) is locked in shape; concrete implementations
arrive as the QR-29 stories close. Dart bindings via
`flutter_rust_bridge` follow when the first Flutter consumer is
ready.

This crate is only useful when a **Quickring Current** daemon is
running on the local box — Current is the fabric daemon Fabric Kit
talks to.

## Quick start

```toml
[dependencies]
fabric-kit = "0.1"
tokio      = { version = "1", features = ["full"] }
```

```rust
// (illustrative — concrete API lands as QR-29 stories close)

use fabric_kit::{FabricClient, pairing::PAIRING_TOKEN_TTL_SECONDS};

let client = FabricClient::connect().await?;            // local Current

let _sub = client.topic("household.lights").subscribe().await?;
client.topic("household.lights").publish(json!({ "scene": "evening" })).await?;

let token = client.pairing().mint(PAIRING_TOKEN_TTL_SECONDS).await?;
//                                ^ 60 seconds, per the protocol spec
```

## The four primitives

| Primitive       | Use                                                                |
|-----------------|--------------------------------------------------------------------|
| **Topic**       | Subscribe + publish. The fabric's main event surface.              |
| **Scene state** | Read / write household-scoped state with eventual-consistency sync. |
| **Family graph**| Fetch family membership + presence; identity-keyed.                 |
| **Pairing**     | Mint, parse, validate, expire short-lived pairing tokens (60s TTL). |

## Stream wire shapes (`stream/`)

The wire shapes for streaming a household service (today Jellyfin) to a device through a gateway now live here, in the
subdirectory `stream/`: the pure serde crate `slashbuilder-stream-kit` (lib name `stream_kit`), with the ticket-gated HTTP
tunnel framing carried over Hearth's WebRTC data channel, the signal and reply envelopes, the topic builders, and the golden
vectors `stream/vectors/wire-v0.json` (11 vectors) that both Courier and the gateway run against their own code.

- **Why here:** both consumers (Courier and the gateway's `qr-stream-bridge`) are Fabric consumers, the framing rides Fabric's data
  channel, and a wire format is a module of a Kit, not a Kit (kit consolidation, wiki `30-kit-consolidation.md`).
- **Came from:** `slash-builder/stream-kit` (head `4291a0b`, history kept under `stream/`). That repo is archived once its dependents
  (Courier, the gateway) are repointed.
- **Stays a separate package on purpose:** it is linked into Courier's `flutter_rust_bridge` library and into the gateway, so it must not
  pull in `tokio`, `webrtc`, `axum` or this crate. The root `fabric-kit` crate does **not** depend on it (it does not need it today), and
  `cargo package` excludes `stream/`. The `fabric` module inside it (signal envelope, topic builders) is the staging area for the move
  of those builders into the root crate, which is a separate, API-visible step.
- Its CI files were not carried over (GitHub only reads the repository root); a path-filtered job for `stream/` is a CI task for
  devops-engineer.

## Audience

Anyone building on Quickring — first-party products
(the Courier file-sharing app, the Thunderhead dashboard, on-device
Conductors) and third-party Quickring apps. If you're not consuming
Quickring, this crate isn't useful in isolation — it's an SDK.

## Bindings

The crate ships a Rust core. Bindings to other languages land as
demand surfaces:

- **Dart** via `flutter_rust_bridge` (when the first Flutter consumer
  is ready). The host app owns the generated bindings; `dart/fabric_kit_dart`
  is the pure-Dart session facade on top of a `FabricBridge` interface the
  host implements (spike, not published).
- **Swift / Kotlin** via `uniffi` (if direct-native iOS / Android need
  surfaces).
- **C ABI** via `cbindgen` (for arbitrary-language consumers).

## Scope

**In scope.** Topic publish / subscribe wrapping the local Current
daemon. Scene-state client with sync semantics. Family-graph client.
Pairing-token primitives. Subscribe-time capability declarations.

**Out of scope.** The Quickring fabric *protocol* itself — that lives
in `quickring/quickring.me/docs/protocol.md`, governed by Spec Kit's
conventions. The Current daemon. Anything brand-specific (audio
identity, the device-side capability gate, household-surface UI) —
those live in their own kits.

## Building from source

```bash
git clone https://github.com/slash-builder/fabric-kit.git
cd fabric-kit
make all          # build + lint + test
```

Requires Rust 1.74+.

Running tests against a live Current daemon requires Quickring
itself; for unit tests an in-memory transport stub is used.

## Contributing

Contributions welcome under Apache-2.0. Sign your commits with
`git commit -s` (Developer Certificate of Origin).

The brand-neutrality of this SDK is load-bearing — if a proposed
addition is specific to one product family, it probably belongs in
that family's kit instead. The Quickring protocol spec is the
canonical reference for what the SDK exposes.

## License

Apache-2.0 — see [LICENSE](LICENSE).

The names **Quickring**, **Current**, **Courier**, and the QR-mark
visual identity are reserved Lockamy Studios trademarks. The Apache
licence covers the code; the brand is not licensed for use in
competing or misrepresentative projects.

## About

Fabric Kit lives in the [slash-builder](https://github.com/slash-builder)
OSS-infrastructure org and is part of the **Lockamy Studios Kit
ecosystem** — it implements the [Quickring](https://github.com/quickring)
fabric protocol but is not itself Quickring-org-hosted. The Current
daemon is the fabric on the local box; this SDK talks to it.
Downstream consumers compose this kit with Identity Kit (for the
account / family-graph types) and, for product-specific layers, with
Score Kit (Thunderhead Conductors), Design Kit (Flutter UIs), or
their own application code.

Maintained by [Douglas Lockamy](https://lockamystudios.com).
