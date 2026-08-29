# ADR-0001: The wire contract — not the SDK — is Quickring's portability boundary

**Status:** Accepted. **§1 amended 2026-08-29 by ADR-0007 (QR-220).**
**Date:** 2026-06-05
**Deciders:** Douglas Lockamy (Lockamy Studios); Messaging Architect; DeviceNix / message-kit owners (compat sign-off)

> **Amendment (ADR-0007, 2026-08-29).** This ADR's thesis — *the wire contract,
> not the SDK, is the portability boundary* — stands unchanged, and so do §2,
> §3, and §4. Only §1's mechanism changed: Fabric Kit no longer vendors the
> `.proto` and generates its own Rust types. It now takes a `message-kit` crate
> dependency for the envelope, because a vendored second copy of the schema had
> already drifted from canonical twice. The `.proto` remains a language-neutral
> artifact and non-Rust clients (Roku, BrightScript, JS) still owe nothing to
> any crate — that was never the portable part.
>
> §1's stated worry, that a crate dependency drags DeviceNix runtime
> assumptions into every client, **was correct and is currently live**:
> `message-kit` ships the wire layer and the `AF_UNIX` local-bus runtime in one
> crate, so `tokio-seqpacket` is now in this crate's tree, unused. ADR-0007
> records the mitigation that owes — a default-off feature split in message-kit
> — and the messaging architect owns it.

## Context

Fabric Kit is the brand-neutral Quickring SDK — a Rust core with bindings
(`flutter_rust_bridge` for Dart, `uniffi` for Swift/Kotlin, `cbindgen` for a C
ABI). The original plan had Fabric Kit **depend on the `message-kit` crate** for
the envelope and remote-transport plumbing (see `AGENT.md` "Dependencies", and
QR-29). `message-kit` is a DeviceNix base component: it owns the message
protocol, the local bus, and the `AF_UNIX` router on a DeviceNix box.

Quickring's product goal is to be reachable from **as many platforms as
possible** — macOS, Windows, Linux, iOS, Android, **Roku**, and arbitrary
third-party languages. That goal collides with a crate-level dependency on a
DeviceNix component:

- **Roku is the forcing function.** Roku channels are BrightScript/SceneGraph;
  you cannot ship a native Rust library there. Any platform that can't run a
  Rust crate is locked out if the SDK is the only way onto the fabric.
- A Rust-crate dependency on `message-kit` drags DeviceNix runtime assumptions
  (local bus, `AF_UNIX`) into every client, even ones that only ever speak to a
  remote hub over WebSocket.
- "Depends on message-kit" was conflating three different couplings — on a
  *crate*, on a *wire format*, and on a *platform* — that have very different
  portability costs.

The realization: **portability cannot live in the Rust SDK. It has to live in
the wire protocol.** The SDK is the reference, first-class client for platforms
that run native code; it is not the gate.

## Decision

Move the Quickring ↔ message-kit seam from a **crate dependency** to a
**shared wire contract**:

1. The envelope is a **language-neutral `.proto` artifact** that both
   `message-kit` and `fabric-kit` (and Roku / third-party clients) consume
   independently. Fabric Kit generates its own types from it (as it already does
   via `protox` + `prost-build`). **No `message-kit` crate dependency** —
   `Cargo.toml`'s commented-out entry stays commented out, permanently.
2. The **WebSocket-to-hub transport is Fabric Kit's primary path.** The local
   Current daemon (`AF_UNIX`) is a DeviceNix-only optimization behind the same
   client API, not the assumed default.
3. **Identity Kit** gets the same treatment: depend on account / family-graph
   *types* (proto), not the Identity Kit server crate (which pulls Auth0).
4. The **wire protocol is the explicit portability boundary.** Conformance is
   defined at the protocol level so a BrightScript or pure-JS client is a
   first-class citizen.

## Options Considered

### Option A: Shared envelope proto, no crate dependency (chosen)
| Dimension | Assessment |
|-----------|------------|
| Complexity | Low–Med — vendor/sync a proto; generate locally |
| Cost | Low — already 90% how the build works today |
| Portability | High — any language implements the proto |
| Cohesion | High — one envelope, the end-to-end story on DeviceNix survives |
| Coupling | Governance-level (shared versioned wire), not platform-level |

**Pros:** keeps the "same message end-to-end" elegance on DeviceNix; protects
portability; the coupling is a versioned spec, not code.
**Cons:** needs a compatibility/governance agreement with DeviceNix so the wire
can't be changed unilaterally; a proto artifact must be published independently
of the `message-kit` crate.

### Option B: Quickring owns its own independent envelope
| Dimension | Assessment |
|-----------|------------|
| Complexity | Med–High — translation shim in Current at the box boundary |
| Cost | Med |
| Portability | High |
| Cohesion | Lower — two envelopes, mapped at the seam |
| Coupling | None on message-kit |

**Pros:** maximum self-governance and independence.
**Cons:** loses the zero-reframe end-to-end story (QR-13 / QR-28 explicitly
prize "same wire contract, different transport"); adds and maintains a
translation layer.

### Option C: Depend on the message-kit crate (status-quo plan)
| Dimension | Assessment |
|-----------|------------|
| Complexity | Low |
| Cost | Low (short term) |
| Portability | **Poor** — blocks non-Rust / arbitrary-language clients |
| Cohesion | High |
| Coupling | Platform-level — DeviceNix runtime in every client |

**Pros:** least code to write; tightest cohesion.
**Cons:** couples the portable SDK to DeviceNix; Roku and arbitrary-language
clients are impossible. Rejected against the portability goal.

## Trade-off Analysis

A and C both preserve cohesion; only A preserves portability, because A's
coupling is to a *format* (universally implementable) while C's is to a *crate*
(Rust-only, DeviceNix-bound). B buys full independence at the price of the
end-to-end elegance the locked design (QR-13, QR-28) deliberately keeps. A is
the only option that holds cohesion and portability at once; its cost — a
governance contract on the shared wire — is a process problem, not an
architectural one.

## Consequences

**Easier**
- New-platform clients (Roku, web, embedded, any language) — implement the proto
  over WebSocket; no Rust, no DeviceNix.
- Fabric Kit builds stay self-contained (pure-Rust codegen, no system `protoc`,
  no DeviceNix crates).

**Harder / new work**
- Need a published, versioned envelope proto artifact independent of the
  `message-kit` crate, plus a compatibility contract with DeviceNix.
- A translation/optimization path for the DeviceNix local-daemon transport must
  be kept behind the same client API.

**To revisit**
- Where the envelope proto is published and who owns its versioning
  (message-kit repo proto-only artifact vs. a neutral `quickring/wire` repo).
- A **JSON wire representation** for constrained platforms (BrightScript has no
  native protobuf). **Decided 2026-06-05: yes** — a JSON profile is part of the
  standard (protobuf stays the source of truth; JSON is a profile of it).
  Tracked as **QR-31**.

## Action Items

1. [x] Keep `message-kit` out of `fabric-kit`'s Cargo dependencies.
2. [ ] Add the shared envelope `.proto` to Fabric Kit as a tracked stub until
       message-kit publishes the canonical artifact; wire fabric messages to
       ride in its payload (+ round-trip test).
3. [ ] Reframe `AGENT.md`: wire-spec dependency, WebSocket-primary transport,
       identity types not the server crate, portability-boundary note.
4. [~] **Home decided 2026-06-05:** the normative spec + `.proto` live in
       `quickring/quickring.me` (alongside `docs/protocol.md`); fabric-kit
       vendors a pinned copy. Still open: base-layer governance / DeviceNix
       compatibility contract (tied to the open-standard framing — ADR-0002).
5. [x] **Decided 2026-06-05: yes** — a JSON wire profile is part of the
       standard, for platforms without native protobuf (Roku-class). Protobuf
       remains canonical; JSON is a profile of it. Tracked as QR-31.
6. [ ] Reflect the seam decision on QR-13 and QR-29; defer QR-2's Dart binding
       to `flutter_rust_bridge`.

## References

- `AGENT.md` — Fabric Kit design notes
- QR-13 (Current = message-kit remote-transport provider), QR-28 (mesh-VPN:
  "same wire contract, different transport"), QR-29 (Fabric Kit), DEV-1
  (Messaging Kit), LS-20 (Identity Kit)
- Quickring protocol spec: `quickring/quickring.me/docs/protocol.md`
