# ADR-0007: Fabric Kit consumes message-kit's envelope instead of vendoring the schema

**Status:** Accepted
**Date:** 2026-08-29
**Deciders:** Messaging Architect (owner of the wire contract across the
messagekit↔Hearth seam)
**Amends:** ADR-0001 §1 and ADR-0002 §3 — narrowly, on the Rust type-source
question only. Neither ADR is superseded; see "What is *not* changed" below.
**Ticket:** QR-220 (Kit Extraction Push)

## Context

Until now this crate kept a **vendored copy** of the `quickring.v1` schema in
`proto/` and generated its own Rust types from it at build time (`build.rs`,
`protox` + `prost-build` → `src/proto.rs`). ADR-0001 §1 chose that deliberately,
to keep a DeviceNix component out of every Quickring client's dependency tree.

That arrangement had one structural problem: **it was a second definition of a
contract that must only ever have one.** And it had already drifted. At the
moment of this change, this crate's vendored copy differed from the canonical
schema in exactly two places:

1. `TSubscribe.since_ms` (field 2) — retired and `reserved` upstream by QR-134,
   still declared here.
2. `RVersion.server_version` (field 4) — added directly to this repo's copy on
   2026-08-20 and explicitly marked "not ratified" in `proto/VENDORED.md`.

The drift was benign *this time*: field 4 was subsequently ratified upstream
with identical number and type, and this crate's one `TSubscribe` call site
passed `since_ms: None`, so the field was never encoded. Both deltas were
worth zero bytes on the wire. But "benign this time" is not a property a wire
contract should depend on, and `VENDORED.md` had accumulated two separate
documented deviations plus an unresolved "re-pin to a real tag" TODO. A second
copy of a schema is a drift generator; the only reliable fix is to not have one.

## Decision

1. **Delete the vendored schema, the `build.rs` codegen step, and the generated
   `proto::v1` module.** `message-kit` owns the single canonical copy of
   `quickring.v1` and generates the types once; this crate consumes them.
   `message_kit::{encode, decode}` is the only envelope codec here — there is no
   longer a direct `prost` dependency.
2. **Import through `message_kit::messages`**, the hand-curated façade, not
   through message-kit's private generated module. That path is designed to
   survive QR-33, when the proto package and generated Rust module both rename
   with zero wire consequence.
3. **`fabric_kit::proto::v1` survives as a deprecated re-export shim**, removed
   at QR-33. It was public API, and this crate ships to the Nexus `lockamy`
   registry as `fabric-kit = { version = "0.1" }`: deleting the path outright
   would be a breaking change *inside a semver-compatible range*, which cargo
   would resolve into `quickring/api` and the qr-glue crates with no version
   signal. Soft transitions over hard ones. The shim is re-exports, not
   definitions — there is no `.proto` left in this repo for anything to drift
   from.
4. **This is not the QR-33 rename.** The protobuf package is still
   `quickring.v1`; `WIRE_PROTOCOL` is still `"quickring.v1"`. QR-33 stays a
   separate, breaking change.

## What is *not* changed

ADR-0001's actual thesis — **the wire contract, not the SDK, is Quickring's
portability boundary** — is untouched and still correct. The envelope remains a
language-neutral `.proto` artifact; conformance is still defined at the protocol
level; a BrightScript, Roku, or pure-JS client is still a first-class citizen and
still owes nothing to any Rust crate. What changed is only *where the Rust SDK
gets its Rust types*, which was never the portable part.

ADR-0002 is likewise intact: Quickring is still one self-contained open standard
that implementations conform to. The seam moved by one layer — this crate now
consumes the canonical *generated types* rather than re-deriving them from a
copy of the canonical *schema* — and that strengthens, rather than weakens,
"there is one standard."

## The cost this change does incur, and the mitigation it owes

ADR-0001 §1's stated worry was that a crate dependency would "drag DeviceNix
runtime assumptions (local bus, `AF_UNIX`) into every client." **That worry was
correct and it is now live, in a reduced form:** `message-kit` today is one
crate that carries both the wire layer and the DeviceNix local-bus runtime, so
depending on it pulls `tokio-seqpacket`, the `AF_UNIX SOCK_SEQPACKET` router,
and tokio's `net`/`io-util` features into this crate's tree unconditionally.

Verified facts, not assumptions:

- `tokio-seqpacket v0.9.1` is now an unconditional transitive dependency here.
- `message-kit` does **not** cfg-gate it (`src/router.rs:174` imports it
  unconditionally; it is a plain, non-optional dependency).
- This crate uses **none** of it. The complete set of symbols imported from
  message-kit is `Envelope`, `Body`, `envelope`, `messages::*`, `encode`,
  `decode`, `MAX_ENVELOPE_BYTES`. Nothing touches `router`, `transport`,
  `messenger`, or `handler`. The local-bus machinery is dead weight in every
  Quickring client that links this crate.
- `tokio-seqpacket` carries explicit `macos`/`ios` cfg branches, so it is
  expected to *compile* on Apple targets even though `AF_UNIX SOCK_SEQPACKET`
  is not usable there. **This was not cross-compiled as part of QR-220** — the
  claim here is "no evidence of a build break," not "verified building for
  iOS." Courier's Apple targets should be built once before this is relied on.

**Required follow-up, owned by the messaging architect, before Courier's next
Apple build:** message-kit gains a default-off feature split so the wire layer
(envelope + codec + messages) is consumable without the local-bus runtime, and
this crate depends on it with `default-features = false`. That restores
ADR-0001 §1's intent in full — one wire contract, and no DeviceNix runtime in a
Quickring client — without reintroducing a second copy of the schema. Until
that lands, this crate carries a dependency it does not use.

## Consequences

- One wire contract, one generated copy of it. The drift class that produced
  both `VENDORED.md` deviations is structurally gone: there is no second schema
  to drift.
- `proto/`, `proto/VENDORED.md`, and `build.rs` are deleted. This crate no
  longer needs a protobuf toolchain to build.
- A new wire-compat gate lives at `tests/golden_vectors.rs`: 35 vectors
  vendored byte-for-byte from message-kit's canonical corpus, each of which
  must decode and re-encode identically. Because `prost` drops unknown fields,
  a byte match there is a real schema-equivalence check, not a parser smoke
  test. This crate previously had **no** wire-level test at all.
- **The wire did not move, and that was proven rather than argued.** The same
  suite was run against the pre-refactor vendored types and the post-refactor
  message-kit types, with only its import block differing: 35/35 byte-identical
  both times.
- Dropping `TSubscribe.since_ms` is a zero-byte change, pinned by a dedicated
  byte-level assertion (`t_subscribe_encodes_no_since_ms_field`).
- Inbound frames are now checked against the 1 MiB `MAX_ENVELOPE_BYTES` ceiling
  before parsing. This crate did not enforce it before. No conforming peer can
  hit it — 1 MiB is the protocol's hard limit, not a local policy.
