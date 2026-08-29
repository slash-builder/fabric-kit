# ADR-0002: Quickring is a single, self-contained open standard

**Status:** Accepted (Quickring + DeviceNix, 2026-06-05). DeviceNix sign-off
recorded on DEV-1 and DEV-2 (message-kit reframed as a conforming implementation
that adopts the Quickring envelope as its canonical bus format).
**Date:** 2026-06-05
**Deciders:** Douglas Lockamy (Lockamy Studios); Messaging Architect; DeviceNix /
message-kit owners (adoption sign-off)
**Builds on:** ADR-0001 (the wire contract is the portability boundary)

> **Amendment, 2026-08-29 (CLUS-53) — pointer correction, not a re-decision.**
> This ADR was written on 2026-06-05 and repeatedly names
> `quickring/quickring.me` as the home of the normative spec and the canonical
> `.proto`. **That is no longer where they live.** On 2026-08-22 the spec and
> schema were extracted to **`slash-builder/hearth`** (`quickring.me@53bf891`),
> because a protocol meant to be independently implementable should not live
> inside the consumer marketing site's repo; `quickring.me`'s `main` no longer
> contains a `proto/` directory at all.
>
> | | Then (as written below) | Now (canonical) |
> |---|---|---|
> | Schema | `quickring/quickring.me` `proto/quickring/v1/quickring.proto` | `slash-builder/hearth` `proto/quickring/v1/quickring.proto` |
> | Prose spec | `quickring/quickring.me/docs/protocol.md` | `slash-builder/hearth/docs/protocol.md` |
> | Encryption spec | — | `slash-builder/hearth/docs/encryption.md` |
> | This repo | `quickring/fabric-kit` | `slash-builder/fabric-kit` |
> | message-kit | `devicenix/core` | `slash-builder/message-kit` (own repo; DeviceNix retired into BenixOS / SlashBuilder 2026-08-22) |
>
> The **decision** stands unchanged: one self-contained open standard, owned by
> no implementation; every implementation vendors a pinned copy. Only the
> addresses moved. The body below is left as written (it is the historical
> record); read every `quickring/quickring.me` in it as `slash-builder/hearth`,
> and see § References for the corrected pointers. The protocol's engineering
> name is now **Hearth**; the `quickring.v1` package name and the WebSocket
> subprotocol id are unchanged pending the coordinated rename under **QR-33**.

## Context

ADR-0001 established that Quickring's portability boundary is the *wire
contract*, consumed as a shared `.proto`, not a crate. It left open how the
contract is *owned*. Two framings were weighed:

- **A — Fabric on a co-published base.** Quickring owns the fabric protocol as
  an open standard, layered on a separately-published base message spec
  (envelope, tag/T-R-D grammar, addressing, error model) co-stewarded with
  DeviceNix. message-kit and fabric-kit are conforming implementations.
- **B — One self-contained Quickring standard.** A single spec — envelope/base
  layer *and* fabric layer — that a third party reads end to end. DeviceNix's
  message-kit adopts the Quickring envelope as canonical (no translation).

The deciding factor is what message-kit's envelope serves. The product goal is
maximum platform reach (macOS, Windows, Linux, iOS, Android, Roku, automotive,
hospitality, arbitrary third parties), and the strongest adoption and brand
story comes from one self-contained standard an implementer can read in one
place. We are committing to **B**.

## Decision

Publish **Quickring as a single, self-contained open standard** covering both
the envelope/base layer and the fabric layer (sessions, pub/sub, pairing,
presence). Specifics:

1. **One normative spec**, in `quickring/quickring.me` (alongside
   `docs/protocol.md`), with the `.proto` as the canonical schema artifact and a
   **JSON profile** (QR-31) as a co-equal encoding. protobuf stays the source of
   truth; JSON is a profile of it.
2. **message-kit (DeviceNix) and fabric-kit are conforming implementations** of
   that standard, not owners of it. message-kit **adopts the Quickring envelope
   as its canonical bus format**, which preserves the "same message end to end,
   transport-only swap" property (QR-13, QR-28) with **no translation shim**.
3. **Implementations consume the spec, never each other's code.** fabric-kit
   generates its types from the vendored `.proto` (ADR-0001); the `message-kit`
   crate dependency stays out permanently.
4. **Governance:** Quickring owns and versions the standard. Because the base
   layer now underpins a general-purpose DeviceNix bus, the base layer is run
   with general-bus rigor — a published versioning/compatibility policy and a
   conformance suite — so adopters (including DeviceNix) can rely on it.

## Options Considered

| Dimension | A — Fabric on co-published base | B — Self-contained standard (chosen) |
|-----------|----------------------------------|--------------------------------------|
| Implementer UX | Two specs, two version streams | **One doc, one read** |
| Architectural honesty (today) | High | Requires DeviceNix to cede the envelope |
| "Same message end-to-end" | Preserved (shared base) | **Preserved iff DeviceNix adopts** (committed) |
| Governance | Two owners; base co-stewarded | **One owner, one spec** |
| Versioning | Independent base/fabric | One version; base+fabric churn coupled |
| Brand (QR-27 altitude) | Split | **"Implement Quickring," full stop** |
| Key dependency | DeviceNix co-publishes base | DeviceNix adopts QR envelope as canonical |

**Pros (B):** best adoption and conformance story; cleanest brand; preserves the
end-to-end property without translation; single source of truth.
**Cons (B):** depends on DeviceNix adopting the Quickring envelope for *all* bus
traffic (incl. non-QR); Quickring now governs a format DeviceNix relies on, so
the base layer can't churn casually.

## Trade-off Analysis

B wins on the dimensions tied to the product goal (reach, adoption, brand) and
keeps the prized zero-reframe property — but only because we are committing to
DeviceNix adopting the Quickring envelope rather than translating. That adoption
is the load-bearing dependency: if DeviceNix cannot adopt the envelope wholesale
(e.g. the bus has non-QR constraints the QR envelope can't express), the correct
fallback is **A** (co-published base), which preserves end-to-end via a shared
base without forcing adoption. A is the documented fallback, not a competing
plan.

## Consequences

**Easier**
- One spec for every implementer; Roku/web/automotive/third-party are first-class.
- Strongest brand/positioning ("implement Quickring").
- No translation layer at the DeviceNix box boundary.

**Harder / new obligations**
- Quickring must run the base layer like public infrastructure: a real
  compatibility/versioning policy and a conformance suite, since DeviceNix (and
  others) now depend on it.
- ~~The DeviceNix adoption sign-off is a hard dependency~~ — **recorded
  2026-06-05** (DEV-1, DEV-2). message-kit adopts the Quickring envelope as
  canonical; DeviceNix-local transport concerns (SEQPACKET, peer-creds, fd
  passing) remain DeviceNix-owned beneath the standard.

**To revisit**
- If DeviceNix can't adopt the QR envelope wholesale → fall back to ADR-0001
  Option A (co-published base).

## Action Items

> Paths in items 1 and 5 are superseded — see the 2026-08-29 amendment at the
> top. The standard's home is `slash-builder/hearth`.

1. [x] Stand up the normative standard — **done, and it lives in
       `slash-builder/hearth`** (extracted from `quickring/quickring.me`
       2026-08-22): the envelope + fabric spec (`docs/protocol.md`), the
       encryption spec (`docs/encryption.md`), and the canonical `.proto`
       (`proto/quickring/v1/quickring.proto`). The JSON profile (QR-31) is
       still outstanding.
2. [x] **DeviceNix sign-off recorded 2026-06-05** — DEV-1 and DEV-2 reframed:
       message-kit implements the standard and adopts the Quickring envelope as
       canonical.
3. [ ] Publish the versioning/compatibility policy + a cross-implementation
       conformance suite (protobuf and JSON encodings agree).
4. [x] Reframed: message-kit is a *conforming implementation* of the Quickring
       standard's envelope, not its owner (DEV-1, DEV-2; noted on QR-13).
5. [ ] fabric-kit continues to vendor a pinned copy of the canonical `.proto`
       — **from `slash-builder/hearth`**, not quickring.me. (fabric-kit's
       current pin still predates the move; re-pointing it is tracked with the
       QR-13 re-base, at which point fabric-kit stops vendoring entirely and
       consumes published message-kit.)

## References

- ADR-0001: the wire contract is the portability boundary
- QR-13 (Current = message-kit transport), QR-28 (mesh: same wire, diff
  transport), QR-29 (Fabric Kit), QR-31 (JSON wire profile), QR-27 (positioning),
  QR-33 (protocol publication + the coordinated Hearth rename)
- Hearth spec: `slash-builder/hearth/docs/protocol.md`
  (moved 2026-08-22 from `quickring/quickring.me/docs/protocol.md`)
- Canonical schema: `slash-builder/hearth/proto/quickring/v1/quickring.proto`
- Encryption spec: `slash-builder/hearth/docs/encryption.md`
