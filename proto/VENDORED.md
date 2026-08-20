# Vendored protocol schema

`quickring/v1/quickring.proto` here is a **pinned, vendored copy** of the
canonical Quickring wire standard. It is **not** edited in this repo.

- **Source of truth:** `quickring/quickring.me` → `proto/quickring/v1/quickring.proto`
  (prose spec: `quickring/quickring.me/docs/protocol.md`).
- **Decision:** ADR-0002 (`docs/adr/0002-quickring-as-self-contained-open-standard.md`)
  — Quickring is a self-contained open standard; implementations vendor a pinned
  copy and generate their own bindings rather than depending on each other.

## Refreshing the copy

Pull a **tagged** version of the standard (don't track `main` for releases):

```sh
# from the fabric-kit repo root
cp ../../quickring/quickring.me/proto/quickring/v1/quickring.proto \
   proto/quickring/v1/quickring.proto
make build   # regenerates Rust bindings via build.rs (protox + prost-build)
```

If the copy diverges from the canonical, that is a bug — reconcile to the
standard, never fork it here.

## Pin

- Vendored: 2026-06-05
- Upstream ref: `quickring/quickring.me` tag **`v0`** (2026-06-06)
- **Deviation, 2026-08-18:** re-vendored from `quickring/quickring.me`
  `origin/main` at `73bbdbf` (`feat(protocol): D3 roster-read wire schema —
  TRoster/RRoster at 50/51 (#11)`), not a tag. This breaks the "pull a
  tagged version" rule above deliberately — D3 (`TRoster`/`RRoster`,
  envelope 50/51, `PairingAttestation`, `TransitionAttestation`,
  `ROSTER_RATE_LIMITED`) is merged to `quickring.me` `main` but no new
  `v1`-line tag has been cut yet, and the roster-read client SDK is the E0
  blocker everything downstream depends on
  (`dlockamy/vault: wiki/decisions/d3-roster-read-wire-path.md`). This pull
  also picked up two things that were already on `quickring.me` `main` but
  hadn't previously been vendored here: `DSessionRevoked` (envelope 105)
  and F7's sealing-key fields on `TPairClaim`/`TPairApprove`
  (`new_device_sealing_pubkey`, `new_device_sealing_binding_sig`,
  `sealing_created_at_ms`, `TPairApprove.signed_at_ms`) — the vendored copy
  was stale on those independently of D3, so this brings it fully current
  with `main` rather than cherry-picking just the roster messages. Fields
  this crate doesn't yet populate (the new `TPairClaim`/`TPairApprove`
  fields) are sent empty/zero at the one call site each, which the wire
  itself defines as a valid v1 pairing — see `src/client.rs`'s
  `pair_approve`/`pair_claim_over` for the exact comments. **Re-pin to a
  real tag once a new `v1`-line tag is cut on `quickring.me`**; until then
  this file is ahead of the documented pin by D3 plus those two
  already-landed-but-unvendored items.
- **Deviation, 2026-08-20:** `RVersion.server_version` (field 4) was added
  directly to this vendored copy — NOT yet proposed to `quickring.me`,
  and NOT brought forward from any upstream work (unlike the deviation
  above). Added for the Courier Version/Diagnostics debugging screen
  (DJ-requested, 2026-08-20) so a client can surface the hub's build
  string over the existing `RVersion` handshake message — additive
  singular string, zero envelope-shape change, default-empty on peers
  that don't send it. **Not ratified** — messaging-architect owns the
  `RVersion` wire contract per the QR-142 precedent (`dlockamy/vault:
  wiki/decisions/qr-142-keys-wire-ruling.md`) and must sign off before
  this is proposed to `quickring.me` proper. Flagged prominently in the
  PR that introduced this; matching deviation note added to `quickring/
  hub`'s own vendored copy so both sides of the wire agree. If not
  ratified as written, revert this field rather than leaving it to drift.
