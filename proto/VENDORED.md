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
- Upstream ref: _record the quickring.me tag/commit here when the standard is
  first tagged._
