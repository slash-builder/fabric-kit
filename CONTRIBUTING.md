# Contributing to Fabric Kit

Thanks for your interest. Contributions are welcome — bug reports,
feature requests, documentation improvements, and code patches.

## Quick reference

| Item                 | Value                                                |
|----------------------|------------------------------------------------------|
| License              | Apache-2.0 (code) — Quickring trademarks reserved    |
| Sign-off             | `git commit -s` (Developer Certificate of Origin)    |
| Required approver    | A code owner — see [`.github/CODEOWNERS`](.github/CODEOWNERS) |
| Primary CI           | Jenkins (`jenkins.softsurve.com`) — the `Jenkinsfile` runs here |
| Conduct              | [Contributor Covenant 2.1](CODE_OF_CONDUCT.md) — reports to `conduct@lockamystudios.com` |

**Live-hub tests (QR-151).** `.github/workflows/ci.yml` is a mirror for
fork contributors and has no hub/redis sidecar (a real hub image lives in
a private Nexus registry the mirror can't and shouldn't reach — see the
workflow file's header comment). `tests/live_pairing.rs`, `live_roster.rs`,
`live_e1.rs`, and `live_hub.rs` soft-skip there by design; the job log
lists them and posts a `::warning::` annotation so that's visible instead
of a silent green check. **Jenkins is the only CI surface that actually
exercises the live-hub path** — a GitHub Actions green check on a PR does
not mean those suites ran for real.

## Before you start

Open an issue first for substantial design changes — new public API
surfaces, breaking changes, new dependencies. Small changes (typos,
doc fixes, small bug fixes) can go straight to a PR.

### Kit-specific invariants

**Brand-neutrality is load-bearing.** Fabric Kit is the *Quickring*
SDK. Anything Lockamy-/Thunderhead-specific (Sonic Signature,
device-side capability runtime, Conductor patterns) belongs in
Score Kit, not here. PRs that drift the brand boundary will be asked to
move the change to the right kit.

The four primitive surfaces — **topic pub/sub**, **scene state**,
**family graph**, **pairing** — are governed by the public Quickring
protocol specification. Wire-affecting changes need a matching spec
revision.

The 60-second pairing-token TTL
(`pairing::PAIRING_TOKEN_TTL_SECONDS`) is a spec value, not a
configurable knob.

## Local development

```bash
make all           # build + lint + test
make build         # cargo build
make test          # cargo test
make lint          # cargo fmt --check + cargo clippy -D warnings
make fmt           # cargo fmt --all
```

Requires Rust 1.74+. End-to-end tests against a live Current daemon
need Quickring itself; unit tests use an in-memory transport stub and
do not.

Cross-kit Cargo dependencies on `message-kit` and `identity-kit` are
commented out in `Cargo.toml` until those crates have first Nexus
releases — uncomment locally if you need to develop against them.

## Code style

- `cargo fmt --all` — must produce no diff before PR.
- `cargo clippy --all-targets --all-features -- -D warnings` — must
  pass with zero warnings.

## Pull request process

1. Fork the repo and create a feature branch from `main`.
2. Make changes; sign each commit with `git commit -s`.
3. Run `make all` locally and confirm it passes.
4. Push your branch and open a PR against `main`.
5. Address review feedback. The code owner
   (see [`.github/CODEOWNERS`](.github/CODEOWNERS)) must approve before
   merge.
6. The maintainer merges.

## Developer Certificate of Origin

Signing your commits with `-s` attests to the
[Developer Certificate of Origin](https://developercertificate.org/).

## License

By submitting a contribution, you agree it will be licensed under the
[Apache License 2.0](LICENSE).

The names **Quickring**, **Current**, **Courier**, and the QR-mark
visual identity are reserved Lockamy Studios trademarks; see the
README for the trademark note.

## Code of Conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
Report problems to **conduct@lockamystudios.com**.

## About

Fabric Kit lives in the [Quickring](https://github.com/quickring) org
and is part of the **Lockamy Studios Kit ecosystem**. See
[`AGENT.md`](AGENT.md) for design notes.
