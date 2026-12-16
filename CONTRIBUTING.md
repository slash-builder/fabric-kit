# Contributing to Fabric Kit

Thanks for your interest. Contributions are welcome: bug reports, feature requests, documentation improvements and code patches.

## Quick reference

| Item | Value |
|---|---|
| Licence | Apache-2.0 |
| Sign-off | `git commit -s` (Developer Certificate of Origin) |
| Required approver | A code owner: see [`.github/CODEOWNERS`](.github/CODEOWNERS) |
| CI | GitHub Actions, on every pull request |
| Conduct | [Contributor Covenant 2.1](CODE_OF_CONDUCT.md); reports to `conduct@slashbuilder.com` |
| Security | [SECURITY.md](SECURITY.md); never a public issue |

## Before you start

Open an issue first for substantial design changes: new public API surfaces, breaking changes, new dependencies. Small changes (typos, doc fixes, small bug fixes) can go straight to a pull request.

### Kit-specific invariants

- **Brand-neutrality is load-bearing.** Fabric Kit is the *Quickring* SDK. Anything specific to one product family belongs in that product's own kit; a change that drifts the boundary will be asked to move.
- **The wire contract is not defined here.** The wire types come from [`slashbuilder-message-kit`](https://github.com/slash-builder/message-kit) and the protocol is specified in [`slash-builder/hearth`](https://github.com/slash-builder/hearth). A wire-affecting change needs a matching spec revision first. `tests/golden_vectors.rs` is a byte-exact gate: do not re-bless it to make a test pass.
- **Cryptography is deliberately narrow.** Read the notes in `Cargo.toml` before adding a cryptographic dependency: a new crate appearing in the dependency diff is meant to read as a review red flag, not a routine addition.

## Local development

```sh
cargo build
cargo test
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

The `tests/live_*.rs` suites run against a real Quickring hub and Redis (set `QR_HUB_URL` and `QR_REDIS_URL`; see the header of each file). Without one they skip themselves with a notice, so a green run on a machine with no hub means those suites did **not** run. Set `QR_REQUIRE_HUB=1` to make an unreachable hub a failure instead of a skip.

Requires the Rust version in `rust-version` in `Cargo.toml` or newer. No other system dependency: TLS is pure Rust.

## Code style

- `cargo fmt --all` must produce no diff.
- `cargo clippy --all-targets --all-features -- -D warnings` must pass with zero warnings.
- Public items are documented, and `cargo doc` runs with warnings denied.

## Continuous integration

Every pull request runs formatting, clippy, docs, tests on Linux (x86-64 and arm64), macOS and Windows, the minimum-supported-Rust check, `cargo-deny` (advisories, licences, sources), `cargo-semver-checks`, a hygiene check, and a DCO check. CI has no hub, so the live suites skip there.

## Pull request process

1. Fork the repository and create a branch from `main`.
2. Make your changes and sign off each commit with `git commit -s`.
3. Run the commands above and confirm they pass.
4. Open a pull request against `main` and address review feedback. A code owner must approve before merge.
5. The maintainer merges (squash by default).

## Sign your commits (DCO)

This project uses the [Developer Certificate of Origin 1.1](https://developercertificate.org/).
By adding a `Signed-off-by` line you certify that you wrote the change or have the right to submit it
under the project's licence (Apache-2.0).

```sh
git commit -s -m "your message"      # adds: Signed-off-by: Your Name <you@example.com>
git rebase --signoff main            # add the line to commits you already made
```

Use your real name and a working email address. A check on every pull request fails if any
non-merge commit is missing the line.

Under section 5 of the Apache License 2.0, a contribution you submit is licensed under the same
terms as the project unless you state otherwise. There is no separate contributor agreement.

## Code of Conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). Be kind, assume good intent, and report problems to **conduct@slashbuilder.com**.

## About

Fabric Kit is part of the **SlashBuilder Kit ecosystem**. See the [README](README.md) for the project overview.
