# TEMPORARY, OFF-UPSTREAM VENDOR PATCH — read this before touching anything here

This directory is the real, unmodified `webrtc-sctp` 0.8.0 crate source
(fetched from crates.io, checksum
`7df742d91cfbd982f6ab2bfd45a7c3ddfce5b2f55913b2f63877404d1b3259db` — the
exact same bytes `Cargo.lock` already pins), with **one single-line change**:

`src/queue/pending_queue.rs`, `QUEUE_BYTES_LIMIT` (the `#[cfg(not(test))]`
arm): `128 * 1024` (128 KiB) → `4 * 1024 * 1024` (4 MiB).

## Why this exists

Confirmed identical across every `webrtc-sctp` release from 0.8.0 through
0.17.2 (scoping pass, 2026-09-09): this constant hardcodes the outgoing SCTP
pending-queue byte cap with no feature flag, env var, or builder method to
configure it — it is a private, non-`pub` `const`. A bulk transfer over
`fabric-kit`'s WebRTC data channel (Jellyfin video streamed through
`slash-builder/gateway`'s `qr-stream-bridge` terminator) reproducibly stalls
the instant 131072 (128 KiB) bytes are outstanding, live-verified against
venus with a real 64.6 MB file — see
`slash-builder/gateway`'s `crates/qr-stream-bridge/src/tunnel.rs` module doc
and this same night's verification harness
(`/home/jbot/verify-webrtc-e2e/` on venus) for the byte-for-byte reproduction.

4 MiB, not 128 KiB and not unbounded, because:

- It is 32x the current cap — comfortably above any single real chunk this
  pipeline has ever pushed in one `push()` (observed frame sizes in the live
  venus run topped out in the tens of KB; a whole MP4 `moov`/fragment box
  can run larger, but not multiple-MiB), so a real video session's
  outstanding-unacked-bytes watermark should not realistically re-hit this
  ceiling under normal flow-control draining.
- It stays well below upstream's own `#[cfg(test)]` arm one line above this
  one (128 MiB) — upstream's own test suite already treats "a lot of data
  pushed before anything drains" as the 128 MiB regime; 4 MiB is deliberately
  far short of that, so this patch is not quietly adopting upstream's
  stress-test ceiling as a production default.
- It bounds worst-case per-peer memory growth to ~4 MiB if a peer never acks
  (a misbehaving or malicious remote) — large enough to fix the real
  problem, small enough that this is not an unbounded-queue DoS surface.

**This is a stopgap, not the fix.** The real fix is a multi-session
`webrtc-rs` 0.20+ migration (tracked separately — see
`dlockamy/vault: context/projects/gateway-pm.md`, QR-206 addendum section,
and `slash-builder/fabric-kit`'s own `webrtc` feature notes; file the real
Jira ticket once Atlassian is reachable, per that doc's "Ticket-system note").
Once that migration lands, drop this vendor directory and the
`[patch.crates-io.webrtc-sctp]` entry in `Cargo.toml` that points at it, and
go back to a plain registry dependency on whatever `webrtc`/`webrtc-sctp`
version that migration pins.

## Why a vendored patch instead of an upstream PR or a config option

This is deliberately the narrow, low-risk stopgap, not the architectural
fix. Raising a private hardcoded constant by a config surface upstream is a
reasonable ask for a future PR to `webrtc-rs`/`sctp`, but that is a separate
piece of work from tonight's — not attempted here.

## Do not mistake this for an accidental fork

Nothing else in this crate has been touched. If a `diff` against the real
crates.io 0.8.0 source shows anything beyond the one `QUEUE_BYTES_LIMIT` line
and this file/README addition, that is unexpected and worth flagging, not
silently trusting.

## Why this exists again, byte-identical, in `slash-builder/gateway`

`slash-builder/gateway/vendor/webrtc-sctp-0.8.0-patched/` is the same
vendored crate, duplicated rather than shared. Cargo only honors a
`[patch.crates-io]` table from the *root* manifest of whichever workspace is
actually being built — a `[patch]` section declared here, inside
`fabric-kit`'s own manifest, has no effect when `fabric-kit` is consumed as a
git/path dependency from `gateway`'s workspace (exactly how
`qr-stream-bridge` consumes it). `gateway`'s own root `Cargo.toml` needs its
own `[patch.crates-io.webrtc-sctp]` pointing at its own copy of this source
for the terminator binary that actually runs the venus end-to-end test.
Two small, identical, independently-committed copies (each self-contained,
each buildable from a plain `git clone` with no cross-repo relative path)
beats one copy reached via a fragile path into a sibling checkout that does
not exist the same way in CI, on venus, and on a contributor's machine.
Keep both in sync if the patched constant ever changes again before the
real fix lands; both are deleted together once the `webrtc-rs` 0.20+
migration ships.
