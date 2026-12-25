# Changelog

All notable changes to **fabric-kit** will be documented in this file.

The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Fail closed on unsupported `RVersion.hello_pop_format != 0` in signed Hello.** `connect_signed`, `connect_signed_with_trust`, and `connect_signed_over` return `FabricError::Protocol` before signing or sending `THello` when the hub advertises any `hello_pop_format` other than `0`. Signed connects with `hello_pop_format == 0` and unsigned connects (`connect`, `connect_over`, `connect_with_trust`) are unchanged.
- Dependency gate (default-deny): `slashbuilder-message-kit` 0.2 -> 0.2.1 (drops the build-time `prost-build`/`protox`/`prettyplease` closure); `thiserror` 1 -> 2, `sha2` 0.10 -> 0.11, `chacha20poly1305` 0.10 -> 0.11 and `rand` 0.8 -> 0.10 so each shares one copy with `hpke`, `ed25519-dalek` 3 and `tungstenite`. Internal only; no public API change.
- **`slashbuilder-message-kit` 0.2.1 -> 0.3** (crates.io; on top of the dependency-gate entry above). No change to what this crate sends: the only code edits are the struct literals the new fields break. `catch_up` still sends `since_ms` alone (`TCatchUp.after_message_id` stays absent) and the test hubs answer with `RVersion.hello_pop_format = 0` and `RCatchUp.cursor_applied = false`, which is exactly what 0.2 put on the wire. Inbound is not quite unchanged: message-kit 0.3 refuses a frame whose new field is malformed (it fails closed), where 0.2 skipped the unknown field. Hubs that predate the new fields never send them, so well-formed traffic from an existing hub decodes as before. This crate does not yet act on the new fields (the `(since_ms, after_message_id)` cursor, `RCatchUp.cursor_applied`, `ErrorCode::CatchupCursorInvalid`, `RVersion.hello_pop_format`); that is a separate change.
- **Release note for the next version (source-breaking; 0.2.0, not 0.1.2):** message-kit's types are part of this crate's public API in two places, and both change type with the move to message-kit 0.3. `cargo semver-checks` cannot see either (it does not diff re-exported or foreign types). Cargo treats a 0.x minor as the breaking slot, hence 0.2.0.
  - `fabric_kit::proto::v1` (deprecated) re-exports message-kit's types: a caller who builds `RVersion`, `TCatchUp` or `RCatchUp` as struct literals, or matches `ErrorCode` exhaustively, needs the new fields or a wildcard arm.
  - `RawFrame::kind()` (not deprecated) returns message-kit's `Kind`, which is now the 0.3 `Kind`.
  - Anyone who also depends on `slashbuilder-message-kit` directly and uses its types with this crate must move to message-kit 0.3 at the same time as fabric-kit 0.2.0; with a 0.2 copy beside it, the two `Kind` and `proto::v1` types are different types and will not unify.

### Known limitations
- Plain `ws://` is accepted to any host when no CA pins are configured, so the Hello and any bearer token travel unencrypted. `ws://` is refused when pins are present. Documented under "Transport security" in the README and SECURITY.md; to be tightened (for example a non-loopback `ws://` only on explicit opt-in) in a later release.

## [0.1.1] - 2026-12-19

### Changed
- **TLS 1.3 only by default (`rustls` `tls12` moved behind opt-in feature).** Removed `"tls12"` from default `rustls` features in `Cargo.toml` and added opt-in `tls12 = ["rustls/tls12"]` (off by default). `hub_tls` now rejects TLS 1.2 signatures with `PeerIncompatible::Tls12NotOffered` unless `tls12` is explicitly enabled, preventing Cargo feature unification from re-enabling TLS 1.2 in TLS 1.3-only consumers (`benixos-hearth-host` SR-5). (#64)

## [0.1.0] - first public release (date set when published)

> The crate was developed privately before this release. The entries below are that history, kept as written;
> nothing before 0.1.0 was published to crates.io.

### Changed

- **Published to crates.io as `slashbuilder-fabric-kit`.** The library name is unchanged (`fabric_kit`), so
  `use fabric_kit::...` needs no edit. The wire types come from `slashbuilder-message-kit` 0.2 on crates.io.
- The MSRV is declared (`rust-version`) and tested in CI.

### Added (P0 security review 2026-12-07: SR-2 root-direct enrolment, SR-5 (b) Hello ids)

- **Root-direct roster reads** (SR-2). `EnrolmentPolicy { ChainToRoot, RootDirect }`
  (`#[non_exhaustive]`), `FabricClient::fetch_roster_root_direct` and
  `ClientRoster::root_direct`. Under `RootDirect` an entry is present only if it
  passed every §5.4.5 check **and** its own attestation is v2 and signed
  directly by the effective household authority root; a device approved by
  another member is absent, like an unverifiable one. Existing reads
  (`fetch_roster`, `ClientRoster::new`) are unchanged. Known-device tracking for
  `pair_approve` still learns every chain-verified id.
- **The Hello signer refuses ids outside `[A-Za-z0-9-]`** (SR-5 (b)).
  `connect_signed` and its variants return `FabricError::Protocol` (no new
  variant) before anything is signed or `THello` is sent when the account id or
  the device id is empty, longer than `HELLO_ID_MAX_LEN` (128), or has any other
  byte. `hello_id_ok` is public so callers can validate configuration early.
  Behaviour change only for ids that could never be safe to sign without a
  context string (a space above all); hub-minted UUIDs and account ids such as
  `lab-1` and `home-1` pass.

### Changed (review round 8 sixth verification)

- **`FilePinStorage` refuses a given path that passes through a symlink in a
  directory others can write** (S1). Resolving once per storage object did not
  stop a *restart* from resolving the same given path again: whoever could write
  the directory holding a symlink on the path could repoint it at another
  directory the user owns and so wipe or roll back the pins. The given path is
  now walked component by component at open; a symlink in a directory that is
  group- or world-writable (except sticky root-owned), or owned by another
  non-root user, refuses the path. A symlink in a directory only the user or
  root can write is fine. **Any `..` in the given path is refused.**
- **The walk follows symlink chains** (S1-bis): the store path is resolved by
  hand, component by component, and **every symlink the kernel would follow, at
  any depth** (also those inside another link's target) is checked: its holding
  directory must be owned by the user or root and not group- or world-writable
  (sticky root-owned is fine), and the link must be owned by the user or root.
  More than 40 links is refused (no hang on a loop); any `..` in the given path
  or in a link target is refused; the result is cross-checked against
  `canonicalize`.
- **SOURCE-/BEHAVIOUR-BREAKING: `connect_signed` / `connect_signed_over` fail
  with the new `FabricError::HelloChallengeMissing` when the hub sends an empty
  challenge** (C3). They used to fall back silently to a bearer-only Hello, so a
  client that was asked to sign could not tell it had not been. Every hub of
  this protocol issues a 32-byte challenge; use `FabricClient::connect` for a
  session that is meant to be bearer-only. One new variant on the (not
  `#[non_exhaustive]`) `FabricError`.

### Changed (follow-ups to the L1 key pinning, review round 8 fourth verification)

- **SOURCE-BREAKING: `PinStorage::is_durable` has no default.** It used to
  default to `true`, so a custom backend that dropped writes or kept them in
  memory counted as durable without saying so (Q2). Every `impl PinStorage` must
  now answer it; say `true` only for storage that survives a reboot.
- **`FilePinStorage` refuses a volatile filesystem** (tmpfs, ramfs: `/tmp`,
  `/run`, `/dev/shm` on many systems) with `PinStoreError::VolatileFilesystem`,
  on open and on write, because it would lose every pin at reboot (Q2). The
  named opt-in for tests is `FilePinStorage::unsafe_allow_volatile_filesystem`.
  Linux only (`/proc/self/mountinfo`); elsewhere nothing is detected. **Any
  caller or test that keeps a store under `/tmp` needs the opt-in or a real
  directory.**
- **`FilePinStorage` checks ownership, symlinks and ancestors** like ssh
  `StrictModes` (Q3): the store file and directory must not be symlinks and must
  be owned by the current user; every ancestor must be owned by the user or
  root and not group- or world-writable (a sticky root-owned directory such as
  `/tmp` is fine). A store under a group-writable ancestor (for example a home
  directory on a system with `umask 002`) is now refused.
- **The store path is resolved once** (Q3-bis): every symlink above the given
  path is followed at that moment, and every later open, lock, read and rename
  uses only the canonical result, so a symlink higher up cannot be repointed
  after the checks. `..` below the existing directory is refused. A group-writable
  store location is refused with a message that names the group (from
  `/etc/group`, else the gid alone) and the fix; the literal ssh rule is kept
  (no private-group exception). The SDK picks no default location: use a private
  directory such as `~/.local/state/<app>/`.
- **`PinBook::filter_roster` is crate-private** (Q1); `check_roster` stays public.
  Pins are recorded only from rosters this client verified itself.
- **Containers (Q2):** a provider's store must be on a mounted volume; a warning
  is logged when it is on an `overlay` filesystem. Where `/proc` is unavailable
  the volatile check detects nothing.
- **`seal_to_devices` only checks pins, never records one** (Q1): a hand-built
  entry for a device this client has no pin for is refused ("fetch the roster
  first") instead of being wrapped to and permanently pinned. New
  `PinBook::check_roster` and `PinChecked`. **The roster passed to
  `seal_to_devices` must have come from `fetch_roster` on the same client.**

### Added

- **Receiver key pinning (device-lifecycle stage L1; S1 ruling 5, 2026-11-26).**
  A receiver pins each device id to the first keys (identity, sealing, a
  sequence number reserved for L2) it verified against the household root, and
  refuses a roster that serves different keys for a pinned id. Closes the
  review round 7 R1-bis residual (a hostile hub that omits an existing device from
  the roster an approver sees) for every device that has seen the honest entry
  once; the condition for merging #48. No wire change and no authority: a
  mismatch is refused, logged once, and surfaced as a typed error naming the
  device. New module `pin_store` (`PinBook`, the `PinStorage` trait with
  `FilePinStorage` and `MemoryPinStorage`, `PinMismatch`, `first_use_rule`, the
  version-1 file format). Pins are recorded on every verified fetch
  (`FabricClient::fetch_roster`, the frame authenticator), and the same filter
  applies to frame senders, to wrap targets (`seal_to_devices`), and to the
  approver (`pair_approve` refuses a pinned id). **Grandfathering:** trust on
  first use against a roster verified to the root; the whole rule is
  `pin_store::first_use_rule`. **An in-memory book restores the R1 hole after a
  restart**: wire a persistent one (`FabricClient::with_pin_book`,
  `FrameAuthenticator::with_pins`, `FilePinStorage` or your own `PinStorage`).
  **API (additive):** `AuthError::PinMismatch`, `AuthError::PinStore`,
  `FabricError::DeviceIdPinned`, `FabricError::PinStore`, `RosterSource::pins`
  (defaulted). **Behaviour change:** a device whose roster key changes under
  the same id is now refused, where the authenticator used to pick up the new
  key (`a_rotated_roster_key_is_picked_up...` is now
  `a_changed_roster_key_is_refused_by_the_pin_...`); rotation needs the signed
  record of a later stage. Needs Rust 1.89 for `FilePinStorage` (`File::try_lock`).

### Changed (review of the L1 pinning, review round 8)

- **`pair_approve` refuses to run on an in-memory pin book** unless the caller
  opts in by name (`PinBook::in_memory_unsafe_for_approvals`, or
  `unsafe_allow_approvals_without_persistence`). An approver on an in-memory
  book has forgotten every device after a restart, which is the state the R1
  omission attack needs. It returns `FabricError::PinStore(PinStoreError::NotDurable)`
  before anything is asked or signed. A book is durable when its `PinStorage`
  says so (`PinStorage::is_durable`, default `true`; `MemoryPinStorage` says
  `false`). **Every approver must now wire a persistent book
  (`FabricClient::with_pin_book`) or opt in.**
- **One book per client and authenticator.** `FrameAuthenticator::with_pins`
  refuses (`PinStoreError::BookMismatch`) a book that is not the roster
  source's own (a `ClientRoster` hands the authenticator its client's book), so
  a persistent book given only to the authenticator can no longer leave the
  client's approvals and wraps on an in-memory one. Install the book on the
  client first, then build the authenticator over that client.
- **`seal_to_devices` refuses a list that names a device id twice** and keeps
  an entry only if its own keys agree with the pin (P1: `[attacker, genuine]`
  used to wrap the content key to the attacker too).
- **A non-zero pin sequence number is refused** when a store is read and never
  wins a merge (P2): only the signed record of L2 may justify one.
- **`FilePinStorage` refuses a store file or directory that group or others
  can write** (Unix), creates its directory `0700`, and removes leftover temp
  files under the lock (P5). `reset_trust` now documents that every process
  using the store must be stopped first (P4).
- **v1-attested devices** are dropped from `fetch_roster` and refused as
  content-key grantors (`GrantorAuthority::RosterVerified` needs a verified
  sealing key) (V2).

### Changed

- **The v1 pairing format is switched off (S1 ruling 10, 2026-11-26).**
  `FabricClient::pair_approve` no longer signs the pre-F7 bare-key approval:
  a `PairClaimNotice` with `sealing: None` (a claim with no sealing key, or one
  whose sealing key a hub stripped) returns the new
  `FabricError::PairingFormatRetired` before anything is signed or sent, with a
  message that tells the user to update the device being paired and pair again.
  The v2 path is unchanged. `pair_claim` / `pair_claim_over` were already v2
  only (a test now pins it). v1 *verification* is untouched: devices paired in
  the v1 era still appear in a verified roster (identity key, no sealing key,
  not a frame sender, not a wrap target, as since review round 6 F2); re-pair them.
  **API:** one new variant on the (not `#[non_exhaustive]`) `FabricError`,
  which a caller with an exhaustive `match` must handle; none of the known
  consumers matches the enum exhaustively. Needs a hub that rejects v1 claims
  to be complete, but works against
  any hub.

### Fixed

- **review round 6 review of the S1c layer (all inside the unreleased S1c work).**
  F1: `pair_approve` refuses a `new_device_pubkey` that is not 32 bytes on both
  the v1 and v2 branches (a v1 approval signs the claimed bytes verbatim with
  no context string, so it was a frame-signing oracle); an honest 32-byte v1
  claim is still approved. F2: the frame authenticator accepts only senders
  with a v2 attestation (a verified sealing key), and `verify_roster` denies
  every copy of a duplicated `device_id`. F7: the replay memory has a
  per-sender share under the global bound (`AuthConfig::replay_per_sender`,
  default half; `AuthError::SenderReplayQuota`). F9: no overflow on hub- or
  signer-controlled timestamps. F11: roster refetches are single-flight, and
  the timestamp checks run before any roster work. F12: nonces are kept for 2
  windows plus 1 ms (a frame stamped a full window ahead could be accepted
  twice at exactly +240 s). F5: the docs say revocation means key *removal*
  and nothing user-facing removes a key yet. No wire change.

### Added

- **S1c: sender authentication inside the seal (layer B of the Hearth
  sender-authentication design), all additive.** The sender signs; the
  receiver verifies against the verified roster.
  `FabricClient::publish_signed_typed_no_retain` seals a frame with `flags`
  bit 1 and a `qr-frame-sig-v1` Ed25519 signature (header, topic, sender,
  timestamp, `sha256` of the content) by the device identity key.
  `Subscription::open_authenticated` runs the ten receiver checks of
  `frame_sig` in a fixed order (sealed, own topic, live, seal opens, signed,
  not me, sender in the verified roster, signature, +/-120 s window,
  `(sender, nonce)` replay cache), one typed `AuthError` per step, and returns
  an `AuthenticatedDelivery` carrying the sender whose signature verified. New:
  module `frame_sig` (`FrameAuthenticator`, `RosterSource`, `ClientRoster`,
  `AuthConfig`, `encode_signed_frame`), `Subscription::next_with_origin` +
  `DeliveryOrigin` (the `retained` bit `Delivery` does not carry). Unchanged:
  `open_strict`, `decrypt_if_sealed`, `decode_frame*` (which still **deny**
  bit 1, so an un-upgraded reader fails closed on a signed frame: do not send
  one toward a reader that has not been upgraded). Needs a spec amendment
  (QRE1 `flags` bit 1, a new section, an Appendix A row) before it is a
  protocol feature. Live tests: `tests/live_hearth_signed_frames.rs`; the S1a
  `#[ignore]`d marker is now `sender_check_plugs_in_at_open_authenticated`.

- **S1d: the Hearth provider** was developed as a separate, unpublished workspace crate stacked on S1c. It is not part of this repository's public tree; the SDK crate is unchanged by it.

- **S1a: SDK primitives for the Hearth provider (Hearth plan), all additive.**
  `FabricClient::publish_encrypted_no_retain` and
  `publish_encrypted_typed_no_retain` (sealed AND `EPHEMERAL`; the existing
  `publish_encrypted*` stay retained); `FabricClient::catch_up` (`TCatchUp`,
  returns `CatchUp`); `Subscription::open_strict` (refuses unsealed and
  untyped frames with `StrictOpenError`; `decrypt_if_sealed` is unchanged and
  still passes unsealed deliveries through); and `FabricClient::raw_frames`
  / `RawFrameChannel` / `raw::RawFrame` (a caller-framed envelope written to
  the hub session and its replies read back, byte for byte, request kinds
  allow-listed to `TPublish`). Tag partition and carriage rules: see the
  `raw` module docs. Live tests: `tests/live_hearth_sdk_primitives.rs`.

  **One observable change:** the SDK now allocates its own session tags from
  `0x8000_0000..=0xFFFF_FFFF` (it counted up from 1). Tags are opaque
  correlation ids the hub echoes, so a conforming hub is unaffected; the
  value shows up in `WireEvent::tag`. The lower half is reserved for raw
  callers (message-kit's `Router` counts from 1).

- **§6.5 inner `payload_type` marker for sealed frames (Q3/D4,
  the maintainer ruling, 2026-09-06) —
  `encode_frame_with_payload_type`/`decode_frame_with_payload_type` in
  `payload.rs`, plus the new `FabricClient::publish_encrypted_typed` (takes a
  `payload_type`) and `Subscription::decrypt_if_sealed` surfacing
  the REAL inner type on the returned `Delivery` instead of echoing the
  `qr.seal/box` sentinel through unchanged.** Every encrypted frame's outer
  `payload_type` stays the `qr.seal/box` sentinel (P22, unchanged — still
  denies the hub traffic-class analysis); the new functions carry a
  length-prefixed inner marker (`payload_type_len (u8) ‖ payload_type_utf8
  ‖ inner payload bytes`) *inside* the AEAD ciphertext, using the
  previously-reserved `flags` bit 0 (`FLAG_INNER_PAYLOAD_TYPE`) this crate
  already validated as reserved-but-unmasked. `encode_frame`/`decode_frame`
  are both unchanged and remain the legacy (bit-0-clear) path, and
  `FabricClient::publish_encrypted` keeps its existing signature and its
  legacy (bit-0-clear) frames — everything here is an additive sibling, not a
  breaking change to any of them. Golden vectors
  cover both directions with the flag set and clear
  (`payload::tests::inner_payload_type_round_trips_when_flag_bit_is_set`,
  `payload::tests::legacy_frame_decodes_with_no_inner_type_exactly_as_today`).

  **Mixed-version hazard (read before using `publish_encrypted_typed`).**
  Published fabric-kit up to 0.1.30 passes `flags` bit 0 through without
  stripping the new inner header: an older reader that calls plain
  `decode_frame` (or `decrypt_if_sealed`) on a typed frame gets the plaintext
  with the inner header (`payload_type_len ‖ payload_type`) still prefixed,
  with no error. The hub's 7-day catch-up replays retained frames, so such a
  reader shows the garbage on catch-up too. Receive-side support (this
  release's `decrypt_if_sealed`) must reach every reader first; Courier
  should switch to `publish_encrypted_typed` one release later. Until then,
  `publish_encrypted` (legacy, bit-0-clear frames) is safe for all readers.

- **`FabricClient::publish_no_retain`.** Additive sibling of
  `publish` that sets `TPublish.no_retain = true` — the hub still
  delivers the frame live but must not retain it in the 7-day catch-up
  store. Motivated by the gateway's stream-relay: WebRTC
  signaling frames (`"signal"`-typed publishes) embed LAN topology and
  public IP and must never sit in catch-up per a security review
  ruling. `publish`'s own signature and behavior are unchanged (`no_retain`
  stays unset/`false` for it).

- **§5.6 key-admission exchange — new `key_admission` module, plus
  `FabricClient::request_content_key_admission`/`reply_to_key_request`.**
  The `qr.view/invoke /keys/request` ↔ `qr.view/reply` wire exchange
  (`hearth: docs/encryption.md` §5.6) that carries a §5.7
  `ContentKeyGrant` between two real devices is now live end to end,
  verified against a real hub and real Redis
  (`tests/live_key_admission.rs`): device B publishes a request to the
  account broadcast topic, device A parses it, fetches and verifies B's
  roster entry (§5.4.4 fetch-before-wrap), and replies with a real signed
  grant to B's device topic; B parses the reply and unwraps it, recovering
  the exact content key A held. No envelope or payload-family change — this
  rides the existing `qr.view/*` `payload_type` convention already live in
  the gateway's remote-invoke path.

  **§5.6's "not automatic" rule: the type closes the easy failure modes,
  corrected 2026-09-05 to stop overclaiming the rest.** An earlier version
  of this entry said the rule is "enforced structurally, not just in
  prose" — a security review correctly called that out as overstated.
  What's actually true: `reply_to_key_request` takes a
  `key_admission::GrantAuthorization` with no bare `bool` and no
  convenience third variant — `RecentSelfApproval { approved_at_ms }` is
  checked against this device's own clock and rejected outright if the
  bounded window (5 minutes, `SELF_APPROVAL_WINDOW_MS`) has lapsed, real
  code enforcement. `HumanConfirmed` is a unit variant whose `validate()`
  is unconditionally `Ok(())` — **nothing in this crate verifies a human
  confirmation actually happened**; constructing that variant is the
  caller's unchecked assertion that it did. The type prevents an
  *accidental* bypass, not a caller that deliberately skips the real
  confirmation UI. See `key_admission.rs`'s own doc comment for the exact
  boundary.

  **Named, not silently assumed, caller responsibilities:** idempotency
  (§5.6's "a replayed key request resolves to the original grant instead of
  producing a second wrap") has no server-side dedup here — this is
  client-side SDK code with no state to check a `request_id` against — so
  it is the grantor's own caller's job, matching this crate's existing
  "state ownership is the caller's job" convention
  (`sealing.rs`/`roster.rs`). Fetch-before-wrap (§5.4.4) is likewise the
  caller's job, unchanged from `seal_to_devices`'s existing contract.

  `content_key.rs`'s module doc updated: it previously said the §5.6
  exchange "does not exist anywhere in `client.rs` yet"; it now points at
  `key_admission` and states plainly what is real (the end-to-end wire
  path) versus what remains the caller's (idempotency).

### Changed

- **This crate no longer vendors the `quickring.v1` schema or
  generates its own envelope types.** `proto/`, `proto/VENDORED.md`,
  `build.rs`, and the generated `proto::v1` module are deleted;
  `message-kit` owns the one canonical copy and this crate consumes it
  through `message_kit::messages::*`, `Envelope`, `Body`, and
  `{encode, decode}`. There is no protobuf toolchain in the build anymore
  (`protox`/`prost-build` are gone) and no direct `prost` dependency.
  See ADR-0007, which amends ADR-0001 §1 and ADR-0002 §3.

  **The wire did not move, and it was proven rather than argued.** A new
  gate at `tests/golden_vectors.rs` pins 35 vectors copied byte-for-byte
  from message-kit's canonical corpus; each must decode and re-encode
  byte-identically. Because `prost` drops unknown fields, a byte match
  there is a real schema-equivalence check, not a parser smoke test. The
  suite was run against the **pre**-refactor vendored types and the
  **post**-refactor message-kit types with only its import block differing:
  **35/35 identical both times.** This crate previously had no wire-level
  test at all.

  This is **not** the planned package rename — the protobuf package is still
  `quickring.v1` and `WIRE_PROTOCOL` is still `"quickring.v1"`.

  The vendored copy had already drifted from canonical in two places, both
  worth zero bytes on the wire and both now resolved:
  `RVersion.server_version` (field 4), added here unratified on 2026-08-20
  and since ratified upstream with identical number and type; and
  `TSubscribe.since_ms` (field 2), retired and `reserved` upstream by
  the retirement of `since_ms` but still declared here.

- **`TSubscribe.since_ms` is gone.** A subscription is always
  forward-only; catch-up across a gap is `TCatchUp`'s job alone. The one
  call site passed `since_ms: None`, so the field was never encoded —
  removing it is a zero-byte change, pinned by
  `t_subscribe_encodes_no_since_ms_field`.

- **Inbound frames are now checked against the 1 MiB `MAX_ENVELOPE_BYTES`
  ceiling before parsing.** This crate did not enforce the frame ceiling
  before; `message_kit::decode` does. No conforming peer can hit it — 1 MiB
  is the protocol's hard limit, not a local policy.

### Deprecated

- **`fabric_kit::proto::v1`** — kept as a re-export shim over message-kit's
  canonical types so existing `fabric_kit::proto::v1::*` imports keep
  resolving, and **removed at the planned package rename**. It was public API, and this crate
  was already consumed as `fabric-kit = { version = "0.1" }`;
  deleting the path outright would have been a breaking change inside a
  semver-compatible range, which cargo would have resolved into
  downstream crates with no version signal. Migrate to
  `message_kit::messages::*` / `message_kit::{Envelope, Body}` — prefer the
  `messages` façade, whose paths survive the planned package rename.

### Known issue

- `message-kit` currently ships the wire layer and the `AF_UNIX
  SOCK_SEQPACKET` local-bus runtime in a single crate, so `tokio-seqpacket`
  is now an unconditional transitive dependency here **and is entirely
  unused** — this crate touches none of message-kit's `router`,
  `transport`, `messenger`, or `handler`. This is the reduced form of the
  cost ADR-0001 §1 warned about. The owed fix is a default-off feature
  split in message-kit plus `default-features = false` here (ADR-0007).
  The message-kit migration did not cross-compile for Apple targets; `tokio-seqpacket` carries
  explicit `macos`/`ios` cfg branches so no break is expected, but that is
  "no evidence of a break," not a verified iOS build.

### Security

- **E0's live seal path was unauthenticated: anyone who could read
  a household's roster could put a content key of their choosing onto any
  device in it.** `src/seal.rs`'s `seal_to_devices` emitted a bare
  `enc ‖ ct` HPKE blob with **no grantor signature**, an **empty `aad`** (so
  no household binding — a blob could be moved between accounts), and an
  `info` of `"qr-seal-v1" ‖ hex(key_id) ‖ device_id` that **omitted the key
  epoch** and did not match `encryption.md` §5.7. HPKE `mode_base` gives no
  sender authentication, and a device's X25519 sealing public key is public
  roster data, so forging an acceptable "sealed key" required nothing
  secret. `FabricClient::unwrap_content_key` accepted such a blob after a
  single HPKE open, with no signature check, no grantor resolution, and no
  split-brain check — a content-key substitution attack that hands the
  attacker the key the victim then encrypts everything under.

  **`src/seal.rs` has been deleted, not deprecated and not feature-gated.**
  A flag would have left a fail-open path compiled in and reachable by any
  caller who picked the wrong function. E0 now routes entirely through
  `src/content_key.rs`, which already implemented the byte-exact §5.7
  `ContentKeyGrant` record and all seven §5.8 verification steps but had
  zero callers. Every sealed key is now signed by the grantor over
  material that includes the recipient's device id and sealing public key,
  bound to the household through the HPKE `aad`, and bound to
  `(key_id, epoch)` through the HPKE `info`.

  Breaking, with no compatibility path (deliberate — the old format is not
  safe to accept):
  - Removed: the `seal` module and its `seal_to_devices`,
    `HouseholdContentKey`, `SealRequest`, `SealResult`, and
    `WrappedContentKey` re-exports.
  - `FabricClient::seal_to_devices` now takes
    `(&DeviceKeypair, &SymmetricKey, key_id, epoch, &authority_root_pubkey,
    &[VerifiedRosterEntry])` and returns `RosterSealResult`, whose
    `sealed: Vec<SealedContentKey>` carries serialized §5.7 `grant_bytes`.
  - `FabricClient::unwrap_content_key` now takes
    `(&[u8], &SealingKeypair, Option<GrantorAuthority>, Option<&SymmetricKey>)`
    and returns `SymmetricKey`. It derives `account_id` and
    `recipient_device_id` from the client's own session rather than from
    arguments, so a caller cannot accidentally verify against wire-supplied
    values. Passing `None` for the grantor denies (§5.8 step 3).
  - New `GrantorAuthority` enum names the two ways a recipient can establish
    a signer's authority: `RosterVerified(&VerifiedRosterEntry)`, or
    `AuthorityRoot([u8; 32])` for the household authority root itself. The
    second variant is required, not a loophole: `roster::verify_link` treats
    the authority root as the value that *terminates* an approver chain, so
    the root can never appear as a `VerifiedRosterEntry` — and device-0
    sealing to a newly paired device is E0's most common shape. Without it,
    callers would have had to hand-construct a `VerifiedRosterEntry` (all
    fields public) to get anything to verify, which is strictly worse.

  Also strengthens **P12** ("no content key wrapped to device-0"): it is now
  enforced on key identity (`ed25519_pubkey == authority_root_pubkey`)
  rather than a `device_id == "0"` string comparison that a UUID-minting hub
  never satisfies, so the old check was very nearly vacuous.

  Proven by `content_key.rs`'s
  `a_forger_holding_only_public_roster_data_cannot_seal_a_key`,
  `p12_the_authority_root_is_never_a_wrap_target`,
  `fan_out_records_are_not_interchangeable_between_devices`, and — live,
  against a real hub — `tests/live_roster.rs`'s
  `roster_read_after_v2_pairing`, which now asserts both that a correctly
  signed record opens and that an unresolvable or wrong-root signer denies.

  **Not closed by this change:** fetch-before-wrap remains unenforced on the
  *grantor* side. `VerifiedRosterEntry`'s fields are public, so a caller can
  still wrap a real content key to a sealing key it never verified,
  disclosing that key to whoever holds the private half. The recipient side
  is now closed; the grantor side is a type-shape property and is still a
  caller obligation. See `tests/live_roster.rs`'s
  `fetch_before_wrap_enforced`.

- **`DSessionRevoked` was silently dropped, so revocation never
  propagated to the client.** The hub's revocation push is untagged (it
  answers no request), so it fell through `dispatch`'s generic
  tagged-reply arm, matched no pending tag, and was discarded with a
  `tracing::debug!("reply for unknown tag (ignored)")`. A device whose
  credentials had been revoked — by an owner explicitly removing it, or by
  its registration being replaced — carried on publishing, subscribing, and
  holding household content keys as though nothing had happened. Any
  request already in flight when the push arrived sat until the 10s request
  timeout and then reported a misleading `Timeout`.

  `dispatch` now handles `DSessionRevoked` explicitly and fails closed:

  - The revocation is **latched** (never cleared) in a
    `watch::Sender<Option<SessionRevocation>>` on the connection's `Shared`
    state, so it cannot be raced away by a later frame.
  - Every request on the connection is refused from that moment, enforced
    in `Core::request_tagged` — the single choke point every request-shaped
    method passes through — rather than at each call site, so no future
    method can forget to check. Refused requests never reach the wire.
  - In-flight waiters (`pending`, `pending_pair_setup`,
    `pending_pair_events`) are failed immediately with the new
    `FabricError::SessionRevoked { reason, revoked_at_ms }` instead of
    timing out.
  - Open delivery streams are ended (`subs`/`pending_subs` cleared), so a
    subscriber's `next()` resolves to `None` rather than blocking forever
    on a session that will never deliver again.

  `FabricError::SessionRevoked` is deliberately distinct from
  `NotConnected`: a dropped connection invites a retry, a revoked session
  must not.

  New public API: `SessionRevocation`, `SessionRevokeReason`,
  `FabricClient::revocation()` (latching snapshot) and
  `FabricClient::watch_revocation()` (awaitable, for a supervising task that
  drops held content keys when the session dies). An unrecognized reason
  code maps to `SessionRevokeReason::Unknown` and is still a revocation —
  a newer hub naming a cause this build has not heard of must never read as
  "not revoked".

  Caveat worth stating plainly: `revocation()` returning `None` means no
  revocation has been *observed*, not that the session is definitely still
  valid. A revocation the hub cannot deliver is unobservable by
  construction. Regression tests:
  `session_revoked_fails_the_in_flight_request_and_is_observable`,
  `every_request_after_revocation_fails_closed`,
  `revocation_ends_open_subscription_streams`,
  `watch_revocation_fires_on_revocation`,
  `an_unrecognized_revoke_reason_is_still_a_revocation`.

- **`pair_approve` signed an attestation over a sealing key whose
  claim-time binding it never verified.** `DPairClaim` relays the claiming
  device's X25519 sealing key together with `binding_sig`, the claimant's
  own cross-signature over it (§3.2's `qr-sealing-binding-v1`). Nothing in
  the pairing flow checked that signature — the field's own doc comment said
  so — so the approver put its identity signature on a v2 attestation
  covering a sealing key it had never established belonged to the claiming
  device. A relaying hub can rewrite `x25519_pubkey` in transit; it cannot
  forge `binding_sig` without the claimant's identity private key, so the
  substitution was always *detectable*, but the only thing looking was a
  roster reader much later, and the only thing standing between the
  substitution and a signed household credential was a human comparing
  fingerprints.

  `pair_approve` now calls the new
  `PairClaimNotice::verify_sealing_binding()` **before it signs anything**
  and refuses on failure — the enforcement point, not an advisory helper a
  caller might skip. A v1 (pre-F7) claim carrying no sealing material passes
  trivially, because there is no binding to check and that absence is
  already visible to the caller as `sealing == None`; it is not a silent
  pass for a claim that *does* carry sealing material.

  Also adds `PairClaimNotice::fingerprint()`, which returns the §5.5 **v2**
  fingerprint (over identity *and* sealing key) for a claim with sealing
  material and the v1 identity-only rendering for one without. Provided so
  an approving UI cannot accidentally render a fingerprint that omits the
  sealing key — and would therefore compare equal on both screens even
  after a substitution. The signature check is the machine's defence; this
  is the human's, and they are now independent.

  Regression tests: `a_hub_substituted_sealing_key_fails_the_binding_check`,
  `pair_approve_refuses_to_sign_an_unverifiable_binding`,
  `a_binding_signed_by_a_different_identity_fails`,
  `a_tampered_created_at_ms_fails_the_binding_check`,
  `malformed_binding_material_denies`,
  `the_approve_fingerprint_covers_the_sealing_key`,
  `a_v1_claim_with_no_sealing_material_has_no_binding_to_check`,
  `an_honest_claim_binding_verifies`.

### Fixed

- **`publish_encrypted` gated on a `qr.view/*` topic prefix that
  the hub's own topic grammar (the hub's `topic` module) does not
  recognize, so every E1 publish through this SDK failed `TOPIC_INVALID`
  against a real hub, live-confirmed.** The gate was also mislabelled as
  "P22" — P22 is only the unconditional `qr.seal/box` `payload_type`
  sentinel stamp, which is unchanged and correct. Per the maintainer's
  ruling: E1
  sealing is payload-layer and topic-orthogonal, so `publish_encrypted` now
  performs no topic validation of its own — a sealed frame rides any topic
  the hub's own grammar accepts (`account/<id>/{broadcast,feed,device/<dev>}`,
  `dm/<a>/<b>`), and the hub remains the sole topic validator. Breaking:
  `publish_encrypted` no longer returns `FabricError::Protocol` for a
  non-`qr.view/*` topic (it now attempts the publish and surfaces whatever
  the hub itself decides, same as `publish`). Proven live:
  `tests/live_e1.rs`'s `e0_then_e1_round_trip_over_the_live_hub` now
  exercises the real, high-level `publish_encrypted` → `decrypt_if_sealed`
  path end to end between two independently connected devices over a real
  hub (previously it could only prove the lower-level primitives, since the
  high-level entry point could not reach the wire at all).

- **`pair_claim`/`pair_approve` were sending empty F7 sealing-key
  fields and signing only v1 attestation material, so no live-paired device
  could ever be an E0 seal target.** `pair_claim`/`pair_claim_over` now mint
  an X25519 [`SealingKeypair`] at `TPair(CLAIM)` time and cross-sign it with
  the device's own identity key (`sealing::cross_sign_sealing_key`,
  §3.2's `qr-sealing-binding-v1`); `pair_approve` now signs
  `attestation::sign_attestation_v2` whenever the claim it is approving
  carried a sealing key — which, through this SDK, every claim now does.
  `PairCredentials` gained a `sealing_keypair` field so the claiming device
  can persist and later use the key it minted (breaking: `PairCredentials`
  no longer derives `Debug`/`Clone` — it hand-implements both, redacting
  every secret field, since `SealingKeypair` deliberately implements
  neither). `pair_approve`'s signature changed from taking a bare
  `claimed_pubkey: &[u8]` to the full `&PairClaimNotice`, which now also
  carries `new_device_id` and the relayed sealing material — both needed to
  decide and build the correct (v1 or v2) attestation.
  Also corrects `sealing::cross_sign_sealing_key`'s signed material per the
  2026-08-18 security sign-off §4 ruling: it now binds
  `identity_pubkey ‖ sealing_pubkey ‖ created_at_ms` and drops `device_id`
  (which the claiming device cannot have at `TPair(CLAIM)` time — the hub
  mints it in response to that very message). Proven live against a real
  hub: `tests/live_pairing.rs`'s `full_pairing_flow_via_the_sdk` pairs a
  real device and verifies the wire-relayed binding signature under
  `sealing::verify_sealing_key_cross_signature`.

- **`pair_claim_over` had no heartbeat, so a claimed pairing session
  could be idle-closed by the hub before a human approved it.** Confirmed
  live 2026-08-14 against production (a test account): the
  hub's idle-close is 90s, but a gateway's enrolment code waits up to
  `APPROVAL_TIMEOUT` (120s) for approval on `PendingPairing::wait_for_result`
  — and unlike `connect_over`, `pair_claim_over` never spawned the 30s
  `TPing` heartbeat that keeps every other connection flavor alive, so any
  approval taking longer than 90s was structurally guaranteed to be killed
  out from under the waiting claimant. `pair_claim_over` now spawns the same
  heartbeat right after the claim succeeds, and stops it cleanly (a
  `Weak`-checked liveness marker on `PendingPairing`) once the pairing
  outcome resolves or the connection drops — it does not outlive the pairing
  attempt. Regression tests:
  `pair_claim_over_sends_heartbeat_before_approval_window_elapses` and
  `pair_claim_over_heartbeat_stops_once_pairing_resolves`.

### Added

- **the SDK wire-tap + the debug pane's envelope log.**
  `FabricClient::wire_events()` returns a `WireTap`: a diagnostics stream of
  every envelope in and out as `WireEvent { seq, direction, kind, tag, time_ms }`
  — metadata only, never payload bytes, so the no-wire-types-in-the-API rule
  holds. The tap **replays the connection's earliest events** (the handshake)
  from a bounded backlog before following live traffic, with seq-based dedupe.
  Bridged to Dart as `Agent::wire_log` (StreamSink) and rendered in the agent's
  debug pane as the raw envelope log (direction arrow, type, tag, timestamp,
  newest at bottom). Unit test covers handshake replay + live publish events.

- A v0 Flutter agent app shell lived in this repository's private history under `examples/agent/`; it is not part of the public tree.

- **The SDK protocol core.** `FabricClient` is real: `connect()` runs
  the Version/Hello handshake over WebSocket (the portable path per ADR-0001/2);
  `publish()`/`subscribe()` are **tag-correlated request futures** that resolve
  on the matching R-message and fail with `FabricError::Hub` on RError;
  deliveries arrive on per-subscription `Delivery` streams (registration is
  race-free against an immediately-following DDeliver); heartbeat `TPing` every
  30s; 10s request timeout. The public API exposes **zero protobuf/tag types**
  (`SessionInfo`, `Delivery`, `PublishReceipt`, `Subscription`).
- `transport` module: `TransportTx`/`TransportRx` traits with the WebSocket
  implementation — the future local-daemon transport and the test
  mocks plug in behind the same seam.
- `FabricError` gains `Timeout`, `Hub { code, message }`, and `Protocol`.
- Tests: mock-transport unit tests (handshake, RError rejection, out-of-order
  reply correlation, delivery routing) + `tests/live_hub.rs` against a running
  hub (skip-with-notice when absent): pub/sub round-trip incl. own-echo + peer
  delivery, presence digest, unauthorized publish.
- New dependencies: `tokio-tungstenite`, `futures-util`.

### Deferred

- Reconnect with backoff. On disconnect, pending requests fail with
  `NotConnected` and subscription streams end.

- ADR-0001 & ADR-0002: the wire contract — not the SDK — is Quickring's
  portability boundary, and Quickring is a single self-contained open standard
  that implementations conform to. See `docs/adr/`.
- `proto` module: generated Quickring protocol types for the **full v1 wire
  standard** — the self-describing `Envelope` oneof plus session lifecycle,
  topic ops, catch-up, the pairing flow, presence, and the complete `RError`
  set. Generated from the **vendored canonical schema**
  `proto/quickring/v1/quickring.proto` (a pinned copy of the standard in
  https://github.com/slash-builder/hearth; see `proto/VENDORED.md`).
- Build-time protobuf codegen via `build.rs` (`protox` + `prost-build`,
  pure-Rust — no system `protoc` required). New `[build-dependencies]`:
  `prost-build`, `protox`.
- Round-trip tests over the `Envelope` oneof and nested pairing oneof, plus
  enum-stability guards (acceptance).

### Changed

- The crate now consumes the **canonical** Quickring schema rather than a local
  subset. Replaced the earlier hand-rolled fabric subset and the placeholder
  `proto::wire` (message-kit envelope stub) with the single vendored canonical
  `.proto`; the `Envelope` is part of the standard, so a message rides in its
  `body` oneof rather than an opaque payload. No `message-kit` crate dependency.
- Initial scaffold: `fabric-kit` Rust crate (the brand-neutral
  Quickring SDK).
- Public module surface: `client`, `topic`, `scene`, `family`,
  `pairing`, `capability`, `error`.
- `FabricClient::connect()` stub against the local Current daemon
  socket.
- `pairing::PAIRING_TOKEN_TTL_SECONDS = 60` (Quickring protocol-spec
  value).
- `PairingToken` type (session id + creation timestamp).
- `CapabilityDeclaration` for subscribe-time declarations (the
  runtime gate lives in App Store Kit).
- `FabricError` with `NotConnected`, `InvalidPairing`, `Transport`,
  `NotImplemented`, `Io` variants.
- Project documentation: `README.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, `.github/CODEOWNERS`, this `CHANGELOG.md`.

### Notes

- Dart bindings (via `flutter_rust_bridge`) follow when the first
  Flutter consumer is ready.

[Unreleased]: https://github.com/slash-builder/fabric-kit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/slash-builder/fabric-kit/releases/tag/v0.1.0
