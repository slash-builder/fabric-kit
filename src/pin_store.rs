//! Receiver key pinning (device-lifecycle stage L1, S1 ruling 5): every
//! device id is pinned to the first keys this device verified for it, and a
//! different key for a pinned id is refused.
//!
//! ## Why this exists
//!
//! The hub is a directory, not an authority. Against a hostile hub the
//! verified roster (§5.4.5) proves that every entry *served* is vouched for by
//! a chain to the household authority root; it cannot prove that nothing was
//! *left out*. review round 7 (second verification) showed the consequence: a hub
//! that omits an existing device `A` from the roster an approver sees gets the
//! approver to sign a genuine v2 attestation binding `A`'s id to an attacker's
//! keys (R1), then serves only that entry, and every receiver accepts the
//! attacker as `A`. Pinning closes this for every device that has seen `A`
//! honestly even once: the receiver remembers `A`'s keys, so a later entry for
//! `A` with other keys is refused no matter what the hub omits or serves.
//!
//! ## What is pinned
//!
//! Per device id (and per account; a store belongs to one account):
//! the **identity key** (Ed25519), the **sealing key** (X25519), a **sequence
//! number** and the time the pin was first made. The sequence number is `0`
//! for every pin made in L1. It is reserved for the signed key-change record
//! of a later stage (L2 and after), where a higher sequence will be allowed to
//! replace a pin; nothing in L1 ever raises it.
//!
//! ## When a pin is recorded: the grandfathering rule (one place to change)
//!
//! [`first_use_rule`] is the single function that decides whether a roster
//! entry may become a pin. The rule is **trust on first use against a roster
//! verified to the root**:
//!
//! 1. The entry came out of [`crate::roster`]'s `verify_roster` against the
//!    household authority root this device holds (every §5.4.5 step: the
//!    root or a verified transition to it, the approver chain, the duplicate
//!    device-id denial, the sealing binding). [`crate::VerifiedRosterEntry`]
//!    is only produced there, and every fetch path in this crate pins from
//!    that output and nothing else.
//! 2. The entry carries a **verified v2 sealing key** (`sealing.is_some()`),
//!    the same filter as a frame sender or a wrap target. A v1-attested entry
//!    does not bind the device id, so it is never pinned (and never a sender).
//! 3. The device id has **no pin yet** in the merged view of the in-memory
//!    state and the store.
//!
//! This is also how existing devices are grandfathered at upgrade: there is no
//! migration. The first verified roster a device fetches after upgrading pins
//! every v2 entry it serves. **A substitution made before the upgrade is
//! therefore pinned as if genuine.** That is the accepted residual of the
//! design's decision 5 (low risk while the hub is operated by the household and honest);
//! to change the policy (for example to require the entry to be attested by
//! the root directly, the later `require_root_enrol` of stage L5), edit
//! [`first_use_rule`] and nothing else.
//!
//! A pin is written on **every** verified fetch for every qualifying id, not
//! only for the sender of a frame: [`crate::FabricClient::fetch_roster`], the
//! frame authenticator's refresh and fetch-before-wrap all go through
//! `PinBook::filter_roster`. A receiver that saw `A` once while the hub was
//! honest is protected even if `A` never sent it a frame.
//!
//! ## What a pin does: it only narrows trust
//!
//! A roster entry is acceptable only when it **agrees with the pin**: same
//! identity key, and (when the entry carries a sealing key) the same sealing
//! key. A pin never admits an entry the verified roster does not serve, and
//! it never revives a device the roster dropped. The same filter is applied
//! to frame senders ([`crate::FrameAuthenticator`]), to wrap and seal targets
//! ([`crate::FabricClient::seal_to_devices`]), to the entries
//! [`crate::FabricClient::fetch_roster`] returns (so a content-key grantor
//! lookup sees only agreeing entries), and to the approver
//! ([`crate::FabricClient::pair_approve`] refuses a new device whose id is
//! already pinned).
//!
//! **Absence is not removal.** A pinned device that is missing from a later
//! roster stays pinned. L1 has no removal: removing a device needs a signed
//! record (L2 and later), which does not exist yet.
//!
//! On a mismatch the entry is refused, the event is logged once per
//! `(device id, offered keys)` (never per frame), and it is surfaced as a
//! typed [`PinMismatch`] ([`PinBook::mismatches`]) and, on the receive path, as
//! [`crate::AuthError::PinMismatch`] naming the device id. There is **no
//! rotation in L1**: a pin is never replaced. Frames from the pinned key stay
//! refused for as long as the hub keeps serving a different key (a denial of
//! service a hub can already cause by omitting the device). An id whose merged
//! state is [`PinState::Conflicted`] (two stores recorded different keys on
//! first use) is refused outright.
//!
//! ## Storage
//!
//! This SDK has no storage abstraction: every other piece of device state
//! (`DeviceKeypair`, `SealingKeypair`, the household root) is exposed as bytes
//! and "key storage is the caller's job" (`pairing.rs`, `household.rs`). So
//! the pin store follows the same split with one small trait,
//! [`PinStorage`]: `load` the whole blob, and `update` it read-modify-write
//! under whatever exclusion the backend has. Courier (keychain or its own
//! database) and the gateway (its state directory) implement it themselves;
//! the SDK ships two implementations:
//!
//! - [`FilePinStorage`]: one file, written atomically (temp file in the same
//!   directory, `fsync`, rename, directory `fsync`), mode `0600` on Unix, and
//!   serialised across processes by an OS advisory lock on a sibling
//!   `<file>.lock`. This needs a toolchain with `File::try_lock` (Rust 1.89).
//!   On a filesystem that cannot take the lock the update fails (an `Io`
//!   error, so the caller refuses); it never proceeds unlocked. The directory
//!   is created `0700`. The SDK picks **no default location**: keep the store
//!   in a private per-user directory such as `~/.local/state/<app>/` (the SDK
//!   creates it `0700`). The path is resolved **once** (every symlink above it
//!   is followed at that moment) and every later open, lock, read and rename
//!   uses only the canonical result, so a symlink somewhere up the given path
//!   cannot be repointed after the checks (review round 8 Q3-bis). The given path is
//!   **resolved by hand, one component at a time, at open** (S1, S1-bis): every
//!   symlink the kernel would follow, **at any depth** (those named in the given
//!   path and those inside the target of another link: a chain), is checked.
//!   One that sits in a directory others can write (group- or world-writable,
//!   or owned by another non-root user), or is itself owned by another user,
//!   refuses the path, because a restart would resolve it again and whoever can
//!   write that directory could repoint it at another directory the user owns
//!   (a wiped or older store). A symlink in a directory only the user (or root)
//!   can write is fine. More than 40 links (a loop) is refused, as is any `..`
//!   in the given path or in a link target. On open (Unix) the location is checked the way ssh's
//!   `StrictModes` checks a home directory, because whoever can replace the
//!   file can plant a conflict ([`PinStoreError::UnsafePermissions`]): the file
//!   and its directory must **not be symlinks**, must be **owned by the current
//!   user** and **not writable by group or others**; every **ancestor** must be
//!   owned by the current user or root and not writable by group or others,
//!   except a sticky root-owned system directory such as `/tmp`. A store on a
//!   **volatile filesystem** (tmpfs or ramfs, detected on Linux from
//!   `/proc/self/mountinfo`: `/tmp`, `/run` and `/dev/shm` on many systems) is
//!   **refused**, because it loses every pin at reboot
//!   ([`PinStoreError::VolatileFilesystem`]); tests opt in with
//!   [`FilePinStorage::unsafe_allow_volatile_filesystem`]. **Where `/proc` is
//!   unavailable (macOS, some sandboxes) the volatile check detects nothing and
//!   refuses nothing.** **A containerised provider must keep its store on a
//!   mounted volume:** the container's writable layer (an `overlay` filesystem)
//!   looks durable but is lost when the container is recreated, and the cold
//!   start hole comes back; a warning is logged when the store is on `overlay`.
//!   Temp files a crashed writer left behind are removed under the lock.
//! - [`MemoryPinStorage`]: for tests and for a node that explicitly accepts
//!   losing its pins on restart. **An in-memory store restores the R1 hole
//!   after every restart**: a fresh process has no pins and trusts on first
//!   use again. A device that is meant to be protected must use a persistent
//!   store. [`crate::FrameAuthenticator::new`] and [`crate::FabricClient`]
//!   default to an in-memory book, so that pinning is on within a process
//!   even when the application has not wired storage; an application that
//!   wants it across restarts must call [`crate::FabricClient::with_pin_book`]
//!   first and then build the authenticator over that client
//!   ([`crate::ClientRoster`] shares the client's book;
//!   [`crate::FrameAuthenticator::with_pins`] refuses a different one).
//! - **An in-memory book cannot approve pairings.** The approver is exactly the
//!   role the R1 attack targets, and after a restart its in-memory book would be
//!   empty again, so [`crate::FabricClient::pair_approve`] returns
//!   [`PinStoreError::NotDurable`] unless the book has durable storage or the
//!   caller opted in by name ([`PinBook::in_memory_unsafe_for_approvals`]).
//!   Other roles (a provider) should likewise require a durable book in their
//!   configuration ([`PinBook::is_durable`]).
//!
//! ### File format, version 1
//!
//! ```text
//! "QRPINSTO"            8 bytes, magic
//! format                u8, 1
//! len16 account_id      the account this store belongs to
//! count                 be32
//! count x record, sorted by device id, no duplicates:
//!     len16 device_id
//!     state             u8: 1 Pinned, 2 Conflicted
//!     Pinned:     ed25519 (32) x25519 (32) seq be32 first_seen_ms be64
//!     Conflicted: ed25519 x25519 (64) ed25519 x25519 (64) first_seen_ms be64
//! sha256 of every byte above (32)
//! ```
//!
//! A reader refuses (fails closed, [`PinStoreError`]) a store with a wrong
//! magic, an unknown format or state byte, a bad checksum, truncation, trailing
//! bytes, duplicate ids, or another account's id. A newer format is never read
//! as an older one. The contents are public keys, so the file is not secret;
//! the checksum is there to turn bit rot and a truncated write into an error
//! instead of a silently wrong pin, not to defend against a writer (an
//! attacker who can write this file can already read the identity seed).
//!
//! ## Restarts, corruption, several processes
//!
//! - **Restart.** [`PinBook::open`] loads the store first. A missing store is a
//!   first run (empty). A store that cannot be read or does not parse is an
//!   **error**, never an empty book: a caller that cannot open its book cannot
//!   build an authenticator over it, so it refuses every sender. Nothing is
//!   rebuilt automatically, because starting over would restore the R1 hole.
//!   [`PinBook::reset_trust`] is the explicit user action that does it.
//! - **A store that cannot be written** fails closed: a first sight of a device
//!   that cannot be recorded is refused ([`PinStoreError`], surfaced as
//!   [`crate::AuthError::PinStore`] or [`crate::FabricError::PinStore`]); a
//!   device already pinned keeps working.
//! - **Two processes** (an app and its provider on one device) share one store.
//!   Before a pin is decided on, and after any mismatch, the process takes the
//!   storage's exclusion, loads the stored state, **merges** it with its own
//!   and writes the union. Merging is a commutative, idempotent maximum, so a
//!   lost race only delays: the second process finds the first one's pin and
//!   refuses a different key. If two stores *did* record different keys for one
//!   id (a backend without exclusion, or two files merged by hand) the merge
//!   makes the id [`PinState::Conflicted`], which is refused until the user
//!   resets trust.
//!
//! ## What pinning does not close
//!
//! - **A first-use attack.** A device that has never verified an honest entry
//!   for `A` pins whatever a hostile hub serves first (cold start, reinstall,
//!   a newly paired device, an in-memory store after a restart, or a
//!   substitution made before the upgrade).
//! - **A stale roster.** Pinning refuses a *different* key; it cannot make a
//!   hub deliver news. A hub that serves an old roster is not detected.
//! - **Omission** is still denial of service for the omitted device.
//! - **A v1-attested device is not pinned** (it is not a sender or a wrap
//!   target either); the approver's persisted known-id set therefore covers v2
//!   devices only.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::roster::VerifiedRosterEntry;

/// The on-disk format version this build reads and writes.
pub const PIN_STORE_FORMAT_VERSION: u8 = 1;

const MAGIC: &[u8; 8] = b"QRPINSTO";
const STATE_PINNED: u8 = 1;
const STATE_CONFLICTED: u8 = 2;

/// Upper bound on pinned ids in one store. A roster verified to the root can
/// only name devices an approver attested, so this is generous; it exists so a
/// damaged or hostile store cannot make a reader allocate without bound.
pub const MAX_PINNED_DEVICES: usize = 10_000;

/// How many distinct mismatch events are remembered for [`PinBook::mismatches`].
const MAX_EVENTS: usize = 256;

/// The most symbolic links a store path may pass through (the kernel allows 40).
const MAX_SYMLINK_HOPS: usize = 40;

/// How long [`FilePinStorage`] waits for another process's lock.
const LOCK_TIMEOUT: Duration = Duration::from_secs(3);

/// Why the pin store could not be used. Every variant means "refuse"; none of
/// them is ever treated as "no pins".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PinStoreError {
    /// Reading or writing the backing storage failed.
    #[error("pin store I/O: {0}")]
    Io(String),
    /// The stored bytes do not parse, are truncated, or fail their checksum.
    #[error("pin store is corrupt: {0}")]
    Corrupt(String),
    /// The store was written by a newer format than this build reads.
    #[error("pin store format {found} is not supported (this build reads format {supported})")]
    UnsupportedFormat { found: u8, supported: u8 },
    /// The store belongs to a different account.
    #[error("pin store belongs to account {stored:?}, not {expected:?}")]
    WrongAccount { stored: String, expected: String },
    /// The store file, its directory, or one of their ancestors could be
    /// replaced by another user (review round 8 P5, Q3): writable by group or
    /// others, owned by someone else, a symlink. The text says which and why.
    /// Not opened.
    #[error("pin store location is not trustworthy: {0}; refusing to use it")]
    UnsafePermissions(String),
    /// The store file, its directory or an ancestor is writable by a group
    /// (review round 8, the literal ssh rule: no private-group exception).
    #[error(
        "pin store refused: `{dir}` is writable by group {group_label} (gid `{gid}`); anyone in that \
         group could replace this device's pins. Fix: `chmod g-w '{dir}'`, or keep the store in a \
         private directory such as `~/.local/state/<app>/` (created 0700).",
        group_label = group.as_deref().map(|g| format!("`{g}`")).unwrap_or_else(|| "(name unknown)".into())
    )]
    GroupWritable {
        dir: String,
        /// The group's name when it could be read from `/etc/group` (no NSS).
        group: Option<String>,
        gid: u32,
    },
    /// The store is on a volatile filesystem (tmpfs, ramfs): every pin would be
    /// lost at reboot and the R1 hole would be back (review round 8 Q2). Refused by
    /// default; [`FilePinStorage::unsafe_allow_volatile_filesystem`] is for tests.
    #[error(
        "pin store {path} is on a volatile filesystem ({fstype}) and would be lost at reboot; \
         refusing to use it"
    )]
    VolatileFilesystem { path: String, fstype: String },
    /// A pin book that is not backed by durable storage was asked to approve a
    /// new device (review round 8 P3). After a restart such a book has forgotten
    /// every device, which is exactly the state the R1 attack needs.
    #[error(
        "this pin book is in memory only and would forget every device on restart; \
         pairing approvals need a persistent book (or an explicit opt-in with \
         PinBook::in_memory_unsafe_for_approvals)"
    )]
    NotDurable,
    /// The book given to a component is not the one its roster source already
    /// uses (review round 8 P3, the ordering trap): the client's wraps and approvals
    /// would be pinned by a different book than the authenticator's.
    #[error(
        "this pin book is not the one the roster source (the client) uses; install it on \
         the client first with FabricClient::with_pin_book, then build the authenticator \
         over that client"
    )]
    BookMismatch,
    /// Another process held the store's lock for longer than the timeout.
    #[error("pin store is locked by another process")]
    LockTimeout,
    /// More than [`MAX_PINNED_DEVICES`] ids.
    #[error("pin store would hold more than {MAX_PINNED_DEVICES} devices")]
    TooManyDevices,
    /// An in-process lock was poisoned by a panic.
    #[error("pin store lock poisoned")]
    Poisoned,
}

/// The keys a device id is pinned to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PinnedKeys {
    pub ed25519: [u8; 32],
    pub x25519: [u8; 32],
}

impl PinnedKeys {
    /// The fingerprint a person can compare (`fingerprint::device_fingerprint`).
    pub fn fingerprint(&self) -> String {
        crate::fingerprint::device_fingerprint(&self.ed25519, &self.x25519)
    }
}

/// What this device remembers about one device id.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PinState {
    /// Pinned to one set of keys. `seq` is `0` in L1 (see the module docs).
    Pinned {
        keys: PinnedKeys,
        seq: u32,
        first_seen_ms: i64,
    },
    /// Two different key sets were recorded for the same id and sequence (two
    /// stores merged). Refused until trust is reset. The two are kept in a
    /// fixed order so merging stays commutative.
    Conflicted {
        keys: [PinnedKeys; 2],
        first_seen_ms: i64,
    },
}

/// A roster entry that disagreed with its pin and was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinMismatch {
    pub device_id: String,
    /// What this device pinned (for a conflicted id, the first of the two).
    pub pinned: PinnedKeys,
    /// True when the id is [`PinState::Conflicted`] rather than pinned.
    pub conflicted: bool,
    /// The identity key the roster served.
    pub offered_ed25519: [u8; 32],
    /// The sealing key the roster served, when the entry had one.
    pub offered_x25519: Option<[u8; 32]>,
    /// When the mismatch was first seen (this device's clock, unix ms).
    pub seen_at_ms: i64,
}

impl PinMismatch {
    /// A short sentence an app can show, naming the id and both fingerprints.
    pub fn describe(&self) -> String {
        let pinned = self.pinned.fingerprint();
        let offered = match self.offered_x25519 {
            Some(x) => crate::fingerprint::device_fingerprint(&self.offered_ed25519, &x),
            None => crate::fingerprint::identity_only_fingerprint(&self.offered_ed25519),
        };
        if self.conflicted {
            format!(
                "device {} has conflicting pinned keys on this device (first {pinned}); \
                 the hub served {offered}",
                self.device_id
            )
        } else {
            format!(
                "the hub served a different key for device {} (pinned {pinned}, served {offered})",
                self.device_id
            )
        }
    }
}

/// How a key relates to the pin for its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinCheck {
    /// No pin for this id.
    Unpinned,
    /// The key agrees with the pin.
    Match,
    /// The key differs from the pin (or the id is conflicted).
    Mismatch,
}

/// The result of [`PinBook::check_roster`].
#[derive(Debug)]
pub struct PinChecked {
    /// Entries that agree with an existing pin, plus entries that cannot be
    /// pinned at all (no verified sealing key).
    pub entries: HashMap<String, VerifiedRosterEntry>,
    /// Entries removed because they disagreed with their pin.
    pub refused: Vec<PinMismatch>,
    /// Ids of pinnable entries this device has **no pin for**. Not kept: a pin
    /// is recorded only from a roster this device verified itself
    /// (`PinBook::filter_roster`), never from entries a caller hands over.
    pub unpinned: Vec<String>,
}

/// The result of `PinBook::filter_roster`.
#[derive(Debug)]
pub struct PinFiltered {
    /// The entries that agree with their pins (or have none, and were just
    /// pinned or are not pinnable). Everything else was removed.
    pub entries: HashMap<String, VerifiedRosterEntry>,
    /// The entries removed because they disagreed with a pin.
    pub refused: Vec<PinMismatch>,
}

// ---------------------------------------------------------------------------
// The grandfathering rule.
// ---------------------------------------------------------------------------

/// **The** place that decides whether a roster entry may become a pin. See the
/// module docs ("When a pin is recorded"). Precondition (not checkable here):
/// `entry` came from a roster verified against the household authority root.
///
/// Today: trust on first use, for an entry with a verified v2 sealing key.
/// Change the policy here and nowhere else.
pub fn first_use_rule(entry: &VerifiedRosterEntry) -> Option<PinnedKeys> {
    let sealing = entry.sealing?;
    Some(PinnedKeys {
        ed25519: entry.ed25519_pubkey,
        x25519: sealing.x25519_pubkey,
    })
}

// ---------------------------------------------------------------------------
// Merge (a join semilattice per id).
// ---------------------------------------------------------------------------

fn first_seen(s: &PinState) -> i64 {
    match s {
        PinState::Pinned { first_seen_ms, .. } | PinState::Conflicted { first_seen_ms, .. } => {
            *first_seen_ms
        }
    }
}

/// The join of two states for one id. Commutative, associative in effect and
/// idempotent, so applying stores in any order, any number of times, gives
/// the same answer. `Conflicted` outranks `Pinned`; two pins with different
/// keys become `Conflicted` **whatever their `seq`**.
///
/// A higher `seq` deliberately does **not** replace a pin here (review round 8 P2):
/// the only thing that may ever justify replacing one is a signed
/// authority record, which does not exist before stage L2, and a store write is
/// not one. [`decode`] also refuses any non-zero `seq`, so this branch is
/// defence in depth.
pub(crate) fn merge_state(a: &PinState, b: &PinState) -> PinState {
    use PinState::*;
    let first = first_seen(a).min(first_seen(b));
    match (a, b) {
        (
            Pinned {
                keys: k1, seq: s1, ..
            },
            Pinned {
                keys: k2, seq: s2, ..
            },
        ) => {
            if k1 == k2 {
                Pinned {
                    keys: *k1,
                    seq: (*s1).max(*s2),
                    first_seen_ms: first,
                }
            } else {
                let mut keys = [*k1, *k2];
                keys.sort();
                Conflicted {
                    keys,
                    first_seen_ms: first,
                }
            }
        }
        (Conflicted { keys, .. }, Pinned { .. }) | (Pinned { .. }, Conflicted { keys, .. }) => {
            Conflicted {
                keys: *keys,
                first_seen_ms: first,
            }
        }
        (Conflicted { keys: k1, .. }, Conflicted { keys: k2, .. }) => Conflicted {
            keys: *k1.min(k2),
            first_seen_ms: first,
        },
    }
}

fn merge_into(base: &mut BTreeMap<String, PinState>, other: BTreeMap<String, PinState>) {
    for (id, theirs) in other {
        match base.get(&id) {
            Some(mine) => {
                let joined = merge_state(mine, &theirs);
                base.insert(id, joined);
            }
            None => {
                base.insert(id, theirs);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Encoding.
// ---------------------------------------------------------------------------

fn corrupt(why: impl Into<String>) -> PinStoreError {
    PinStoreError::Corrupt(why.into())
}

pub(crate) fn encode(
    account_id: &str,
    pins: &BTreeMap<String, PinState>,
) -> Result<Vec<u8>, PinStoreError> {
    let mut out = Vec::with_capacity(64 + pins.len() * 128);
    out.extend_from_slice(MAGIC);
    out.push(PIN_STORE_FORMAT_VERSION);
    put_str(&mut out, account_id)?;
    out.extend_from_slice(&(pins.len() as u32).to_be_bytes());
    for (id, state) in pins {
        put_str(&mut out, id)?;
        match state {
            PinState::Pinned {
                keys,
                seq,
                first_seen_ms,
            } => {
                out.push(STATE_PINNED);
                out.extend_from_slice(&keys.ed25519);
                out.extend_from_slice(&keys.x25519);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&first_seen_ms.to_be_bytes());
            }
            PinState::Conflicted {
                keys,
                first_seen_ms,
            } => {
                out.push(STATE_CONFLICTED);
                for k in keys {
                    out.extend_from_slice(&k.ed25519);
                    out.extend_from_slice(&k.x25519);
                }
                out.extend_from_slice(&first_seen_ms.to_be_bytes());
            }
        }
    }
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), PinStoreError> {
    let len = u16::try_from(s.len()).map_err(|_| corrupt("identifier longer than 65535 bytes"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PinStoreError> {
        let end = self
            .at
            .checked_add(n)
            .filter(|e| *e <= self.buf.len())
            .ok_or_else(|| corrupt("truncated"))?;
        let s = &self.buf[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, PinStoreError> {
        Ok(self.take(1)?[0])
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], PinStoreError> {
        Ok(self.take(N)?.try_into().expect("take(N) returns N bytes"))
    }
    fn str(&mut self) -> Result<String, PinStoreError> {
        let len = u16::from_be_bytes(self.arr::<2>()?) as usize;
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| corrupt("identifier is not UTF-8"))
    }
    fn keys(&mut self) -> Result<PinnedKeys, PinStoreError> {
        Ok(PinnedKeys {
            ed25519: self.arr()?,
            x25519: self.arr()?,
        })
    }
}

fn decode(bytes: &[u8]) -> Result<(String, BTreeMap<String, PinState>), PinStoreError> {
    // Magic and version first, so a newer format is reported as such rather
    // than as a checksum failure.
    if bytes.len() < MAGIC.len() + 1 || &bytes[..MAGIC.len()] != MAGIC {
        return Err(corrupt("not a pin store (bad magic)"));
    }
    let version = bytes[MAGIC.len()];
    if version != PIN_STORE_FORMAT_VERSION {
        return Err(PinStoreError::UnsupportedFormat {
            found: version,
            supported: PIN_STORE_FORMAT_VERSION,
        });
    }
    if bytes.len() < MAGIC.len() + 1 + 32 {
        return Err(corrupt("truncated"));
    }
    let (body, checksum) = bytes.split_at(bytes.len() - 32);
    if Sha256::digest(body).as_slice() != checksum {
        return Err(corrupt("checksum mismatch (truncated or damaged)"));
    }
    let mut r = Reader {
        buf: body,
        at: MAGIC.len() + 1,
    };
    let account = r.str()?;
    let count = u32::from_be_bytes(r.arr::<4>()?) as usize;
    if count > MAX_PINNED_DEVICES {
        return Err(corrupt("device count exceeds the limit"));
    }
    let mut pins = BTreeMap::new();
    for _ in 0..count {
        let id = r.str()?;
        let state = match r.u8()? {
            STATE_PINNED => {
                let keys = r.keys()?;
                let seq = u32::from_be_bytes(r.arr::<4>()?);
                if seq != 0 {
                    // Only a signed authority record (stage L2) may justify a
                    // higher sequence; until it exists, a store that claims one
                    // is damaged or hostile (review round 8 P2).
                    return Err(corrupt(format!(
                        "device {id:?} has sequence number {seq}; only 0 is valid before the \
                         signed lifecycle record exists"
                    )));
                }
                PinState::Pinned {
                    keys,
                    seq,
                    first_seen_ms: i64::from_be_bytes(r.arr::<8>()?),
                }
            }
            STATE_CONFLICTED => PinState::Conflicted {
                keys: [r.keys()?, r.keys()?],
                first_seen_ms: i64::from_be_bytes(r.arr::<8>()?),
            },
            other => return Err(corrupt(format!("unknown state byte {other}"))),
        };
        if pins.insert(id, state).is_some() {
            return Err(corrupt("duplicate device id"));
        }
    }
    if r.at != body.len() {
        return Err(corrupt("trailing bytes"));
    }
    Ok((account, pins))
}

// ---------------------------------------------------------------------------
// Storage.
// ---------------------------------------------------------------------------

/// Where the pin store's bytes live. Implement this to keep pins in a
/// keychain, a database or a state directory; the SDK owns the format, the
/// merge and the policy, the backend owns durability and exclusion.
///
/// Both methods are synchronous and are called with the book's in-process lock
/// held, so they should return quickly.
pub trait PinStorage: Send + Sync {
    /// Whether what this stores survives the process **and a reboot**. There is
    /// deliberately **no default** (review round 8 Q2): this is the backend's own
    /// claim, and a default of `true` let a backend that drops writes, or keeps
    /// them in memory, count as durable without ever saying so. Answer `true`
    /// only for storage that survives a restart of the device (a file on a
    /// persistent filesystem, a keychain, a database).
    /// [`MemoryPinStorage`] says `false`; [`FilePinStorage`] says `true` and
    /// refuses a volatile filesystem (tmpfs) instead of claiming it. A book over
    /// a non-durable store may not approve pairings or run a provider (see
    /// [`PinBook::approvals_allowed`]).
    fn is_durable(&self) -> bool;

    /// The stored bytes, or `Ok(None)` if nothing was ever written (a first
    /// run). An unreadable store is an `Err`, never `Ok(None)`.
    fn load(&self) -> Result<Option<Vec<u8>>, PinStoreError>;

    /// Read-modify-write. Take whatever exclusion the backend has (an OS lock
    /// for a file, a transaction for a database), read the current bytes,
    /// call `f` with them, and if `f` returns `Some(bytes)` replace the stored
    /// bytes with them **atomically** (a reader sees the old bytes or the new
    /// ones, never a mix). `f` may be called at most once. A failure to write
    /// must be an `Err`: the caller treats it as "not recorded" and refuses.
    fn update(
        &self,
        f: &mut dyn FnMut(Option<Vec<u8>>) -> Result<Option<Vec<u8>>, PinStoreError>,
    ) -> Result<(), PinStoreError>;
}

/// A pin store held in memory. Cloning shares the same store (so a test can
/// model two processes on one device). **Pins are lost when the process
/// exits, which restores the R1 hole after every restart** (module docs).
#[derive(Clone, Default)]
pub struct MemoryPinStorage {
    bytes: Arc<Mutex<Option<Vec<u8>>>>,
}

impl MemoryPinStorage {
    pub fn new() -> Self {
        Self::default()
    }
}

impl PinStorage for MemoryPinStorage {
    fn is_durable(&self) -> bool {
        false
    }

    fn load(&self) -> Result<Option<Vec<u8>>, PinStoreError> {
        Ok(self
            .bytes
            .lock()
            .map_err(|_| PinStoreError::Poisoned)?
            .clone())
    }

    fn update(
        &self,
        f: &mut dyn FnMut(Option<Vec<u8>>) -> Result<Option<Vec<u8>>, PinStoreError>,
    ) -> Result<(), PinStoreError> {
        let mut guard = self.bytes.lock().map_err(|_| PinStoreError::Poisoned)?;
        if let Some(new) = f(guard.clone())? {
            *guard = Some(new);
        }
        Ok(())
    }
}

/// A pin store in one file: atomic replace, `0600` on Unix, and an OS advisory
/// lock on `<file>.lock` so two processes on one device cannot interleave a
/// read-modify-write. See the module docs for the format.
///
/// The directory is the caller's: keep it next to the device identity seed,
/// per user. A missing parent directory is created.
#[derive(Debug, Clone)]
pub struct FilePinStorage {
    path: PathBuf,
    allow_volatile: bool,
    /// The canonical path of the store file, resolved **once** on first use
    /// (review round 8 Q3-bis). Every later open, lock, read and rename goes through
    /// this path and never through the one the caller gave, so a symlink higher
    /// up the given path cannot be repointed after the checks.
    resolved: std::sync::OnceLock<PathBuf>,
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl FilePinStorage {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            allow_volatile: false,
            resolved: std::sync::OnceLock::new(),
        }
    }

    /// Allow the store to live on a volatile filesystem (tmpfs, ramfs: `/tmp`
    /// and `/run` on many systems). **For tests.** By default such a path is
    /// refused ([`PinStoreError::VolatileFilesystem`]) because every pin would
    /// be lost at reboot, which is the R1 hole again. Detected on Linux from
    /// `/proc/self/mountinfo`; elsewhere (or where `/proc` is unavailable) the
    /// check cannot see and does not refuse. With this opt-in the storage still
    /// reports itself durable: the name is the warning.
    pub fn unsafe_allow_volatile_filesystem(mut self) -> Self {
        self.allow_volatile = true;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_path(&self) -> PathBuf {
        let mut name = self
            .path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_default();
        name.push(".lock");
        self.path.with_file_name(name)
    }

    fn io(e: std::io::Error, what: &str) -> PinStoreError {
        PinStoreError::Io(format!("{what}: {e}"))
    }

    fn read(&self) -> Result<Option<Vec<u8>>, PinStoreError> {
        match fs::read(&self.path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Self::io(e, "read pin store")),
        }
    }

    /// Temp file in the same directory, `fsync`, rename over the target,
    /// `fsync` the directory.
    fn write_atomic(&self, bytes: &[u8]) -> Result<(), PinStoreError> {
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "pins".into());
        let tmp = dir.join(format!(
            ".{name}.tmp.{}.{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(&tmp)
                .map_err(|e| Self::io(e, "create temp file"))?;
            f.write_all(bytes)
                .map_err(|e| Self::io(e, "write temp file"))?;
            f.sync_all().map_err(|e| Self::io(e, "sync temp file"))?;
            drop(f);
            fs::rename(&tmp, &self.path).map_err(|e| Self::io(e, "rename over pin store"))?;
            #[cfg(unix)]
            {
                File::open(dir)
                    .and_then(|d| d.sync_all())
                    .map_err(|e| Self::io(e, "sync pin store directory"))?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}

impl FilePinStorage {
    fn parent(&self) -> &Path {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }

    /// Refuse a store location another user could tamper with, and a volatile
    /// one (review round 8 P5, Q2, Q3). Unix only for the ownership rules; elsewhere
    /// the platform's own ACLs are the caller's job. Nothing is refused for a
    /// path that does not exist yet (it is created `0700` / `0600`).
    ///
    /// ssh `StrictModes` style:
    /// - the store file and its directory must not be symlinks, must be owned by
    ///   the current user, and must not be writable by group or others;
    /// - every ancestor of the (canonical) directory must be owned by the
    ///   current user or root and must not be writable by group or others,
    ///   except a **sticky** root-owned system directory (`/tmp`);
    /// - the filesystem must not be tmpfs or ramfs (unless opted in).
    fn check_location(&self) -> Result<(), PinStoreError> {
        #[cfg(unix)]
        {
            let euid = unix_location::effective_uid()?;
            self.check_location_as(euid)?;
        }
        Ok(())
    }

    /// [`check_location`](Self::check_location) for a given effective uid
    /// (so a test can stand in for "owned by another user").
    #[cfg(unix)]
    fn check_location_as(&self, euid: u32) -> Result<(), PinStoreError> {
        use std::os::unix::fs::MetadataExt;
        let unsafe_loc = |path: &Path, why: &str| {
            PinStoreError::UnsafePermissions(format!("{} {why}", path.display()))
        };
        for path in [self.parent(), self.path.as_path()] {
            match fs::symlink_metadata(path) {
                Ok(m) => {
                    if m.file_type().is_symlink() {
                        return Err(unsafe_loc(path, "is a symlink"));
                    }
                    if m.uid() != euid {
                        return Err(unsafe_loc(path, "is not owned by the current user"));
                    }
                    Self::refuse_if_writable_by_others(path, &m)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(Self::io(e, "stat pin store")),
            }
        }
        // The nearest directory that exists: the parent itself, or, on a first
        // run, the closest existing ancestor (so a store that would be created
        // on tmpfs or under a writable directory is refused up front, not at the
        // first write).
        let existing = self
            .parent()
            .ancestors()
            .map(|a| {
                if a.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    a
                }
            })
            .find(|a| fs::symlink_metadata(a).is_ok());
        if let Some((existing, canon)) =
            existing.and_then(|e| fs::canonicalize(e).ok().map(|c| (e, c)))
        {
            // The parent itself was judged above; an ancestor that stands in for a
            // missing parent has not been.
            let skip = usize::from(existing == self.parent());
            Self::check_ancestors(&canon, skip, euid)?;
            if !self.allow_volatile {
                if let Some(fstype) = unix_location::volatile_fstype(&canon) {
                    return Err(PinStoreError::VolatileFilesystem {
                        path: self.path.display().to_string(),
                        fstype,
                    });
                }
            }
        }
        Ok(())
    }

    /// Resolve the store path **once** (review round 8 Q3-bis) and return a storage
    /// that uses only the canonical result.
    ///
    /// The checks below look at the *canonical* path, so they are only worth
    /// anything if the store is then opened through that same path. Opening it
    /// through the path the caller gave would let anyone who can write a
    /// directory higher up the given path repoint a symlink there after the
    /// check. So:
    ///
    /// 0. the given path is walked component by component and refused if any
    ///    symlink on it sits in a directory others can write (S1, below);
    /// 1. the given file and the given directory must not themselves be
    ///    symlinks;
    /// 2. the nearest existing ancestor of the directory is canonicalised
    ///    (every symlink above it is resolved here, once) and the components
    ///    that do not exist yet are appended (`..` and `.` there are refused);
    /// 3. the result is remembered, so every later operation of this storage
    ///    uses the same canonical path whatever happens to the given one;
    /// 4. a warning is logged if the store is on an `overlay` filesystem.
    ///
    /// Whatever the path resolves to must still pass every check in
    /// [`check_location`](Self::check_location): owned by the current user, not
    /// writable by anyone else, under safe ancestors. A symlink repointed to a
    /// directory somebody else controls therefore leads to a refusal, not to
    /// that directory.
    fn resolved(&self) -> Result<FilePinStorage, PinStoreError> {
        let path = match self.resolved.get() {
            Some(p) => p.clone(),
            None => {
                let p = self.resolve_once()?;
                // A racing first use resolves the same thing; keep the first.
                self.resolved.get_or_init(|| p).clone()
            }
        };
        Ok(FilePinStorage {
            path,
            allow_volatile: self.allow_volatile,
            resolved: std::sync::OnceLock::new(),
        })
    }

    fn resolve_once(&self) -> Result<PathBuf, PinStoreError> {
        let name = self
            .path
            .file_name()
            .ok_or_else(|| PinStoreError::Io("the pin store path has no file name".into()))?;
        #[cfg(unix)]
        let resolved: PathBuf = {
            let euid = unix_location::effective_uid()?;
            for given in [self.parent(), self.path.as_path()] {
                if fs::symlink_metadata(given).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(PinStoreError::UnsafePermissions(format!(
                        "{} is a symlink",
                        given.display()
                    )));
                }
            }
            self.resolve_by_hand(euid)?
        };
        #[cfg(not(unix))]
        let resolved: PathBuf = {
            let abs =
                std::path::absolute(&self.path).map_err(|e| Self::io(e, "resolve pin store"))?;
            match abs.parent().and_then(|p| fs::canonicalize(p).ok()) {
                Some(p) => p.join(name),
                None => abs,
            }
        };
        if let Some(existing) = resolved
            .parent()
            .and_then(|p| p.ancestors().find(|a| fs::symlink_metadata(a).is_ok()))
        {
            if unix_location::fstype_of(existing).as_deref() == Some("overlay") {
                tracing::warn!(
                    store = %resolved.display(),
                    "pin store is on an overlay filesystem: inside a container this is the \
                     writable layer, which is lost when the container is recreated; keep the \
                     store on a mounted volume"
                );
            }
        }
        let _ = name;
        Ok(resolved)
    }

    /// Resolve the given path **by hand**, component by component, the way the
    /// kernel would, and check every symlink it would follow, at any depth
    /// (review round 8 S1 and S1-bis).
    ///
    /// Why not `canonicalize`: it follows every link without looking at who can
    /// change it. A restart resolves the given path again, and anyone who can
    /// write a directory holding a symlink the kernel follows (on the given
    /// path, or inside the *target* of another link: a chain) can repoint it at
    /// another directory the user owns, which wipes or rolls back the pins. So
    /// for **every** symlink met, wherever it comes from:
    /// - the directory that holds it (already resolved, so a real directory)
    ///   must pass the ancestor rule: owned by the user or root, not group- or
    ///   world-writable unless sticky and root-owned;
    /// - the link itself must be owned by the user or root;
    /// - its target is read and spliced in front of the remaining components
    ///   (an absolute target restarts at `/`).
    ///
    /// More than [`MAX_SYMLINK_HOPS`] links (a loop, or an absurd chain) is
    /// refused. Any `..` in the given path or in a target that is expanded is
    /// refused: it cannot be followed lexically once a symlink is involved.
    /// The result is cross-checked against `canonicalize`; if the kernel
    /// disagrees about where it points, the path is refused.
    #[cfg(unix)]
    fn resolve_by_hand(&self, euid: u32) -> Result<PathBuf, PinStoreError> {
        use std::collections::VecDeque;
        use std::ffi::OsString;
        use std::os::unix::fs::MetadataExt;
        use std::path::Component;

        let given = self.path.display();
        let refuse = |why: String| PinStoreError::UnsafePermissions(format!("{given} {why}"));
        let abs = std::path::absolute(&self.path).map_err(|e| Self::io(e, "resolve pin store"))?;
        if abs.components().any(|c| c == Component::ParentDir) {
            return Err(refuse("contains a `..` component".into()));
        }
        let mut remaining: VecDeque<OsString> = abs
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_os_string()),
                _ => None,
            })
            .collect();
        let mut cur = PathBuf::from("/");
        let mut hops = 0usize;
        while let Some(component) = remaining.pop_front() {
            let next = cur.join(&component);
            let m = match fs::symlink_metadata(&next) {
                Ok(m) => m,
                // Nothing below here exists yet, so there is nothing to follow.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    cur = next;
                    cur.extend(remaining.drain(..));
                    break;
                }
                Err(e) => return Err(Self::io(e, "stat pin store path")),
            };
            if !m.file_type().is_symlink() {
                cur = next;
                continue;
            }
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(refuse(format!(
                    "passes through more than {MAX_SYMLINK_HOPS} symlinks (a loop?)"
                )));
            }
            let holder_ok =
                fs::metadata(&cur).is_ok_and(|h| Self::dir_is_unchangeable_by_others(&h, euid));
            if !holder_ok {
                return Err(refuse(format!(
                    "passes through a symlink ({}) in {}, which others can change",
                    next.display(),
                    cur.display()
                )));
            }
            if m.uid() != euid && m.uid() != 0 {
                return Err(refuse(format!(
                    "passes through a symlink ({}) owned by another user",
                    next.display()
                )));
            }
            let target =
                fs::read_link(&next).map_err(|e| Self::io(e, "read a pin store symlink"))?;
            if target.components().any(|c| c == Component::ParentDir) {
                return Err(refuse(format!(
                    "passes through a symlink ({}) whose target contains `..`",
                    next.display()
                )));
            }
            if target.is_absolute() {
                cur = PathBuf::from("/");
            }
            let parts: Vec<OsString> = target
                .components()
                .filter_map(|c| match c {
                    Component::Normal(n) => Some(n.to_os_string()),
                    _ => None,
                })
                .collect();
            for part in parts.into_iter().rev() {
                remaining.push_front(part);
            }
        }
        // The kernel must agree about where what exists leads.
        let parent = cur.parent().unwrap_or(Path::new("/"));
        if let Some(existing) = parent.ancestors().find(|a| fs::symlink_metadata(a).is_ok()) {
            let canon = fs::canonicalize(existing).map_err(|e| Self::io(e, "resolve pin store"))?;
            if canon != existing {
                return Err(refuse(format!(
                    "resolves to {} by hand but {} for the system; refusing the ambiguity",
                    existing.display(),
                    canon.display()
                )));
            }
        }
        Ok(cur)
    }

    /// Refuse a directory or file that group or others can write. The group
    /// case names the group and says how to fix it (review round 8, the ssh rule kept
    /// literally: no private-group exception, which would need NSS).
    #[cfg(unix)]
    fn refuse_if_writable_by_others(path: &Path, m: &fs::Metadata) -> Result<(), PinStoreError> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = m.permissions().mode();
        if mode & 0o002 != 0 {
            return Err(PinStoreError::UnsafePermissions(format!(
                "{} is writable by everyone",
                path.display()
            )));
        }
        if mode & 0o020 != 0 {
            let gid = m.gid();
            return Err(PinStoreError::GroupWritable {
                dir: path.display().to_string(),
                group: unix_location::group_name(gid),
                gid,
            });
        }
        Ok(())
    }

    /// The ancestor rule as a predicate: owned by `euid` or root, and not
    /// writable by group or others unless it is a sticky root-owned directory.
    #[cfg(unix)]
    fn dir_is_unchangeable_by_others(m: &fs::Metadata, euid: u32) -> bool {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = m.permissions().mode();
        (m.uid() == euid || m.uid() == 0)
            && (mode & 0o022 == 0 || (mode & 0o1000 != 0 && m.uid() == 0))
    }

    /// Every ancestor of `canon` after the first `skip` must be owned by `euid`
    /// or root and not writable by group or others, except a sticky root-owned
    /// directory.
    #[cfg(unix)]
    fn check_ancestors(canon: &Path, skip: usize, euid: u32) -> Result<(), PinStoreError> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        for ancestor in canon.ancestors().skip(skip) {
            let m = fs::metadata(ancestor).map_err(|e| Self::io(e, "stat pin store ancestor"))?;
            let refuse = |why: &str| {
                PinStoreError::UnsafePermissions(format!("{} {why}", ancestor.display()))
            };
            if m.uid() != euid && m.uid() != 0 {
                return Err(refuse("is owned by another user"));
            }
            let sticky_system_dir = m.permissions().mode() & 0o1000 != 0 && m.uid() == 0;
            if !sticky_system_dir {
                Self::refuse_if_writable_by_others(ancestor, &m)?;
            }
        }
        Ok(())
    }

    fn create_dir(&self) -> Result<(), PinStoreError> {
        let mut b = fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(self.parent())
            .map_err(|e| Self::io(e, "create pin store directory"))
    }

    /// Take the exclusive lock, waiting up to [`LOCK_TIMEOUT`] (or, with
    /// `wait == false`, trying once: `Ok(None)` if it is held).
    fn lock(&self, wait: bool) -> Result<Option<File>, PinStoreError> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let lock = opts
            .open(self.lock_path())
            .map_err(|e| Self::io(e, "open pin store lock"))?;
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(Some(lock)),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if !wait {
                        return Ok(None);
                    }
                    if Instant::now() >= deadline {
                        return Err(PinStoreError::LockTimeout);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(Self::io(e, "lock pin store"));
                }
            }
        }
    }

    /// Remove temp files a crashed writer left behind. Only call while holding
    /// the lock: a live writer creates its temp file under the same lock, so
    /// none that exists now can be in use. Best effort.
    fn clean_temps(&self) {
        let name = match self.path.file_name() {
            Some(n) => n.to_string_lossy().into_owned(),
            None => return,
        };
        let prefix = format!(".{name}.tmp.");
        let Ok(dir) = fs::read_dir(self.parent()) else {
            return;
        };
        for e in dir.flatten() {
            if e.file_name().to_string_lossy().starts_with(&prefix) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

impl PinStorage for FilePinStorage {
    /// A file on a persistent filesystem is durable; a volatile one is refused
    /// at use (see [`FilePinStorage::unsafe_allow_volatile_filesystem`]) rather
    /// than claimed.
    fn is_durable(&self) -> bool {
        true
    }

    /// Checks the permissions and, if no other process holds the lock right
    /// now, removes leftover temp files, then reads the file.
    fn load(&self) -> Result<Option<Vec<u8>>, PinStoreError> {
        let this = self.resolved()?;
        this.check_location()?;
        if this.parent().is_dir() {
            if let Ok(Some(_guard)) = this.lock(false) {
                this.clean_temps();
            }
        }
        this.read()
    }

    fn update(
        &self,
        f: &mut dyn FnMut(Option<Vec<u8>>) -> Result<Option<Vec<u8>>, PinStoreError>,
    ) -> Result<(), PinStoreError> {
        // Resolve once; everything below uses only the canonical path.
        let this = self.resolved()?;
        this.create_dir()?;
        this.check_location()?;
        let _guard = this.lock(true)?;
        // The lock is released when the guard is dropped, including on every
        // early return below.
        this.clean_temps();
        let current = this.read()?;
        match f(current)? {
            Some(bytes) => this.write_atomic(&bytes),
            None => Ok(()),
        }
    }
}

/// Where the process runs and what it runs on: the effective uid and whether a
/// path is on a volatile filesystem. Std only (no `unsafe`, no libc).
mod unix_location {
    use std::path::Path;

    #[cfg(unix)]
    use super::{PinStoreError, TMP_COUNTER};

    /// Filesystem types that lose everything at reboot.
    const VOLATILE: &[&str] = &["tmpfs", "ramfs", "devtmpfs"];

    /// The effective uid of this process. `/proc/self/status` where there is
    /// one; otherwise the owner of a file this process just created (a new file
    /// belongs to its creator), so no `unsafe` and no libc is needed.
    #[cfg(unix)]
    pub(super) fn effective_uid() -> Result<u32, PinStoreError> {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    // "Uid: real effective saved fs"
                    if let Some(euid) = rest.split_whitespace().nth(1) {
                        if let Ok(n) = euid.parse::<u32>() {
                            return Ok(n);
                        }
                    }
                }
            }
        }
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let probe = std::env::temp_dir().join(format!(
            ".fk-uid-probe-{}-{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&probe)
            .map_err(|e| PinStoreError::Io(format!("probe the current uid: {e}")))?;
        let uid = f.metadata().map(|m| m.uid());
        drop(f);
        let _ = std::fs::remove_file(&probe);
        uid.map_err(|e| PinStoreError::Io(format!("probe the current uid: {e}")))
    }

    /// The filesystem type `canonical_path` is on. Linux only
    /// (`/proc/self/mountinfo`); `None` where it cannot tell (no `/proc`).
    pub(super) fn fstype_of(canonical_path: &Path) -> Option<String> {
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
        fstype_for_path(&mountinfo, canonical_path)
    }

    /// The volatile filesystem type `canonical_path` is on, if it is on one.
    #[cfg(unix)]
    pub(super) fn volatile_fstype(canonical_path: &Path) -> Option<String> {
        fstype_of(canonical_path).filter(|t| VOLATILE.contains(&t.as_str()))
    }

    /// The name of group `gid` from `/etc/group`, when it is there. No NSS and
    /// no libc: on a machine that resolves groups through LDAP or SSSD this
    /// finds nothing and the message prints the gid alone.
    #[cfg(unix)]
    pub(super) fn group_name(gid: u32) -> Option<String> {
        let groups = std::fs::read_to_string("/etc/group").ok()?;
        groups.lines().find_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let _pw = f.next()?;
            (f.next()?.parse::<u32>().ok()? == gid).then(|| name.to_string())
        })
    }

    /// Whether a filesystem type loses its contents at reboot.
    #[cfg(test)]
    pub(super) fn is_volatile_type(fstype: &str) -> bool {
        VOLATILE.contains(&fstype)
    }

    /// The filesystem type of the longest mount point that contains `path`, from
    /// `/proc/self/mountinfo` text (a later line wins a tie: an overmount).
    pub(super) fn fstype_for_path(mountinfo: &str, path: &Path) -> Option<String> {
        let mut best: Option<(usize, String)> = None;
        for line in mountinfo.lines() {
            let Some((left, right)) = line.split_once(" - ") else {
                continue;
            };
            let Some(mount_point) = left.split_whitespace().nth(4) else {
                continue;
            };
            let Some(fstype) = right.split_whitespace().next() else {
                continue;
            };
            let mount_point = unescape(mount_point);
            if path.starts_with(&mount_point) {
                let depth = Path::new(&mount_point).components().count();
                if best.as_ref().is_none_or(|(d, _)| depth >= *d) {
                    best = Some((depth, fstype.to_string()));
                }
            }
        }
        best.map(|(_, t)| t)
    }

    /// mountinfo writes space, tab, newline and backslash in a mount point as a
    /// backslash and three octal digits (`\040`).
    fn unescape(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let octal = i + 3 < b.len()
                && b[i] == b'\\'
                && b[i + 1..=i + 3].iter().all(|c| (b'0'..=b'7').contains(c));
            if octal {
                let n = u32::from(b[i + 1] - b'0') * 64
                    + u32::from(b[i + 2] - b'0') * 8
                    + u32::from(b[i + 3] - b'0');
                out.push(n as u8);
                i += 4;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

// ---------------------------------------------------------------------------
// The book.
// ---------------------------------------------------------------------------

struct Inner {
    pins: BTreeMap<String, PinState>,
    events: VecDeque<PinMismatch>,
    event_keys: HashSet<(String, [u8; 32], Option<[u8; 32]>)>,
}

type ClockFn = Box<dyn Fn() -> i64 + Send + Sync>;

/// One device's pin book for one account: the in-memory view and its storage.
/// `Send + Sync`; share it in an `Arc` between the client, the authenticator
/// and anything else on this device.
pub struct PinBook {
    account_id: String,
    storage: Box<dyn PinStorage>,
    /// `storage.is_durable()`, read once.
    durable: bool,
    /// The caller explicitly accepted that this book forgets on restart and
    /// still wants to approve pairings (review round 8 P3).
    approvals_opt_in: bool,
    clock: ClockFn,
    inner: Mutex<Inner>,
}

fn system_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

impl PinBook {
    /// A book over an in-memory store. **Pins do not survive a restart**, so a
    /// client on this book cannot approve pairings
    /// ([`FabricClient::pair_approve`](crate::FabricClient::pair_approve) returns
    /// [`PinStoreError::NotDurable`]): after a restart the approver would have
    /// forgotten every device, which is the state review round 7's R1 attack needs.
    /// Receiving frames on this book is fine (it is better than no pins), with
    /// the restart caveat in the module docs.
    pub fn in_memory(account_id: impl Into<String>) -> Self {
        Self {
            account_id: account_id.into(),
            storage: Box::new(MemoryPinStorage::new()),
            durable: false,
            approvals_opt_in: false,
            clock: Box::new(system_now_ms),
            inner: Mutex::new(Inner::empty()),
        }
    }

    /// An in-memory book that may approve pairings. The name is the warning:
    /// every restart gives a hostile hub the R1 omission attack back against
    /// this approver. For tests, and for a caller that has decided that is
    /// acceptable (say, a short-lived tool that pairs one device and exits).
    pub fn in_memory_unsafe_for_approvals(account_id: impl Into<String>) -> Self {
        Self::in_memory(account_id).unsafe_allow_approvals_without_persistence()
    }

    /// Opt this book in to approving pairings even though its storage does not
    /// survive a restart (see [`in_memory_unsafe_for_approvals`](Self::in_memory_unsafe_for_approvals)).
    pub fn unsafe_allow_approvals_without_persistence(mut self) -> Self {
        self.approvals_opt_in = true;
        self
    }

    /// Whether the storage survives the process.
    pub fn is_durable(&self) -> bool {
        self.durable
    }

    /// Whether [`FabricClient::pair_approve`](crate::FabricClient::pair_approve)
    /// may run on this book: it has durable storage, or the caller opted in.
    pub fn approvals_allowed(&self) -> bool {
        self.durable || self.approvals_opt_in
    }

    /// Open the book over `storage`, loading what it holds. A store that was
    /// never written is a first run (empty). A store that cannot be read, does
    /// not parse, is a newer format, or belongs to another account is an
    /// **error**, never an empty book; see the module docs.
    pub fn open(
        account_id: impl Into<String>,
        storage: Box<dyn PinStorage>,
    ) -> Result<Self, PinStoreError> {
        let account_id = account_id.into();
        let pins = match storage.load()? {
            None => BTreeMap::new(),
            Some(bytes) => {
                let (stored_account, pins) = decode(&bytes)?;
                if stored_account != account_id {
                    return Err(PinStoreError::WrongAccount {
                        stored: stored_account,
                        expected: account_id,
                    });
                }
                pins
            }
        };
        Ok(Self {
            account_id,
            durable: storage.is_durable(),
            approvals_opt_in: false,
            storage,
            clock: Box::new(system_now_ms),
            inner: Mutex::new(Inner {
                pins,
                ..Inner::empty()
            }),
        })
    }

    /// Replace the clock (unix ms) used for `first_seen_ms`. For tests.
    pub fn with_clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// The explicit "reset trust" user action: replace whatever `storage`
    /// holds (including a corrupt store) with an empty book for `account_id`.
    /// Every device is then trusted on first use again.
    ///
    /// **Stop every process that uses the store first** (review round 8 P4). A
    /// process that is still running keeps its pins in memory and merges them
    /// back into the emptied store at its next sync (the safe direction: the
    /// reset is undone, not exploited), and the book that is reset is not the
    /// one a running process holds. Reset, then start the processes again.
    pub fn reset_trust(account_id: &str, storage: &dyn PinStorage) -> Result<(), PinStoreError> {
        let empty = encode(account_id, &BTreeMap::new())?;
        storage.update(&mut |_ignored| Ok(Some(empty.clone())))
    }

    /// The account this book belongs to.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, PinStoreError> {
        self.inner.lock().map_err(|_| PinStoreError::Poisoned)
    }

    /// How `ed25519` relates to the pin for `device_id`. In-memory only (no
    /// storage access); an unreadable lock counts as a mismatch.
    pub fn check(&self, device_id: &str, ed25519: &[u8; 32]) -> PinCheck {
        let Ok(inner) = self.lock() else {
            return PinCheck::Mismatch;
        };
        match inner.pins.get(device_id) {
            None => PinCheck::Unpinned,
            Some(PinState::Pinned { keys, .. }) if keys.ed25519 == *ed25519 => PinCheck::Match,
            Some(_) => PinCheck::Mismatch,
        }
    }

    /// What is remembered about `device_id`.
    pub fn get(&self, device_id: &str) -> Option<PinState> {
        self.lock().ok()?.pins.get(device_id).cloned()
    }

    /// Whether `device_id` has any pin state (pinned or conflicted). This is
    /// the approver's persisted known-id set.
    pub fn is_pinned(&self, device_id: &str) -> bool {
        self.lock()
            .map(|i| i.pins.contains_key(device_id))
            .unwrap_or(true)
    }

    /// Every pinned id, sorted.
    pub fn pinned_device_ids(&self) -> Vec<String> {
        self.lock()
            .map(|i| i.pins.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// The distinct mismatches seen since the last [`take_mismatches`](Self::take_mismatches)
    /// (at most the 256 most recent). One per `(device id, offered keys)`.
    pub fn mismatches(&self) -> Vec<PinMismatch> {
        self.lock()
            .map(|i| i.events.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Drain the mismatch events (an app that has shown them to the user).
    /// A mismatch seen again afterwards is logged and reported again.
    pub fn take_mismatches(&self) -> Vec<PinMismatch> {
        let Ok(mut inner) = self.lock() else {
            return Vec::new();
        };
        inner.event_keys.clear();
        inner.events.drain(..).collect()
    }

    /// Apply the pins to a verified roster: record a pin for every entry
    /// [`first_use_rule`] admits and that has none, and remove every entry that
    /// disagrees with its pin. Entries for ids that cannot be pinned (a v1
    /// entry) pass through unchanged.
    ///
    /// `entries` MUST come from a roster verified against the household
    /// authority root ([`first_use_rule`]'s precondition).
    ///
    /// Storage is touched only when a new pin must be recorded or an entry
    /// disagreed (to merge another process's pins before deciding). A failure
    /// to read or write the store returns `Err` and nothing is recorded: the
    /// caller must refuse, not fall back to the unfiltered entries.
    pub(crate) fn filter_roster(
        &self,
        entries: HashMap<String, VerifiedRosterEntry>,
    ) -> Result<PinFiltered, PinStoreError> {
        let mut inner = self.lock()?;
        let now = (self.clock)();

        let mut adds: Vec<(String, PinnedKeys)> = Vec::new();
        let mut disagrees = false;
        for (id, entry) in &entries {
            match verdict(&inner.pins, id, entry) {
                PinCheck::Unpinned => {
                    if let Some(keys) = first_use_rule(entry) {
                        adds.push((id.clone(), keys));
                    }
                }
                PinCheck::Mismatch => disagrees = true,
                PinCheck::Match => {}
            }
        }

        if !adds.is_empty() || disagrees {
            self.sync(&mut inner, &adds, now)?;
        }

        let mut kept = HashMap::with_capacity(entries.len());
        let mut refused = Vec::new();
        for (id, entry) in entries {
            if verdict(&inner.pins, &id, &entry) == PinCheck::Mismatch {
                let mismatch = mismatch_event(&inner.pins, &id, &entry, now);
                record_event(&mut inner, &mismatch);
                refused.push(mismatch);
            } else {
                kept.insert(id, entry);
            }
        }
        Ok(PinFiltered {
            entries: kept,
            refused,
        })
    }

    /// Check caller-supplied entries against the pins **without ever recording
    /// one** (review round 8 Q1). `filter_roster` is the only
    /// writer of pins, and it is fed only from rosters this device fetched and
    /// verified; a caller that builds entries by hand (or concatenates fetches)
    /// must not be able to create a pin, because a pin is permanent and the
    /// entry was never verified here.
    ///
    /// Entries that agree with a pin are kept; those that disagree are refused
    /// (and reported like any mismatch); a pinnable entry with no pin is **not**
    /// kept and its id is returned in `unpinned`. Before deciding, pins another
    /// process has recorded are merged in from the store (read only: nothing is
    /// written). A store that cannot be read is an error.
    pub fn check_roster(
        &self,
        entries: HashMap<String, VerifiedRosterEntry>,
    ) -> Result<PinChecked, PinStoreError> {
        let mut inner = self.lock()?;
        let now = (self.clock)();
        if let Some(bytes) = self.storage.load()? {
            let (stored_account, theirs) = decode(&bytes)?;
            if stored_account != self.account_id {
                return Err(PinStoreError::WrongAccount {
                    stored: stored_account,
                    expected: self.account_id.clone(),
                });
            }
            merge_into(&mut inner.pins, theirs);
        }
        let mut kept = HashMap::with_capacity(entries.len());
        let mut refused = Vec::new();
        let mut unpinned = Vec::new();
        for (id, entry) in entries {
            match verdict(&inner.pins, &id, &entry) {
                PinCheck::Match => {
                    kept.insert(id, entry);
                }
                PinCheck::Mismatch => {
                    let mismatch = mismatch_event(&inner.pins, &id, &entry, now);
                    record_event(&mut inner, &mismatch);
                    refused.push(mismatch);
                }
                PinCheck::Unpinned => {
                    if first_use_rule(&entry).is_some() {
                        unpinned.push(id);
                    } else {
                        kept.insert(id, entry);
                    }
                }
            }
        }
        unpinned.sort();
        Ok(PinChecked {
            entries: kept,
            refused,
            unpinned,
        })
    }

    /// Merge the stored state with this process's, add `adds` that are still
    /// unpinned after the merge, and write the union. Nothing in `inner`
    /// changes unless the whole read-merge-write succeeded.
    fn sync(
        &self,
        inner: &mut Inner,
        adds: &[(String, PinnedKeys)],
        now: i64,
    ) -> Result<(), PinStoreError> {
        let mut next: Option<BTreeMap<String, PinState>> = None;
        let base = &inner.pins;
        let account = &self.account_id;
        self.storage.update(&mut |stored| {
            let mut merged = base.clone();
            if let Some(bytes) = &stored {
                let (stored_account, theirs) = decode(bytes)?;
                if &stored_account != account {
                    return Err(PinStoreError::WrongAccount {
                        stored: stored_account,
                        expected: account.clone(),
                    });
                }
                merge_into(&mut merged, theirs);
            }
            for (id, keys) in adds {
                merged.entry(id.clone()).or_insert(PinState::Pinned {
                    keys: *keys,
                    seq: 0,
                    first_seen_ms: now,
                });
            }
            if merged.len() > MAX_PINNED_DEVICES {
                return Err(PinStoreError::TooManyDevices);
            }
            let encoded = encode(account, &merged)?;
            let changed = stored.as_deref() != Some(encoded.as_slice());
            next = Some(merged);
            Ok(changed.then_some(encoded))
        })?;
        if let Some(merged) = next {
            inner.pins = merged;
        }
        Ok(())
    }
}

impl Inner {
    fn empty() -> Self {
        Self {
            pins: BTreeMap::new(),
            events: VecDeque::new(),
            event_keys: HashSet::new(),
        }
    }
}

/// How one served entry relates to the pin for its id: the identity key must
/// match, and the sealing key too when the entry carries one.
fn verdict(pins: &BTreeMap<String, PinState>, id: &str, entry: &VerifiedRosterEntry) -> PinCheck {
    match pins.get(id) {
        None => PinCheck::Unpinned,
        Some(PinState::Pinned { keys, .. }) => {
            let ed_ok = keys.ed25519 == entry.ed25519_pubkey;
            let x_ok = entry
                .sealing
                .map(|s| s.x25519_pubkey == keys.x25519)
                .unwrap_or(true);
            if ed_ok && x_ok {
                PinCheck::Match
            } else {
                PinCheck::Mismatch
            }
        }
        Some(PinState::Conflicted { .. }) => PinCheck::Mismatch,
    }
}

fn mismatch_event(
    pins: &BTreeMap<String, PinState>,
    id: &str,
    entry: &VerifiedRosterEntry,
    now: i64,
) -> PinMismatch {
    let (pinned, conflicted) = match pins.get(id) {
        Some(PinState::Pinned { keys, .. }) => (*keys, false),
        Some(PinState::Conflicted { keys, .. }) => (keys[0], true),
        None => unreachable!("a mismatch needs a pin"),
    };
    PinMismatch {
        device_id: id.to_string(),
        pinned,
        conflicted,
        offered_ed25519: entry.ed25519_pubkey,
        offered_x25519: entry.sealing.map(|s| s.x25519_pubkey),
        seen_at_ms: now,
    }
}

/// Log and remember a mismatch the first time this `(id, offered keys)` is
/// seen; repeated sightings change nothing.
fn record_event(inner: &mut Inner, m: &PinMismatch) {
    let key = (m.device_id.clone(), m.offered_ed25519, m.offered_x25519);
    if !inner.event_keys.insert(key) {
        return;
    }
    tracing::warn!(
        device_id = %m.device_id,
        conflicted = m.conflicted,
        "{}",
        m.describe()
    );
    inner.events.push_back(m.clone());
    while inner.events.len() > MAX_EVENTS {
        if let Some(old) = inner.events.pop_front() {
            inner
                .event_keys
                .remove(&(old.device_id, old.offered_ed25519, old.offered_x25519));
        }
    }
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roster::VerifiedSealingKey;

    fn entry(id: &str, ed: u8, x: Option<u8>) -> VerifiedRosterEntry {
        VerifiedRosterEntry {
            device_id: id.to_string(),
            ed25519_pubkey: [ed; 32],
            sealing: x.map(|x| VerifiedSealingKey {
                x25519_pubkey: [x; 32],
                created_at_ms: 1,
            }),
        }
    }

    fn one(e: VerifiedRosterEntry) -> HashMap<String, VerifiedRosterEntry> {
        HashMap::from([(e.device_id.clone(), e)])
    }

    fn keys(ed: u8, x: u8) -> PinnedKeys {
        PinnedKeys {
            ed25519: [ed; 32],
            x25519: [x; 32],
        }
    }

    fn pinned(ed: u8, x: u8, first: i64) -> PinState {
        PinState::Pinned {
            keys: keys(ed, x),
            seq: 0,
            first_seen_ms: first,
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "fk-pin-{tag}-{}-{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        d
    }

    // ---- the rule ---------------------------------------------------------

    #[test]
    fn only_a_v2_entry_with_a_sealing_key_is_pinnable() {
        assert_eq!(first_use_rule(&entry("a", 1, Some(2))), Some(keys(1, 2)));
        assert_eq!(first_use_rule(&entry("a", 1, None)), None);
    }

    #[test]
    fn first_sight_pins_and_a_different_key_is_then_refused() {
        let book = PinBook::in_memory("acct");
        let out = book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        assert!(out.entries.contains_key("a") && out.refused.is_empty());
        match book.get("a") {
            Some(PinState::Pinned {
                keys: k, seq: 0, ..
            }) => assert_eq!(k, keys(1, 2)),
            other => panic!("expected a pin at seq 0, got {other:?}"),
        }

        // A different identity key, the same sealing key.
        let out = book.filter_roster(one(entry("a", 9, Some(2)))).unwrap();
        assert!(out.entries.is_empty());
        assert_eq!(out.refused.len(), 1);
        assert_eq!(out.refused[0].device_id, "a");
        // The same identity key, a different sealing key.
        let out = book.filter_roster(one(entry("a", 1, Some(9)))).unwrap();
        assert!(out.entries.is_empty());
        // The honest entry is still accepted.
        let out = book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        assert!(out.entries.contains_key("a"));
    }

    #[test]
    fn an_entry_without_a_sealing_key_cannot_carry_a_different_identity_key() {
        let book = PinBook::in_memory("acct");
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        // Same identity key and no sealing key: narrows nothing, passes.
        let out = book.filter_roster(one(entry("a", 1, None))).unwrap();
        assert!(out.entries.contains_key("a"));
        // A different identity key with no sealing key (a v1 entry): refused.
        let out = book.filter_roster(one(entry("a", 7, None))).unwrap();
        assert!(out.entries.is_empty());
        assert_eq!(out.refused[0].offered_x25519, None);
    }

    #[test]
    fn a_v1_entry_is_never_pinned_and_passes_through() {
        let book = PinBook::in_memory("acct");
        let out = book.filter_roster(one(entry("old", 1, None))).unwrap();
        assert!(out.entries.contains_key("old"));
        assert!(!book.is_pinned("old"));
    }

    #[test]
    fn absence_is_not_removal() {
        let book = PinBook::in_memory("acct");
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        // A later roster that does not mention `a` at all.
        book.filter_roster(one(entry("b", 3, Some(4)))).unwrap();
        assert!(book.is_pinned("a"), "the pin outlives an absent entry");
        let out = book.filter_roster(one(entry("a", 8, Some(2)))).unwrap();
        assert!(out.entries.is_empty(), "and still refuses a different key");
    }

    #[test]
    fn a_pin_never_revives_a_device_the_roster_does_not_serve() {
        let book = PinBook::in_memory("acct");
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        let out = book.filter_roster(HashMap::new()).unwrap();
        assert!(out.entries.is_empty());
    }

    #[test]
    fn mismatch_events_are_deduplicated_and_bounded() {
        let book = PinBook::in_memory("acct");
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        for _ in 0..5 {
            book.filter_roster(one(entry("a", 9, Some(2)))).unwrap();
        }
        assert_eq!(book.mismatches().len(), 1, "once per (id, offered keys)");
        book.filter_roster(one(entry("a", 8, Some(2)))).unwrap();
        assert_eq!(book.mismatches().len(), 2);
        assert!(book.mismatches()[0]
            .describe()
            .contains("different key for device a"));
        assert_eq!(book.take_mismatches().len(), 2);
        assert!(book.mismatches().is_empty());
        for i in 0..(MAX_EVENTS as u32 + 40) {
            let mut e = entry("a", 1, Some(2));
            e.ed25519_pubkey[..4].copy_from_slice(&(i + 1).to_be_bytes());
            e.ed25519_pubkey[31] = 0xEE;
            book.filter_roster(one(e)).unwrap();
        }
        assert_eq!(book.mismatches().len(), MAX_EVENTS);
    }

    // ---- merge ------------------------------------------------------------

    #[test]
    fn merge_is_commutative_idempotent_and_conflicts_on_the_same_seq() {
        let a = pinned(1, 2, 50);
        let b = pinned(3, 4, 70);
        let c = PinState::Conflicted {
            keys: [keys(1, 2), keys(3, 4)],
            first_seen_ms: 50,
        };
        let higher = PinState::Pinned {
            keys: keys(3, 4),
            seq: 1,
            first_seen_ms: 90,
        };
        let all = [a.clone(), b.clone(), c.clone(), higher.clone()];
        for x in &all {
            assert_eq!(&merge_state(x, x), x, "idempotent");
            for y in &all {
                assert_eq!(merge_state(x, y), merge_state(y, x), "commutative");
                // Joining twice changes nothing more.
                let j = merge_state(x, y);
                assert_eq!(merge_state(&j, y), j);
                assert_eq!(merge_state(&j, x), j);
            }
        }
        assert_eq!(merge_state(&a, &b), c, "same seq, different keys");
        // A higher seq does NOT replace a pin (review round 8 P2): different keys
        // conflict whatever the sequence number.
        assert!(matches!(
            merge_state(&a, &higher),
            PinState::Conflicted { .. }
        ));
        // Conflicted outranks Pinned.
        assert!(matches!(merge_state(&c, &a), PinState::Conflicted { .. }));
    }

    #[test]
    fn a_conflicted_id_is_refused_even_for_one_of_its_keys() {
        let storage = MemoryPinStorage::new();
        let mut pins = BTreeMap::new();
        pins.insert(
            "a".to_string(),
            PinState::Conflicted {
                keys: [keys(1, 2), keys(3, 4)],
                first_seen_ms: 5,
            },
        );
        storage
            .update(&mut |_| Ok(Some(encode("acct", &pins).unwrap())))
            .unwrap();
        let book = PinBook::open("acct", Box::new(storage)).unwrap();
        for ed in [1u8, 3, 9] {
            let x = if ed == 3 { 4 } else { 2 };
            let out = book.filter_roster(one(entry("a", ed, Some(x)))).unwrap();
            assert!(out.entries.is_empty());
            assert!(out.refused[0].conflicted);
        }
        assert_eq!(book.check("a", &[1; 32]), PinCheck::Mismatch);
    }

    // ---- codec ------------------------------------------------------------

    fn sample_store() -> (Vec<u8>, BTreeMap<String, PinState>) {
        let mut pins = BTreeMap::new();
        pins.insert("dev-a".to_string(), pinned(1, 2, 1000));
        pins.insert(
            "dev-b".to_string(),
            PinState::Conflicted {
                keys: [keys(3, 4), keys(5, 6)],
                first_seen_ms: 2000,
            },
        );
        (encode("acct", &pins).unwrap(), pins)
    }

    #[test]
    fn the_format_round_trips_and_is_deterministic() {
        let (bytes, pins) = sample_store();
        let (acct, back) = decode(&bytes).unwrap();
        assert_eq!(acct, "acct");
        assert_eq!(back, pins);
        assert_eq!(encode("acct", &back).unwrap(), bytes);
        assert_eq!(&bytes[..8], b"QRPINSTO");
        assert_eq!(bytes[8], PIN_STORE_FORMAT_VERSION);
    }

    #[test]
    fn every_truncation_and_every_flipped_byte_is_refused() {
        let (bytes, _) = sample_store();
        for n in 0..bytes.len() {
            assert!(decode(&bytes[..n]).is_err(), "truncated to {n}");
        }
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 0x01;
            assert!(decode(&b).is_err(), "byte {i} flipped");
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(decode(&extra).is_err(), "trailing byte");
    }

    #[test]
    fn a_newer_format_is_named_not_misread() {
        let (mut bytes, _) = sample_store();
        bytes[8] = 2;
        assert_eq!(
            decode(&bytes).unwrap_err(),
            PinStoreError::UnsupportedFormat {
                found: 2,
                supported: 1
            }
        );
    }

    #[test]
    fn duplicate_ids_and_unknown_states_are_refused_even_with_a_valid_checksum() {
        // Hand-build a body with a valid checksum but a bad record.
        fn seal(mut body: Vec<u8>) -> Vec<u8> {
            let d = Sha256::digest(&body);
            body.extend_from_slice(&d);
            body
        }
        let mut head = MAGIC.to_vec();
        head.push(1);
        put_str(&mut head, "acct").unwrap();
        let rec = |state: u8| {
            let mut r = Vec::new();
            put_str(&mut r, "x").unwrap();
            r.push(state);
            r.extend_from_slice(&[7; 64]);
            r.extend_from_slice(&0u32.to_be_bytes());
            r.extend_from_slice(&0i64.to_be_bytes());
            r
        };
        let mut dup = head.clone();
        dup.extend_from_slice(&2u32.to_be_bytes());
        dup.extend(rec(1));
        dup.extend(rec(1));
        assert!(matches!(decode(&seal(dup)), Err(PinStoreError::Corrupt(_))));
        let mut bad = head.clone();
        bad.extend_from_slice(&1u32.to_be_bytes());
        bad.extend(rec(9));
        assert!(matches!(decode(&seal(bad)), Err(PinStoreError::Corrupt(_))));
        let mut huge = head;
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode(&seal(huge)),
            Err(PinStoreError::Corrupt(_))
        ));
    }

    /// review round 8 P2 (the reviewer's `xr8_higher_seq_in_the_store_silently_replaces_a_pin`,
    /// converted). A store write with `seq = 1` and other keys used to replace the
    /// pin silently and the attacker's entry was then accepted. A non-zero
    /// sequence number is now refused when the store is read (nothing before
    /// the signed lifecycle record of L2 justifies one), and never wins a merge.
    #[test]
    fn a_higher_sequence_number_in_the_store_cannot_replace_a_pin() {
        let storage = MemoryPinStorage::new();
        let book = PinBook::open("acct", Box::new(storage.clone())).unwrap();
        book.filter_roster(one(entry("dev-a", 1, Some(2)))).unwrap();
        let mut pins = BTreeMap::new();
        pins.insert(
            "dev-a".to_string(),
            PinState::Pinned {
                keys: keys(3, 4),
                seq: 1,
                first_seen_ms: 0,
            },
        );
        let bytes = encode("acct", &pins).unwrap();
        assert!(matches!(decode(&bytes), Err(PinStoreError::Corrupt(m)) if m.contains("sequence")));
        storage.update(&mut |_| Ok(Some(bytes.clone()))).unwrap();
        // The running book fails closed at its next sync (a mismatch sends it
        // to the store); the attacker's entry is not accepted.
        let res = book.filter_roster(one(entry("dev-a", 3, Some(4))));
        assert!(
            !matches!(&res, Ok(f) if f.entries.contains_key("dev-a")),
            "the substituted entry must not be accepted: {res:?}"
        );
        // A fresh process refuses to open the store at all.
        assert!(matches!(
            PinBook::open("acct", Box::new(storage)),
            Err(PinStoreError::Corrupt(_))
        ));
    }

    #[test]
    fn durability_is_a_property_of_the_storage_and_approvals_follow_it() {
        let mem = PinBook::in_memory("acct");
        assert!(!mem.is_durable() && !mem.approvals_allowed());
        let opened = PinBook::open("acct", Box::new(MemoryPinStorage::new())).unwrap();
        assert!(!opened.is_durable() && !opened.approvals_allowed());
        assert!(PinBook::in_memory_unsafe_for_approvals("acct").approvals_allowed());
        assert!(!PinBook::in_memory_unsafe_for_approvals("acct").is_durable());
        let dir = tmpdir("durable");
        let file = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(dir.join("pins.bin")).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        assert!(file.is_durable() && file.approvals_allowed());
        fs::remove_dir_all(dir).unwrap();
    }

    /// review round 8 Q1. `check_roster` only checks: it never records a pin, never
    /// writes the store, keeps agreeing and unpinnable entries, refuses
    /// disagreeing ones, and reports pinnable-but-unpinned ids.
    #[test]
    fn check_roster_never_records_a_pin() {
        let storage = MemoryPinStorage::new();
        let book = PinBook::open("acct", Box::new(storage.clone())).unwrap();
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        let before = storage.load().unwrap();
        let mut batch = HashMap::new();
        for e in [
            entry("a", 1, Some(2)),  // agrees
            entry("b", 3, Some(4)),  // pinnable, never seen
            entry("c", 5, None),     // v1: cannot be pinned
            entry("a2", 6, Some(7)), // another unseen id
        ] {
            batch.insert(e.device_id.clone(), e);
        }
        let out = book.check_roster(batch).unwrap();
        assert!(out.entries.contains_key("a") && out.entries.contains_key("c"));
        assert!(!out.entries.contains_key("b") && !out.entries.contains_key("a2"));
        assert_eq!(out.unpinned, ["a2", "b"]);
        assert!(out.refused.is_empty());
        assert!(
            !book.is_pinned("b") && !book.is_pinned("a2"),
            "nothing recorded in memory"
        );
        assert_eq!(
            storage.load().unwrap(),
            before,
            "nothing written to the store"
        );
        // A disagreeing entry is refused and reported, still without recording.
        let out = book.check_roster(one(entry("a", 9, Some(2)))).unwrap();
        assert!(out.entries.is_empty() && out.refused.len() == 1);
        assert_eq!(book.mismatches().len(), 1);
        // A pin another process recorded is seen (read only).
        let other = PinBook::open("acct", Box::new(storage.clone())).unwrap();
        other.filter_roster(one(entry("b", 3, Some(4)))).unwrap();
        let out = book.check_roster(one(entry("b", 3, Some(4)))).unwrap();
        assert!(out.entries.contains_key("b") && out.unpinned.is_empty());
        let out = book.check_roster(one(entry("b", 8, Some(4)))).unwrap();
        assert!(out.entries.is_empty(), "and refuses a different key for it");
    }

    // ---- location checks (review round 8 Q2, Q3) -------------------------------

    /// Refused because group or others can write it: the group-writable
    /// variant (with the fix in its text), or the world-writable one.
    fn is_writable_refusal(e: &PinStoreError) -> bool {
        matches!(
            e,
            PinStoreError::GroupWritable { .. } | PinStoreError::UnsafePermissions(_)
        )
    }

    const MOUNTINFO: &str = "\
22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
30 22 0:25 / /tmp rw,nosuid,nodev shared:5 - tmpfs tmpfs rw
31 22 0:26 / /run rw,nosuid,nodev shared:6 - tmpfs tmpfs rw,mode=755
32 31 0:27 / /run/user/1000 rw,nosuid,nodev shared:7 - tmpfs tmpfs rw
40 22 259:3 / /home rw,relatime shared:9 - xfs /dev/nvme0n1p1 rw
41 40 259:4 / /home/with\\040space rw - ext4 /dev/sdb1 rw
42 22 0:30 / /var/lib/x rw - overlay overlay rw
43 30 0:31 / /tmp/persistent rw - ext4 /dev/sdc1 rw
";

    #[test]
    fn the_filesystem_type_comes_from_the_longest_mount_point() {
        use super::unix_location::{fstype_for_path, is_volatile_type};
        let t = |p: &str| fstype_for_path(MOUNTINFO, Path::new(p));
        assert_eq!(t("/tmp/x/pins.bin").as_deref(), Some("tmpfs"));
        assert_eq!(t("/run/user/1000/pins").as_deref(), Some("tmpfs"));
        assert_eq!(t("/home/me/.local/pins").as_deref(), Some("xfs"));
        assert_eq!(
            t("/home/with space/p").as_deref(),
            Some("ext4"),
            "octal escape"
        );
        assert_eq!(t("/var/lib/x/p").as_deref(), Some("overlay"));
        assert_eq!(
            t("/tmp/persistent/p").as_deref(),
            Some("ext4"),
            "a disk mounted under tmpfs"
        );
        assert_eq!(t("/etc/p").as_deref(), Some("ext4"));
        // `/tmpfoo` is not under `/tmp`.
        assert_eq!(t("/tmpfoo/p").as_deref(), Some("ext4"));
        assert!(is_volatile_type("tmpfs") && is_volatile_type("ramfs"));
        assert!(
            !is_volatile_type("ext4") && !is_volatile_type("xfs") && !is_volatile_type("overlay")
        );
    }

    /// review round 8 Q2. A path on tmpfs is refused unless opted in by name; the
    /// real mount table decides, so this skips where `/dev/shm` is not tmpfs.
    #[cfg(unix)]
    #[test]
    fn a_store_on_tmpfs_is_refused_unless_opted_in() {
        let shm = Path::new("/dev/shm");
        let Ok(canon) = fs::canonicalize(shm) else {
            eprintln!("SKIPPED: no /dev/shm");
            return;
        };
        if super::unix_location::volatile_fstype(&canon).is_none() {
            eprintln!("SKIPPED: /dev/shm is not a volatile filesystem here");
            return;
        }
        let dir = shm.join(format!("fk-pin-volatile-{}", std::process::id()));
        let path = dir.join("pins.bin");
        // Default: refused on open, with the filesystem named.
        match PinBook::open("acct", Box::new(FilePinStorage::new(&path))) {
            Err(PinStoreError::VolatileFilesystem { fstype, .. }) => assert_eq!(fstype, "tmpfs"),
            other => panic!(
                "expected VolatileFilesystem, got {:?}",
                other.map(|_| "opened")
            ),
        }
        // ...and a write is refused too (nothing created).
        let storage = FilePinStorage::new(&path);
        assert!(matches!(
            storage.update(&mut |_| Ok(None)),
            Err(PinStoreError::VolatileFilesystem { .. })
        ));
        assert!(!path.exists());
        // The named opt-in (for tests) works.
        let book = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    /// review round 8 Q3: symlinks, owners and ancestors.
    #[cfg(unix)]
    #[test]
    fn the_store_location_must_be_ours_unlinked_and_under_safe_ancestors() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tmpdir("loc");
        let fresh = |p: &Path| FilePinStorage::new(p).unsafe_allow_volatile_filesystem();
        let euid = super::unix_location::effective_uid().unwrap();

        // Control: our own 0700 directory under a sticky root-owned /tmp.
        let path = dir.join("pins.bin");
        fresh(&path).update(&mut |_| Ok(None)).unwrap();
        assert!(fresh(&path).check_location_as(euid).is_ok());

        // Owned by someone else: simulated by claiming another effective uid.
        assert!(matches!(
            fresh(&path).check_location_as(euid.wrapping_add(1)),
            Err(PinStoreError::UnsafePermissions(m)) if m.contains("not owned")
        ));

        // A symlinked store directory (even to a perfectly good directory).
        let real = dir.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.join("link");
        symlink(&real, &link).unwrap();
        assert!(matches!(
            PinBook::open("acct", Box::new(fresh(&link.join("pins.bin")))),
            Err(PinStoreError::UnsafePermissions(m)) if m.contains("symlink")
        ));
        // A symlinked store file.
        let target = real.join("elsewhere.bin");
        fs::write(&target, b"x").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, real.join("pins.bin")).unwrap();
        assert!(matches!(
            PinBook::open("acct", Box::new(fresh(&real.join("pins.bin")))),
            Err(PinStoreError::UnsafePermissions(m)) if m.contains("symlink")
        ));

        // An ancestor owned by another user (simulated: the directory is ours,
        // so a different effective uid makes it foreign).
        assert!(matches!(
            FilePinStorage::check_ancestors(&dir.join("child"), 1, euid.wrapping_add(1)),
            Err(PinStoreError::UnsafePermissions(m)) if m.contains("owned by another user")
        ));
        assert!(FilePinStorage::check_ancestors(&dir.join("child"), 1, euid).is_ok());

        // An ancestor that group or others can write (ssh StrictModes).
        let loose = dir.join("loose");
        fs::create_dir(&loose).unwrap();
        let inner = loose.join("inner");
        fs::create_dir(&inner).unwrap();
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o700)).unwrap();
        let inner_store = inner.join("pins.bin");
        for mode in [0o770, 0o707, 0o777, 0o1777] {
            fs::set_permissions(&loose, fs::Permissions::from_mode(mode)).unwrap();
            let res = PinBook::open("acct", Box::new(fresh(&inner_store)));
            assert!(
                res.as_ref().err().is_some_and(is_writable_refusal),
                "ancestor {mode:o} (sticky but not root-owned) must be refused: {:?}",
                res.err()
            );
        }
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(PinBook::open("acct", Box::new(fresh(&inner_store))).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    /// review round 8 Q3-bis (the reviewer's `xr11_symlink_in_a_world_writable_ancestor_is_not_checked`,
    /// converted). The store path is `<base>/shared/link/sub/pins.bin`, where
    /// `shared` is `0777` and `link` points into a `0700` tree. The checks used
    /// to run on the canonical path while the store was opened through the path
    /// it was GIVEN, so anyone who could write `shared` could repoint `link`
    /// and swap the store. Now the path is resolved once and every open, lock,
    /// read and rename uses only the canonical result.
    #[cfg(unix)]
    #[test]
    fn a_symlink_higher_up_the_given_path_cannot_be_repointed_after_the_check() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let base = tmpdir("q3bis");
        let mode =
            |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        // The directory holding the link is ours and private to us: nobody
        // else can repoint it, so the layout is allowed. (The same layout under
        // a directory others can write is refused outright: see
        // `a_symlink_in_a_directory_others_can_write_is_refused_at_open`.)
        // Here the "attacker" repoints it as us, to show the storage keeps
        // using what it resolved.
        let shared = base.join("shared");
        fs::create_dir(&shared).unwrap();
        mode(&shared, 0o755);
        let safe = base.join("safe");
        fs::create_dir_all(safe.join("sub")).unwrap();
        mode(&safe, 0o700);
        mode(&safe.join("sub"), 0o700);
        let evil = base.join("evil");
        fs::create_dir_all(evil.join("sub")).unwrap();
        mode(&evil, 0o700);
        mode(&evil.join("sub"), 0o700);
        symlink(&safe, shared.join("link")).unwrap();
        let given = shared.join("link").join("sub").join("pins.bin");

        let storage = FilePinStorage::new(&given).unsafe_allow_volatile_filesystem();
        let book = PinBook::open("acct", Box::new(storage)).expect("resolves into the safe tree");
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        let real = fs::canonicalize(safe.join("sub")).unwrap().join("pins.bin");
        assert!(
            real.exists(),
            "the store is written at the canonical location"
        );

        // The attacker repoints `link` at a directory of their choosing. The
        // storage keeps using the location it resolved, so the next write still
        // lands in the safe tree and nothing is created in the other one.
        fs::remove_file(shared.join("link")).unwrap();
        symlink(&evil, shared.join("link")).unwrap();
        book.filter_roster(one(entry("b", 3, Some(4)))).unwrap();
        assert!(
            !evil.join("sub").join("pins.bin").exists(),
            "nothing leaks through the repointed link"
        );
        let reread = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&real).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        assert!(reread.is_pinned("a") && reread.is_pinned("b"));

        // A NEW storage over the repointed path resolves again, and what it
        // resolves to must pass every check: a directory somebody else could
        // write is refused, not used.
        mode(&evil.join("sub"), 0o777);
        let fresh = FilePinStorage::new(&given).unsafe_allow_volatile_filesystem();
        let res = PinBook::open("acct", Box::new(fresh));
        assert!(
            res.as_ref().err().is_some_and(is_writable_refusal),
            "a repointed link into a writable directory is refused: {:?}",
            res.err()
        );
        fs::remove_dir_all(base).unwrap();
    }

    /// review round 8 S1 (the reviewer's `xr12_repointed_link_selects_the_store_on_restart`,
    /// converted). Resolving once per storage object does not stop a RESTART from
    /// resolving the same given path again: with `shared` writable by others,
    /// whoever can write it repoints `link` at another `0700` directory the
    /// victim owns, and the restarted process opens a store in which the pins
    /// are not (a wipe, or a rollback to an older file). The given path is now
    /// walked component by component at open: a symlink in a directory that
    /// fails the ancestor rule refuses the path, so process 1 cannot even start
    /// on it and there is nothing to repoint.
    #[cfg(unix)]
    #[test]
    fn a_symlink_in_a_directory_others_can_write_is_refused_at_open() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let base = tmpdir("s1");
        let mode =
            |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        let shared = base.join("shared");
        fs::create_dir(&shared).unwrap();
        mode(&shared, 0o777);
        for d in ["safe", "safe/sub", "other", "other/sub"] {
            fs::create_dir(base.join(d)).unwrap();
            mode(&base.join(d), 0o700);
        }
        symlink(base.join("safe"), shared.join("link")).unwrap();
        let given = shared.join("link").join("sub").join("pins.bin");
        let open = |p: &Path| {
            PinBook::open(
                "acct",
                Box::new(FilePinStorage::new(p).unsafe_allow_volatile_filesystem()),
            )
        };

        // Process 1 cannot start on it, and says why.
        let res = open(&given);
        match &res {
            Err(PinStoreError::UnsafePermissions(m)) => {
                assert!(
                    m.contains("passes through a symlink") && m.contains("which others can change"),
                    "{m}"
                )
            }
            other => panic!(
                "expected a refusal, got {:?}",
                other.as_ref().map(|_| "opened")
            ),
        }
        // Both group-writable and world-writable holders count, and so does a
        // sticky directory that is not root-owned.
        for m in [0o770, 0o707, 0o1777] {
            mode(&shared, m);
            assert!(open(&given).is_err(), "holder {m:o}");
        }
        // The reviewer's restart: even if process 1 had pinned (through the
        // canonical path), a restart over the same GIVEN path after a repoint
        // is refused rather than opening the other store.
        let real = safe_store_with_pin(&base.join("safe").join("sub").join("pins.bin"));
        assert!(real.is_pinned("dev-a"));
        fs::remove_file(shared.join("link")).unwrap();
        symlink(base.join("other"), shared.join("link")).unwrap();
        mode(&shared, 0o777);
        assert!(
            open(&given).is_err(),
            "the restart over the same given path is refused"
        );

        // Control: the same layout under a directory only we can write is fine
        // (our own links; nobody else can repoint them).
        mode(&shared, 0o755);
        assert!(open(&given).is_ok());
        fs::remove_dir_all(base).unwrap();
    }

    /// A directory tree for the symlink-chain tests under one private base:
    /// `mine` (0700, ours), `shared` (0777, anyone may repoint links in it),
    /// `safe/sub` and `other/sub` (0700).
    #[cfg(unix)]
    fn chain_tree(tag: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let base = tmpdir(tag);
        for (d, m) in [
            ("mine", 0o700),
            ("shared", 0o777),
            ("safe", 0o700),
            ("safe/sub", 0o700),
            ("other", 0o700),
            ("other/sub", 0o700),
        ] {
            fs::create_dir(base.join(d)).unwrap();
            fs::set_permissions(base.join(d), fs::Permissions::from_mode(m)).unwrap();
        }
        base
    }

    #[cfg(unix)]
    fn open_at(p: &Path) -> Result<PinBook, PinStoreError> {
        PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(p).unsafe_allow_volatile_filesystem()),
        )
    }

    #[cfg(unix)]
    fn refused_for_a_link(res: &Result<PinBook, PinStoreError>) -> bool {
        matches!(res, Err(PinStoreError::UnsafePermissions(m))
            if m.contains("passes through a symlink") && m.contains("which others can change"))
    }

    /// review round 8 S1-bis (the reviewer's `xr13_symlink_chain_through_a_writable_dir`,
    /// converted). `mine/outer` is OUR link in a private directory, and points
    /// into `shared/inner`, a link in a 0777 directory, which points at `safe`.
    /// The walk used to look only at the symlinks named in the GIVEN path, saw
    /// `mine/outer` (fine), and never the second link inside its target:
    /// repointing `shared/inner` and restarting opened a store with the pins
    /// wiped. Every symlink the kernel would follow is now checked, at any depth.
    #[cfg(unix)]
    #[test]
    fn a_symlink_chain_through_a_directory_others_can_write_is_refused() {
        use std::os::unix::fs::symlink;
        let base = chain_tree("s1bis");
        symlink(base.join("safe"), base.join("shared/inner")).unwrap(); // others can repoint this
        symlink(base.join("shared/inner"), base.join("mine/outer")).unwrap(); // ours
        let given = base.join("mine/outer/sub/pins.bin");
        let res = open_at(&given);
        assert!(refused_for_a_link(&res), "{:?}", res.err());
        // The reviewer's sequence: even after a "first run" through the safe
        // tree, repointing the inner link and restarting does not open `other`.
        let real = safe_store_with_pin(&base.join("safe/sub/pins.bin"));
        assert!(real.is_pinned("dev-a"));
        fs::remove_file(base.join("shared/inner")).unwrap();
        symlink(base.join("other"), base.join("shared/inner")).unwrap();
        assert!(
            open_at(&given).is_err(),
            "the restart is refused, not opened on another store"
        );
        fs::remove_dir_all(base).unwrap();
    }

    /// A chain of three links, every one in a directory only we can write
    /// (relative and absolute targets mixed): allowed, resolved to the real
    /// directory, and the store lands there. One link in the middle of the
    /// chain held in a world-writable directory refuses the lot.
    #[cfg(unix)]
    #[test]
    fn a_chain_of_three_links_is_checked_link_by_link() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let base = chain_tree("chain3");
        let mine = base.join("mine");
        symlink("l2", mine.join("l1")).unwrap(); //                   relative target
        symlink(base.join("mine/l3"), mine.join("l2")).unwrap(); //   absolute target
        symlink(base.join("safe"), mine.join("l3")).unwrap();
        let given = mine.join("l1/sub/pins.bin");
        let book =
            open_at(&given).expect("three links, all ours, in a directory only we can write");
        book.filter_roster(one(entry("dev-a", 1, Some(2)))).unwrap();
        assert!(
            base.join("safe/sub/pins.bin").exists(),
            "the store is in the real directory"
        );
        drop(book);
        // Move the middle link into the world-writable directory.
        fs::remove_file(mine.join("l2")).unwrap();
        symlink(base.join("mine/l3"), base.join("shared/l2")).unwrap();
        fs::remove_file(mine.join("l1")).unwrap();
        symlink(base.join("shared/l2"), mine.join("l1")).unwrap();
        let res = open_at(&given);
        assert!(refused_for_a_link(&res), "{:?}", res.err());
        // ...but the same chain with the holder made private again is fine.
        fs::set_permissions(base.join("shared"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_at(&given).is_ok());
        fs::remove_dir_all(base).unwrap();
    }

    /// A link loop is refused (after the hop cap), and does not hang.
    #[cfg(unix)]
    #[test]
    fn a_symlink_loop_is_refused_without_hanging() {
        use std::os::unix::fs::symlink;
        let base = chain_tree("loop");
        let mine = base.join("mine");
        symlink("b", mine.join("a")).unwrap();
        symlink("a", mine.join("b")).unwrap();
        let started = std::time::Instant::now();
        let res = open_at(&mine.join("a/sub/pins.bin"));
        assert!(
            matches!(&res, Err(PinStoreError::UnsafePermissions(m)) if m.contains("more than")),
            "{:?}",
            res.err()
        );
        // A link to itself.
        symlink("self", mine.join("self")).unwrap();
        assert!(open_at(&mine.join("self/pins.bin")).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // 41 links in a row is more than the cap; 3 is not.
        for i in 0..41 {
            symlink(format!("n{}", i + 1), mine.join(format!("n{i}"))).unwrap();
        }
        symlink(base.join("safe"), mine.join("n41")).unwrap();
        let res = open_at(&mine.join("n0/sub/pins.bin"));
        assert!(
            matches!(&res, Err(PinStoreError::UnsafePermissions(m)) if m.contains("more than")),
            "{:?}",
            res.err()
        );
        fs::remove_dir_all(base).unwrap();
    }

    /// `..` in the TARGET of a link we would expand is refused (a relative
    /// target that climbs out cannot be followed lexically), as is `..` in the
    /// given path; an absolute target is fine.
    #[cfg(unix)]
    #[test]
    fn dot_dot_in_a_link_target_is_refused() {
        use std::os::unix::fs::symlink;
        let base = chain_tree("linkdots");
        let mine = base.join("mine");
        symlink("../safe", mine.join("up")).unwrap();
        let res = open_at(&mine.join("up/sub/pins.bin"));
        assert!(
            matches!(&res, Err(PinStoreError::UnsafePermissions(m)) if m.contains("`..`")),
            "{:?}",
            res.err()
        );
        // A target that merely contains a `.` is normalised away.
        symlink("./../safe", mine.join("up2")).unwrap();
        assert!(open_at(&mine.join("up2/sub/pins.bin")).is_err());
        // The absolute spelling of the same place is fine.
        symlink(base.join("safe"), mine.join("abs")).unwrap();
        assert!(open_at(&mine.join("abs/sub/pins.bin")).is_ok());
        fs::remove_dir_all(base).unwrap();
    }

    /// A link owned by someone else is refused even when it sits in a trusted
    /// directory (here the sticky root-owned `/tmp`, where anyone may create
    /// links). The other user is simulated by claiming a different effective uid.
    #[cfg(unix)]
    #[test]
    fn a_link_owned_by_another_user_is_refused_even_in_a_sticky_system_directory() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let tmp = Path::new("/tmp");
        let Ok(m) = fs::metadata(tmp) else {
            eprintln!("SKIPPED: no /tmp");
            return;
        };
        if m.uid() != 0 || m.mode() & 0o1000 == 0 {
            eprintln!("SKIPPED: /tmp is not a sticky root-owned directory here");
            return;
        }
        let base = chain_tree("linkowner");
        let link = tmp.join(format!("fk-linkowner-{}", std::process::id()));
        let _ = fs::remove_file(&link);
        symlink(base.join("safe"), &link).unwrap();
        let storage = FilePinStorage::new(link.join("sub").join("pins.bin"));
        let euid = super::unix_location::effective_uid().unwrap();
        let ok = storage.resolve_by_hand(euid);
        let foreign = storage.resolve_by_hand(euid.wrapping_add(1));
        fs::remove_file(&link).unwrap();
        fs::remove_dir_all(base).unwrap();
        assert!(ok.is_ok(), "control: our own link in /tmp: {ok:?}");
        assert!(
            matches!(&foreign, Err(PinStoreError::UnsafePermissions(m)) if m.contains("owned by another user")),
            "{foreign:?}"
        );
    }

    fn safe_store_with_pin(path: &Path) -> PinBook {
        let book = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        book.filter_roster(one(entry("dev-a", 1, Some(2)))).unwrap();
        book
    }

    /// `..` below the existing part of a store path is refused (it could point
    /// anywhere once the missing directories exist).
    #[cfg(unix)]
    #[test]
    fn dot_dot_below_the_existing_directory_is_refused() {
        let dir = tmpdir("dotdot");
        let given = dir.join("missing").join("..").join("pins.bin");
        let res = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&given).unsafe_allow_volatile_filesystem()),
        );
        assert!(matches!(res, Err(PinStoreError::UnsafePermissions(m)) if m.contains("..")));
        fs::remove_dir_all(dir).unwrap();
    }

    /// The message for a group-writable store location is exactly the agreed
    /// text: the path, the group, and the fix.
    #[cfg(unix)]
    #[test]
    fn the_group_writable_refusal_says_what_to_do() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tmpdir("groupmsg");
        let path = dir.join("pins.bin");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
        let gid = fs::metadata(&dir).unwrap().gid();
        let err = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .err()
        .expect("refused");
        let name = super::unix_location::group_name(gid);
        let who = name
            .as_deref()
            .map(|n| format!("`{n}`"))
            .unwrap_or_else(|| "(name unknown)".into());
        let d = fs::canonicalize(&dir).unwrap().display().to_string();
        assert!(
            matches!(&err, PinStoreError::GroupWritable { gid: g, .. } if *g == gid),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!(
                "pin store refused: `{d}` is writable by group {who} (gid `{gid}`); anyone in that \
                 group could replace this device's pins. Fix: `chmod g-w '{d}'`, or keep the store \
                 in a private directory such as `~/.local/state/<app>/` (created 0700)."
            )
        );
        // World-writable is a different, plainer refusal.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o707)).unwrap();
        let err = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .err()
        .expect("refused");
        assert!(
            matches!(&err, PinStoreError::UnsafePermissions(m) if m.contains("writable by everyone")),
            "{err:?}"
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    /// `/usr` is root-owned: a store directory that belongs to another user is
    /// refused for a real (non-root) process too.
    #[cfg(unix)]
    #[test]
    fn a_directory_owned_by_another_user_is_refused_for_real() {
        use std::os::unix::fs::MetadataExt;
        if super::unix_location::effective_uid().unwrap() == 0 {
            eprintln!("SKIPPED: running as root");
            return;
        }
        let root_owned = Path::new("/usr");
        assert_eq!(fs::metadata(root_owned).unwrap().uid(), 0);
        let res = PinBook::open(
            "acct",
            Box::new(
                FilePinStorage::new(root_owned.join("pins.bin")).unsafe_allow_volatile_filesystem(),
            ),
        );
        assert!(matches!(res, Err(PinStoreError::UnsafePermissions(m)) if m.contains("not owned")));
    }

    // ---- storage: memory --------------------------------------------------

    #[test]
    fn pins_persist_through_the_storage_and_survive_a_reopen() {
        let storage = MemoryPinStorage::new();
        {
            let book = PinBook::open("acct", Box::new(storage.clone())).unwrap();
            book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        }
        let book = PinBook::open("acct", Box::new(storage)).unwrap();
        assert!(book.is_pinned("a"));
        let out = book.filter_roster(one(entry("a", 9, Some(2)))).unwrap();
        assert!(out.entries.is_empty(), "refused after a restart");
    }

    #[test]
    fn a_fresh_in_memory_book_forgets_everything_which_restores_first_use() {
        let book = PinBook::in_memory("acct");
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        let restarted = PinBook::in_memory("acct");
        let out = restarted
            .filter_roster(one(entry("a", 9, Some(2))))
            .unwrap();
        assert!(
            out.entries.contains_key("a"),
            "characterization: an in-memory store restores the R1 hole after a restart"
        );
    }

    #[test]
    fn a_store_for_another_account_is_refused() {
        let storage = MemoryPinStorage::new();
        PinBook::open("acct", Box::new(storage.clone()))
            .unwrap()
            .filter_roster(one(entry("a", 1, Some(2))))
            .unwrap();
        assert!(matches!(
            PinBook::open("other", Box::new(storage)),
            Err(PinStoreError::WrongAccount { .. })
        ));
    }

    /// A storage that models two processes without an exclusion: while `gated`,
    /// both read the same stale bytes before either writes (a lost update).
    struct Unlocked {
        shared: Arc<Mutex<Option<Vec<u8>>>>,
        gate: Arc<std::sync::Barrier>,
        gated: Arc<std::sync::atomic::AtomicBool>,
    }
    impl PinStorage for Unlocked {
        fn is_durable(&self) -> bool {
            true
        }
        fn load(&self) -> Result<Option<Vec<u8>>, PinStoreError> {
            Ok(self.shared.lock().unwrap().clone())
        }
        fn update(
            &self,
            f: &mut dyn FnMut(Option<Vec<u8>>) -> Result<Option<Vec<u8>>, PinStoreError>,
        ) -> Result<(), PinStoreError> {
            let read = self.shared.lock().unwrap().clone();
            if self.gated.load(Ordering::SeqCst) {
                self.gate.wait(); // both have read before either writes
            }
            if let Some(new) = f(read)? {
                *self.shared.lock().unwrap() = Some(new);
            }
            Ok(())
        }
    }

    #[test]
    fn two_stores_that_pinned_different_keys_merge_to_conflicted_and_the_id_is_refused() {
        let shared = Arc::new(Mutex::new(None));
        let gate = Arc::new(std::sync::Barrier::new(2));
        let gated = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mk = || {
            Arc::new(
                PinBook::open(
                    "acct",
                    Box::new(Unlocked {
                        shared: shared.clone(),
                        gate: gate.clone(),
                        gated: gated.clone(),
                    }),
                )
                .unwrap(),
            )
        };
        let (p1, p2) = (mk(), mk());
        // Both processes see `a` for the first time at the same instant, with
        // different keys, over a backend with no exclusion: a lost update.
        let h1 = {
            let p = p1.clone();
            std::thread::spawn(move || p.filter_roster(one(entry("a", 1, Some(2)))).unwrap())
        };
        let h2 = {
            let p = p2.clone();
            std::thread::spawn(move || p.filter_roster(one(entry("a", 5, Some(6)))).unwrap())
        };
        let (r1, r2) = (h1.join().unwrap(), h2.join().unwrap());
        assert!(
            r1.entries.contains_key("a") && r2.entries.contains_key("a"),
            "each accepted its own first sight: that is what the lost race looks like"
        );
        // The next time either needs the store, the merge sees both and the
        // id becomes Conflicted: refused, in both processes, and persisted.
        gated.store(false, Ordering::SeqCst);
        // Two rounds: the writer whose pin is in the store merges nothing new
        // in round one; the other conflicts it; round two carries it back.
        for _round in 0..2 {
            for p in [&p1, &p2] {
                let out = p.filter_roster(one(entry("a", 9, Some(9)))).unwrap();
                assert!(out.entries.is_empty());
            }
        }
        for p in [&p1, &p2] {
            assert!(
                matches!(p.get("a"), Some(PinState::Conflicted { .. })),
                "{:?}",
                p.get("a")
            );
            // Neither of the two original keys is accepted any more.
            for (ed, x) in [(1, 2), (5, 6)] {
                let out = p.filter_roster(one(entry("a", ed, Some(x)))).unwrap();
                assert!(
                    out.entries.is_empty(),
                    "conflicted ids are refused outright"
                );
            }
        }
        let reread = PinBook::open(
            "acct",
            Box::new(Unlocked {
                shared: shared.clone(),
                gate: gate.clone(),
                gated: gated.clone(),
            }),
        )
        .unwrap();
        assert!(matches!(reread.get("a"), Some(PinState::Conflicted { .. })));
    }

    #[test]
    fn two_books_over_one_locked_store_agree_and_the_second_refuses_a_different_key() {
        let storage = MemoryPinStorage::new();
        let p1 = PinBook::open("acct", Box::new(storage.clone())).unwrap();
        let p2 = PinBook::open("acct", Box::new(storage)).unwrap();
        let r1 = p1.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        assert!(r1.entries.contains_key("a"));
        // p2 has not seen `a`; its sync merges p1's pin before deciding.
        let r2 = p2.filter_roster(one(entry("a", 5, Some(6)))).unwrap();
        assert!(
            r2.entries.is_empty(),
            "p1's pin was merged in before p2 decided"
        );
        assert_eq!(r2.refused[0].pinned, keys(1, 2));
    }

    // ---- storage: file ----------------------------------------------------

    #[test]
    fn the_file_store_round_trips_is_private_and_leaves_no_temp_files() {
        let dir = tmpdir("file");
        let path = dir.join("state").join("pins.bin");
        {
            let book = PinBook::open(
                "acct",
                Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
            )
            .unwrap();
            book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        }
        let book = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        assert!(book.is_pinned("a"));
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_corrupt_or_truncated_file_fails_closed_and_is_not_rebuilt() {
        let dir = tmpdir("corrupt");
        let path = dir.join("pins.bin");
        {
            let book = PinBook::open(
                "acct",
                Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
            )
            .unwrap();
            book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        }
        let good = fs::read(&path).unwrap();
        // Truncated mid-record.
        fs::write(&path, &good[..good.len() - 10]).unwrap();
        assert!(matches!(
            PinBook::open(
                "acct",
                Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem())
            ),
            Err(PinStoreError::Corrupt(_))
        ));
        // Garbage.
        fs::write(&path, b"hello").unwrap();
        assert!(PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem())
        )
        .is_err());
        // Open did not touch it.
        assert_eq!(fs::read(&path).unwrap(), b"hello");
        // The explicit user action rebuilds it, empty.
        PinBook::reset_trust(
            "acct",
            &FilePinStorage::new(&path).unsafe_allow_volatile_filesystem(),
        )
        .unwrap();
        let book = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        assert!(book.pinned_device_ids().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_store_corrupted_while_running_refuses_the_next_new_device() {
        let dir = tmpdir("midrun");
        let path = dir.join("pins.bin");
        let book = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        fs::write(&path, b"damaged").unwrap();
        // A device already pinned in memory still works (no storage access)...
        assert!(book
            .filter_roster(one(entry("a", 1, Some(2))))
            .unwrap()
            .entries
            .contains_key("a"));
        // ...but a first sight needs the store, finds it damaged and fails.
        let err = book.filter_roster(one(entry("b", 3, Some(4)))).unwrap_err();
        assert!(matches!(err, PinStoreError::Corrupt(_)), "{err:?}");
        assert!(!book.is_pinned("b"), "nothing recorded on failure");
        // A mismatch also consults the store and fails closed.
        assert!(book.filter_roster(one(entry("a", 9, Some(2)))).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_store_that_cannot_be_written_fails_closed_and_records_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("ro");
        let sub = dir.join("s");
        fs::create_dir_all(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        let path = sub.join("pins.bin");
        let book = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o500)).unwrap();
        // Running as root ignores directory permissions; skip then.
        let probe = sub.join("probe");
        let can_write_anyway = fs::write(&probe, b"x").is_ok();
        if can_write_anyway {
            let _ = fs::remove_file(&probe);
            fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
            eprintln!("SKIPPED: directory permissions are not enforced for this user");
            return;
        }
        let err = book.filter_roster(one(entry("b", 3, Some(4)))).unwrap_err();
        assert!(matches!(err, PinStoreError::Io(_)), "{err:?}");
        assert!(
            !book.is_pinned("b"),
            "an unrecorded pin is not kept in memory"
        );
        // A device that is already pinned keeps working.
        assert!(book
            .filter_roster(one(entry("a", 1, Some(2))))
            .unwrap()
            .entries
            .contains_key("a"));
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    /// review round 8 P5. A store directory or file that group or others can write
    /// is refused on open; a directory the SDK creates is `0700`.
    #[cfg(unix)]
    #[test]
    fn a_store_that_group_or_others_can_write_is_refused_on_open() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("perms");
        let path = dir.join("pins.bin");
        {
            let book = PinBook::open(
                "acct",
                Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
            )
            .unwrap();
            book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        }
        let open = || {
            PinBook::open(
                "acct",
                Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
            )
        };
        assert!(
            open().is_ok(),
            "control: the 0700 directory and 0600 file are fine"
        );
        for bad in [0o770, 0o707, 0o777] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(bad)).unwrap();
            assert!(
                open().err().is_some_and(|e| is_writable_refusal(&e)),
                "directory {bad:o}"
            );
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        for bad in [0o660, 0o606, 0o666] {
            fs::set_permissions(&path, fs::Permissions::from_mode(bad)).unwrap();
            assert!(
                open().err().is_some_and(|e| is_writable_refusal(&e)),
                "file {bad:o}"
            );
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(open().is_ok());
        // A directory the SDK creates itself is private even under a loose umask.
        let fresh = dir.join("a").join("b").join("pins.bin");
        let book = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&fresh).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        let mode = fs::metadata(fresh.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        fs::remove_dir_all(dir).unwrap();
    }

    /// review round 8 P5. Temp files a crashed writer left behind are removed on
    /// open (when no other process holds the lock) and on the next update.
    #[test]
    fn leftover_temp_files_are_cleaned_up() {
        let dir = tmpdir("temps");
        let path = dir.join("pins.bin");
        {
            let book = PinBook::open(
                "acct",
                Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
            )
            .unwrap();
            book.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        }
        let stale = |n: &str| dir.join(format!(".pins.bin.tmp.{n}"));
        let unrelated = dir.join("keep-me");
        fs::write(&unrelated, b"x").unwrap();
        fs::write(stale("111.0"), b"half a write").unwrap();
        PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        assert!(!stale("111.0").exists(), "removed on open");
        fs::write(stale("222.7"), b"half a write").unwrap();
        let book = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        fs::write(stale("333.1"), b"half a write").unwrap();
        book.filter_roster(one(entry("b", 3, Some(4)))).unwrap();
        assert!(!stale("333.1").exists(), "removed on the next update");
        assert!(unrelated.exists(), "and nothing else is touched");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn two_file_books_share_the_store_under_the_os_lock() {
        let dir = tmpdir("two");
        let path = dir.join("pins.bin");
        let p1 = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        let p2 = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        p1.filter_roster(one(entry("a", 1, Some(2)))).unwrap();
        let out = p2.filter_roster(one(entry("a", 5, Some(6)))).unwrap();
        assert!(out.entries.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn many_threads_racing_on_one_file_store_pin_exactly_one_key() {
        let dir = tmpdir("race");
        let path = dir.join("pins.bin");
        let mut handles = Vec::new();
        for i in 1..=16u8 {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                // One book per "process".
                let book = PinBook::open(
                    "acct",
                    Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
                )
                .unwrap();
                let out = book.filter_roster(one(entry("a", i, Some(i)))).unwrap();
                (i, out.entries.contains_key("a"))
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let accepted: Vec<_> = results.iter().filter(|(_, ok)| *ok).collect();
        assert_eq!(
            accepted.len(),
            1,
            "exactly one key wins first use: {results:?}"
        );
        let book = PinBook::open(
            "acct",
            Box::new(FilePinStorage::new(&path).unsafe_allow_volatile_filesystem()),
        )
        .unwrap();
        match book.get("a") {
            Some(PinState::Pinned { keys, .. }) => assert_eq!(keys.ed25519, [accepted[0].0; 32]),
            other => panic!("expected the winner's pin, got {other:?}"),
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
