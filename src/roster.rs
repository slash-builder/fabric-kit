//! Roster read (D3) — the client-side verifier for `TRoster`/`RRoster`
//! (`quickring.me: docs/protocol.md` "Roster read",
//! `docs/encryption.md` §5.4).
//!
//! A device learns a peer's public keys by asking the hub for the peer's
//! roster entry, then **verifying that entry against the household
//! authority root it already holds**. The hub is a *directory*, never an
//! *authority*: every field in [`message_kit::messages::RosterEntry`] is exactly
//! what its signer produced, and the hub can withhold or stale an entry but
//! cannot forge one. This module is the verifier that makes that true on
//! the reading side — everything here is checking, not trusting.
//!
//! ## The only entry point is [`crate::client::FabricClient::fetch_roster`]
//!
//! There is deliberately no "get the roster I already have" method
//! anywhere in this crate, and no type here that a caller can stash and
//! reuse. `encryption.md` §5.4.4's **fetch-before-wrap** rule is normative:
//!
//! > A roster entry MUST NOT be taken from any cache when it is being used
//! > to produce a wrap or a seal. The `TRoster` → verify → wrap sequence is
//! > one act.
//!
//! The API shape here is the enforcement mechanism, not just documentation
//! of the rule: `fetch_roster` does the network round trip and the
//! verification together, every call, and returns owned data with no
//! "refresh" or "still valid?" method attached to it. A caller that wants
//! to avoid the round trip has no sanctioned way to do it in this SDK —
//! which is the point. (Caching a [`VerifiedRosterEntry`] for *display* —
//! a device list, a fingerprint screen — is fine, per §5.4.4; it is only
//! wrong to use a cached one to decide where a content key goes. This
//! module cannot see which one a caller is doing, so the rule is on the
//! caller, same as the spec states it.)
//!
//! **One sanctioned cache, and it is not for wrapping.**
//! [`crate::frame_sig::FrameAuthenticator`] keeps `device_id -> ed25519_pubkey`
//! from a verified fetch for at most 30 s, to check a sender signature on
//! incoming frames (S1c). It refetches once on a miss or a failed signature,
//! and it never feeds a wrap or a seal.
//!
//! **A `device_id` served twice is denied, both copies.** A v1 attestation
//! signs only the bare identity key, so it does not bind the `device_id` a hub
//! serves it under; "the last copy wins" would let a hub put one device's
//! genuine key under another's id (XREVIEW-6 F2). `verify_roster` drops every
//! entry whose `device_id` appears more than once in a reply.
//!
//! ## Fail-closed, structurally
//!
//! [`RosterFetch::entries`] contains **only** entries that passed every one
//! of the seven checks in §5.4.5, run in order, in [`verify_roster`]. There
//! is no field on [`VerifiedRosterEntry`] or anywhere else in this module's
//! public shape that exposes an unverified or partially-verified value —
//! an entry that fails any check simply is not in the map. This is a
//! deliberate type-level enforcement of "absent, not degraded"
//! (`encryption.md` §5.4.4): there is no method to call and no field to
//! read that would let a caller accidentally wrap to a rejected entry.
//! Rejections are logged via `tracing::warn!` (the "failure is surfaced"
//! requirement) but are not structured data a caller could branch on to
//! "use anyway."
//!
//! A root that does not match what this device already holds, and cannot
//! be chained to it via a verified [`message_kit::messages::TransitionAttestation`],
//! is a harder failure than a single bad entry: [`verify_roster`] returns
//! `Err` rather than an empty [`RosterFetch`], because an empty roster and
//! "this whole reply is untrusted" must not look the same to a caller.
//!
//! ## Truncation is not absence
//!
//! [`RosterFetch::truncated`] is `true` only when a whole-roster request
//! (`device_ids` empty) was cut short by the hub. §5.4.4 is normative:
//! *"`truncated = true` MUST NOT be used to conclude anything about a
//! device that is not present in the reply."* This module cannot enforce
//! that on a caller's behalf — the flag is surfaced, not hidden, and the
//! caller who reads "device X is not in `entries`" MUST check `truncated`
//! before concluding X is unpaired.
//!
//! ## What verification actually proves, given what the wire carries
//!
//! Step 4 of §5.4.5 requires an entry's approver to itself "belong to a
//! device whose own chain terminates at the household authority root."
//! The wire gives exactly one link per entry — an approver pubkey and a
//! signature — so this implementation walks that link **recursively**
//! through the other entries in the *same* `RRoster` response (by
//! `ed25519_pubkey`), re-verifying every intermediate hop's own attestation
//! the same way, until it reaches an attestation signed directly by the
//! effective household authority root, or a bounded depth
//! ([`MAX_CHAIN_DEPTH`]) / cycle is hit and the chain is rejected. Walking
//! a chain of any real depth therefore requires the **whole-roster** form
//! of `TRoster` (empty `device_ids`) — which is what §5.4.4 already
//! recommends for a wrap anyway — since a `device_ids`-scoped reply will
//! usually not include the intermediate ancestors needed to resolve
//! anything beyond one hop from the root.
//!
//! **Known gap, not this module's to close:** nothing on the wire binds a
//! `RosterEntry.ed25519_pubkey` to "the device that generated the current
//! `household_authority_root_pubkey`." [`crate::household::HouseholdAuthorityRoot`]
//! is a deliberately distinct key type from a device's identity key (R9:
//! "never conflate"), and `TransitionAttestation` attests a bare public key,
//! not a device id. In practice this means the base case that terminates a
//! chain is an attestation whose `approver_pubkey` is *literally* the
//! authority root's own bytes — i.e. whoever holds the root signs at least
//! the first post-handoff approval with it directly. That is a real
//! open question for whoever designs the handoff's device-approval step
//! (messaging-architect/data-architect), not something this module can
//! paper over; flagged rather than guessed past.

use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::attestation::{attestation_material_v1, verify_attestation_v2};
use crate::error::FabricError;
use crate::sealing::verify_sealing_key_cross_signature;
// QR-220: canonical wire types from message-kit (see `crate::proto`).
// Aliased to `v1` so the reader-facing `v1::RosterEntry` spellings below —
// which the doc comments and the D3 spec references both use — are
// unchanged by the extraction.
use message_kit::messages as v1;

/// Bound on how many approver hops [`verify_link`] will walk before
/// refusing to trust a chain. Real households are small and pairing chains
/// are expected to be shallow (root, then one or two levels of "an already
/// -paired device approved this one") — this exists to turn a
/// hostile/malformed roster with a long or cyclic approver graph into a
/// bounded, cheap rejection rather than unbounded recursion.
const MAX_CHAIN_DEPTH: usize = 16;

/// A verified X25519 sealing key — present on a [`VerifiedRosterEntry`]
/// only when the entry's sealing fields were all present, the binding
/// signature verified, **and** the attestation covering the entry was v2
/// (`encryption.md` §5.4.5 steps 6–7). This is the value an HPKE wrap is
/// addressed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedSealingKey {
    pub x25519_pubkey: [u8; 32],
    pub created_at_ms: i64,
}

/// One roster entry that has passed every check in §5.4.5. `sealing` is
/// `None` for a device with no sealing key yet, a device whose sealing
/// binding failed to verify, or — normatively, regardless of what the
/// binding signature itself says — a device whose attestation is v1
/// (§5.4.5 step 7: a v1 attestation does not cover the sealing key, so it
/// proves only self-assertion, not human approval, and the device is not a
/// wrap target no matter what else is present).
#[derive(Debug, Clone)]
pub struct VerifiedRosterEntry {
    pub device_id: String,
    /// Ed25519 identity key. Always present on a verified entry — this is
    /// what made the entry verifiable in the first place.
    pub ed25519_pubkey: [u8; 32],
    pub sealing: Option<VerifiedSealingKey>,
}

/// Which approver chains a roster read accepts (SR-2 of the P0 security
/// review, 2026-12-07; the device-lifecycle design's `require_root_enrol`).
///
/// [`ChainToRoot`](Self::ChainToRoot) is §5.4.5 step 4 as written: an entry is
/// trusted when its approver chain, walked through the same reply, ends at the
/// household authority root. Any household member that can approve (Courier
/// can) therefore extends trust, and so does a hostile hub working on a fooled
/// approver.
///
/// [`RootDirect`](Self::RootDirect) additionally requires the entry's **own**
/// attestation to be **v2** and signed **directly** by the effective household
/// authority root (`approver_pubkey == root`). A peer-approved entry is absent
/// from the result exactly as an unverifiable one is (it is logged, never
/// returned degraded). This is the predicate a household LAN link uses before
/// it lets a device complete a TLS handshake: only devices the owner approved
/// with the root itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum EnrolmentPolicy {
    /// §5.4.5 step 4: any verified chain that ends at the root.
    #[default]
    ChainToRoot,
    /// Only entries whose own v2 attestation the root signed directly.
    RootDirect,
}

/// Is `entry` attested **v2, directly by `root`**? Says nothing about whether
/// the attestation's signature verifies: [`verify_roster_with_policy`] only asks
/// this of an entry that already passed every §5.4.5 check.
fn is_root_direct_v2(entry: &v1::RosterEntry, root: &[u8; 32]) -> bool {
    entry
        .attestation
        .as_ref()
        .is_some_and(|a| a.version == 2 && a.approver_pubkey.as_slice() == root.as_slice())
}

/// The result of a verified `TRoster`/`RRoster` round trip
/// ([`crate::client::FabricClient::fetch_roster`]).
#[derive(Debug, Clone)]
pub struct RosterFetch {
    /// Verified entries, keyed by `device_id`. Only entries that passed
    /// every §5.4.5 check are present — see this module's docs.
    pub entries: HashMap<String, VerifiedRosterEntry>,
    /// True only when a whole-roster request was cut short by the hub.
    /// **`truncated == true` MUST NOT be read as "any device missing from
    /// `entries` is unpaired"** — see this module's docs and
    /// `encryption.md` §5.4.4.
    pub truncated: bool,
    /// Server time, unix ms, from `RRoster.server_time_ms`.
    pub server_time_ms: i64,
    /// The household authority root this fetch actually verified against —
    /// equal to the `known_authority_root_pubkey` passed to `fetch_roster`
    /// unless `RRoster.authority_transition` was present and verified
    /// (§5.4.5 step 1), in which case this is the new, post-handoff root.
    /// Surfaced so a caller can persist a legitimately-observed rotation;
    /// this module does not persist anything itself.
    pub effective_authority_root_pubkey: [u8; 32],
}

/// Verify an `RRoster` reply against the household authority root the
/// caller already holds, per `encryption.md` §5.4.5, steps 1–7, failing
/// closed at each step. Pure and network-free — see this module's docs for
/// why: it takes the already-received wire message and a trust anchor, and
/// nothing else, which makes it directly unit-testable against hand-built
/// (including tampered) `RRoster` values without a mock hub.
///
/// `account_id` MUST come from the session established at `THello`
/// (`FabricClient::session().account_id`), never from anything in `reply`
/// — same rule `TRoster` itself follows for the same reason (protocol.md:
/// "the hub cannot choose the domain the signature is checked in").
pub(crate) fn verify_roster(
    reply: &v1::RRoster,
    known_authority_root_pubkey: &[u8; 32],
    account_id: &str,
) -> Result<RosterFetch, FabricError> {
    verify_roster_with_policy(
        reply,
        known_authority_root_pubkey,
        account_id,
        EnrolmentPolicy::ChainToRoot,
    )
}

/// [`verify_roster`] under an [`EnrolmentPolicy`]. With
/// [`EnrolmentPolicy::RootDirect`] an entry that passed every §5.4.5 check is
/// still dropped unless its own attestation is v2 and the effective root signed
/// it (the root after a verified transition, if the reply carried one). An
/// approver that is itself only peer-approved still resolves the chain for
/// *other* purposes under `ChainToRoot`; under `RootDirect` it simply is not
/// enough.
pub(crate) fn verify_roster_with_policy(
    reply: &v1::RRoster,
    known_authority_root_pubkey: &[u8; 32],
    account_id: &str,
    policy: EnrolmentPolicy,
) -> Result<RosterFetch, FabricError> {
    // Step 1: the root, possibly through a verified transition.
    let served_root: [u8; 32] = reply
        .household_authority_root_pubkey
        .as_slice()
        .try_into()
        .map_err(|_| {
            FabricError::Protocol(
                "RRoster.household_authority_root_pubkey is not a 32-byte key".into(),
            )
        })?;

    let effective_root = if served_root == *known_authority_root_pubkey {
        served_root
    } else {
        let transitioned = reply.authority_transition.as_ref().is_some_and(|t| {
            verify_transition(t, known_authority_root_pubkey, &served_root, account_id)
        });
        if !transitioned {
            // Normative: "A root that arrives with no chain to a root
            // already held MUST deny; a new root is never accepted on the
            // hub's word." This is a harder failure than a single rejected
            // entry — nothing in this reply can be trusted, so returning
            // an empty (but Ok) RosterFetch here would be indistinguishable
            // from a genuinely empty household, which is exactly the
            // silent-failure shape §5.4.4's fail-closed rules exist to
            // prevent.
            return Err(FabricError::Protocol(
                "RRoster authority root does not match the root this device already holds, \
                 and no valid transition attestation chains from it (encryption.md §5.4.5 \
                 step 1) — refusing to trust any entry in this reply"
                    .into(),
            ));
        }
        served_root
    };

    // Index entries by identity key so approver chains (step 4) can be
    // walked within this same response.
    let mut by_pubkey: HashMap<[u8; 32], &v1::RosterEntry> = HashMap::new();
    for entry in &reply.entries {
        if let Ok(pk) = <[u8; 32]>::try_from(entry.ed25519_pubkey.as_slice()) {
            by_pubkey.insert(pk, entry);
        }
    }

    // XREVIEW-6 F2: a device id served twice is a hostile or broken hub. A v1
    // attestation does not bind the device id, so "the last copy wins" would
    // let the hub put one device's genuine key under another's id. Deny
    // every copy: neither the genuine entry nor the relabelled one is
    // trusted. (A cut or missing entry is a refusal anyway; this only turns
    // an ambiguous one into the same refusal.)
    let mut seen_ids: HashSet<&str> = HashSet::new();
    let mut duplicated_ids: HashSet<&str> = HashSet::new();
    for entry in &reply.entries {
        if !seen_ids.insert(entry.device_id.as_str()) {
            duplicated_ids.insert(entry.device_id.as_str());
        }
    }

    let mut entries = HashMap::new();
    for entry in &reply.entries {
        if duplicated_ids.contains(entry.device_id.as_str()) {
            tracing::warn!(
                device_id = %entry.device_id,
                "roster serves this device_id more than once; denying every copy (XREVIEW-6 F2)"
            );
            continue;
        }
        match verify_entry(entry, &effective_root, &by_pubkey) {
            Some(_)
                if policy == EnrolmentPolicy::RootDirect
                    && !is_root_direct_v2(entry, &effective_root) =>
            {
                // SR-2: verified, but not approved by the root itself. Absent,
                // like any other entry that does not meet the read's bar.
                tracing::warn!(
                    device_id = %entry.device_id,
                    "roster entry is not root-direct (peer-approved or v1); absent under RootDirect (SR-2)"
                );
            }
            Some(verified) => {
                entries.insert(verified.device_id.clone(), verified);
            }
            None => {
                // Fail-closed, surfaced: the failure is logged, never
                // downgraded to a partial/weaker result, and never retried
                // against a relaxed check.
                tracing::warn!(
                    device_id = %entry.device_id,
                    "roster entry failed verification (encryption.md §5.4.5); treating as absent"
                );
            }
        }
    }

    Ok(RosterFetch {
        entries,
        truncated: reply.truncated,
        server_time_ms: reply.server_time_ms,
        effective_authority_root_pubkey: effective_root,
    })
}

/// Verify one top-level roster entry: steps 2–5 (identity, walked
/// recursively through the approver chain via [`verify_link`]), then steps
/// 6–7 (sealing key, gated on a v2 attestation).
fn verify_entry(
    entry: &v1::RosterEntry,
    root: &[u8; 32],
    by_pubkey: &HashMap<[u8; 32], &v1::RosterEntry>,
) -> Option<VerifiedRosterEntry> {
    let ed25519_pubkey: [u8; 32] = entry.ed25519_pubkey.as_slice().try_into().ok()?;

    // Step 2: attestation must be present at all (checked again inside
    // verify_link, but read here too so `.version` is available below
    // without re-matching).
    let attestation = entry.attestation.as_ref()?;

    let mut visited = HashSet::new();
    if !verify_link(entry, root, by_pubkey, 0, &mut visited) {
        return None; // steps 2-5, any failure anywhere in the chain
    }

    // Steps 6-7: a sealing key is only ever exposed under a v2
    // attestation. This check is unconditional — even a well-formed,
    // correctly-signed binding under a v1-attested identity key does not
    // make the entry wrappable, because a v1 attestation never covered the
    // sealing key in the first place (no human approved it).
    let sealing = if attestation.version == 2 {
        verify_sealing(entry, &ed25519_pubkey)
    } else {
        None
    };

    Some(VerifiedRosterEntry {
        device_id: entry.device_id.clone(),
        ed25519_pubkey,
        sealing,
    })
}

/// Verify one hop of an approver chain: this entry's own attestation
/// signature (steps 3 and 5), then recurse on its approver (step 4) until
/// the chain reaches `root` directly or a depth/cycle bound is hit.
///
/// Deliberately takes the whole [`v1::RosterEntry`], not separated fields:
/// an ancestor's own attestation must be checked against *that ancestor's*
/// `device_id`/`ed25519_pubkey`/`x25519_pubkey` (§5.4.2), never the
/// original leaf entry's.
fn verify_link(
    entry: &v1::RosterEntry,
    root: &[u8; 32],
    by_pubkey: &HashMap<[u8; 32], &v1::RosterEntry>,
    depth: usize,
    visited: &mut HashSet<[u8; 32]>,
) -> bool {
    if depth > MAX_CHAIN_DEPTH {
        return false;
    }
    let Ok(ed25519_pubkey) = <[u8; 32]>::try_from(entry.ed25519_pubkey.as_slice()) else {
        return false;
    };
    if !visited.insert(ed25519_pubkey) {
        return false; // cycle in the served approver graph — deny
    }

    // Step 2.
    let Some(attestation) = &entry.attestation else {
        return false;
    };
    let Ok(approver_pubkey) = <[u8; 32]>::try_from(attestation.approver_pubkey.as_slice()) else {
        return false;
    };
    let Ok(signature) = <[u8; 64]>::try_from(attestation.signature.as_slice()) else {
        return false;
    };

    // Step 3 + 5: known version, and the signature verifies over the
    // material reconstructed from THIS entry's own fields (§5.4.2) — never
    // a copy the attestation might carry (it doesn't carry one).
    let signature_ok = match attestation.version {
        1 => {
            let material = attestation_material_v1(&ed25519_pubkey);
            VerifyingKey::from_bytes(&approver_pubkey)
                .map(|vk| {
                    vk.verify(&material, &Signature::from_bytes(&signature))
                        .is_ok()
                })
                .unwrap_or(false)
        }
        2 => {
            let Ok(x25519_pubkey) = <[u8; 32]>::try_from(entry.x25519_pubkey.as_slice()) else {
                // A v2 attestation with no (well-formed) sealing key to
                // cover: there is nothing to reconstruct the signed
                // material from, so this cannot verify. Deny rather than
                // fall back to v1 material — never trial-verify (step 3).
                return false;
            };
            verify_attestation_v2(
                &approver_pubkey,
                &signature,
                &entry.device_id,
                &ed25519_pubkey,
                &x25519_pubkey,
                attestation.signed_at_ms,
            )
        }
        _ => return false, // unknown version: deny, never trial-verify
    };
    if !signature_ok {
        return false;
    }

    // Step 4: does the approver's own chain terminate at the root?
    if approver_pubkey == *root {
        return true;
    }
    match by_pubkey.get(&approver_pubkey) {
        Some(ancestor) => verify_link(ancestor, root, by_pubkey, depth + 1, visited),
        None => false, // approver is not the root and not resolvable in this reply
    }
}

/// Steps 6 (and the structural half of 7): verify the sealing-key binding.
/// Returns `None` for absent, malformed, or non-verifying fields — the
/// all-three-or-none rule is enforced implicitly, because a genuinely
/// absent field fails the fixed-size conversion the same way a malformed
/// one does.
fn verify_sealing(
    entry: &v1::RosterEntry,
    ed25519_pubkey: &[u8; 32],
) -> Option<VerifiedSealingKey> {
    let x25519_pubkey: [u8; 32] = entry.x25519_pubkey.as_slice().try_into().ok()?;
    let binding_sig: [u8; 64] = entry.sealing_binding_sig.as_slice().try_into().ok()?;
    verify_sealing_key_cross_signature(
        ed25519_pubkey,
        &x25519_pubkey,
        entry.sealing_created_at_ms,
        &binding_sig,
    )
    .ok()?;
    Some(VerifiedSealingKey {
        x25519_pubkey,
        created_at_ms: entry.sealing_created_at_ms,
    })
}

/// Verify a wire [`v1::TransitionAttestation`] against the §4.3 material,
/// under the OLD root the caller already holds — never the new one, and
/// never anything served in the reply itself for the signing key.
///
/// The reconstruction-and-signature-check itself is
/// [`crate::household::verify_transition_attestation`] — the same §4.3
/// material builder and Ed25519 check that `household.rs` uses to verify
/// a locally-produced attestation, reused here rather than duplicated
/// (see this module's top-level docs history: this module independently
/// reconstructed §4.3's material until `household.rs`'s own construction
/// was fixed to match it — confirmed byte-for-byte identical before this
/// module switched to calling it). What stays local to this module is the
/// part that is specifically a *roster-reply* trust decision, not a
/// property of the attestation record itself: the served attestation's
/// `approver_pubkey` MUST literally be the root this device already holds
/// (never merely "some root that made a valid signature"), and its
/// `household_authority_root_pubkey` MUST match the root the rest of this
/// `RRoster` reply actually claims.
fn verify_transition(
    t: &v1::TransitionAttestation,
    old_root: &[u8; 32],
    claimed_new_root: &[u8; 32],
    account_id: &str,
) -> bool {
    let Ok(approver_pubkey) = <[u8; 32]>::try_from(t.approver_pubkey.as_slice()) else {
        return false;
    };
    // The signer MUST literally be the root this device already holds —
    // an attestation for some other rotation proves nothing about this
    // one.
    if approver_pubkey != *old_root {
        return false;
    }
    let Ok(new_root) = <[u8; 32]>::try_from(t.household_authority_root_pubkey.as_slice()) else {
        return false;
    };
    if new_root != *claimed_new_root {
        return false;
    }
    let Ok(signature) = <[u8; 64]>::try_from(t.signature.as_slice()) else {
        return false;
    };
    let record = crate::household::TransitionAttestation {
        device0_pubkey: *old_root,
        household_authority_root_pubkey: new_root,
        signature,
        signed_at_ms: t.signed_at_ms,
    };
    crate::household::verify_transition_attestation(&record, account_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::household::HouseholdAuthorityRoot;
    use crate::pairing::DeviceKeypair;
    use crate::sealing::cross_sign_sealing_key;

    const SIGNED_AT_MS: i64 = 1_755_300_000_000;
    const ACCOUNT_ID: &str = "acct-test-1";

    /// A root-signed, v2-attested entry with a valid sealing key — the
    /// straightforward happy path everything else in this file is
    /// contrasted against.
    fn root_approved_v2_entry(
        root: &HouseholdAuthorityRoot,
        device_id: &str,
    ) -> (
        v1::RosterEntry,
        DeviceKeypair,
        crate::sealing::SealingKeypair,
    ) {
        let identity = DeviceKeypair::generate();
        let sealing = crate::sealing::SealingKeypair::generate();
        let ed = identity.public_key_bytes();
        let x = sealing.public_key_bytes();

        let material =
            crate::attestation::attestation_material_v2(device_id, &ed, &x, SIGNED_AT_MS)
                .expect("material");
        let signature = root.sign(&material);

        let binding_sig = cross_sign_sealing_key(&identity, &x, SIGNED_AT_MS);

        let entry = v1::RosterEntry {
            device_id: device_id.to_string(),
            ed25519_pubkey: ed.to_vec(),
            x25519_pubkey: x.to_vec(),
            sealing_binding_sig: binding_sig.to_vec(),
            sealing_created_at_ms: SIGNED_AT_MS,
            attestation: Some(v1::PairingAttestation {
                version: 2,
                approver_device_id: "root".to_string(),
                approver_pubkey: root.public_key_bytes().to_vec(),
                signature: signature.to_vec(),
                signed_at_ms: SIGNED_AT_MS,
            }),
        };
        (entry, identity, sealing)
    }

    fn rroster(root: &HouseholdAuthorityRoot, entries: Vec<v1::RosterEntry>) -> v1::RRoster {
        v1::RRoster {
            entries,
            household_authority_root_pubkey: root.public_key_bytes().to_vec(),
            authority_transition: None,
            truncated: false,
            server_time_ms: SIGNED_AT_MS,
        }
    }

    // ---- happy path -------------------------------------------------------

    #[test]
    fn a_root_approved_v2_entry_is_verified_with_a_usable_sealing_key() {
        let root = HouseholdAuthorityRoot::generate();
        let (entry, identity, sealing) = root_approved_v2_entry(&root, "dev-a");
        let reply = rroster(&root, vec![entry]);

        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        let verified = result.entries.get("dev-a").expect("dev-a present");
        assert_eq!(verified.ed25519_pubkey, identity.public_key_bytes());
        let sealing_out = verified.sealing.as_ref().expect("sealing key present");
        assert_eq!(sealing_out.x25519_pubkey, sealing.public_key_bytes());
        assert_eq!(sealing_out.created_at_ms, SIGNED_AT_MS);
        assert!(!result.truncated);
    }

    #[test]
    fn an_absent_requested_device_is_simply_missing_not_an_error() {
        let root = HouseholdAuthorityRoot::generate();
        let reply = rroster(&root, vec![]); // hub answered, nobody in it
        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        assert!(result.entries.is_empty());
    }

    // ---- negative cases the task explicitly calls out ---------------------

    /// A served entry with a tampered attestation signature MUST be
    /// rejected outright — not returned "unverified", not returned at all.
    #[test]
    fn a_tampered_attestation_signature_is_rejected_not_returned_unverified() {
        let root = HouseholdAuthorityRoot::generate();
        let (mut entry, _identity, _sealing) = root_approved_v2_entry(&root, "dev-a");
        // Flip a byte in the signature — simulates a hub (or attacker)
        // substituting a key without also being able to forge the
        // signature over it (the load-bearing property from §5.4.2).
        let att = entry.attestation.as_mut().expect("attestation");
        att.signature[0] ^= 0xFF;
        let reply = rroster(&root, vec![entry]);

        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        assert!(
            !result.entries.contains_key("dev-a"),
            "an entry with a tampered signature must not appear in the verified set at all"
        );
    }

    /// A substituted ed25519 or x25519 key breaks the signature it is
    /// served alongside (§5.4.2's whole point) — proven, not assumed.
    #[test]
    fn a_hub_substituted_sealing_key_breaks_the_attestation_it_ships_with() {
        let root = HouseholdAuthorityRoot::generate();
        let (mut entry, _identity, _sealing) = root_approved_v2_entry(&root, "dev-a");
        let attacker_sealing = crate::sealing::SealingKeypair::generate();
        entry.x25519_pubkey = attacker_sealing.public_key_bytes().to_vec();
        // NOTE: the binding signature is now also stale/invalid for the
        // substituted key, but the point of this test is that the
        // PairingAttestation itself already stops verifying first.
        let reply = rroster(&root, vec![entry]);

        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        assert!(!result.entries.contains_key("dev-a"));
    }

    /// A v1 attestation MUST NOT be silently treated as covering a sealing
    /// key — even when the entry otherwise carries a well-formed,
    /// correctly-signed sealing binding. This is §5.4.5 step 7: the
    /// identity is still trusted (v1 covers that much), but the device is
    /// never a wrap target.
    #[test]
    fn a_v1_attestation_never_yields_a_usable_sealing_key_even_with_a_valid_binding() {
        let root = HouseholdAuthorityRoot::generate();
        let identity = DeviceKeypair::generate();
        let sealing = crate::sealing::SealingKeypair::generate();
        let ed = identity.public_key_bytes();
        let x = sealing.public_key_bytes();

        // A well-formed v1 attestation: root signs the bare identity key.
        let v1_material = attestation_material_v1(&ed);
        let signature = root.sign(&v1_material);

        // A perfectly valid sealing-key binding, correctly signed by the
        // device's own identity key.
        let binding_sig = cross_sign_sealing_key(&identity, &x, SIGNED_AT_MS);

        let entry = v1::RosterEntry {
            device_id: "dev-a".to_string(),
            ed25519_pubkey: ed.to_vec(),
            x25519_pubkey: x.to_vec(),
            sealing_binding_sig: binding_sig.to_vec(),
            sealing_created_at_ms: SIGNED_AT_MS,
            attestation: Some(v1::PairingAttestation {
                version: 1,
                approver_device_id: "root".to_string(),
                approver_pubkey: root.public_key_bytes().to_vec(),
                signature: signature.to_vec(),
                signed_at_ms: SIGNED_AT_MS,
            }),
        };
        let reply = rroster(&root, vec![entry]);

        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        let verified = result
            .entries
            .get("dev-a")
            .expect("v1-attested identity is still trusted");
        assert!(
            verified.sealing.is_none(),
            "a v1 attestation must never yield Some(sealing), regardless of binding validity"
        );
    }

    /// A corrupted sealing-key binding signature MUST be rejected — the
    /// entry's identity stays trusted (its PairingAttestation is fine), but
    /// no sealing key is exposed for it.
    #[test]
    fn a_corrupted_sealing_binding_signature_yields_no_sealing_key() {
        let root = HouseholdAuthorityRoot::generate();
        let (mut entry, identity, _sealing) = root_approved_v2_entry(&root, "dev-a");
        entry.sealing_binding_sig[0] ^= 0xFF;
        let reply = rroster(&root, vec![entry]);

        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        let verified = result
            .entries
            .get("dev-a")
            .expect("identity still verifies");
        assert_eq!(verified.ed25519_pubkey, identity.public_key_bytes());
        assert!(verified.sealing.is_none());
    }

    /// A sealing key with a stripped binding signature (all-or-none, one
    /// missing) MUST NOT be treated as present.
    #[test]
    fn a_sealing_key_with_no_binding_signature_yields_no_sealing_key() {
        let root = HouseholdAuthorityRoot::generate();
        let (mut entry, _identity, _sealing) = root_approved_v2_entry(&root, "dev-a");
        entry.sealing_binding_sig.clear();
        let reply = rroster(&root, vec![entry]);

        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        assert!(result
            .entries
            .get("dev-a")
            .expect("identity ok")
            .sealing
            .is_none());
    }

    /// An unknown attestation version MUST deny outright — never
    /// trial-verified against v1 or v2 material in turn.
    #[test]
    fn an_unknown_attestation_version_is_rejected_not_trial_verified() {
        let root = HouseholdAuthorityRoot::generate();
        let (mut entry, _identity, _sealing) = root_approved_v2_entry(&root, "dev-a");
        // The signature is still a perfectly valid v2 signature — only the
        // version tag is wrong. If this verified, it would mean the code
        // is trial-verifying rather than switching on `version`.
        entry.attestation.as_mut().unwrap().version = 3;
        let reply = rroster(&root, vec![entry]);

        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        assert!(!result.entries.contains_key("dev-a"));
    }

    /// An entry with no attestation at all (pre-F6) is unverifiable and
    /// therefore absent — not an error, not a partial entry.
    #[test]
    fn an_entry_with_no_attestation_is_absent() {
        let root = HouseholdAuthorityRoot::generate();
        let entry = v1::RosterEntry {
            device_id: "dev-legacy".to_string(),
            ed25519_pubkey: DeviceKeypair::generate().public_key_bytes().to_vec(),
            x25519_pubkey: Vec::new(),
            sealing_binding_sig: Vec::new(),
            sealing_created_at_ms: 0,
            attestation: None,
        };
        let reply = rroster(&root, vec![entry]);

        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        assert!(result.entries.is_empty());
    }

    /// An attestation minted in household X, replayed into household Y's
    /// roster: the approver chain does not terminate at Y's root, so it is
    /// rejected regardless of internal self-consistency.
    #[test]
    fn an_attestation_from_a_different_household_is_rejected() {
        let household_x_root = HouseholdAuthorityRoot::generate();
        let household_y_root = HouseholdAuthorityRoot::generate();

        // A perfectly valid entry, but approved under household X's root.
        let (entry, _identity, _sealing) = root_approved_v2_entry(&household_x_root, "dev-a");

        // Served as if it were household Y's roster.
        let reply = rroster(&household_y_root, vec![entry]);

        let result = verify_roster(&reply, &household_y_root.public_key_bytes(), ACCOUNT_ID)
            .expect("verifies");
        assert!(
            !result.entries.contains_key("dev-a"),
            "an attestation chaining to a different household's root must not verify here"
        );
    }

    // ---- root / transition (step 1) ---------------------------------------

    /// A served root that doesn't match what this device already holds,
    /// with no transition attestation to bridge it, MUST deny the WHOLE
    /// reply — not just individual entries — because nothing in it can be
    /// trusted once the anchor itself is unverified.
    #[test]
    fn a_mismatched_root_with_no_transition_denies_the_whole_reply() {
        let known_root = HouseholdAuthorityRoot::generate();
        let served_root = HouseholdAuthorityRoot::generate();
        let (entry, _identity, _sealing) = root_approved_v2_entry(&served_root, "dev-a");
        let reply = rroster(&served_root, vec![entry]);

        let result = verify_roster(&reply, &known_root.public_key_bytes(), ACCOUNT_ID);
        assert!(
            result.is_err(),
            "an unverifiable root substitution must be a hard error, not an empty-but-Ok result \
             (which would be indistinguishable from a genuinely empty household)"
        );
    }

    /// A verified transition attestation lets a fetch cross the R8 handoff
    /// boundary: an entry approved under the NEW root, served alongside a
    /// transition from the OLD (already-held) root, verifies.
    #[test]
    fn a_verified_transition_attestation_allows_crossing_the_r8_handoff() {
        let old_root = HouseholdAuthorityRoot::generate();
        let new_root = HouseholdAuthorityRoot::generate();

        let material = crate::household::transition_material(
            ACCOUNT_ID,
            &old_root.public_key_bytes(),
            &new_root.public_key_bytes(),
            SIGNED_AT_MS,
        )
        .unwrap();
        let transition_sig = old_root.sign(&material);

        let (entry, _identity, _sealing) = root_approved_v2_entry(&new_root, "dev-a");
        let mut reply = rroster(&new_root, vec![entry]);
        reply.authority_transition = Some(v1::TransitionAttestation {
            approver_device_id: "device-0".to_string(),
            approver_pubkey: old_root.public_key_bytes().to_vec(),
            household_authority_root_pubkey: new_root.public_key_bytes().to_vec(),
            signature: transition_sig.to_vec(),
            signed_at_ms: SIGNED_AT_MS,
        });

        let result = verify_roster(&reply, &old_root.public_key_bytes(), ACCOUNT_ID)
            .expect("verifies via transition");
        assert!(result.entries.contains_key("dev-a"));
        assert_eq!(
            result.effective_authority_root_pubkey,
            new_root.public_key_bytes()
        );
    }

    /// A transition attestation signed for a DIFFERENT account must not
    /// verify — `account_id` is reconstructed from the session, never from
    /// the reply, precisely to prevent the hub choosing the signed domain.
    #[test]
    fn a_transition_attestation_for_a_different_account_does_not_verify() {
        let old_root = HouseholdAuthorityRoot::generate();
        let new_root = HouseholdAuthorityRoot::generate();

        let material = crate::household::transition_material(
            "acct-OTHER",
            &old_root.public_key_bytes(),
            &new_root.public_key_bytes(),
            SIGNED_AT_MS,
        )
        .unwrap();
        let transition_sig = old_root.sign(&material);

        let (entry, _identity, _sealing) = root_approved_v2_entry(&new_root, "dev-a");
        let mut reply = rroster(&new_root, vec![entry]);
        reply.authority_transition = Some(v1::TransitionAttestation {
            approver_device_id: "device-0".to_string(),
            approver_pubkey: old_root.public_key_bytes().to_vec(),
            household_authority_root_pubkey: new_root.public_key_bytes().to_vec(),
            signature: transition_sig.to_vec(),
            signed_at_ms: SIGNED_AT_MS,
        });

        let result = verify_roster(&reply, &old_root.public_key_bytes(), ACCOUNT_ID);
        assert!(
            result.is_err(),
            "wrong-account transition material must not verify here"
        );
    }

    // ---- chain walking (step 4) --------------------------------------------

    /// A device approved by an already-verified peer (not the root
    /// directly) is trusted transitively — one hop beyond root.
    #[test]
    fn an_entry_approved_by_an_already_verified_peer_is_trusted() {
        let root = HouseholdAuthorityRoot::generate();
        let (approver_entry, approver_identity, _approver_sealing) =
            root_approved_v2_entry(&root, "dev-approver");

        // dev-b is approved by dev-approver's own identity key, not the root.
        let child_identity = DeviceKeypair::generate();
        let child_sealing = crate::sealing::SealingKeypair::generate();
        let ed = child_identity.public_key_bytes();
        let x = child_sealing.public_key_bytes();
        let material =
            crate::attestation::attestation_material_v2("dev-b", &ed, &x, SIGNED_AT_MS).unwrap();
        let signature = approver_identity.sign(&material);
        let binding_sig = cross_sign_sealing_key(&child_identity, &x, SIGNED_AT_MS);
        let child_entry = v1::RosterEntry {
            device_id: "dev-b".to_string(),
            ed25519_pubkey: ed.to_vec(),
            x25519_pubkey: x.to_vec(),
            sealing_binding_sig: binding_sig.to_vec(),
            sealing_created_at_ms: SIGNED_AT_MS,
            attestation: Some(v1::PairingAttestation {
                version: 2,
                approver_device_id: "dev-approver".to_string(),
                approver_pubkey: approver_identity.public_key_bytes().to_vec(),
                signature: signature.to_vec(),
                signed_at_ms: SIGNED_AT_MS,
            }),
        };

        let reply = rroster(&root, vec![approver_entry, child_entry]);
        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        assert!(result.entries.contains_key("dev-approver"));
        assert!(result.entries.contains_key("dev-b"));
    }

    /// An approver that is neither the root nor resolvable within this
    /// same reply cannot be trusted — the roster gave no way to verify it.
    #[test]
    fn an_approver_missing_from_the_reply_cannot_be_trusted() {
        let root = HouseholdAuthorityRoot::generate();
        let ghost_approver = DeviceKeypair::generate(); // never served as its own entry

        let child_identity = DeviceKeypair::generate();
        let child_sealing = crate::sealing::SealingKeypair::generate();
        let ed = child_identity.public_key_bytes();
        let x = child_sealing.public_key_bytes();
        let material =
            crate::attestation::attestation_material_v2("dev-b", &ed, &x, SIGNED_AT_MS).unwrap();
        let signature = ghost_approver.sign(&material);
        let binding_sig = cross_sign_sealing_key(&child_identity, &x, SIGNED_AT_MS);
        let child_entry = v1::RosterEntry {
            device_id: "dev-b".to_string(),
            ed25519_pubkey: ed.to_vec(),
            x25519_pubkey: x.to_vec(),
            sealing_binding_sig: binding_sig.to_vec(),
            sealing_created_at_ms: SIGNED_AT_MS,
            attestation: Some(v1::PairingAttestation {
                version: 2,
                approver_device_id: "ghost".to_string(),
                approver_pubkey: ghost_approver.public_key_bytes().to_vec(),
                signature: signature.to_vec(),
                signed_at_ms: SIGNED_AT_MS,
            }),
        };

        let reply = rroster(&root, vec![child_entry]);
        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        assert!(!result.entries.contains_key("dev-b"));
    }

    // ---- SR-2: root-direct enrolment --------------------------------------

    /// dev-b approved by dev-approver (itself root-approved), v2.
    fn peer_approved_child(approver_identity: &DeviceKeypair, device_id: &str) -> v1::RosterEntry {
        let child_identity = DeviceKeypair::generate();
        let child_sealing = crate::sealing::SealingKeypair::generate();
        let ed = child_identity.public_key_bytes();
        let x = child_sealing.public_key_bytes();
        let material =
            crate::attestation::attestation_material_v2(device_id, &ed, &x, SIGNED_AT_MS).unwrap();
        v1::RosterEntry {
            device_id: device_id.to_string(),
            ed25519_pubkey: ed.to_vec(),
            x25519_pubkey: x.to_vec(),
            sealing_binding_sig: cross_sign_sealing_key(&child_identity, &x, SIGNED_AT_MS).to_vec(),
            sealing_created_at_ms: SIGNED_AT_MS,
            attestation: Some(v1::PairingAttestation {
                version: 2,
                approver_device_id: "dev-approver".to_string(),
                approver_pubkey: approver_identity.public_key_bytes().to_vec(),
                signature: approver_identity.sign(&material).to_vec(),
                signed_at_ms: SIGNED_AT_MS,
            }),
        }
    }

    /// P1 acceptance test 1 (fabric-kit half): a peer-approved entry is in the
    /// result under `ChainToRoot` and absent under `RootDirect`; the root-approved
    /// approver is present under both.
    #[test]
    fn root_direct_drops_a_peer_approved_entry_and_keeps_a_root_approved_one() {
        let root = HouseholdAuthorityRoot::generate();
        let (approver_entry, approver_identity, _) = root_approved_v2_entry(&root, "dev-approver");
        let child = peer_approved_child(&approver_identity, "dev-b");
        let reply = rroster(&root, vec![approver_entry, child]);

        let any = verify_roster_with_policy(
            &reply,
            &root.public_key_bytes(),
            ACCOUNT_ID,
            EnrolmentPolicy::ChainToRoot,
        )
        .expect("verifies");
        assert!(
            any.entries.contains_key("dev-b"),
            "the chain policy keeps it"
        );

        let direct = verify_roster_with_policy(
            &reply,
            &root.public_key_bytes(),
            ACCOUNT_ID,
            EnrolmentPolicy::RootDirect,
        )
        .expect("verifies");
        assert!(direct.entries.contains_key("dev-approver"));
        assert!(
            !direct.entries.contains_key("dev-b"),
            "a peer-approved device is not root-direct"
        );
    }

    /// A v1 attestation by the root is not root-direct (it binds no device id).
    #[test]
    fn root_direct_requires_a_v2_attestation() {
        let root = HouseholdAuthorityRoot::generate();
        let identity = DeviceKeypair::generate();
        let ed = identity.public_key_bytes();
        let entry = v1::RosterEntry {
            device_id: "dev-v1".to_string(),
            ed25519_pubkey: ed.to_vec(),
            x25519_pubkey: vec![],
            sealing_binding_sig: vec![],
            sealing_created_at_ms: 0,
            attestation: Some(v1::PairingAttestation {
                version: 1,
                approver_device_id: "root".to_string(),
                approver_pubkey: root.public_key_bytes().to_vec(),
                signature: root.sign(&attestation_material_v1(&ed)).to_vec(),
                signed_at_ms: SIGNED_AT_MS,
            }),
        };
        let reply = rroster(&root, vec![entry]);
        let any = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        assert!(any.entries.contains_key("dev-v1"));
        let direct = verify_roster_with_policy(
            &reply,
            &root.public_key_bytes(),
            ACCOUNT_ID,
            EnrolmentPolicy::RootDirect,
        )
        .expect("verifies");
        assert!(!direct.entries.contains_key("dev-v1"));
    }

    /// An entry whose approver field names the root but whose signature does
    /// not verify is absent under both policies (root-direct is checked only
    /// after every §5.4.5 step passed, never instead of one).
    #[test]
    fn root_direct_never_admits_an_entry_that_fails_verification() {
        let root = HouseholdAuthorityRoot::generate();
        let (mut entry, _, _) = root_approved_v2_entry(&root, "dev-a");
        entry.attestation.as_mut().unwrap().signature[3] ^= 0x40;
        let reply = rroster(&root, vec![entry]);
        let direct = verify_roster_with_policy(
            &reply,
            &root.public_key_bytes(),
            ACCOUNT_ID,
            EnrolmentPolicy::RootDirect,
        )
        .expect("verifies");
        assert!(direct.entries.is_empty());
    }

    /// After a verified authority transition, root-direct means "signed by the
    /// NEW (effective) root": an entry the old root signed is not root-direct.
    #[test]
    fn root_direct_is_judged_against_the_effective_root_after_a_transition() {
        let old_root = HouseholdAuthorityRoot::generate();
        let new_root = HouseholdAuthorityRoot::generate();
        let (by_new, _, _) = root_approved_v2_entry(&new_root, "dev-new");
        let (by_old, _, _) = root_approved_v2_entry(&old_root, "dev-old");
        let material = crate::household::transition_material(
            ACCOUNT_ID,
            &old_root.public_key_bytes(),
            &new_root.public_key_bytes(),
            SIGNED_AT_MS,
        )
        .unwrap();
        let mut reply = rroster(&new_root, vec![by_new, by_old]);
        reply.authority_transition = Some(v1::TransitionAttestation {
            approver_device_id: "device-0".to_string(),
            approver_pubkey: old_root.public_key_bytes().to_vec(),
            household_authority_root_pubkey: new_root.public_key_bytes().to_vec(),
            signature: old_root.sign(&material).to_vec(),
            signed_at_ms: SIGNED_AT_MS,
        });
        let direct = verify_roster_with_policy(
            &reply,
            &old_root.public_key_bytes(),
            ACCOUNT_ID,
            EnrolmentPolicy::RootDirect,
        )
        .expect("the transition verifies");
        assert!(direct.entries.contains_key("dev-new"));
        assert!(!direct.entries.contains_key("dev-old"));
    }

    // ---- truncation ---------------------------------------------------------

    /// `truncated` propagates from the wire reply untouched — this module
    /// cannot enforce the "MUST NOT conclude absence" rule (that's on the
    /// caller), but it must not silently drop the signal either.
    #[test]
    fn truncated_flag_propagates_to_the_caller() {
        let root = HouseholdAuthorityRoot::generate();
        let mut reply = rroster(&root, vec![]);
        reply.truncated = true;

        let result = verify_roster(&reply, &root.public_key_bytes(), ACCOUNT_ID).expect("verifies");
        assert!(result.truncated);
    }
}
