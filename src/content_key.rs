//! `ContentKeyGrant` — the wire record that admits one device to a
//! household's content-key set (`quickring.me: docs/encryption.md` §5.6,
//! §5.7, §5.8).
//!
//! ## What this is, and isn't
//!
//! This module builds and verifies the byte-exact §5.7 record. It does
//! **not** itself carry a grant across the wire — [`crate::key_admission`]
//! now does that: it defines the §5.6 `qr.view/invoke`/`qr.view/reply` JSON
//! shapes and, via [`crate::client::FabricClient::request_content_key_admission`]/
//! [`crate::client::FabricClient::reply_to_key_request`], publishes and
//! parses them. What is here is the primitive both sides of that exchange
//! need: [`grant_content_key`] on the grantor's side,
//! [`verify_content_key_grant`] on the recipient's. As of QR-228 these are
//! no longer "ready for a caller" — they *are* E0's live path (see "This
//! module is E0's live path" below), and as of the §5.6 wire-integration
//! work they are reachable end to end between two real devices, not just
//! locally within one process.
//!
//! **What is still real but not this crate's to close:** idempotency
//! (§5.6's "a replayed key request resolves to the original grant instead
//! of producing a second wrap") is the grantor's own caller's
//! responsibility — this is client-side SDK code with no server-side dedup
//! state to check `request_id`s against. See [`crate::key_admission`]'s
//! module docs for the full statement of that boundary, matching the same
//! "state ownership is the caller's job" convention this crate already
//! applies to [`crate::sealing`]'s key custody and [`crate::roster`]'s
//! fetch-before-wrap rule.
//!
//! ## Trust model: the grantor's authority MUST already be established
//!
//! [`verify_content_key_grant`] takes a `grantor: Option<GrantorAuthority>`
//! rather than a bare public key, and [`GrantorAuthority`] has exactly two
//! variants, both carrying a locally-held value: a `VerifiedRosterEntry`
//! (which, by this crate's construction, only [`crate::roster::verify_roster`]
//! produces, after a full §5.4.5 attestation-chain check) or the household
//! authority root key itself (which terminates every such chain and so can
//! never be a roster entry — see [`GrantorAuthority::AuthorityRoot`]).
//! Passing `None` is the sanctioned way to express "this grant's claimed
//! signer never resolved to anything this device trusts" — §5.8 step 3's
//! "unverifiable grantor → deny" — and this function denies immediately
//! rather than silently treating a missing check as passed. This module
//! does **not** implement a second, independent roster walk; it composes
//! the one `roster.rs` already owns, per D3's fetch-before-wrap discipline
//! (a caller MUST have fetched the roster fresh, not from a cache,
//! immediately before producing or consuming a grant — same rule, same
//! reason, as any other wrap).
//!
//! ## This module is E0's live path
//!
//! [`seal_content_key_to_roster`] is the fan-out a caller actually uses to
//! seal one content key to a whole household, and
//! [`crate::client::FabricClient::seal_to_devices`]/
//! [`crate::client::FabricClient::unwrap_content_key`] are thin wrappers
//! over it and [`verify_content_key_grant`]. There is deliberately no
//! second, lighter-weight seal path: an earlier `seal.rs` shipped one that
//! emitted a bare `enc ‖ ct` blob with no signature, no household binding,
//! and no epoch binding, which meant anyone who could read the (public)
//! roster could forge a content key onto any device. It was deleted rather
//! than kept behind a flag — see this crate's `CHANGELOG.md` (QR-228).
//!
//! ## Byte layout (§5.7)
//!
//! ```text
//! offset   size  field
//!    0        4  magic                    "QRK1"
//!    4        1  version                  0x01
//!    5        1  hpke_suite               0x01
//!    6       16  key_id
//!   22        4  epoch                    big-endian u32
//!   26       32  enc                      HPKE encapsulated key
//!   58        2  ct_len                   big-endian u16
//!   60        L  ct                       HPKE ciphertext of the 32-byte content key
//!   60+L     32  grantor_ed25519_pubkey
//!   92+L     64  grantor_signature
//! ```
//!
//! Total `156 + L` bytes — 204 at `L = 48` (32-byte key + 16-byte
//! Poly1305 tag). Verified by this module's own arithmetic (`HEADER_LEN` +
//! `TRAILER_LEN` + `L`) and pinned by
//! [`tests::a_grant_has_the_spec_total_length_at_the_standard_key_size`],
//! rather than trusted from the doc prose alone — this session has already
//! caught two real byte-arithmetic errors in this doc elsewhere tonight.
//!
//! ## Signed material — the boundary that is easy to get wrong
//!
//! `grantor_signature` covers **the whole record up to itself**
//! (`grant_bytes[0..92+L]`, i.e. magic through `grantor_ed25519_pubkey`
//! inclusive) plus — appended *outside* the record's own bytes — the
//! recipient's device id and X25519 sealing public key. Those two fields
//! are never persisted on the wire record; they are what stop a grant
//! addressed to device A from being re-presented to device B, and the
//! verifier reconstructs them locally (from the same values a real caller
//! would use to select which device it is) rather than trusting anything
//! the record itself claims to be "for".
//!
//! ## HPKE `info`/`aad` — never taken from the wire
//!
//! Both are recomputed locally by [`verify_content_key_grant`] from
//! locally-known values (`grant.key_id`, `grant.epoch`, the caller-supplied
//! `recipient_device_id`, and the caller-supplied `account_id` — never a
//! copy carried in the record, because there isn't one). This is what
//! prevents a captured grant being replayed against a different key,
//! epoch, recipient device, or household.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::error::FabricError;
use crate::pairing::DeviceKeypair;
use crate::roster::VerifiedRosterEntry;
use crate::sealing::{self, SealingKeypair, SymmetricKey};

/// §5.7's magic bytes.
pub const MAGIC: [u8; 4] = *b"QRK1";
/// §5.7's version byte. There is exactly one recognized value; anything
/// else denies at parse time (§5.8 step 1).
pub const VERSION: u8 = 0x01;
/// §5.7's `hpke_suite = 0x01`: DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 /
/// ChaCha20-Poly1305, `mode_base` — the only suite `sealing::wrap_key`/
/// `unwrap_key` implement.
pub const HPKE_SUITE_RFC9180: u8 = 0x01;

/// `info`'s domain-separation context (§5.7).
const GRANT_INFO_CONTEXT: &[u8] = b"qr-contentkey-v1";
/// `grantor_signature`'s domain-separation context (§5.7).
const GRANT_SIGNATURE_CONTEXT: &[u8] = b"qr-contentkey-grant-v1";

/// Fixed-size bytes before the variable-length `ct` field:
/// magic(4) + version(1) + suite(1) + key_id(16) + epoch(4) + enc(32) + ct_len(2).
const HEADER_LEN: usize = 4 + 1 + 1 + 16 + 4 + 32 + 2;
/// Fixed-size bytes after `ct`: grantor_ed25519_pubkey(32) + grantor_signature(64).
const TRAILER_LEN: usize = 32 + 64;

/// A parsed/constructed `ContentKeyGrant` record (§5.7).
///
/// Deliberately does **not** store a `version` field: this module produces
/// and accepts exactly one version ([`VERSION`]); [`ContentKeyGrant::parse`]
/// rejects anything else at parse time (§5.8 step 1) rather than carrying
/// an unrecognized version forward for a caller to mishandle.
pub struct ContentKeyGrant {
    /// Not validated to be [`HPKE_SUITE_RFC9180`] by [`ContentKeyGrant::parse`]
    /// itself — that is [`verify_content_key_grant`]'s step 2, kept as its
    /// own explicit step so an unsupported suite is diagnosed distinctly
    /// from a structurally malformed record.
    pub hpke_suite: u8,
    pub key_id: [u8; 16],
    pub epoch: u32,
    pub enc: [u8; 32],
    pub ct: Vec<u8>,
    pub grantor_ed25519_pubkey: [u8; 32],
    pub grantor_signature: [u8; 64],
}

impl ContentKeyGrant {
    /// Serialize to the exact §5.7 wire bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, FabricError> {
        let mut out = encode_prefix(
            self.hpke_suite,
            &self.key_id,
            self.epoch,
            &self.enc,
            &self.ct,
            &self.grantor_ed25519_pubkey,
        )?;
        out.extend_from_slice(&self.grantor_signature);
        Ok(out)
    }

    /// Parse §5.7 wire bytes, performing §5.8 step 1 (magic/version) and
    /// basic structural validation (declared `ct_len` must exactly account
    /// for the rest of the buffer — no trailing garbage, no truncation).
    /// **Never a "best effort" parse**: any of these failing denies the
    /// whole record rather than returning a partially-populated one.
    pub fn parse(bytes: &[u8]) -> Result<Self, FabricError> {
        if bytes.len() < HEADER_LEN {
            return Err(FabricError::Protocol(
                "content-key grant is shorter than its fixed header".into(),
            ));
        }
        if bytes[0..4] != MAGIC {
            return Err(FabricError::Protocol(
                "content-key grant has the wrong magic bytes".into(),
            ));
        }
        let version = bytes[4];
        if version != VERSION {
            // §5.8 step 1: "An unrecognized version or suite denies. Never
            // attempt a 'best effort' parse."
            return Err(FabricError::Protocol(format!(
                "content-key grant has unrecognized version {version:#x}"
            )));
        }
        let hpke_suite = bytes[5];
        let key_id: [u8; 16] = bytes[6..22].try_into().expect("slice of exactly 16 bytes");
        let epoch = u32::from_be_bytes(bytes[22..26].try_into().expect("slice of exactly 4 bytes"));
        let enc: [u8; 32] = bytes[26..58].try_into().expect("slice of exactly 32 bytes");
        let ct_len = u16::from_be_bytes(bytes[58..60].try_into().expect("slice of exactly 2 bytes"))
            as usize;

        let ct_start = HEADER_LEN;
        let ct_end = ct_start
            .checked_add(ct_len)
            .ok_or_else(|| FabricError::Protocol("content-key grant ct_len overflows".into()))?;
        let trailer_end = ct_end
            .checked_add(TRAILER_LEN)
            .ok_or_else(|| FabricError::Protocol("content-key grant trailer overflows".into()))?;
        if bytes.len() != trailer_end {
            return Err(FabricError::Protocol(
                "content-key grant length does not match its own ct_len \
                 (truncated, padded, or lying about its own size)"
                    .into(),
            ));
        }

        let ct = bytes[ct_start..ct_end].to_vec();
        let grantor_ed25519_pubkey: [u8; 32] = bytes[ct_end..ct_end + 32]
            .try_into()
            .expect("slice of exactly 32 bytes");
        let grantor_signature: [u8; 64] = bytes[ct_end + 32..trailer_end]
            .try_into()
            .expect("slice of exactly 64 bytes");

        Ok(Self {
            hpke_suite,
            key_id,
            epoch,
            enc,
            ct,
            grantor_ed25519_pubkey,
            grantor_signature,
        })
    }
}

/// How a recipient established that the key which signed a grant is
/// entitled to grant one — §5.8 step 3's "the grantor MUST resolve to a
/// device whose pairing attestation chain verifies to the household
/// authority root."
///
/// There are exactly two ways that can hold, and this enum is the only way
/// to assert either. Both carry values the recipient obtained *locally* —
/// never a key read off the grant being checked.
///
/// The second variant is not a loophole, it is a necessity: `roster.rs`'s
/// [`crate::roster::verify_link`] treats the authority root as the value
/// that *terminates* an approver chain, so the root key itself can never
/// appear as a [`VerifiedRosterEntry`]. Without [`Self::AuthorityRoot`] the
/// single most common E0 case — device-0, the household entity, sealing the
/// content key to a device that has just paired — would be unverifiable,
/// and callers would be pushed into hand-constructing a
/// `VerifiedRosterEntry` (whose fields are all public) to get around it.
/// That back door is strictly worse than naming the case explicitly: a
/// hand-built entry asserts "some roster verified this" when nothing did,
/// whereas this variant asserts only what is actually true.
pub enum GrantorAuthority<'a> {
    /// A device whose pairing attestation chain verified to the household
    /// authority root. Only [`crate::roster::verify_roster`] produces these.
    ///
    /// Must carry a verified sealing key (a v2 attestation); a v1-attested
    /// entry is refused as a grantor (XREVIEW-8 V2).
    RosterVerified(&'a VerifiedRosterEntry),
    /// The household authority root key itself (device-0 pre-handoff, or
    /// whatever key a verified `TransitionAttestation` chain currently
    /// designates — see [`crate::household`]).
    ///
    /// This MUST be the root the recipient device already holds and trusts:
    /// the same value it passes to [`crate::client::FabricClient::fetch_roster`]
    /// as `known_authority_root_pubkey`, or the
    /// `effective_authority_root_pubkey` a fetch returned after verifying a
    /// transition against it. Passing a root taken from the wire, or from
    /// the grant itself, defeats the whole check.
    AuthorityRoot([u8; 32]),
}

impl GrantorAuthority<'_> {
    /// The Ed25519 identity key this authority signs with.
    fn ed25519_pubkey(&self) -> [u8; 32] {
        match self {
            Self::RosterVerified(entry) => entry.ed25519_pubkey,
            Self::AuthorityRoot(pubkey) => *pubkey,
        }
    }
}

/// Build the fixed-plus-`ct` prefix — bytes `0..92+L` in §5.7's layout,
/// i.e. everything up to but not including `grantor_signature`. Shared by
/// [`ContentKeyGrant::to_bytes`] (which appends the signature) and both the
/// grantor's and verifier's signature-material construction (§5.7:
/// "the whole record up to the signature").
fn encode_prefix(
    hpke_suite: u8,
    key_id: &[u8; 16],
    epoch: u32,
    enc: &[u8; 32],
    ct: &[u8],
    grantor_ed25519_pubkey: &[u8; 32],
) -> Result<Vec<u8>, FabricError> {
    let ct_len: u16 = ct.len().try_into().map_err(|_| {
        FabricError::Protocol("content-key ciphertext too long to length-prefix".into())
    })?;
    let mut out = Vec::with_capacity(HEADER_LEN + ct.len() + 32);
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(hpke_suite);
    out.extend_from_slice(key_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(enc);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(ct);
    out.extend_from_slice(grantor_ed25519_pubkey);
    Ok(out)
}

/// §5.7's HPKE `info`:
/// `"qr-contentkey-v1" ‖ 0x00 ‖ key_id(16) ‖ be32(epoch) ‖ len16(recipient_device_id) ‖ recipient_device_id_utf8`.
///
/// Binds the wrap to a specific key, epoch, and recipient — a captured wrap
/// cannot be replayed as a grant of a different key or to a different
/// device.
fn content_key_info(
    key_id: &[u8; 16],
    epoch: u32,
    recipient_device_id: &str,
) -> Result<Vec<u8>, FabricError> {
    let id_bytes = recipient_device_id.as_bytes();
    let id_len: u16 = id_bytes.len().try_into().map_err(|_| {
        FabricError::Protocol("recipient_device_id too long to length-prefix".into())
    })?;
    let mut info = Vec::with_capacity(GRANT_INFO_CONTEXT.len() + 1 + 16 + 4 + 2 + id_bytes.len());
    info.extend_from_slice(GRANT_INFO_CONTEXT);
    info.push(0x00);
    info.extend_from_slice(key_id);
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(&id_len.to_be_bytes());
    info.extend_from_slice(id_bytes);
    Ok(info)
}

/// §5.7's HPKE `aad`: `len16(account_id) ‖ account_id_utf8`.
///
/// Binds the wrap to the household, so a grant cannot be moved between
/// households. Deliberately **not** domain-separated with a context string
/// — that is exactly what §5.7 specifies; `info` carries the domain
/// separation for this construction.
fn content_key_aad(account_id: &str) -> Result<Vec<u8>, FabricError> {
    let id_bytes = account_id.as_bytes();
    let id_len: u16 = id_bytes
        .len()
        .try_into()
        .map_err(|_| FabricError::Protocol("account_id too long to length-prefix".into()))?;
    let mut aad = Vec::with_capacity(2 + id_bytes.len());
    aad.extend_from_slice(&id_len.to_be_bytes());
    aad.extend_from_slice(id_bytes);
    Ok(aad)
}

/// §5.7's `grantor_signature` material:
/// `"qr-contentkey-grant-v1" ‖ 0x00 ‖ grant_bytes[0..92+L] ‖ len16(recipient_device_id) ‖ recipient_device_id_utf8 ‖ recipient_x25519_pubkey`.
///
/// `prefix` MUST be exactly [`encode_prefix`]'s output (bytes `0..92+L`) —
/// this function does not itself validate that, since both call sites
/// build `prefix` the same way.
fn grant_signature_material(
    prefix: &[u8],
    recipient_device_id: &str,
    recipient_x25519_pubkey: &[u8; 32],
) -> Result<Vec<u8>, FabricError> {
    let id_bytes = recipient_device_id.as_bytes();
    let id_len: u16 = id_bytes.len().try_into().map_err(|_| {
        FabricError::Protocol("recipient_device_id too long to length-prefix".into())
    })?;
    let mut m = Vec::with_capacity(
        GRANT_SIGNATURE_CONTEXT.len() + 1 + prefix.len() + 2 + id_bytes.len() + 32,
    );
    m.extend_from_slice(GRANT_SIGNATURE_CONTEXT);
    m.push(0x00);
    m.extend_from_slice(prefix);
    m.extend_from_slice(&id_len.to_be_bytes());
    m.extend_from_slice(id_bytes);
    m.extend_from_slice(recipient_x25519_pubkey);
    Ok(m)
}

/// Grantor side: wrap `content_key` to `recipient`'s roster-verified
/// sealing key and sign the resulting record, producing a
/// [`ContentKeyGrant`] ready to serialize ([`ContentKeyGrant::to_bytes`])
/// and send as a §5.6 `qr.view/reply` payload.
///
/// `recipient` MUST be a fresh, roster-verified entry (§5.4.4
/// fetch-before-wrap — this function does not itself fetch or re-verify a
/// roster, `roster.rs` owns that) with a usable sealing key; a recipient
/// with `sealing: None` (no sealing key, or a v1-only attestation that
/// cannot cover one — see `roster.rs`) cannot be wrapped to, and this
/// returns an error rather than silently producing an unwrappable grant.
///
/// `key_id`/`epoch` identify the content key being granted (§3.5/§3.6);
/// `account_id` MUST come from the caller's own session (`THello`), never
/// from anything wire-supplied, for the same reason `roster.rs` insists on
/// this everywhere it takes an `account_id`.
pub fn grant_content_key(
    grantor_identity: &DeviceKeypair,
    content_key: &SymmetricKey,
    key_id: [u8; 16],
    epoch: u32,
    account_id: &str,
    recipient: &VerifiedRosterEntry,
) -> Result<ContentKeyGrant, FabricError> {
    let recipient_sealing = recipient.sealing.as_ref().ok_or_else(|| {
        FabricError::Protocol(
            "recipient has no usable sealing key (absent, or covered only by a v1 attestation); \
             cannot wrap a content key to it"
                .into(),
        )
    })?;

    let info = content_key_info(&key_id, epoch, &recipient.device_id)?;
    let aad = content_key_aad(account_id)?;
    let wrapped = sealing::wrap_key(&recipient_sealing.x25519_pubkey, content_key, &info, &aad)?;

    let grantor_ed25519_pubkey = grantor_identity.public_key_bytes();
    let prefix = encode_prefix(
        HPKE_SUITE_RFC9180,
        &key_id,
        epoch,
        &wrapped.enc,
        &wrapped.ciphertext,
        &grantor_ed25519_pubkey,
    )?;
    let signed_material = grant_signature_material(
        &prefix,
        &recipient.device_id,
        &recipient_sealing.x25519_pubkey,
    )?;
    let grantor_signature = grantor_identity.sign(&signed_material);

    Ok(ContentKeyGrant {
        hpke_suite: HPKE_SUITE_RFC9180,
        key_id,
        epoch,
        enc: wrapped.enc,
        ct: wrapped.ciphertext,
        grantor_ed25519_pubkey,
        grantor_signature,
    })
}

/// One device's share of a [`seal_content_key_to_roster`] fan-out: the
/// serialized §5.7 record, addressed to exactly one device.
#[derive(Debug, Clone)]
pub struct SealedContentKey {
    /// The device this record was built for. Advisory routing metadata
    /// only: it is **not** covered by the grant's signature as a wire
    /// field, and a recipient MUST NOT trust it. The binding that actually
    /// matters is inside the signed material, and the recipient
    /// reconstructs it from its *own* device id and sealing key
    /// ([`verify_content_key_grant`]), so a record delivered to the wrong
    /// device fails to verify regardless of what this field says.
    pub target_device_id: String,
    /// The §5.7 wire bytes — ship these, and nothing else, as the grant.
    pub grant_bytes: Vec<u8>,
    /// The content-key epoch these bytes grant (§3.6), copied out for
    /// caller convenience; also bound inside the HPKE `info`.
    pub epoch: u32,
}

/// Result of sealing one content key to a whole roster.
#[derive(Debug, Clone)]
pub struct RosterSealResult {
    /// One signed §5.7 record per eligible device (see
    /// [`seal_content_key_to_roster`] for who is skipped and why).
    pub sealed: Vec<SealedContentKey>,
    /// The key identifier these records grant, hex-encoded — the same 16
    /// CSPRNG bytes the caller supplied (§3.5), never derived from key
    /// material.
    pub key_id: String,
}

/// E0 fan-out: seal one household content key to every eligible device on a
/// freshly-verified roster, producing a signed, authenticated §5.7
/// `ContentKeyGrant` per device.
///
/// This is the whole of E0's grantor side. It is a thin loop over
/// [`grant_content_key`] — deliberately, because every property that makes
/// a sealed key safe to accept (grantor signature, recipient binding,
/// household binding via `aad`, key/epoch binding via `info`) lives in that
/// function and must not be re-implemented per call site.
///
/// # Who is skipped
///
/// - **P12 — device-0 is never a wrap target.** The household entity has no
///   human and holds no sealed copy. Enforced on *key identity*: any entry
///   whose `ed25519_pubkey` equals `authority_root_pubkey` is skipped. (A
///   literal `device_id == "0"` check is also kept, but it is belt-and-
///   braces only — real hubs mint UUID device ids, so the string form on
///   its own was very nearly vacuous.)
/// - **Devices with no usable sealing key** (`sealing: None` — absent, or
///   covered only by a v1 attestation). There is nothing to wrap to; the
///   device stays `KEY_PENDING` until it re-attests.
///
/// # Fetch-before-wrap
///
/// `roster` MUST have come from a [`crate::client::FabricClient::fetch_roster`]
/// call made immediately before this one (§5.4.4). This function cannot
/// check that — `VerifiedRosterEntry`'s fields are public — and does not
/// pretend to.
pub fn seal_content_key_to_roster(
    grantor_identity: &DeviceKeypair,
    content_key: &SymmetricKey,
    key_id: [u8; 16],
    epoch: u32,
    account_id: &str,
    authority_root_pubkey: &[u8; 32],
    roster: &[VerifiedRosterEntry],
) -> Result<RosterSealResult, FabricError> {
    let mut sealed = Vec::new();

    for entry in roster {
        // P12, on key identity rather than on a string that a real hub
        // never produces.
        if entry.ed25519_pubkey == *authority_root_pubkey || entry.device_id == "0" {
            continue;
        }
        // Nothing to wrap to; not an error, just not a target.
        if entry.sealing.is_none() {
            continue;
        }

        let grant = grant_content_key(
            grantor_identity,
            content_key,
            key_id,
            epoch,
            account_id,
            entry,
        )?;
        sealed.push(SealedContentKey {
            target_device_id: entry.device_id.clone(),
            grant_bytes: grant.to_bytes()?,
            epoch,
        });
    }

    Ok(RosterSealResult {
        sealed,
        key_id: hex::encode(key_id),
    })
}

/// Recipient side: verify a §5.7 grant record per §5.8's seven steps, in
/// order, failing closed at each one, and return the recovered content key
/// only if every step passes.
///
/// - `account_id`, `recipient_device_id` MUST come from the caller's own
///   session/identity — never from `grant_bytes`, which does not carry
///   either (that is the point: a grant cannot claim to be "for" a
///   different device or household than the one actually checking it).
/// - `recipient_sealing` is this device's own sealing keypair — the
///   private half of whatever key the grantor wrapped to.
/// - `grantor` is `Some(..)` only when the caller has actually established
///   the signer's authority — see [`GrantorAuthority`] for the two ways
///   that can hold. `None` denies at step 3, per §5.8: "Unverifiable
///   grantor → deny."
/// - `already_held` is the content key this device already holds for the
///   grant's `(key_id, epoch)`, if any — step 7's split-brain check.
///
/// Any failure returns `Err` and the caller MUST treat the grant as
/// discarded (remaining `KEY_PENDING`); this function never returns a
/// partially-verified or "trust it anyway" result.
pub fn verify_content_key_grant(
    grant_bytes: &[u8],
    account_id: &str,
    recipient_device_id: &str,
    recipient_sealing: &SealingKeypair,
    grantor: Option<GrantorAuthority<'_>>,
    already_held: Option<&SymmetricKey>,
) -> Result<SymmetricKey, FabricError> {
    // Step 1: magic/version — folded into parse(), which denies on
    // anything it does not recognize rather than parsing partially.
    let grant = ContentKeyGrant::parse(grant_bytes)?;

    // Step 2: suite.
    if grant.hpke_suite != HPKE_SUITE_RFC9180 {
        return Err(FabricError::Protocol(format!(
            "content-key grant uses unrecognized hpke_suite {:#x}",
            grant.hpke_suite
        )));
    }

    // Step 3: the grantor MUST resolve to a key the recipient has
    // independently established as entitled to grant — either a device
    // whose attestation chain verified to the household authority root
    // (which this module trusts `roster.rs` for, via the type: a
    // `VerifiedRosterEntry` cannot exist without having passed §5.4.5), or
    // the authority root key itself, which terminates every such chain and
    // so can never be a roster entry. `None` (never fetched, or never
    // resolved) denies outright. See `GrantorAuthority`.
    let grantor = grantor.ok_or_else(|| {
        FabricError::Protocol(
            "content-key grant's grantor is not a roster-verified device; denying (encryption.md \
             §5.8 step 3)"
                .into(),
        )
    })?;
    // A legacy v1-attested device (no verified sealing key) is not a grantor:
    // a v1 attestation does not bind the device id (XREVIEW-6 F2), so "this key
    // belongs to this device" was never established, and v1 pairing is off
    // (S1 ruling 10, XREVIEW-8 V2).
    if let GrantorAuthority::RosterVerified(entry) = &grantor {
        if entry.sealing.is_none() {
            return Err(FabricError::Protocol(
                "content-key grant's grantor is a v1-attested device (no verified sealing key); \
                 denying"
                    .into(),
            ));
        }
    }
    if grant.grantor_ed25519_pubkey != grantor.ed25519_pubkey() {
        // The wire-claimed signer does not match the identity the caller
        // actually verified against the roster — never trust the wire
        // value on its own say-so.
        return Err(FabricError::Protocol(
            "content-key grant's grantor_ed25519_pubkey does not match the roster-verified \
             grantor identity supplied by the caller"
                .into(),
        ));
    }

    // Step 4: signature, over exactly the §5.7 material — including this
    // device's own id and sealing public key, which is what stops a grant
    // addressed to a different device from being re-presented here.
    let prefix = encode_prefix(
        grant.hpke_suite,
        &grant.key_id,
        grant.epoch,
        &grant.enc,
        &grant.ct,
        &grant.grantor_ed25519_pubkey,
    )?;
    let recipient_x25519_pubkey = recipient_sealing.public_key_bytes();
    let signed_material =
        grant_signature_material(&prefix, recipient_device_id, &recipient_x25519_pubkey)?;
    let verifying_key = VerifyingKey::from_bytes(&grant.grantor_ed25519_pubkey)
        .map_err(|e| FabricError::Protocol(format!("invalid grantor public key: {e}")))?;
    verifying_key
        .verify(
            &signed_material,
            &Signature::from_bytes(&grant.grantor_signature),
        )
        .map_err(|_| FabricError::Protocol("content-key grant signature does not verify".into()))?;

    // Step 5 (+ step 6, enforced inside unwrap_key): HPKE open with
    // locally-computed info/aad — never taken from the wire, because
    // nothing on the wire carries them; recomputing from caller-known
    // values is what makes replay-to-a-different-key/epoch/device/household
    // fail rather than merely "not asserted".
    let info = content_key_info(&grant.key_id, grant.epoch, recipient_device_id)?;
    let aad = content_key_aad(account_id)?;
    let wrapped = sealing::WrappedKey {
        enc: grant.enc,
        ciphertext: grant.ct,
    };
    let recovered = sealing::unwrap_key(recipient_sealing, &wrapped, &info, &aad)?;

    // Step 7: split-brain. A mismatch is a hard deny-and-alert condition,
    // never a silent overwrite.
    if let Some(existing) = already_held {
        if !existing.ct_eq(&recovered) {
            tracing::error!(
                epoch = grant.epoch,
                "content-key grant recovered a key that does NOT match the key already held for \
                 this (key_id, epoch) — split-brain condition, denying rather than overwriting \
                 (encryption.md §5.8 step 7)"
            );
            return Err(FabricError::Protocol(
                "split-brain: recovered content key does not match the key already held for \
                 this (key_id, epoch)"
                    .into(),
            ));
        }
    }

    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roster::VerifiedSealingKey;

    const ACCOUNT_ID: &str = "acct-test-1";
    const KEY_ID: [u8; 16] = [0x11; 16];

    /// A grantor identity plus a recipient whose `VerifiedRosterEntry`
    /// carries a real sealing key — the fixture every test in this module
    /// builds on.
    struct Fixture {
        grantor_identity: DeviceKeypair,
        recipient_entry: VerifiedRosterEntry,
        recipient_sealing: SealingKeypair,
    }

    fn fixture(recipient_device_id: &str) -> Fixture {
        let grantor_identity = DeviceKeypair::generate();
        let recipient_sealing = SealingKeypair::generate();
        let recipient_entry = VerifiedRosterEntry {
            device_id: recipient_device_id.to_string(),
            ed25519_pubkey: DeviceKeypair::generate().public_key_bytes(),
            sealing: Some(VerifiedSealingKey {
                x25519_pubkey: recipient_sealing.public_key_bytes(),
                created_at_ms: 1_755_300_000_000,
            }),
        };
        Fixture {
            grantor_identity,
            recipient_entry,
            recipient_sealing,
        }
    }

    /// The `VerifiedRosterEntry` a verifier is handed for the grantor —
    /// built to match `grantor_identity`, as a real caller's roster fetch
    /// would produce.
    fn grantor_entry(identity: &DeviceKeypair) -> VerifiedRosterEntry {
        VerifiedRosterEntry {
            device_id: "dev-grantor".to_string(),
            ed25519_pubkey: identity.public_key_bytes(),
            // A grantor must be v2-attested (XREVIEW-8 V2); its own sealing key
            // is otherwise unused in this module.
            sealing: Some(crate::roster::VerifiedSealingKey {
                x25519_pubkey: [0x42; 32],
                created_at_ms: 1,
            }),
        }
    }

    // ---- happy path ---------------------------------------------------

    #[test]
    fn grant_verify_round_trips_to_the_same_content_key() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();

        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        let recovered = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            None,
        )
        .expect("verify");

        assert!(content_key.ct_eq(&recovered));
    }

    /// XREVIEW-8 V2: a legacy v1-attested device (no verified sealing key) is not
    /// a grantor, even when its signature is otherwise perfect.
    #[test]
    fn a_v1_attested_device_is_not_accepted_as_a_grantor() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");
        let mut v1_grantor = grantor_entry(&f.grantor_identity);
        v1_grantor.sealing = None;
        let res = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&v1_grantor)),
            None,
        );
        assert!(res.is_err(), "a v1-attested grantor must be refused");
        // Control: the same grant verifies when the grantor is v2.
        assert!(verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity
            ))),
            None,
        )
        .is_ok());
    }

    #[test]
    fn a_grant_has_the_spec_total_length_at_the_standard_key_size() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        // §5.7: "Total: 156 + L bytes = 204 bytes at L = 48" (32-byte
        // content key + 16-byte Poly1305 tag). Verified against the actual
        // serialized record, not merely asserted against the doc's own
        // arithmetic.
        assert_eq!(
            grant.ct.len(),
            48,
            "HPKE ciphertext of a 32-byte key must be 48 bytes"
        );
        assert_eq!(bytes.len(), 204);
        assert_eq!(bytes.len(), HEADER_LEN + grant.ct.len() + TRAILER_LEN);
    }

    #[test]
    fn split_brain_check_passes_when_the_recovered_key_matches() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        let already_held = SymmetricKey::from_bytes(content_key.to_bytes());
        let recovered = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            Some(&already_held),
        )
        .expect("verify");
        assert!(content_key.ct_eq(&recovered));
    }

    // ---- negative cases: the §5.8 steps, in order ----------------------

    #[test]
    fn step1_wrong_magic_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let mut bytes = grant.to_bytes().expect("serialize");
        bytes[0] ^= 0xFF;

        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            None,
        );
        assert!(result.is_err(), "wrong magic must deny");
    }

    #[test]
    fn step1_wrong_version_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let mut bytes = grant.to_bytes().expect("serialize");
        bytes[4] = 0x02; // an unrecognized version

        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            None,
        );
        assert!(result.is_err(), "unrecognized version must deny");
    }

    #[test]
    fn step1_truncated_record_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");
        let truncated = &bytes[..bytes.len() - 1];

        let result = verify_content_key_grant(
            truncated,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            None,
        );
        assert!(
            result.is_err(),
            "a truncated record must deny, never parse partially"
        );
    }

    #[test]
    fn step2_unrecognized_suite_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let mut bytes = grant.to_bytes().expect("serialize");
        bytes[5] = 0xFE; // unknown suite

        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            None,
        );
        assert!(result.is_err(), "an unrecognized hpke_suite must deny");
    }

    #[test]
    fn step3_absent_grantor_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            None, // caller could not resolve the grantor via the roster
            None,
        );
        assert!(result.is_err(), "an unverifiable grantor must deny");
    }

    #[test]
    fn step3_grantor_pubkey_mismatch_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        // A roster-verified entry for a DIFFERENT device than the one that
        // actually signed the grant.
        let impostor = grantor_entry(&DeviceKeypair::generate());
        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&impostor)),
            None,
        );
        assert!(
            result.is_err(),
            "a grantor entry that does not match the wire-claimed signer must deny"
        );
    }

    #[test]
    fn step4_tampered_signature_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let mut bytes = grant.to_bytes().expect("serialize");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;

        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            None,
        );
        assert!(result.is_err(), "a tampered signature must deny");
    }

    /// The exact substitution attack §5.7's boundary construction exists
    /// to stop: a grant produced for one device is captured and presented
    /// to a different device holding a different sealing key. The
    /// signature covers the *original* recipient's id and sealing pubkey,
    /// so it cannot verify once a different device (with different id and
    /// different sealing key) tries to claim it.
    #[test]
    fn a_grant_replayed_to_a_different_device_is_rejected() {
        let f = fixture("dev-a");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        // dev-b has its own identity and its own sealing key; it attempts
        // to claim the grant addressed to dev-a.
        let dev_b_sealing = SealingKeypair::generate();
        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-b",
            &dev_b_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            None,
        );
        assert!(
            result.is_err(),
            "a grant addressed to dev-a must not be claimable by dev-b"
        );
    }

    #[test]
    fn step5_wrong_recipient_sealing_key_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        // The same device id, but the WRONG sealing private key (e.g. a
        // reinstalled device that regenerated its sealing keypair without
        // going through re-attestation) cannot open the HPKE ciphertext.
        let wrong_sealing = SealingKeypair::generate();
        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &wrong_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn step5_wrong_account_id_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        let result = verify_content_key_grant(
            &bytes,
            "acct-DIFFERENT",
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            None,
        );
        assert!(
            result.is_err(),
            "a grant moved to a different household's account_id must deny"
        );
    }

    #[test]
    fn step5_tampered_ciphertext_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let mut bytes = grant.to_bytes().expect("serialize");
        // Flip a byte inside `ct` (starts at HEADER_LEN). Also invalidates
        // the signature, but the point stands either way: nothing here
        // decrypts to a usable key.
        bytes[HEADER_LEN] ^= 0xFF;

        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn step7_split_brain_mismatch_denies_and_does_not_overwrite() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        let different_key_already_held = SymmetricKey::generate();
        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::RosterVerified(&grantor_entry(
                &f.grantor_identity,
            ))),
            Some(&different_key_already_held),
        );
        assert!(
            result.is_err(),
            "a grant recovering a DIFFERENT key than one already held for the same (key_id, \
             epoch) must deny, not silently overwrite"
        );
    }

    // ---- GrantorAuthority::AuthorityRoot ------------------------------

    /// The device-0 case: the household authority root seals to a device
    /// that has just paired. The root can never be a `VerifiedRosterEntry`
    /// (it terminates approver chains rather than having one), so this is
    /// the only way it verifies — and it must verify, because it is E0's
    /// most common shape.
    #[test]
    fn a_grant_signed_by_the_authority_root_verifies_against_that_root() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        let recovered = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::AuthorityRoot(
                f.grantor_identity.public_key_bytes(),
            )),
            None,
        )
        .expect("verify against the authority root that actually signed it");
        assert!(content_key.ct_eq(&recovered));
    }

    /// The variant is not a bypass: it still pins the signer to a specific
    /// key, so a grant signed by anyone other than the root the recipient
    /// holds is denied exactly as a roster mismatch would be.
    #[test]
    fn a_grant_not_signed_by_the_held_authority_root_denies() {
        let f = fixture("dev-recipient");
        let content_key = SymmetricKey::generate();
        let grant = grant_content_key(
            &f.grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &f.recipient_entry,
        )
        .expect("grant");
        let bytes = grant.to_bytes().expect("serialize");

        let some_other_root = DeviceKeypair::generate().public_key_bytes();
        let result = verify_content_key_grant(
            &bytes,
            ACCOUNT_ID,
            "dev-recipient",
            &f.recipient_sealing,
            Some(GrantorAuthority::AuthorityRoot(some_other_root)),
            None,
        );
        assert!(
            result.is_err(),
            "a grant signed by a key that is not the authority root this device holds must deny"
        );
    }

    // ---- seal_content_key_to_roster (E0 fan-out) ----------------------

    /// A roster entry carrying a real, usable sealing key, plus the
    /// keypair that can open what is wrapped to it.
    fn roster_target(device_id: &str) -> (VerifiedRosterEntry, SealingKeypair) {
        let sealing = SealingKeypair::generate();
        let entry = VerifiedRosterEntry {
            device_id: device_id.to_string(),
            ed25519_pubkey: DeviceKeypair::generate().public_key_bytes(),
            sealing: Some(VerifiedSealingKey {
                x25519_pubkey: sealing.public_key_bytes(),
                created_at_ms: 1_755_300_000_000,
            }),
        };
        (entry, sealing)
    }

    /// The whole E0 path, end to end and in-crate: seal to a roster, then
    /// open the resulting record with the real verifier. Every property the
    /// deleted `seal.rs` lacked is exercised here by construction — the
    /// record only opens because it is signed, household-bound, and
    /// epoch-bound.
    #[test]
    fn seal_to_roster_then_verify_recovers_the_content_key() {
        let root = DeviceKeypair::generate();
        let content_key = SymmetricKey::generate();
        let (entry, sealing) = roster_target("dev-a");

        let result = seal_content_key_to_roster(
            &root,
            &content_key,
            KEY_ID,
            7,
            ACCOUNT_ID,
            &root.public_key_bytes(),
            std::slice::from_ref(&entry),
        )
        .expect("seal to roster");

        assert_eq!(result.sealed.len(), 1);
        assert_eq!(result.sealed[0].target_device_id, "dev-a");
        assert_eq!(result.sealed[0].epoch, 7);
        assert_eq!(result.key_id, hex::encode(KEY_ID));

        let recovered = verify_content_key_grant(
            &result.sealed[0].grant_bytes,
            ACCOUNT_ID,
            "dev-a",
            &sealing,
            Some(GrantorAuthority::AuthorityRoot(root.public_key_bytes())),
            None,
        )
        .expect("verify");
        assert!(content_key.ct_eq(&recovered));
    }

    /// P12, enforced on key identity rather than on a `device_id == "0"`
    /// string that a UUID-minting hub never produces.
    #[test]
    fn p12_the_authority_root_is_never_a_wrap_target() {
        let root = DeviceKeypair::generate();
        let root_pubkey = root.public_key_bytes();
        let content_key = SymmetricKey::generate();

        // An entry whose identity key IS the authority root — i.e. device-0
        // appearing in a served roster — carrying a usable sealing key, so
        // the only thing that can exclude it is the P12 check itself.
        let root_sealing = SealingKeypair::generate();
        let root_entry = VerifiedRosterEntry {
            device_id: "some-uuid-for-device-0".to_string(),
            ed25519_pubkey: root_pubkey,
            sealing: Some(VerifiedSealingKey {
                x25519_pubkey: root_sealing.public_key_bytes(),
                created_at_ms: 1_755_300_000_000,
            }),
        };
        let (entry_a, _) = roster_target("dev-a");

        let result = seal_content_key_to_roster(
            &root,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &root_pubkey,
            &[root_entry, entry_a],
        )
        .expect("seal to roster");

        assert_eq!(result.sealed.len(), 1, "only dev-a is a wrap target");
        assert_eq!(result.sealed[0].target_device_id, "dev-a");
        assert!(
            !result
                .sealed
                .iter()
                .any(|s| s.target_device_id == "some-uuid-for-device-0"),
            "P12: no content key may be wrapped to device-0, even when it is \
             served with a usable sealing key and a non-\"0\" device id"
        );
    }

    #[test]
    fn seal_to_roster_skips_devices_with_no_sealing_key() {
        let root = DeviceKeypair::generate();
        let content_key = SymmetricKey::generate();
        let (entry_a, _) = roster_target("dev-a");
        let no_sealing = VerifiedRosterEntry {
            device_id: "dev-pending".to_string(),
            ed25519_pubkey: DeviceKeypair::generate().public_key_bytes(),
            sealing: None,
        };
        let (entry_c, _) = roster_target("dev-c");

        let result = seal_content_key_to_roster(
            &root,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &root.public_key_bytes(),
            &[entry_a, no_sealing, entry_c],
        )
        .expect("seal to roster");

        assert_eq!(result.sealed.len(), 2);
        assert!(
            !result
                .sealed
                .iter()
                .any(|s| s.target_device_id == "dev-pending"),
            "a device with no usable sealing key is not a wrap target"
        );
    }

    /// The fan-out's per-device records are genuinely per-device: device B
    /// cannot open the record built for device A, even though both came out
    /// of the same call. This is the property the deleted `seal.rs` did
    /// have (via HPKE) — retained here so the regression is pinned.
    #[test]
    fn fan_out_records_are_not_interchangeable_between_devices() {
        let root = DeviceKeypair::generate();
        let content_key = SymmetricKey::generate();
        let (entry_a, _sealing_a) = roster_target("dev-a");
        let (entry_b, sealing_b) = roster_target("dev-b");

        let result = seal_content_key_to_roster(
            &root,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &root.public_key_bytes(),
            &[entry_a, entry_b],
        )
        .expect("seal to roster");

        let for_a = result
            .sealed
            .iter()
            .find(|s| s.target_device_id == "dev-a")
            .expect("a record for dev-a");

        let result_b_claiming_a = verify_content_key_grant(
            &for_a.grant_bytes,
            ACCOUNT_ID,
            "dev-b",
            &sealing_b,
            Some(GrantorAuthority::AuthorityRoot(root.public_key_bytes())),
            None,
        );
        assert!(
            result_b_claiming_a.is_err(),
            "dev-b must not be able to open the record sealed to dev-a"
        );
    }

    /// The core QR-228 regression: a party who knows only what the *public*
    /// roster discloses (a device's id and X25519 sealing public key) must
    /// not be able to put a content key of their choosing onto that device.
    /// The old `seal.rs` blob had no signature at all, so this attack
    /// succeeded outright; here it must fail at §5.8 step 3/4.
    #[test]
    fn a_forger_holding_only_public_roster_data_cannot_seal_a_key() {
        let root = DeviceKeypair::generate();
        let (entry, sealing) = roster_target("dev-victim");

        // The attacker has the victim's roster entry — that is public
        // information — and their own identity key. Nothing else.
        let attacker = DeviceKeypair::generate();
        let attacker_key = SymmetricKey::generate();

        let forged = seal_content_key_to_roster(
            &attacker,
            &attacker_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &root.public_key_bytes(),
            std::slice::from_ref(&entry),
        )
        .expect("an attacker can of course *build* a record; the question is whether it verifies");

        let result = verify_content_key_grant(
            &forged.sealed[0].grant_bytes,
            ACCOUNT_ID,
            "dev-victim",
            &sealing,
            // The victim resolves grantors against the root it actually
            // holds — the attacker is not it.
            Some(GrantorAuthority::AuthorityRoot(root.public_key_bytes())),
            None,
        );
        assert!(
            result.is_err(),
            "QR-228: a content key sealed by a party with no granting authority must be \
             rejected, not silently adopted"
        );
    }

    #[test]
    fn recipient_with_no_sealing_key_cannot_be_granted_to() {
        let grantor_identity = DeviceKeypair::generate();
        let content_key = SymmetricKey::generate();
        let recipient_no_sealing = VerifiedRosterEntry {
            device_id: "dev-recipient".to_string(),
            ed25519_pubkey: DeviceKeypair::generate().public_key_bytes(),
            sealing: None,
        };

        let result = grant_content_key(
            &grantor_identity,
            &content_key,
            KEY_ID,
            0,
            ACCOUNT_ID,
            &recipient_no_sealing,
        );
        assert!(
            result.is_err(),
            "cannot wrap a content key to a recipient with no usable sealing key"
        );
    }
}
