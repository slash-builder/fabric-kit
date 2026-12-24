//! Pairing-token primitives: a device's Ed25519 identity keypair
//! and the signature it produces for `TPair(APPROVE)`.
//!
//! The wire flow itself (`TPair`/`RPair`/`DPairClaim`/`DPairResult`) lives
//! in `client.rs`, alongside `publish`/`subscribe` — this module stays the
//! crypto primitive, matching this file's original scope note ("generate,
//! parse, validate"). See `client.rs`'s `pair_initiate`/`pair_approve`/
//! `pair_claim` for the actual network calls that use this type.
//!
//! ## Algorithm
//!
//! Ed25519, matching the hub's own implementation choice
//! (the hub's `pairing` module) — protocol.md itself pins no algorithm
//! ("signature over `new_device_pubkey` by an existing-device signing
//! key"), so this has to agree with whatever the hub actually verifies
//! against, not just be internally self-consistent.
//!
//! ## Key storage is the caller's job
//!
//! This type owns the cryptography only. Where the 32-byte seed actually
//! lives at rest — Keychain on macOS/iOS, Android Keystore, or a plain file
//! for a headless agent — is a platform/application decision this
//! brand-neutral SDK has no business making.
//! [`to_bytes`](DeviceKeypair::to_bytes)/[`from_bytes`](DeviceKeypair::from_bytes)
//! are the serialization boundary for that.

use ed25519_dalek::{Signer, SigningKey};
use rand::TryRng;

/// protocol.md: "The pair session expires after 60 seconds."
pub const PAIRING_SESSION_TTL_SECONDS: u64 = 60;

/// A device's Ed25519 identity keypair — the trust anchor pairing
/// establishes. Every device needs exactly one, generated once (at first
/// pairing, in either role):
/// - **New device** (`TPair(CLAIM)`): generates one and presents the public
///   half as `new_device_pubkey`. The hub registers it as this device's
///   permanent trust anchor once an existing device approves.
/// - **Existing device** (`TPair(APPROVE)`): needs its *own* keypair — from
///   when it was itself paired — on hand to sign the claimed device's
///   pubkey. A device that has never itself completed a pairing (e.g. a
///   `StaticCreds` dev/test account) has nothing to sign with; see
///   the hub's `pairing` module's docs on the device-0/bootstrap gap for why
///   that's a real, not-yet-closed precondition, not a bug here.
pub struct DeviceKeypair(SigningKey);

impl DeviceKeypair {
    /// Generate a fresh keypair from the OS CSPRNG.
    pub fn generate() -> Self {
        // ed25519-dalek 3's `SigningKey::generate` wants a `rand_core` 0.10 RNG; this crate's RNG is `rand` 0.8's `OsRng`.
        // Drawing the 32-byte seed here and calling `from_bytes` is exactly what `generate` does internally.
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand::rngs::SysRng
            .try_fill_bytes(seed.as_mut_slice())
            .expect("OS RNG unavailable");
        Self(SigningKey::from_bytes(&seed))
    }

    /// Reload a previously-generated keypair from its persisted 32-byte
    /// seed (see [`to_bytes`](Self::to_bytes)). Infallible: any 32 bytes
    /// are a valid Ed25519 seed.
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    /// The 32-byte seed to persist. Round-trips through
    /// [`from_bytes`](Self::from_bytes).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The 32-byte public key — sent as `TPair(CLAIM).new_device_pubkey`,
    /// or displayed as a fingerprint for the human-verification step
    /// `TPair(APPROVE)` exists to protect.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Sign `message` (in practice, always the claimed device's pubkey
    /// bytes — see `client.rs::pair_approve`) with this device's own key,
    /// for `TPair(APPROVE).signature`.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032 section 7.1, TEST 1 (empty message): pins that the Ed25519 stack (ed25519-dalek 3 on curve25519-dalek 5)
    /// derives the same public key and signature from a seed as the 2.x stack this crate used before.
    #[test]
    fn ed25519_rfc8032_test_1_known_answer() {
        let seed: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        let kp = DeviceKeypair::from_bytes(seed);
        assert_eq!(
            hex::encode(kp.public_key_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert_eq!(
            hex::encode(kp.sign(b"")),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
    }

    #[test]
    fn generate_produces_usable_keys() {
        let kp = DeviceKeypair::generate();
        assert_eq!(kp.public_key_bytes().len(), 32);
        assert_eq!(kp.sign(b"msg").len(), 64);
    }

    #[test]
    fn to_bytes_from_bytes_round_trips_to_the_same_identity() {
        let kp = DeviceKeypair::generate();
        let seed = kp.to_bytes();
        let reloaded = DeviceKeypair::from_bytes(seed);
        assert_eq!(kp.public_key_bytes(), reloaded.public_key_bytes());
        // Same key must produce the same signature for the same message
        // (Ed25519 is deterministic — no randomness in signing itself).
        assert_eq!(kp.sign(b"msg"), reloaded.sign(b"msg"));
    }

    #[test]
    fn different_keypairs_have_different_identities() {
        let a = DeviceKeypair::generate();
        let b = DeviceKeypair::generate();
        assert_ne!(a.public_key_bytes(), b.public_key_bytes());
    }
}

/// The pairing payload a new device scans or is given (QR code or text):
/// `quickring://pair?session=<id>&endpoint=<percent-encoded hub URL>[&ca=<pin>,<pin>]`.
///
/// `session` and `endpoint` are what the hub itself writes (the hub's `pairing` module,
/// `TPair(INITIATE)`'s `qr_payload`). **`ca`** is added by the approving device
/// for a household whose hub is pinned (see [`crate::hub_tls`]): a
/// comma-separated list of 1 to [`crate::hub_tls::MAX_PINS`] SPKI pins (64 hex
/// characters each), primary first. A payload with `ca` must name a `wss://`
/// endpoint, and the claiming device must use those pins for the claim and for
/// every later connection ([`Self::hub_trust`]): the pins arrive in person, with
/// the pairing, and are never learnt from the network. Other parameters are
/// ignored, so the format can grow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairPayload {
    /// The pairing session id.
    pub session: String,
    /// The hub's WebSocket URL. For a pinned hub, the **name** form
    /// (`wss://hearth.example/v1`): the certificate is checked against its host.
    pub endpoint: String,
    /// The household CA pins (`ca=`), empty for an unpinned (web-roots or `ws://`) hub.
    pub hub_ca_spki_sha256: Vec<[u8; 32]>,
    /// The household authority root (`root=`, 64 hex), so the new device verifies
    /// roster and content-key grants against a root it got in person.
    pub household_root: Option<[u8; 32]>,
    /// A fallback dial address (`alt=`, percent-encoded `host:port`, e.g.
    /// `192.0.2.212:443`) for when the endpoint's name does not resolve. Dial
    /// [`Self::fallback_endpoint`] with [`crate::hub_tls::HubTrust::with_server_name`]
    /// set to the endpoint's host, so the certificate is still checked against
    /// the name. Only with pins.
    pub alt: Option<String>,
}

fn pct_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(s.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `scheme://host[:port]/rest` -> (`scheme://`, `host[:port]`, `/rest`).
fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let cut = rest.find('/').unwrap_or(rest.len());
    let scheme_end = scheme.len() + 3;
    Some((&url[..scheme_end], &rest[..cut], &rest[cut..]))
}

/// The host of an authority (`host`, `host:port`, `[v6]:port`).
fn host_of(authority: &str) -> &str {
    if let Some(r) = authority.strip_prefix('[') {
        return r.split(']').next().unwrap_or("");
    }
    authority
        .rsplit_once(':')
        .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
        .map(|(h, _)| h)
        .unwrap_or(authority)
}

fn valid_authority(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 255
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b))
}

impl PairPayload {
    /// Parse a payload. Refuses: another scheme, a missing or odd session, an
    /// endpoint that is not `ws://`/`wss://`, a malformed or empty pin list, pins
    /// with a `ws://` endpoint, a malformed root, and `alt` without pins.
    /// Unknown parameters are ignored.
    pub fn parse(s: &str) -> Result<Self, crate::error::FabricError> {
        let bad = |m: &str| crate::error::FabricError::Protocol(format!("pairing payload: {m}"));
        let q = s
            .trim()
            .strip_prefix("quickring://pair?")
            .ok_or_else(|| bad("not a quickring://pair? payload"))?;
        let (mut session, mut endpoint, mut pins, mut root, mut alt) =
            (None, None, None, None, None);
        for kv in q.split('&') {
            match kv.split_once('=') {
                Some(("session", v)) => session = Some(v.to_string()),
                Some(("endpoint", v)) => {
                    endpoint = Some(
                        pct_decode(v)
                            .ok_or_else(|| bad("the endpoint is not valid percent-encoding"))?,
                    )
                }
                Some(("ca", v)) => {
                    let list: Result<Vec<[u8; 32]>, _> =
                        v.split(',').map(crate::hub_tls::parse_pin).collect();
                    let list =
                        list.map_err(|_| bad("ca must be comma-separated 64-hex SPKI pins"))?;
                    if list.is_empty() || list.len() > crate::hub_tls::MAX_PINS {
                        return Err(bad("ca must hold 1 to 8 pins"));
                    }
                    pins = Some(list);
                }
                Some(("root", v)) => {
                    let r: [u8; 32] = hex::decode(v)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(|| bad("root must be 64 hex characters"))?;
                    root = Some(r);
                }
                Some(("alt", v)) => {
                    let a = pct_decode(v)
                        .filter(|a| valid_authority(a))
                        .ok_or_else(|| bad("alt must be a host:port"))?;
                    alt = Some(a);
                }
                _ => {}
            }
        }
        let session = session
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            })
            .ok_or_else(|| bad("no usable session"))?;
        let endpoint = endpoint
            .filter(|e| e.starts_with("ws://") || e.starts_with("wss://"))
            .ok_or_else(|| bad("no ws:// or wss:// endpoint"))?;
        let hub_ca_spki_sha256 = pins.unwrap_or_default();
        if !hub_ca_spki_sha256.is_empty() && !endpoint.starts_with("wss://") {
            return Err(bad("CA pins need a wss:// endpoint"));
        }
        if alt.is_some() && hub_ca_spki_sha256.is_empty() {
            return Err(bad(
                "alt needs CA pins (the name is checked by the pinned trust)",
            ));
        }
        Ok(PairPayload {
            session,
            endpoint,
            hub_ca_spki_sha256,
            household_root: root,
            alt,
        })
    }

    /// The same payload carrying `pins` (replacing any it had).
    pub fn with_hub_ca_pins(mut self, pins: &[[u8; 32]]) -> Self {
        self.hub_ca_spki_sha256 = pins.to_vec();
        self
    }

    /// The same payload carrying the household authority root.
    pub fn with_household_root(mut self, root: [u8; 32]) -> Self {
        self.household_root = Some(root);
        self
    }

    /// The same payload carrying a fallback dial address (`host:port`).
    pub fn with_alt(mut self, alt: Option<String>) -> Self {
        self.alt = alt;
        self
    }

    /// The payload as a URI (what to render as a QR code). Order: session,
    /// endpoint, root, ca, alt. Without the added fields it is byte-identical to
    /// the hub's own payload.
    pub fn to_uri(&self) -> String {
        let mut s = format!(
            "quickring://pair?session={}&endpoint={}",
            self.session,
            pct_encode(&self.endpoint)
        );
        if let Some(r) = &self.household_root {
            s.push_str("&root=");
            s.push_str(&hex::encode(r));
        }
        if !self.hub_ca_spki_sha256.is_empty() {
            s.push_str("&ca=");
            s.push_str(
                &self
                    .hub_ca_spki_sha256
                    .iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        if let Some(a) = &self.alt {
            s.push_str("&alt=");
            s.push_str(&pct_encode(a));
        }
        s
    }

    /// The trust to claim with and to keep for the household: `Some` when the payload carries pins.
    pub fn hub_trust(&self) -> Result<Option<crate::hub_tls::HubTrust>, crate::error::FabricError> {
        if self.hub_ca_spki_sha256.is_empty() {
            return Ok(None);
        }
        crate::hub_tls::HubTrust::from_spki_sha256(&self.hub_ca_spki_sha256).map(Some)
    }

    /// The endpoint's host (the name the certificate must carry).
    pub fn endpoint_host(&self) -> Option<&str> {
        split_url(&self.endpoint).map(|(_, a, _)| host_of(a))
    }

    /// The endpoint with its authority replaced by [`Self::alt`], with the
    /// trust to dial it: the pinned trust checking the **endpoint's** host name.
    pub fn fallback_endpoint(
        &self,
    ) -> Result<Option<(String, crate::hub_tls::HubTrust)>, crate::error::FabricError> {
        let Some(alt) = &self.alt else {
            return Ok(None);
        };
        let bad = || crate::error::FabricError::Protocol("pairing payload: bad endpoint".into());
        let (scheme, authority, rest) = split_url(&self.endpoint).ok_or_else(bad)?;
        let trust = self
            .hub_trust()?
            .ok_or_else(bad)?
            .with_server_name(host_of(authority))?;
        Ok(Some((format!("{scheme}{alt}{rest}"), trust)))
    }
}

#[cfg(test)]
mod pair_payload_tests {
    use super::*;

    #[test]
    fn the_hubs_own_payload_parses_and_pins_round_trip() {
        let hub = "quickring://pair?session=3f2a-11&endpoint=wss%3A%2F%2Fhearth.example.com%2Fv1";
        let p = PairPayload::parse(hub).unwrap();
        assert_eq!(
            (p.session.as_str(), p.endpoint.as_str()),
            ("3f2a-11", "wss://hearth.example.com/v1")
        );
        assert!(p.hub_trust().unwrap().is_none());
        assert_eq!(
            p.to_uri(),
            hub,
            "unpinned: byte-identical to what the hub writes"
        );
        let pinned = p.with_hub_ca_pins(&[[1u8; 32], [2u8; 32]]);
        let uri = pinned.to_uri();
        assert!(uri.ends_with(&format!("&ca={},{}", "01".repeat(32), "02".repeat(32))));
        let back = PairPayload::parse(&uri).unwrap();
        assert_eq!(back, pinned);
        assert_eq!(back.hub_trust().unwrap().unwrap().pins().len(), 2);
        // the root and a fallback address round-trip too, and the fallback keeps the name for the check
        let full = PairPayload::parse(&uri)
            .unwrap()
            .with_household_root([9u8; 32])
            .with_alt(Some("192.0.2.212:443".into()));
        let furi = full.to_uri();
        assert!(
            furi.contains(&format!("&root={}", "09".repeat(32)))
                && furi.ends_with("&alt=192.0.2.212%3A443")
        );
        let fb = PairPayload::parse(&furi).unwrap();
        assert_eq!(fb, full);
        assert_eq!(fb.endpoint_host(), Some("hearth.example.com"));
        let (url, trust) = fb.fallback_endpoint().unwrap().unwrap();
        assert_eq!(url, "wss://192.0.2.212:443/v1");
        assert_eq!(trust.server_name(), Some("hearth.example.com"));
        // unknown parameters are ignored; order does not matter
        let reordered = format!(
            "quickring://pair?x=1&ca={}&endpoint=wss%3A%2F%2Fh%2Fv1&session=s",
            "aa".repeat(32)
        );
        assert_eq!(
            PairPayload::parse(&reordered).unwrap().hub_ca_spki_sha256,
            vec![[0xaa; 32]]
        );
    }

    #[test]
    fn an_ip_endpoint_with_pins_and_no_fallback_is_a_complete_payload() {
        // The no-domain path: wss://<ip>/v1, the certificate's SAN is the IP, no alt=.
        let hub = "quickring://pair?session=s-1&endpoint=wss%3A%2F%2F192.0.2.212%2Fv1";
        let p = PairPayload::parse(hub)
            .unwrap()
            .with_hub_ca_pins(&[[3u8; 32], [4u8; 32]])
            .with_household_root([5u8; 32]);
        let back = PairPayload::parse(&p.to_uri()).unwrap();
        assert_eq!(back, p);
        assert!(!back.to_uri().contains("alt="));
        assert_eq!(back.endpoint, "wss://192.0.2.212/v1");
        assert_eq!(back.endpoint_host(), Some("192.0.2.212"));
        assert!(
            back.fallback_endpoint().unwrap().is_none(),
            "no fallback without alt"
        );
        let t = back.hub_trust().unwrap().unwrap();
        assert_eq!(t.pins().len(), 2);
        assert_eq!(
            t.server_name(),
            None,
            "the dialled IP itself is what the certificate is checked against"
        );
        // with a port, too
        let q = PairPayload::parse(
            "quickring://pair?session=s&endpoint=wss%3A%2F%2F127.0.0.1%3A18443%2Fv1",
        )
        .unwrap();
        assert_eq!(q.endpoint_host(), Some("127.0.0.1"));
    }

    #[test]
    fn bad_payloads_are_refused() {
        for bad in [
            "http://x",
            "quickring://pair?endpoint=wss%3A%2F%2Fh%2Fv1",
            "quickring://pair?session=a b&endpoint=wss%3A%2F%2Fh%2Fv1",
            "quickring://pair?session=s&endpoint=http%3A%2F%2Fh",
            "quickring://pair?session=s&endpoint=wss%3A%2",
            "quickring://pair?session=s&endpoint=wss%3A%2F%2Fh&ca=",
            "quickring://pair?session=s&endpoint=wss%3A%2F%2Fh&ca=abcd",
        ] {
            assert!(PairPayload::parse(bad).is_err(), "{bad}");
        }
        // a bad root, a bad alt, alt without pins
        assert!(
            PairPayload::parse("quickring://pair?session=s&endpoint=wss%3A%2F%2Fh&root=abcd")
                .is_err()
        );
        let pin = "aa".repeat(32);
        assert!(PairPayload::parse(&format!(
            "quickring://pair?session=s&endpoint=wss%3A%2F%2Fh&ca={pin}&alt=a%20b"
        ))
        .is_err());
        assert!(PairPayload::parse(
            "quickring://pair?session=s&endpoint=wss%3A%2F%2Fh&alt=1.2.3.4%3A443"
        )
        .is_err());
        // pins with a plain ws:// endpoint
        let p = format!(
            "quickring://pair?session=s&endpoint=ws%3A%2F%2Fh%2Fv1&ca={}",
            "aa".repeat(32)
        );
        assert!(PairPayload::parse(&p).is_err());
        let nine = vec!["aa".repeat(32); 9].join(",");
        assert!(PairPayload::parse(&format!(
            "quickring://pair?session=s&endpoint=wss%3A%2F%2Fh&ca={nine}"
        ))
        .is_err());
    }
}
