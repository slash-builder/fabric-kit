//! Pinned trust for a hub's `wss://` certificate: a **household CA** instead of
//! the public web roots (TLS ends on the household's own
//! host, with a primary and a backup CA, both name-constrained to the hub's
//! name and address, and pinned by every client).
//!
//! A [`HubTrust`] is a set of **SPKI pins**: the SHA-256 of a CA certificate's
//! `SubjectPublicKeyInfo` DER (the same value as
//! `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | sha256sum`),
//! lower-case hex on the wire and in files. A connection made with one:
//!
//! * trusts **only** CA certificates whose SPKI is pinned. The anchor comes from
//!   the certificate chain the server presents (a household hub sends leaf +
//!   CA) or from CA certificates the caller supplies ([`HubTrust::with_ca_der`],
//!   each of which must match a pin). The public web roots are **never**
//!   consulted for a pinned connection, and there is no fallback;
//! * then verifies the server's chain to that anchor the ordinary way
//!   (`rustls-webpki`): validity dates, key usage, **name constraints** carried
//!   by the CA, and the **host name or IP address** in the URL against the leaf's
//!   SANs;
//! * refuses a `ws://` URL: pins mean TLS.
//!
//! Two pins (primary + backup CA) let a household switch to the backup CA
//! without re-pairing every device. A rotation of the pins themselves means
//! re-pairing (the pins arrive in person, in the pairing payload; see
//! [`crate::pairing::PairPayload`]).
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::error::FabricError;

/// The rustls crypto provider every TLS configuration in this crate uses: `ring`, chosen explicitly. rustls 0.23 has no
/// single built-in default (it picks one from the crate features, and panics when two are compiled in), and this crate
/// already ran on `ring` under rustls 0.22, so the choice is kept and made visible. `ring` is pure-Rust-plus-asm with no
/// system dependency; the alternative, `aws-lc-rs`, needs a C/CMake toolchain on every Courier target.
///
/// rustls 0.23.48 deprecated `rustls::crypto::ring::default_provider` ("no support for post-quantum algorithms"): this
/// connection offers only the classical X25519/secp256r1/secp384r1 key exchanges, as it always did. Moving to
/// `aws-lc-rs` for hybrid ML-KEM is a separate decision (build-matrix cost), not part of this advisory upgrade.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A rustls client configuration that trusts the bundled Mozilla web roots (`wss://` without household pins).
pub(crate) fn web_roots_client_config() -> Arc<rustls::ClientConfig> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    Arc::new(
        rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports the default TLS protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// The most pins one trust may hold.
pub const MAX_PINS: usize = 8;

/// A set of pinned household-CA SPKIs (and optionally the CA certificates themselves).
#[derive(Clone, PartialEq, Eq)]
pub struct HubTrust {
    pins: Vec<[u8; 32]>,
    ca_certs: Vec<CertificateDer<'static>>,
    server_name: Option<String>,
}

impl std::fmt::Debug for HubTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubTrust")
            .field("pins", &self.pins_hex())
            .field("ca_certs", &self.ca_certs.len())
            .finish()
    }
}

fn der_len(len: usize) -> Vec<u8> {
    match len {
        0..=127 => vec![len as u8],
        128..=255 => vec![0x81, len as u8],
        256..=65535 => vec![0x82, (len >> 8) as u8, len as u8],
        _ => vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8],
    }
}

/// The SPKI pin of a CA certificate (DER): SHA-256 over its whole
/// `SubjectPublicKeyInfo` SEQUENCE.
pub fn spki_sha256_of_cert_der(cert_der: &[u8]) -> Result<[u8; 32], FabricError> {
    let der = CertificateDer::from(cert_der);
    let ta = webpki::anchor_from_trusted_cert(&der)
        .map_err(|e| FabricError::Protocol(format!("not a certificate: {e:?}")))?;
    Ok(spki_pin(ta.subject_public_key_info.as_ref()))
}

/// `rustls-webpki` hands out the SPKI's *contents*; the pin is over the whole SEQUENCE.
fn spki_pin(spki_contents: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x30]);
    h.update(der_len(spki_contents.len()));
    h.update(spki_contents);
    h.finalize().into()
}

/// Parse one pin: 64 hex characters (case-insensitive).
pub fn parse_pin(s: &str) -> Result<[u8; 32], FabricError> {
    let v = hex::decode(s.trim())
        .map_err(|_| FabricError::Protocol("a CA pin must be 64 hex characters".into()))?;
    v.try_into().map_err(|_| {
        FabricError::Protocol(
            "a CA pin must be 32 bytes (SHA-256 of the CA's SubjectPublicKeyInfo)".into(),
        )
    })
}

impl HubTrust {
    /// Trust exactly the CAs with these SPKI pins. At least one, at most [`MAX_PINS`].
    pub fn from_spki_sha256(pins: &[[u8; 32]]) -> Result<Self, FabricError> {
        let mut p = pins.to_vec();
        p.sort();
        p.dedup();
        if p.is_empty() || p.len() > MAX_PINS {
            return Err(FabricError::Protocol(format!(
                "give 1 to {MAX_PINS} household CA pins"
            )));
        }
        Ok(HubTrust {
            pins: p,
            ca_certs: Vec::new(),
            server_name: None,
        })
    }

    /// [`from_spki_sha256`](Self::from_spki_sha256) from hex strings.
    pub fn from_hex_pins<S: AsRef<str>>(pins: &[S]) -> Result<Self, FabricError> {
        let p: Result<Vec<_>, _> = pins.iter().map(|s| parse_pin(s.as_ref())).collect();
        Self::from_spki_sha256(&p?)
    }

    /// Also offer this CA certificate (DER) as an anchor, for a server that does not send its CA.
    /// It must match one of the pins.
    pub fn with_ca_der(mut self, cert_der: &[u8]) -> Result<Self, FabricError> {
        let pin = spki_sha256_of_cert_der(cert_der)?;
        if !self.pins.contains(&pin) {
            return Err(FabricError::Protocol(
                "this CA certificate does not match any pin".into(),
            ));
        }
        self.ca_certs.push(CertificateDer::from(cert_der.to_vec()));
        Ok(self)
    }

    /// Check the certificate against `name` (a DNS name or an IP address)
    /// instead of the host in the URL dialled: dial a fallback address (an IP,
    /// when the name does not resolve) and still verify the hub's name.
    pub fn with_server_name(mut self, name: &str) -> Result<Self, FabricError> {
        ServerName::try_from(name.to_string())
            .map_err(|_| FabricError::Protocol(format!("{name:?} is not a server name")))?;
        self.server_name = Some(name.to_string());
        Ok(self)
    }

    /// The name certificates are checked against, if set (else the URL's host).
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// The pins.
    pub fn pins(&self) -> &[[u8; 32]] {
        &self.pins
    }

    /// The pins as lower-case hex.
    pub fn pins_hex(&self) -> Vec<String> {
        self.pins.iter().map(hex::encode).collect()
    }

    /// A rustls client configuration that trusts only these pins.
    pub fn client_config(&self) -> Arc<rustls::ClientConfig> {
        let cfg = rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports the default TLS protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
                trust: self.clone(),
                provider: ring_provider(),
            }))
            .with_no_client_auth();
        Arc::new(cfg)
    }
}

/// Verifies a server chain against the pinned household CAs only.
#[derive(Debug)]
pub(crate) struct PinnedVerifier {
    trust: HubTrust,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedVerifier {
    fn anchors(&self, presented: &[CertificateDer<'_>]) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        let mut take = |c: &CertificateDer<'_>| {
            if let Ok(ta) = webpki::anchor_from_trusted_cert(c) {
                if self
                    .trust
                    .pins
                    .contains(&spki_pin(ta.subject_public_key_info.as_ref()))
                {
                    roots.roots.push(ta.to_owned());
                }
            }
        };
        self.trust.ca_certs.iter().for_each(&mut take);
        presented.iter().for_each(&mut take);
        roots
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let roots = self.anchors(intermediates);
        if roots.is_empty() {
            return Err(rustls::Error::General(
                "the hub's certificate chain contains no pinned household CA".into(),
            ));
        }
        let v = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
            .build()
            .map_err(|e| rustls::Error::General(format!("verifier: {e}")))?;
        // A configured name overrides the dialled host (fallback address, same certificate check).
        let configured = match &self.trust.server_name {
            Some(n) => Some(
                ServerName::try_from(n.clone())
                    .map_err(|_| rustls::Error::General("bad configured server name".into()))?,
            ),
            None => None,
        };
        v.verify_server_cert(
            end_entity,
            intermediates,
            configured.as_ref().unwrap_or(server_name),
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        #[cfg(feature = "tls12")]
        {
            rustls::crypto::verify_tls12_signature(
                _message,
                _cert,
                _dss,
                &self.provider.signature_verification_algorithms,
            )
        }
        #[cfg(not(feature = "tls12"))]
        {
            Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::Tls12NotOffered,
            ))
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, GeneralSubtree, IsCa, KeyPair,
        NameConstraints, SanType,
    };

    /// A throwaway CA: rcgen 0.13 keeps the signed certificate and its key apart, and both are needed to issue leaves.
    pub(crate) struct TestCa {
        cert: Certificate,
        key: KeyPair,
    }

    impl TestCa {
        pub(crate) fn der(&self) -> Vec<u8> {
            self.cert.der().to_vec()
        }
    }

    /// A throwaway household CA, name-constrained to `hearth.test` and `127.0.0.1`.
    pub(crate) fn ca(constrained: bool) -> TestCa {
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "throwaway household CA");
        if constrained {
            p.name_constraints = Some(NameConstraints {
                permitted_subtrees: vec![
                    GeneralSubtree::DnsName("hearth.test".into()),
                    GeneralSubtree::IpAddress(rcgen::CidrSubnet::V4(
                        [127, 0, 0, 1],
                        [255, 255, 255, 255],
                    )),
                ],
                excluded_subtrees: vec![],
            });
        }
        let key = KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        TestCa { cert, key }
    }

    /// A leaf for `names` (DNS) and `ips`, signed by `ca`: (leaf DER, leaf key PKCS#8 DER).
    pub(crate) fn leaf(
        ca: &TestCa,
        names: &[&str],
        ips: &[std::net::IpAddr],
    ) -> (Vec<u8>, Vec<u8>) {
        let mut p = CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
        for ip in ips {
            p.subject_alt_names.push(SanType::IpAddress(*ip));
        }
        let key = KeyPair::generate().unwrap();
        let c = p.signed_by(&key, &ca.cert, &ca.key).unwrap();
        (c.der().to_vec(), key.serialize_der())
    }

    pub(crate) fn pin_of(ca: &TestCa) -> [u8; 32] {
        spki_sha256_of_cert_der(&ca.der()).unwrap()
    }

    fn verify(
        trust: &HubTrust,
        leaf: &[u8],
        chain: &[Vec<u8>],
        name: &str,
    ) -> Result<(), rustls::Error> {
        let v = PinnedVerifier {
            trust: trust.clone(),
            provider: ring_provider(),
        };
        let inter: Vec<CertificateDer> = chain
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        v.verify_server_cert(
            &CertificateDer::from(leaf.to_vec()),
            &inter,
            &ServerName::try_from(name.to_string()).unwrap(),
            &[],
            UnixTime::now(),
        )
        .map(|_| ())
    }

    #[test]
    fn the_pin_is_the_sha256_of_the_cas_spki_der() {
        let ca = ca(true);
        let want: [u8; 32] = Sha256::digest(ca.key.public_key_der()).into();
        assert_eq!(pin_of(&ca), want);
        assert_eq!(parse_pin(&hex::encode(want)).unwrap(), want);
        assert!(parse_pin("abcd").is_err());
        assert!(HubTrust::from_spki_sha256(&[]).is_err());
    }

    #[test]
    fn only_a_chain_to_a_pinned_ca_with_the_right_name_or_ip_verifies() {
        let primary = ca(true);
        let backup = ca(true);
        let stranger = ca(true);
        let trust = HubTrust::from_spki_sha256(&[pin_of(&primary), pin_of(&backup)]).unwrap();
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let (l, _) = leaf(&primary, &["hearth.test"], &[ip]);
        let p_der = primary.der();
        // the CA comes in the chain (leaf + CA): name and IP SAN both verify
        verify(&trust, &l, std::slice::from_ref(&p_der), "hearth.test").unwrap();
        verify(&trust, &l, std::slice::from_ref(&p_der), "127.0.0.1").unwrap();
        // a leaf from the backup CA verifies too
        let (lb, _) = leaf(&backup, &["hearth.test"], &[]);
        verify(&trust, &lb, &[backup.der()], "hearth.test").unwrap();
        // wrong host name
        assert!(verify(&trust, &l, std::slice::from_ref(&p_der), "other.test").is_err());
        // a CA that is not pinned, even if it sends itself along
        let (ls, _) = leaf(&stranger, &["hearth.test"], &[]);
        assert!(verify(&trust, &ls, &[stranger.der()], "hearth.test").is_err());
        // no CA in the chain and none supplied: nothing to anchor to
        assert!(verify(&trust, &l, &[], "hearth.test").is_err());
        // ... unless the caller supplies the pinned CA certificate
        let with_ca = trust.clone().with_ca_der(&p_der).unwrap();
        verify(&with_ca, &l, &[], "hearth.test").unwrap();
        assert!(
            trust.clone().with_ca_der(&stranger.der()).is_err(),
            "a supplied CA must match a pin"
        );
        // the CA's name constraints hold: a pinned CA cannot vouch for another name
        let (evil, _) = leaf(&primary, &["evil.test"], &[]);
        assert!(verify(&trust, &evil, std::slice::from_ref(&p_der), "evil.test").is_err());
        let (evil_ip, _) = leaf(&primary, &["hearth.test"], &["10.0.0.1".parse().unwrap()]);
        assert!(verify(&trust, &evil_ip, &[p_der], "10.0.0.1").is_err());
    }
}
