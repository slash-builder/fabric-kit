//! `wss://` to a hub with pinned household CAs, end to end over loopback: a real
//! TLS server (tokio-rustls) and WebSocket upgrade (tokio-tungstenite), with
//! throwaway CAs made at test time. No hub and no network beyond 127.0.0.1.
use std::sync::Arc;

use fabric_kit::hub_tls::{spki_sha256_of_cert_der, HubTrust};
use fabric_kit::transport::ws_connect_with_trust;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, GeneralSubtree, IsCa, KeyPair,
    NameConstraints, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// A throwaway CA: rcgen 0.13 keeps the signed certificate and its key apart, and both are needed to issue leaves.
struct TestCa {
    cert: Certificate,
    key: KeyPair,
}

fn ca() -> TestCa {
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![
            GeneralSubtree::DnsName("localhost".into()),
            GeneralSubtree::IpAddress(rcgen::CidrSubnet::V4([127, 0, 0, 1], [255, 255, 255, 255])),
        ],
        excluded_subtrees: vec![],
    });
    let key = KeyPair::generate().unwrap();
    let cert = p.self_signed(&key).unwrap();
    TestCa { cert, key }
}

/// Serve one TLS WebSocket connection on 127.0.0.1 with leaf + CA, echoing nothing. Returns the port.
async fn serve(ca: &TestCa) -> u16 {
    let mut p = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    p.subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = p.signed_by(&leaf_key, &ca.cert, &ca.key).unwrap();
    let chain = vec![
        CertificateDer::from(leaf.der().to_vec()),
        CertificateDer::from(ca.cert.der().to_vec()),
    ];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    // rustls 0.23 deprecated the ring provider's `default_provider` (no post-quantum suites); a loopback test server
    // has no use for them, and the crate itself uses the same provider.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(tls).await {
                        use futures_util::StreamExt;
                        let _ = ws.next().await;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn a_pinned_wss_connection_reaches_the_household_hub_and_nothing_else() {
    let primary = ca();
    let backup = ca();
    let port = serve(&primary).await;
    let pin = |c: &TestCa| spki_sha256_of_cert_der(c.cert.der()).unwrap();
    let trust = HubTrust::from_spki_sha256(&[pin(&primary), pin(&backup)]).unwrap();
    // by name and by IP SAN
    assert!(
        ws_connect_with_trust(&format!("wss://localhost:{port}/v1"), Some(&trust))
            .await
            .is_ok()
    );
    assert!(
        ws_connect_with_trust(&format!("wss://127.0.0.1:{port}/v1"), Some(&trust))
            .await
            .is_ok()
    );
    // pinned to other CAs only: refused, and the web roots are not a fallback
    let other = HubTrust::from_spki_sha256(&[pin(&backup)]).unwrap();
    assert!(
        ws_connect_with_trust(&format!("wss://localhost:{port}/v1"), Some(&other))
            .await
            .is_err()
    );
    // pins never travel over plain ws://
    assert!(
        ws_connect_with_trust(&format!("ws://127.0.0.1:{port}/v1"), Some(&trust))
            .await
            .is_err()
    );
    // dial the IP but check the certificate against a configured name (the fallback-address case)
    let named = trust.clone().with_server_name("localhost").unwrap();
    assert!(
        ws_connect_with_trust(&format!("wss://127.0.0.1:{port}/v1"), Some(&named))
            .await
            .is_ok()
    );
    let wrong = trust.clone().with_server_name("other.test").unwrap();
    assert!(
        ws_connect_with_trust(&format!("wss://127.0.0.1:{port}/v1"), Some(&wrong))
            .await
            .is_err()
    );
    // and without pins the household CA is unknown to the web roots
    assert!(
        ws_connect_with_trust(&format!("wss://localhost:{port}/v1"), None)
            .await
            .is_err()
    );
}
