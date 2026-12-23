//! Reads a certificate from a TLS server on localhost.

use std::sync::Arc;

use domainatlas_discover::Reader;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::test]
async fn reads_names_and_dates() {
    let names = vec![
        "www.example.com".to_string(),
        "*.dev.example.com".to_string(),
    ];
    let made = rcgen::generate_simple_self_signed(names).unwrap();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let config =
        rustls::ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key)
            .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(stream).await;
        }
    });

    let here = ["127.0.0.1".parse().unwrap()];
    let reader = Reader::local(port).unwrap();
    let found = reader
        .read("www.example.com", &here)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.names, ["*.dev.example.com", "www.example.com"]);
    assert!(found.valid_from < found.valid_until);
    assert!(!found.issuer.is_empty());

    // A normal reader never connects to private addresses.
    assert_eq!(
        Reader::new().unwrap().read("www.example.com", &here).await,
        Ok(None)
    );
}
