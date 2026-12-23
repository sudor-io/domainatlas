//! Reads the TLS certificate of a live host.
//!
//! This connects to the target's own servers, so it only runs when asked for.
//! Certificates are read, not trusted: expired or self-signed ones matter too.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use domainatlas_dns::normalize;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::network::is_public;

const WAIT: Duration = Duration::from_secs(6);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub issuer: String,
    /// Seconds since 1970.
    pub valid_from: i64,
    pub valid_until: i64,
    /// DNS names in the certificate, with wildcards kept as they are.
    pub names: Vec<String>,
}

#[derive(Debug)]
struct AcceptAny(CryptoProvider);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            signed,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            signed,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Clone)]
pub struct Reader {
    connector: TlsConnector,
    port: u16,
    /// Private addresses are skipped, so a public DNS record cannot make the
    /// tool connect to machines inside the user's own network.
    allow_private: bool,
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Reader {
    pub fn new() -> Result<Self, rustls::Error> {
        let provider = aws_lc_rs::default_provider();
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider.clone()))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth();
        config.enable_early_data = false;
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            port: 443,
            allow_private: false,
        })
    }

    /// For tests against a local server.
    #[doc(hidden)]
    pub fn local(port: u16) -> Result<Self, rustls::Error> {
        Ok(Self {
            port,
            allow_private: true,
            ..Self::new()?
        })
    }

    /// `Ok(None)` means there is no address that may be contacted.
    pub async fn read(
        &self,
        host: &str,
        addresses: &[IpAddr],
    ) -> Result<Option<Certificate>, String> {
        let usable = |ip: &&IpAddr| self.allow_private || is_public(ip);
        // IPv4 first, because many home networks have no IPv6.
        let Some(ip) = addresses
            .iter()
            .filter(usable)
            .find(|ip| ip.is_ipv4())
            .or_else(|| addresses.iter().find(usable))
        else {
            return Ok(None);
        };
        let name = ServerName::try_from(host.to_string()).map_err(|_| "not a valid TLS name")?;
        let connect = async {
            let stream = TcpStream::connect(SocketAddr::new(*ip, self.port))
                .await
                .map_err(|_| "could not connect to port 443".to_string())?;
            let tls = self
                .connector
                .connect(name, stream)
                .await
                .map_err(|_| "the TLS handshake failed".to_string())?;
            let chain = tls.get_ref().1.peer_certificates().unwrap_or_default();
            let first = chain.first().ok_or("the server sent no certificate")?;
            parse(first)
        };
        timeout(WAIT, connect)
            .await
            .map_err(|_| "no reply in time".to_string())?
            .map(Some)
    }
}

fn parse(der: &[u8]) -> Result<Certificate, String> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|_| "unreadable certificate")?;
    let issuer = cert.issuer();
    let text = |mut parts: Vec<Option<&str>>| parts.pop().flatten().map(str::to_string);
    let organisation = text(
        issuer
            .iter_organization()
            .map(|p| p.as_str().ok())
            .collect(),
    );
    let common = text(issuer.iter_common_name().map(|p| p.as_str().ok()).collect());
    let issuer = match (organisation, common) {
        (Some(o), Some(c)) if o != c => format!("{o} ({c})"),
        (Some(name), _) | (None, Some(name)) => name,
        (None, None) => "unknown".into(),
    };
    let mut names: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(name) => {
                        let (star, rest) = match name.strip_prefix("*.") {
                            Some(rest) => ("*.", rest),
                            None => ("", *name),
                        };
                        Some(format!("{star}{}", normalize(rest).ok()?))
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names.dedup();
    Ok(Certificate {
        issuer: issuer.chars().filter(|c| !c.is_control()).collect(),
        valid_from: cert.validity().not_before.timestamp(),
        valid_until: cert.validity().not_after.timestamp(),
        names,
    })
}
