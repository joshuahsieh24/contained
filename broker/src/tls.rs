//! TLS for intercept mode: a leaf certificate per host, minted on demand and signed by the
//! broker's CA, and the client side that re-originates TLS upstream trusting only the world's root.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use time::{Duration, OffsetDateTime};

use crate::config::TlsFiles;

/// How long a minted leaf is valid. The broker mints afresh at every start.
const LEAF_DAYS: i64 = 30;
/// Minted configurations kept. Only allowed hosts get this far, so a handful in practice.
const MAX_MINTED: usize = 1024;
const ALPN_HTTP1: &[u8] = b"http/1.1";
const SELF_CHECK_HOST: &str = "self-check.broker.test";

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(
        "broker CA key: {0} (it must be PKCS#8, \"BEGIN PRIVATE KEY\"; `make certs` converts an older key)"
    )]
    CaKey(rcgen::Error),
    #[error("broker CA certificate: {0}")]
    CaCert(rcgen::Error),
    #[error("upstream roots: {0}")]
    Roots(String),
    #[error("cannot mint a certificate for {host}: {source}")]
    Mint { host: String, source: rcgen::Error },
    #[error("the broker CA key does not sign certificates its certificate verifies: {0}")]
    SelfCheck(String),
    #[error("TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
}

/// The broker's two TLS faces.
pub struct Tls {
    issuer: Issuer<'static, KeyPair>,
    /// One key for every leaf: minting is then only a signature.
    leaf_key: KeyPair,
    provider: Arc<CryptoProvider>,
    client: Arc<ClientConfig>,
    minted: Mutex<HashMap<String, Arc<ServerConfig>>>,
    /// Serials start at the broker's start time, so leaves from different runs never share one.
    next_serial: AtomicU64,
}

impl fmt::Debug for Tls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls").finish_non_exhaustive()
    }
}

impl Tls {
    pub fn load(files: &TlsFiles) -> Result<Self, TlsError> {
        let read = |path: &Path| {
            std::fs::read_to_string(path).map_err(|source| TlsError::Read {
                path: path.to_path_buf(),
                source,
            })
        };
        Self::from_pem(
            &read(&files.ca_cert)?,
            &read(&files.ca_key)?,
            &read(&files.upstream_roots)?,
        )
    }

    /// Builds both faces from PEM text, and checks that the CA key and certificate belong
    /// together by minting a leaf and verifying it, so a mismatch fails at start, not mid-run.
    pub fn from_pem(ca_cert: &str, ca_key: &str, upstream_roots: &str) -> Result<Self, TlsError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = KeyPair::from_pem(ca_key).map_err(TlsError::CaKey)?;
        let issuer = Issuer::from_ca_cert_pem(ca_cert, key).map_err(TlsError::CaCert)?;

        let mut client = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots(upstream_roots).map_err(TlsError::Roots)?)
            .with_no_client_auth();
        client.alpn_protocols = vec![ALPN_HTTP1.to_vec()];

        let start = OffsetDateTime::now_utc().unix_timestamp().unsigned_abs();
        let tls = Self {
            issuer,
            leaf_key: KeyPair::generate().map_err(|source| TlsError::Mint {
                host: "(leaf key)".into(),
                source,
            })?,
            provider,
            client: Arc::new(client),
            minted: Mutex::default(),
            next_serial: AtomicU64::new(start << 20),
        };
        tls.self_check(ca_cert)?;
        Ok(tls)
    }

    /// The client side: trusts only the configured upstream roots, speaks HTTP/1.1.
    pub fn client_config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.client)
    }

    /// The server side for one host, minted on first use and cached.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, TlsError> {
        if let Some(config) = self.cache().get(host) {
            return Ok(Arc::clone(config));
        }
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let mut config = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![self.mint(host)?], key)?;
        config.alpn_protocols = vec![ALPN_HTTP1.to_vec()];
        let config = Arc::new(config);

        let mut cache = self.cache();
        if cache.len() >= MAX_MINTED {
            cache.clear();
        }
        cache.insert(host.to_owned(), Arc::clone(&config));
        Ok(config)
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<ServerConfig>>> {
        // A panic elsewhere cannot leave a half-written entry: inserts are single calls.
        self.minted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A leaf certificate for `host`: that name only, server authentication only.
    fn mint(&self, host: &str) -> Result<CertificateDer<'static>, TlsError> {
        let failed = |source| TlsError::Mint {
            host: host.to_owned(),
            source,
        };
        let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(failed)?;
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, host);
        params.distinguished_name = name;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(LEAF_DAYS);
        params.serial_number = Some(SerialNumber::from(
            self.next_serial.fetch_add(1, Ordering::Relaxed),
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let certificate = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(failed)?;
        Ok(certificate.der().clone())
    }

    fn self_check(&self, ca_cert: &str) -> Result<(), TlsError> {
        let failed = |err: &dyn fmt::Display| TlsError::SelfCheck(err.to_string());
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots(ca_cert).map_err(|e| failed(&e))?),
            Arc::clone(&self.provider),
        )
        .build()
        .map_err(|e| failed(&e))?;
        let name = ServerName::try_from(SELF_CHECK_HOST).map_err(|e| failed(&e))?;
        verifier
            .verify_server_cert(
                &self.mint(SELF_CHECK_HOST)?,
                &[],
                &name,
                &[],
                UnixTime::now(),
            )
            .map_err(|e| failed(&e))?;
        Ok(())
    }
}

fn roots(pem: &str) -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let certificate = certificate.map_err(|e| e.to_string())?;
        store.add(certificate).map_err(|e| e.to_string())?;
    }
    if store.is_empty() {
        return Err("no certificates found".into());
    }
    Ok(store)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, IsCa};

    /// A CA as `make certs` makes one: PEM certificate and PKCS#8 key.
    pub(crate) fn test_ca(name: &str) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        (params.self_signed(&key).unwrap().pem(), key.serialize_pem())
    }

    #[test]
    fn mints_a_certificate_the_ca_verifies_for_that_host_only() {
        let (cert, key) = test_ca("broker CA");
        let (roots_pem, _) = test_ca("internet root");
        let tls = Tls::from_pem(&cert, &key, &roots_pem).unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots(&cert).unwrap()),
            Arc::clone(&tls.provider),
        )
        .build()
        .unwrap();
        let leaf = tls.mint("mail.test").unwrap();
        let verify = |host: &'static str| {
            verifier.verify_server_cert(
                &leaf,
                &[],
                &ServerName::try_from(host).unwrap(),
                &[],
                UnixTime::now(),
            )
        };
        assert!(verify("mail.test").is_ok());
        assert!(verify("evil.test").is_err());
    }

    #[test]
    fn server_configs_are_cached_per_host() {
        let (cert, key) = test_ca("broker CA");
        let tls = Tls::from_pem(&cert, &key, &cert).unwrap();
        let first = tls.server_config("mail.test").unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &tls.server_config("mail.test").unwrap()
        ));
        assert!(!Arc::ptr_eq(
            &first,
            &tls.server_config("docs.test").unwrap()
        ));
        assert_eq!(first.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn a_key_from_another_ca_fails_at_start() {
        let (cert, _) = test_ca("broker CA");
        let (_, other_key) = test_ca("someone else");
        let err = Tls::from_pem(&cert, &other_key, &cert).unwrap_err();
        assert!(matches!(err, TlsError::SelfCheck(_)), "{err}");
    }

    #[test]
    fn an_old_style_ec_key_is_explained() {
        let (cert, _) = test_ca("broker CA");
        let sec1 = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIA==\n-----END EC PRIVATE KEY-----\n";
        let err = Tls::from_pem(&cert, sec1, &cert).unwrap_err();
        assert!(err.to_string().contains("PKCS#8"), "{err}");
    }

    #[test]
    fn empty_upstream_roots_are_refused() {
        let (cert, key) = test_ca("broker CA");
        assert!(matches!(
            Tls::from_pem(&cert, &key, ""),
            Err(TlsError::Roots(_))
        ));
    }
}
