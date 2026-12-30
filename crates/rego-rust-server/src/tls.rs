//! Reads certificates and keys, and builds the TLS settings.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::config::TlsFiles;
use crate::files::{self, LARGEST_PEM};
use crate::load::Failure;

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, Failure> {
    let text = files::read_bytes(path, LARGEST_PEM)?;
    let read: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(&text).collect();
    let found = read.map_err(|error| Failure::of(path, error))?;
    if found.is_empty() {
        Err(Failure::of(path, "there's no certificate in it"))
    } else {
        Ok(found)
    }
}

fn private_key(setting: &str, path: &Path) -> Result<PrivateKeyDer<'static>, Failure> {
    files::check_secret(path).map_err(|error| Failure(format!("{setting}: {error}")))?;
    // Errors about a key file never include its content.
    let text = files::read_bytes(path, LARGEST_PEM)?;
    PrivateKeyDer::from_pem_slice(&text)
        .map_err(|_| Failure::of(path, "no private key can be read"))
}

/// Reads the server's certificate and its key.
pub(crate) fn server_certificate(files: &TlsFiles) -> Result<Arc<CertifiedKey>, Failure> {
    let key = private_key("tls-key", &files.key)?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let read = CertifiedKey::from_der(certificates(&files.certificate)?, key, &provider);
    read.map(Arc::new)
        .map_err(|error| Failure::of(&files.certificate, error))
}

/// Returns whether the system has CA certificates.
pub(crate) fn has_machine_roots() -> bool {
    machine_roots().is_ok()
}

/// Returns the CA certificates that the system trusts.
fn machine_roots() -> Result<RootCertStore, Failure> {
    let mut roots = RootCertStore::empty();
    // A certificate that can't be read is skipped, so one less CA is trusted.
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    match roots.is_empty() {
        true => Err(Failure(
            "the system has no CA certificates: set bundle-ca".into(),
        )),
        false => Ok(roots),
    }
}

fn roots_of(
    certificates: &[CertificateDer<'static>],
    path: &Path,
) -> Result<RootCertStore, Failure> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate.clone())
            .map_err(|error| Failure::of(path, error))?;
    }
    Ok(roots)
}

/// Builds the TLS settings of a client. It verifies servers with the CA
/// certificates in the file `authorities`, or with the system's if there's no
/// file, and presents `certificate` if one is given.
pub(crate) fn client(
    authorities: Option<&Path>,
    certificate: Option<&(PathBuf, PathBuf)>,
) -> Result<Arc<ClientConfig>, Failure> {
    let roots = match authorities {
        Some(path) => roots_of(&certificates(path)?, path)?,
        None => machine_roots()?,
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| Failure(format!("TLS: {error}")))?
        .with_root_certificates(roots);
    let mut config = match certificate {
        None => builder.with_no_client_auth(),
        Some((path, key)) => builder
            .with_client_auth_cert(certificates(path)?, private_key("bundle-cert-key", key)?)
            .map_err(|error| Failure::of(path, error))?,
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The CA certificates that client certificates are verified with.
#[derive(Clone)]
pub(crate) struct ClientCa {
    pub certificates: Vec<CertificateDer<'static>>,
    verifier: Arc<dyn ClientCertVerifier>,
}

impl ClientCa {
    /// Reads the CA certificates. If `or_token` is true, a client may connect
    /// without a certificate, because it can authenticate with a token. A
    /// certificate that a client does present must always be valid.
    pub fn read(path: &Path, or_token: bool) -> Result<Self, Failure> {
        let certificates = certificates(path)?;
        let roots = roots_of(&certificates, path)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        if or_token {
            verifier = verifier.allow_unauthenticated();
        }
        // Without `allow_unauthenticated`, the handshake fails unless the client
        // presents a certificate from one of these CAs.
        let verifier = verifier.build().map_err(|error| Failure::of(path, error))?;
        Ok(ClientCa {
            certificates,
            verifier,
        })
    }
}

/// Builds the TLS settings of the server, for HTTP/1.1.
pub(crate) fn config(
    certificate: &Arc<CertifiedKey>,
    ca: Option<&ClientCa>,
) -> Result<Arc<ServerConfig>, Failure> {
    let builder = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| Failure(format!("TLS: {error}")))?;
    let builder = match ca {
        None => builder.with_no_client_auth(),
        Some(ca) => builder.with_client_cert_verifier(Arc::clone(&ca.verifier)),
    };
    let mut config =
        builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(Arc::clone(certificate))));
    if ca.is_some() {
        // Resuming a session would skip the check of the client's certificate.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
    }
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
