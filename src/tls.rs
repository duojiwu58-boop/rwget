//! Unified Rustls TLS configuration (Windows native roots, custom CAs / `--ca-directory`,
//! mTLS `--certificate`/`--private-key`, `--crl-file`, `--pinnedpubkey`, `--secure-protocol`,
//! `--ciphers`, `--random-file`, and `--no-check-certificate`) plus certificate-verification
//! error classification into Wget exit codes.

use std::error::Error as StdError;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme, SupportedCipherSuite};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
};
use sha2::{Digest as _, Sha256};
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};

use crate::cli::{CertFileType, HttpVersionPolicy, SecureProtocol};
use crate::config::Options;
use crate::error::{ErrorDetail, RwgetError, WgetExitCode};

/// Additional trusted CA certificate material (PEM bundle or single DER certificate).
#[derive(Clone, PartialEq, Eq)]
pub enum CaCertificate {
    /// One or more PEM-encoded X.509 certificates.
    Pem(Vec<u8>),
    /// A single DER-encoded X.509 certificate.
    Der(Vec<u8>),
}

impl fmt::Debug for CaCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem(bytes) => write!(f, "CaCertificate::Pem({} bytes)", bytes.len()),
            Self::Der(bytes) => write!(f, "CaCertificate::Der({} bytes)", bytes.len()),
        }
    }
}

/// TLS verification, client-identity, pinning, CRL, protocol, and cipher configuration
/// shared across HTTP/HTTPS (`reqwest` + `use_preconfigured_tls`) and FTPS (`tokio-rustls`).
///
/// Certificate and hostname verification are ALWAYS enabled by default.
#[derive(Clone, PartialEq, Eq)]
pub struct TlsConfig {
    /// Load the operating system's native root certificate store (on Windows, the
    /// Windows certificate store via `rustls-native-certs`). Defaults to `true`.
    pub use_native_roots: bool,
    /// Additional trusted CA certificates (`--ca-certificate`, `--ca-directory`, test CAs).
    pub extra_ca_certs: Vec<CaCertificate>,
    /// Explicit opt-out corresponding to `--no-check-certificate`.
    /// Defaults to `false` and must remain `false` unless explicitly requested by user CLI/config.
    pub insecure_no_check_certificate: bool,
    /// Optional mTLS client certificate file bytes + format (`--certificate` / `--certificate-type`).
    pub client_cert: Option<(Vec<u8>, CertFileType)>,
    /// Optional mTLS client private key file bytes + format (`--private-key` / `--private-key-type`).
    pub client_key: Option<(Vec<u8>, CertFileType)>,
    /// Raw CRL files (PEM or DER) from `--crl-file`.
    pub crl_files: Vec<Vec<u8>>,
    /// Allowed peer leaf SPKI SHA-256 hashes from `--pinnedpubkey`.
    pub pinned_spki_sha256: Vec<[u8; 32]>,
    /// TLS protocol version selection (`--secure-protocol`).
    pub secure_protocol: SecureProtocol,
    /// Optional colon-separated cipher suite filter (`--ciphers`).
    pub ciphers: Option<String>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            use_native_roots: true,
            extra_ca_certs: Vec::new(),
            insecure_no_check_certificate: false,
            client_cert: None,
            client_key: None,
            crl_files: Vec::new(),
            pinned_spki_sha256: Vec::new(),
            secure_protocol: SecureProtocol::Auto,
            ciphers: None,
        }
    }
}

impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("use_native_roots", &self.use_native_roots)
            .field("extra_ca_certs", &self.extra_ca_certs)
            .field(
                "insecure_no_check_certificate",
                &self.insecure_no_check_certificate,
            )
            .field(
                "client_cert",
                &self
                    .client_cert
                    .as_ref()
                    .map(|(b, t)| format!("{t:?}({} bytes)", b.len())),
            )
            .field(
                "client_key",
                &self
                    .client_key
                    .as_ref()
                    .map(|(_, t)| format!("{t:?}(<redacted>)")),
            )
            .field("crl_files_count", &self.crl_files.len())
            .field("pinned_spki_count", &self.pinned_spki_sha256.len())
            .field("secure_protocol", &self.secure_protocol)
            .field("ciphers", &self.ciphers)
            .finish()
    }
}

impl TlsConfig {
    /// Creates the default strict TLS configuration using OS native root certificates.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds and eagerly validates a [`TlsConfig`] from resolved CLI/config [`Options`].
    ///
    /// Missing/unreadable files or directories return [`WgetExitCode::FileIoError`] (3);
    /// malformed certificates/keys/CRLs, deprecated protocols, or unmatched ciphers return
    /// [`WgetExitCode::SslVerifyError`] (5).
    pub fn from_options(options: &Options, cwd: &Path) -> Result<Self, RwgetError> {
        let effective_cwd = if cwd.as_os_str().is_empty() {
            Path::new(".")
        } else {
            cwd
        };

        let mut cfg = Self::new()
            .with_insecure_no_check_certificate(!options.check_certificate)
            .with_secure_protocol(options.secure_protocol.clone())
            .with_ciphers(options.ciphers.clone());

        if let Some(raw_ca) = &options.ca_certificate {
            let ca_path = resolve_against_cwd(effective_cwd, raw_ca);
            let bytes = fs::read(&ca_path).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot read --ca-certificate '{}': {err}",
                        ca_path.display()
                    ),
                )
            })?;
            cfg = cfg.with_extra_ca_pem(bytes);
        }

        if let Some(raw_dir) = &options.ca_directory {
            let dir_path = resolve_against_cwd(effective_cwd, raw_dir);
            let meta = fs::metadata(&dir_path).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot read --ca-directory '{}': {err}",
                        dir_path.display()
                    ),
                )
            })?;
            if !meta.is_dir() {
                return Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: --ca-directory '{}' is not a directory",
                        dir_path.display()
                    ),
                ));
            }
            let mut entries: Vec<PathBuf> = fs::read_dir(&dir_path)
                .map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Cannot list --ca-directory '{}': {err}",
                            dir_path.display()
                        ),
                    )
                })?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file() && is_ca_dir_cert_filename(p))
                .collect();
            entries.sort();
            for cert_path in entries {
                let bytes = fs::read(&cert_path).map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Cannot read CA file '{}' in --ca-directory: {err}",
                            cert_path.display()
                        ),
                    )
                })?;
                if contains_pem_marker(&bytes) {
                    cfg = cfg.with_extra_ca_pem(bytes);
                } else {
                    cfg = cfg.with_extra_ca_der(bytes);
                }
            }
        }

        if let Some(raw_cert) = &options.certificate {
            let cert_path = resolve_against_cwd(effective_cwd, raw_cert);
            let bytes = fs::read(&cert_path).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot read --certificate '{}': {err}",
                        cert_path.display()
                    ),
                )
            })?;
            cfg.client_cert = Some((bytes, options.certificate_type));
        }

        if let Some(raw_key) = &options.private_key {
            let key_path = resolve_against_cwd(effective_cwd, raw_key);
            let bytes = fs::read(&key_path).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot read --private-key '{}': {err}",
                        key_path.display()
                    ),
                )
            })?;
            cfg.client_key = Some((bytes, options.private_key_type));
        }

        if let Some(raw_crl) = &options.crl_file {
            let crl_path = resolve_against_cwd(effective_cwd, raw_crl);
            let bytes = fs::read(&crl_path).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot read --crl-file '{}': {err}",
                        crl_path.display()
                    ),
                )
            })?;
            cfg.crl_files.push(bytes);
        }

        if let Some(spec) = &options.pinnedpubkey {
            let pins = parse_pinned_pubkey_spec(spec, effective_cwd)?;
            cfg.pinned_spki_sha256 = pins;
        }

        if let Some(raw_rand) = &options.random_file {
            let rand_path = resolve_against_cwd(effective_cwd, raw_rand);
            fs::File::open(&rand_path).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot read --random-file '{}': {err}",
                        rand_path.display()
                    ),
                )
            })?;
        }

        // Validate eagerly whenever any TLS option is explicitly configured.
        let needs_eager_validation = options.ca_certificate.is_some()
            || options.ca_directory.is_some()
            || options.certificate.is_some()
            || options.private_key.is_some()
            || options.crl_file.is_some()
            || options.pinnedpubkey.is_some()
            || options.ciphers.is_some()
            || options.secure_protocol != SecureProtocol::Auto;
        if needs_eager_validation {
            cfg.validate()?;
        }

        Ok(cfg)
    }

    /// Enables or disables loading OS native root certificates.
    pub fn with_native_roots(mut self, enabled: bool) -> Self {
        self.use_native_roots = enabled;
        self
    }

    /// Adds one or more PEM-encoded trusted CA certificates (e.g., ephemeral Test CA or `--ca-certificate`).
    pub fn with_extra_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.extra_ca_certs.push(CaCertificate::Pem(pem.into()));
        self
    }

    /// Adds a single DER-encoded trusted CA certificate.
    pub fn with_extra_ca_der(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.extra_ca_certs.push(CaCertificate::Der(der.into()));
        self
    }

    /// Sets the explicit `--no-check-certificate` bypass flag (default `false`).
    pub fn with_insecure_no_check_certificate(mut self, insecure: bool) -> Self {
        self.insecure_no_check_certificate = insecure;
        self
    }

    /// Configures an mTLS client certificate (`--certificate`).
    pub fn with_client_cert(mut self, bytes: impl Into<Vec<u8>>, file_type: CertFileType) -> Self {
        self.client_cert = Some((bytes.into(), file_type));
        self
    }

    /// Configures an mTLS client private key (`--private-key`).
    pub fn with_client_key(mut self, bytes: impl Into<Vec<u8>>, file_type: CertFileType) -> Self {
        self.client_key = Some((bytes.into(), file_type));
        self
    }

    /// Adds a PEM or DER Certificate Revocation List (`--crl-file`).
    pub fn with_crl(mut self, crl_bytes: impl Into<Vec<u8>>) -> Self {
        self.crl_files.push(crl_bytes.into());
        self
    }

    /// Sets expected peer SPKI SHA-256 hashes (`--pinnedpubkey`).
    pub fn with_pinned_spki_sha256(mut self, hashes: Vec<[u8; 32]>) -> Self {
        self.pinned_spki_sha256 = hashes;
        self
    }

    /// Sets TLS protocol version constraint (`--secure-protocol`).
    pub fn with_secure_protocol(mut self, protocol: SecureProtocol) -> Self {
        self.secure_protocol = protocol;
        self
    }

    /// Sets optional colon-separated cipher suite list (`--ciphers`).
    pub fn with_ciphers(mut self, ciphers: Option<String>) -> Self {
        self.ciphers = ciphers;
        self
    }

    /// Validates all configured TLS parameters (CA bundles, client cert/key, CRLs,
    /// protocol versions, cipher suites) eagerly so misconfigurations fail with
    /// [`WgetExitCode::SslVerifyError`] (5) before issuing network requests.
    pub fn validate(&self) -> Result<(), RwgetError> {
        let _ = self.build_rustls_client_config(Vec::new(), false)?;
        Ok(())
    }

    /// Applies this unified Rustls TLS configuration to a `reqwest::ClientBuilder`
    /// via `use_preconfigured_tls`, offering the versions `policy` allows.
    pub(crate) fn apply_to_client_builder(
        &self,
        builder: reqwest::ClientBuilder,
        policy: HttpVersionPolicy,
    ) -> Result<reqwest::ClientBuilder, RwgetError> {
        let (builder, alpn): (_, &[&[u8]]) = match policy {
            HttpVersionPolicy::Http1 => (builder.http1_only(), &[b"http/1.1"]),
            HttpVersionPolicy::Auto => (builder, &[b"h2", b"http/1.1"]),
            // A server that ignores ALPN must never receive an HTTP/1.1 request.
            HttpVersionPolicy::Http2 => (builder.http2_prior_knowledge(), &[b"h2"]),
            HttpVersionPolicy::Http3 => unreachable!("HTTP/3 does not use this client"),
        };
        let alpn = alpn.iter().map(|name| name.to_vec()).collect();
        let rustls_cfg = self.build_rustls_client_config(alpn, true)?;
        Ok(builder.use_preconfigured_tls((*rustls_cfg).clone()))
    }

    /// Builds a unified `rustls::ClientConfig` powering BOTH HTTP/HTTPS (with
    /// `alpn = vec![b"http/1.1".to_vec()]`) and FTPS (with `alpn = vec![]`).
    pub fn build_rustls_client_config(
        &self,
        alpn: Vec<Vec<u8>>,
        enable_session_resumption: bool,
    ) -> Result<Arc<rustls::ClientConfig>, RwgetError> {
        // 1. Validate protocol versions.
        let versions: &[&'static rustls::SupportedProtocolVersion] = match &self.secure_protocol {
            SecureProtocol::Auto => &[&rustls::version::TLS13, &rustls::version::TLS12],
            SecureProtocol::Tls12 => &[&rustls::version::TLS12],
            SecureProtocol::Tls13 => &[&rustls::version::TLS13],
            SecureProtocol::Deprecated(name) => {
                return Err(RwgetError::new(
                    WgetExitCode::SslVerifyError,
                    format!(
                        "rwget: --secure-protocol={name} is deprecated and unsupported (modern Rustls requires TLSv1_2 or TLSv1_3)"
                    ),
                ));
            }
        };

        // 2. Build crypto provider with optional `--ciphers` filter.
        #[allow(deprecated)]
        let mut raw_provider: CryptoProvider = rustls::crypto::ring::default_provider();
        if let Some(cipher_spec) = &self.ciphers {
            let filtered = filter_cipher_suites(&raw_provider.cipher_suites, cipher_spec)?;
            raw_provider.cipher_suites = filtered;
        }
        let provider = Arc::new(raw_provider);
        let supported_schemes = provider
            .signature_verification_algorithms
            .supported_schemes();

        // 3. Populate RootCertStore.
        let mut root_store = RootCertStore::empty();
        if self.use_native_roots && !self.insecure_no_check_certificate {
            for cert in cached_native_root_certs() {
                let _ = root_store.add(cert.clone());
            }
        }

        for ca in &self.extra_ca_certs {
            match ca {
                CaCertificate::Pem(pem_bytes) => {
                    let mut count = 0usize;
                    for parsed in CertificateDer::pem_slice_iter(pem_bytes) {
                        let cert = parsed.map_err(|_| {
                            RwgetError::new(
                                WgetExitCode::SslVerifyError,
                                "rwget: failed to parse PEM CA certificate bundle",
                            )
                        })?;
                        root_store.add(cert).map_err(|_| {
                            RwgetError::new(
                                WgetExitCode::SslVerifyError,
                                "rwget: invalid X.509 certificate in PEM CA bundle",
                            )
                        })?;
                        count += 1;
                    }
                    if count == 0 {
                        return Err(RwgetError::new(
                            WgetExitCode::SslVerifyError,
                            "rwget: no valid PEM certificates found in CA bundle",
                        ));
                    }
                }
                CaCertificate::Der(der_bytes) => {
                    if der_bytes.is_empty() {
                        return Err(RwgetError::new(
                            WgetExitCode::SslVerifyError,
                            "rwget: DER CA certificate is empty",
                        ));
                    }
                    let cert = CertificateDer::from(der_bytes.clone());
                    root_store.add(cert).map_err(|_| {
                        RwgetError::new(
                            WgetExitCode::SslVerifyError,
                            "rwget: failed to parse DER CA certificate",
                        )
                    })?;
                }
            }
        }

        // 4. Parse CRL files (PEM or DER).
        let mut parsed_crls: Vec<CertificateRevocationListDer<'static>> = Vec::new();
        for raw_crl in &self.crl_files {
            if raw_crl.is_empty() {
                return Err(RwgetError::new(
                    WgetExitCode::SslVerifyError,
                    "rwget: --crl-file is empty",
                ));
            }
            if contains_pem_marker(raw_crl) {
                let mut count = 0usize;
                for item in CertificateRevocationListDer::pem_slice_iter(raw_crl) {
                    let crl = item.map_err(|_| {
                        RwgetError::new(
                            WgetExitCode::SslVerifyError,
                            "rwget: failed to parse PEM CRL in --crl-file",
                        )
                    })?;
                    parsed_crls.push(crl);
                    count += 1;
                }
                if count == 0 {
                    return Err(RwgetError::new(
                        WgetExitCode::SslVerifyError,
                        "rwget: no valid PEM CRL blocks found in --crl-file",
                    ));
                }
            } else {
                parsed_crls.push(CertificateRevocationListDer::from(raw_crl.clone()));
            }
        }

        // 5. Parse optional mTLS client certificate & private key.
        let client_identity = self.parse_client_identity()?;

        // 6. Assemble rustls::ClientConfig builder with protocol versions and server verifier.
        let proto_builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(versions)
            .map_err(|err| {
                RwgetError::new(
                    WgetExitCode::SslVerifyError,
                    format!("rwget: TLS protocol/cipher configuration error: {err}"),
                )
            })?;

        let has_pins = !self.pinned_spki_sha256.is_empty();
        let has_crls = !parsed_crls.is_empty();

        let wants_auth = if self.insecure_no_check_certificate {
            let base: Arc<dyn ServerCertVerifier> = Arc::new(InsecureNoCertVerifier {
                supported_schemes: supported_schemes.clone(),
            });
            let verifier: Arc<dyn ServerCertVerifier> = if has_pins {
                Arc::new(PinnedPubKeyVerifier {
                    inner: base,
                    expected_hashes: self.pinned_spki_sha256.clone(),
                })
            } else {
                base
            };
            proto_builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
        } else if !has_crls && !has_pins {
            proto_builder.with_root_certificates(root_store)
        } else {
            let base: Arc<dyn ServerCertVerifier> = if root_store.is_empty() {
                // Validate CRLs even when root store is empty so malformed CRLs still fail eagerly.
                Arc::new(EmptyRootsVerifier {
                    supported_schemes: supported_schemes.clone(),
                })
            } else {
                let mut vbuilder = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(root_store),
                    Arc::clone(&provider),
                );
                if has_crls {
                    vbuilder = vbuilder
                        .with_crls(parsed_crls)
                        .allow_unknown_revocation_status();
                }
                vbuilder.build().map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::SslVerifyError,
                        format!("rwget: TLS certificate verifier error: {err}"),
                    )
                })?
            };

            let verifier: Arc<dyn ServerCertVerifier> = if has_pins {
                Arc::new(PinnedPubKeyVerifier {
                    inner: base,
                    expected_hashes: self.pinned_spki_sha256.clone(),
                })
            } else {
                base
            };
            proto_builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
        };

        let mut cfg = match client_identity {
            Some((certs, key)) => wants_auth
                .with_client_auth_cert(certs, key)
                .map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::SslVerifyError,
                        format!("rwget: invalid client certificate or private key: {err}"),
                    )
                })?,
            None => wants_auth.with_no_client_auth(),
        };

        cfg.alpn_protocols = alpn;
        cfg.resumption = if enable_session_resumption {
            Resumption::in_memory_sessions(32)
        } else {
            Resumption::disabled()
        };

        Ok(Arc::new(cfg))
    }

    fn parse_client_identity(
        &self,
    ) -> Result<Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>, RwgetError> {
        let Some((cert_bytes, cert_type)) = &self.client_cert else {
            if self.client_key.is_some() {
                return Err(RwgetError::new(
                    WgetExitCode::SslVerifyError,
                    "rwget: --private-key requires --certificate",
                ));
            }
            return Ok(None);
        };

        let cert_chain: Vec<CertificateDer<'static>> = match cert_type {
            CertFileType::Pem => {
                let mut out = Vec::new();
                for item in CertificateDer::pem_slice_iter(cert_bytes) {
                    let cert = item.map_err(|_| {
                        RwgetError::new(
                            WgetExitCode::SslVerifyError,
                            "rwget: failed to parse PEM client certificate",
                        )
                    })?;
                    out.push(cert);
                }
                if out.is_empty() {
                    return Err(RwgetError::new(
                        WgetExitCode::SslVerifyError,
                        "rwget: no valid PEM certificates found in --certificate",
                    ));
                }
                out
            }
            CertFileType::Der => {
                if cert_bytes.is_empty() {
                    return Err(RwgetError::new(
                        WgetExitCode::SslVerifyError,
                        "rwget: DER client certificate is empty",
                    ));
                }
                vec![CertificateDer::from(cert_bytes.clone())]
            }
        };

        let private_key: PrivateKeyDer<'static> = match &self.client_key {
            Some((key_bytes, CertFileType::Pem)) => PrivateKeyDer::from_pem_slice(key_bytes)
                .map_err(|_| {
                    RwgetError::new(
                        WgetExitCode::SslVerifyError,
                        "rwget: failed to parse PEM private key from --private-key",
                    )
                })?,
            Some((key_bytes, CertFileType::Der)) => {
                if key_bytes.is_empty() {
                    return Err(RwgetError::new(
                        WgetExitCode::SslVerifyError,
                        "rwget: DER private key is empty",
                    ));
                }
                PrivateKeyDer::try_from(key_bytes.clone()).map_err(|_| {
                    RwgetError::new(
                        WgetExitCode::SslVerifyError,
                        "rwget: failed to parse DER private key from --private-key",
                    )
                })?
            }
            None => {
                if *cert_type == CertFileType::Pem {
                    PrivateKeyDer::from_pem_slice(cert_bytes).map_err(|_| {
                        RwgetError::new(
                            WgetExitCode::SslVerifyError,
                            "rwget: no private key found in --certificate PEM (specify --private-key)",
                        )
                    })?
                } else {
                    return Err(RwgetError::new(
                        WgetExitCode::SslVerifyError,
                        "rwget: DER --certificate requires --private-key",
                    ));
                }
            }
        };

        Ok(Some((cert_chain, private_key)))
    }
}

static NATIVE_ROOTS_CACHE: OnceLock<Vec<CertificateDer<'static>>> = OnceLock::new();

fn cached_native_root_certs() -> &'static [CertificateDer<'static>] {
    NATIVE_ROOTS_CACHE
        .get_or_init(|| rustls_native_certs::load_native_certs().certs)
        .as_slice()
}

fn resolve_against_cwd(cwd: &Path, candidate: &Path) -> PathBuf {
    if candidate.is_absolute() || cwd.as_os_str().is_empty() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    }
}

fn contains_pem_marker(bytes: &[u8]) -> bool {
    bytes.windows(11).any(|w| w == b"-----BEGIN ")
}

fn is_ca_dir_cert_filename(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    ext.eq_ignore_ascii_case("pem")
        || ext.eq_ignore_ascii_case("crt")
        || ext.eq_ignore_ascii_case("cer")
        || (ext.len() == 1 && ext.as_bytes()[0].is_ascii_digit())
}

/// Filters `available` Rustls cipher suites against colon-separated `--ciphers` tokens,
/// supporting both IANA/Rustls names and common OpenSSL aliases.
fn filter_cipher_suites(
    available: &[SupportedCipherSuite],
    spec: &str,
) -> Result<Vec<SupportedCipherSuite>, RwgetError> {
    let mut selected: Vec<SupportedCipherSuite> = Vec::new();
    for raw_tok in spec.split(':') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        let upper = tok.to_ascii_uppercase();
        let canonical = match upper.as_str() {
            // OpenSSL TLS 1.3 aliases -> Rustls suite names
            "TLS_AES_256_GCM_SHA384" => "TLS13_AES_256_GCM_SHA384",
            "TLS_AES_128_GCM_SHA256" => "TLS13_AES_128_GCM_SHA256",
            "TLS_CHACHA20_POLY1305_SHA256" => "TLS13_CHACHA20_POLY1305_SHA256",
            // OpenSSL TLS 1.2 aliases -> Rustls suite names
            "ECDHE-ECDSA-AES256-GCM-SHA384" => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "ECDHE-ECDSA-AES128-GCM-SHA256" => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "ECDHE-ECDSA-CHACHA20-POLY1305" => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "ECDHE-RSA-AES256-GCM-SHA384" => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "ECDHE-RSA-AES128-GCM-SHA256" => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "ECDHE-RSA-CHACHA20-POLY1305" => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            other => other,
        };
        if let Some(&suite) = available.iter().find(|s| {
            s.suite()
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(canonical))
        }) {
            if !selected
                .iter()
                .any(|existing| existing.suite() == suite.suite())
            {
                selected.push(suite);
            }
        }
    }

    if selected.is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::SslVerifyError,
            format!(
                "rwget: --ciphers='{spec}' did not match any supported Rustls TLS 1.2/1.3 cipher suite"
            ),
        ));
    }

    Ok(selected)
}

/// Parses `--pinnedpubkey=SPEC`, supporting both `sha256//<base64>[;sha256//<base64>...]`
/// and PEM/DER public-key or X.509 certificate files.
pub fn parse_pinned_pubkey_spec(spec: &str, cwd: &Path) -> Result<Vec<[u8; 32]>, RwgetError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            "rwget: --pinnedpubkey cannot be empty",
        ));
    }

    if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("sha256//"))
    {
        let mut hashes = Vec::new();
        for part in trimmed.split(';') {
            let item = part.trim();
            if item.is_empty() {
                continue;
            }
            let b64 = item
                .get(..8)
                .filter(|p| p.eq_ignore_ascii_case("sha256//"))
                .map(|_| &item[8..])
                .ok_or_else(|| {
                    RwgetError::new(
                        WgetExitCode::ParseError,
                        format!("rwget: --pinnedpubkey entry '{item}' must start with 'sha256//'"),
                    )
                })?;
            let decoded = BASE64_STANDARD.decode(b64.as_bytes()).map_err(|_| {
                RwgetError::new(
                    WgetExitCode::ParseError,
                    format!("rwget: invalid base64 hash in --pinnedpubkey '{item}'"),
                )
            })?;
            let arr: [u8; 32] = decoded.try_into().map_err(|_| {
                RwgetError::new(
                    WgetExitCode::ParseError,
                    format!("rwget: --pinnedpubkey SHA-256 hash '{item}' must decode to 32 bytes"),
                )
            })?;
            hashes.push(arr);
        }
        if hashes.is_empty() {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                "rwget: --pinnedpubkey contained no valid sha256// hashes",
            ));
        }
        return Ok(hashes);
    }

    // File path containing PEM/DER public key (SPKI) or X.509 certificate.
    let path = resolve_against_cwd(cwd, Path::new(trimmed));
    let bytes = fs::read(&path).map_err(|err| {
        RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Cannot read --pinnedpubkey file '{}': {err}",
                path.display()
            ),
        )
    })?;
    let spki_der = extract_spki_der_from_file_bytes(&bytes)?;
    let digest = Sha256::digest(&spki_der);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest);
    Ok(vec![hash])
}

/// Computes `SHA-256(SubjectPublicKeyInfo DER)` from a DER-encoded X.509 certificate.
pub fn spki_sha256_from_cert_der(cert_der: &[u8]) -> Result<[u8; 32], RwgetError> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).map_err(|_| {
        RwgetError::new(
            WgetExitCode::SslVerifyError,
            "rwget: failed to parse X.509 certificate for SPKI pin",
        )
    })?;
    let spki_raw = cert.public_key().raw;
    let digest = Sha256::digest(spki_raw);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest);
    Ok(hash)
}

fn extract_spki_der_from_file_bytes(bytes: &[u8]) -> Result<Vec<u8>, RwgetError> {
    if contains_pem_marker(bytes) {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            RwgetError::new(
                WgetExitCode::SslVerifyError,
                "rwget: --pinnedpubkey PEM file is not valid UTF-8",
            )
        })?;
        if let Some(der) = decode_pem_block(text, "PUBLIC KEY") {
            return Ok(der);
        }
        if let Some(cert_der) = decode_pem_block(text, "CERTIFICATE") {
            let (_, cert) = x509_parser::parse_x509_certificate(&cert_der).map_err(|_| {
                RwgetError::new(
                    WgetExitCode::SslVerifyError,
                    "rwget: failed to parse CERTIFICATE block in --pinnedpubkey file",
                )
            })?;
            return Ok(cert.public_key().raw.to_vec());
        }
        return Err(RwgetError::new(
            WgetExitCode::SslVerifyError,
            "rwget: --pinnedpubkey PEM file must contain a PUBLIC KEY or CERTIFICATE block",
        ));
    }

    // Try DER X.509 certificate first, then raw DER SubjectPublicKeyInfo.
    if let Ok((_, cert)) = x509_parser::parse_x509_certificate(bytes) {
        return Ok(cert.public_key().raw.to_vec());
    }
    if SubjectPublicKeyInfo::from_der(bytes).is_ok() {
        return Ok(bytes.to_vec());
    }

    Err(RwgetError::new(
        WgetExitCode::SslVerifyError,
        "rwget: --pinnedpubkey file is neither a valid X.509 certificate nor a public key",
    ))
}

fn decode_pem_block(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin_marker = format!("-----BEGIN {label}-----");
    let end_marker = format!("-----END {label}-----");
    let start = text.find(&begin_marker)? + begin_marker.len();
    let rest = &text[start..];
    let end = rest.find(&end_marker)?;
    let b64: String = rest[..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    BASE64_STANDARD.decode(b64.as_bytes()).ok()
}

/// Custom certificate verifier installed ONLY when `--no-check-certificate` is explicitly set.
#[derive(Debug)]
struct InsecureNoCertVerifier {
    supported_schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for InsecureNoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_schemes.clone()
    }
}

/// Verifier used when `RootCertStore` is empty and strict verification is enabled.
#[derive(Debug)]
struct EmptyRootsVerifier {
    supported_schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for EmptyRootsVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_schemes.clone()
    }
}

#[derive(Debug)]
struct PinMismatchError;

impl fmt::Display for PinMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("peer certificate public key does not match --pinnedpubkey")
    }
}

impl StdError for PinMismatchError {}

/// Wrapping `ServerCertVerifier` that enforces `--pinnedpubkey` SPKI SHA-256 pin matching
/// in addition to delegating to the inner certificate verifier (WebPKI + CRLs, or insecure
/// if `--no-check-certificate` was explicitly specified).
#[derive(Debug)]
struct PinnedPubKeyVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    expected_hashes: Vec<[u8; 32]>,
}

impl ServerCertVerifier for PinnedPubKeyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        let peer_hash = spki_sha256_from_cert_der(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;

        if self.expected_hashes.iter().any(|pin| pin == &peer_hash) {
            Ok(verified)
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(PinMismatchError))),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Returns `true` if a `rustls::Error` represents a peer certificate or identity
/// verification failure that maps to `WgetExitCode::SslVerifyError` (5).
pub fn is_rustls_verification_error(err: &rustls::Error) -> bool {
    matches!(
        err,
        rustls::Error::InvalidCertificate(_)
            | rustls::Error::NoCertificatesPresented
            | rustls::Error::UnsupportedNameType
            | rustls::Error::InvalidCertRevocationList(_)
            | rustls::Error::AlertReceived(
                rustls::AlertDescription::BadCertificate
                    | rustls::AlertDescription::UnsupportedCertificate
                    | rustls::AlertDescription::CertificateRevoked
                    | rustls::AlertDescription::CertificateExpired
                    | rustls::AlertDescription::CertificateUnknown
                    | rustls::AlertDescription::UnknownCA
                    | rustls::AlertDescription::BadCertificateStatusResponse
                    | rustls::AlertDescription::BadCertificateHashValue
                    | rustls::AlertDescription::CertificateRequired
                    | rustls::AlertDescription::HandshakeFailure
                    | rustls::AlertDescription::ProtocolVersion
            )
    )
}

/// Walks the full `Error::source()` chain (including nested `std::io::Error::get_ref()` payloads,
/// because `io::Error::source()` delegates to `inner.source()` and skips `inner` itself) looking
/// for a TLS certificate verification error such as unknown issuer, hostname mismatch, expired
/// certificate, revoked certificate, pin mismatch, or missing certificate.
pub fn find_tls_verification_error(err: &(dyn StdError + 'static)) -> Option<String> {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);

    while let Some(node) = current {
        if let Some(tls_err) = node.downcast_ref::<rustls::Error>() {
            if is_rustls_verification_error(tls_err) {
                return Some(tls_err.to_string());
            }
        }

        if let Some(io_err) = node.downcast_ref::<io::Error>() {
            if let Some(inner) = io_err.get_ref() {
                if let Some(found) = find_tls_verification_error(inner) {
                    return Some(found);
                }
            }
        }

        current = node.source();
    }

    None
}

/// Walks the `Error::source()` chain looking for an HTTP `CONNECT` tunnel rejection
/// status response (`407 Proxy Authentication Required` or other non-200 HTTP tunnel
/// response such as `403`/`502`).
pub fn find_http_proxy_tunnel_error(err: &(dyn StdError + 'static)) -> Option<RwgetError> {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);

    while let Some(node) = current {
        let rendered = node.to_string();
        if rendered == "tunnel error: proxy authorization required" {
            return Some(RwgetError::new(
                WgetExitCode::ServerError,
                "HTTP proxy tunnel authentication required (407)",
            ));
        }
        if rendered == "tunnel error: unsuccessful" {
            return Some(RwgetError::new(
                WgetExitCode::ServerError,
                "HTTP proxy tunnel rejected request",
            ));
        }
        current = node.source();
    }

    None
}

/// Walks the `Error::source()` chain looking for an active connection refusal.
pub fn is_connection_refused_error(err: &(dyn StdError + 'static)) -> bool {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);

    while let Some(node) = current {
        if let Some(io_err) = node.downcast_ref::<io::Error>() {
            if io_err.kind() == io::ErrorKind::ConnectionRefused
                || io_err.raw_os_error() == Some(10061)
            {
                return true;
            }
            if let Some(inner) = io_err.get_ref() {
                if is_connection_refused_error(inner) {
                    return true;
                }
            }
        }
        current = node.source();
    }

    false
}

/// Walks the `Error::source()` chain looking for a timeout error (`ErrorKind::TimedOut`).
pub fn is_timeout_error(err: &(dyn StdError + 'static)) -> bool {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);

    while let Some(node) = current {
        if let Some(io_err) = node.downcast_ref::<io::Error>() {
            if io_err.kind() == io::ErrorKind::TimedOut {
                return true;
            }
            if let Some(inner) = io_err.get_ref() {
                if is_timeout_error(inner) {
                    return true;
                }
            }
        }
        current = node.source();
    }

    false
}

/// Classifies a `reqwest::Error` into an `RwgetError` with the matching Wget exit code
/// and retry-relevant [`ErrorDetail`].
pub fn classify_reqwest_error(err: &reqwest::Error) -> RwgetError {
    if let Some(detail) = find_tls_verification_error(err) {
        return RwgetError::new(
            WgetExitCode::SslVerifyError,
            format!("TLS certificate verification failed: {detail}"),
        );
    }

    if let Some(tunnel_err) = find_http_proxy_tunnel_error(err) {
        return tunnel_err;
    }

    let detail = sanitize_error_detail(err);

    if is_connection_refused_error(err) {
        RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::ConnectionRefused,
            format!("network connection refused: {detail}"),
        )
    } else if err.is_timeout() || is_timeout_error(err) {
        RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::Timeout,
            format!("network timeout: {detail}"),
        )
    } else if err.is_connect() {
        RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::TransientNetwork,
            format!("network connection failed: {detail}"),
        )
    } else if err.is_builder() {
        RwgetError::new(
            WgetExitCode::GenericError,
            format!("transport client error: {detail}"),
        )
    } else {
        RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::TransientNetwork,
            format!("network error: {detail}"),
        )
    }
}

/// Classifies a failed request for which HTTP/2 was mandatory.
///
/// Rejected negotiation and answers that are not HTTP/2 are protocol errors. A server may also
/// just disconnect, which looks exactly like a broken HTTP/2 connection and stays a retryable
/// network error.
pub(crate) fn classify_required_http2_error(err: &reqwest::Error) -> RwgetError {
    if is_http2_refusal(err) {
        return RwgetError::new(
            WgetExitCode::ProtocolError,
            format!(
                "rwget: the server does not speak HTTP/2: {}",
                sanitize_error_detail(err)
            ),
        );
    }
    let general = classify_reqwest_error(err);
    if general.exit_code() != WgetExitCode::NetworkError {
        return general;
    }
    RwgetError::with_detail(
        WgetExitCode::NetworkError,
        general.detail(),
        format!("{general} (--http-version=2 requires HTTP/2)"),
    )
}

fn is_http2_refusal(err: &(dyn StdError + 'static)) -> bool {
    let mut current = Some(err);
    while let Some(node) = current {
        // `io::Error::source` skips the error it wraps, and TLS errors arrive wrapped twice.
        let mut wrapped = Some(node);
        while let Some(candidate) = wrapped {
            wrapped = candidate
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .map(|inner| inner as &(dyn StdError + 'static));
            if matches!(
                candidate.downcast_ref::<rustls::Error>(),
                Some(rustls::Error::AlertReceived(
                    rustls::AlertDescription::NoApplicationProtocol
                ))
            ) {
                return true;
            }
            if candidate.downcast_ref::<h2::Error>().is_some_and(|h2_err| {
                h2_err.is_library()
                    && matches!(
                        h2_err.reason(),
                        Some(h2::Reason::FRAME_SIZE_ERROR | h2::Reason::PROTOCOL_ERROR)
                    )
            }) {
                return true;
            }
        }
        current = node.source();
    }
    false
}

/// Classifies a direct `tokio_rustls` / TCP `io::Error` into an [`RwgetError`].
pub fn classify_rustls_io_error(err: &io::Error) -> RwgetError {
    if let Some(detail) = find_tls_verification_error(err) {
        return RwgetError::new(
            WgetExitCode::SslVerifyError,
            format!("TLS certificate verification failed: {detail}"),
        );
    }

    let detail = sanitize_error_detail(err);

    if is_timeout_error(err) {
        RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::Timeout,
            format!("network timeout: {detail}"),
        )
    } else if is_connection_refused_error(err) {
        RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::ConnectionRefused,
            format!("network connection refused: {detail}"),
        )
    } else {
        RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::TransientNetwork,
            format!("network error: {detail}"),
        )
    }
}

/// Extracts a concise, credential-safe error detail string from an error chain.
pub(crate) fn sanitize_error_detail(err: &(dyn StdError + 'static)) -> String {
    let mut deepest: &(dyn StdError + 'static) = err;
    let mut cursor = err.source();
    while let Some(next) = cursor {
        deepest = next;
        cursor = next.source();
    }
    redact_url_userinfo(&deepest.to_string())
}

fn redact_url_userinfo(input: &str) -> String {
    crate::cli::redact_scheme_url_userinfo(input)
}

#[cfg(test)]
mod tests {
    use std::error::Error as StdError;
    use std::fmt;
    use std::io;
    use std::path::Path;

    use super::{
        classify_rustls_io_error, find_http_proxy_tunnel_error, find_tls_verification_error,
        is_connection_refused_error, is_rustls_verification_error, is_timeout_error,
        parse_pinned_pubkey_spec, redact_url_userinfo, TlsConfig,
    };
    use crate::cli::{HttpVersionPolicy, SecureProtocol};
    use crate::error::{ErrorDetail, WgetExitCode};

    #[derive(Debug)]
    struct WrappedError(Box<dyn StdError + Send + Sync + 'static>);

    impl fmt::Display for WrappedError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("outer transport error")
        }
    }

    impl StdError for WrappedError {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            Some(self.0.as_ref())
        }
    }

    #[test]
    fn default_tls_config_uses_native_roots_and_enables_verification() {
        let cfg = TlsConfig::default();
        assert!(cfg.use_native_roots);
        assert!(cfg.extra_ca_certs.is_empty());
        assert!(!cfg.insecure_no_check_certificate);
    }

    #[test]
    fn empty_or_invalid_extra_ca_certs_fail_with_ssl_verify_error() {
        let bad_pem = TlsConfig::new().with_extra_ca_pem(b"not a pem certificate".to_vec());
        let err = bad_pem
            .apply_to_client_builder(reqwest::Client::builder(), HttpVersionPolicy::Http1)
            .unwrap_err();
        assert_eq!(err.exit_code(), WgetExitCode::SslVerifyError);

        let empty_der = TlsConfig::new().with_extra_ca_der(Vec::new());
        let err = empty_der
            .apply_to_client_builder(reqwest::Client::builder(), HttpVersionPolicy::Http1)
            .unwrap_err();
        assert_eq!(err.exit_code(), WgetExitCode::SslVerifyError);
    }

    #[test]
    fn deprecated_protocols_and_unknown_ciphers_fail_with_ssl_verify_error() {
        let dep = TlsConfig::new()
            .with_native_roots(false)
            .with_secure_protocol(SecureProtocol::Deprecated("SSLv3".to_string()));
        assert_eq!(
            dep.validate().unwrap_err().exit_code(),
            WgetExitCode::SslVerifyError
        );

        let bad_cipher = TlsConfig::new()
            .with_native_roots(false)
            .with_ciphers(Some("RC4-MD5:DES-CBC3-SHA".to_string()));
        assert_eq!(
            bad_cipher.validate().unwrap_err().exit_code(),
            WgetExitCode::SslVerifyError
        );

        let ok_cipher = TlsConfig::new().with_native_roots(false).with_ciphers(Some(
            "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256".to_string(),
        ));
        assert!(ok_cipher.validate().is_ok());

        let pin = parse_pinned_pubkey_spec(
            "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            Path::new("."),
        )
        .unwrap();
        assert_eq!(pin, vec![[0u8; 32]]);
    }

    #[test]
    fn rustls_certificate_errors_are_detected_through_nested_io_and_wrapper_sources() {
        let cases = [
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName),
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
            rustls::Error::NoCertificatesPresented,
            rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate),
        ];

        for tls_err in cases {
            assert!(is_rustls_verification_error(&tls_err));
            let inner_io = io::Error::new(io::ErrorKind::InvalidData, tls_err);
            let outer_io = io::Error::other(inner_io);
            let outer = WrappedError(Box::new(outer_io));
            let found = find_tls_verification_error(&outer);
            assert!(
                found.is_some(),
                "expected TLS verification error to be detected through double-wrapped io::Error"
            );
        }
    }

    #[test]
    fn plain_network_io_errors_are_not_misclassified_as_tls_verify_errors() {
        let cases = [
            io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused"),
            io::Error::new(io::ErrorKind::TimedOut, "timed out"),
            io::Error::new(io::ErrorKind::ConnectionReset, "connection reset by peer"),
            io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF"),
        ];

        for io_err in cases {
            let outer = WrappedError(Box::new(io_err));
            assert!(find_tls_verification_error(&outer).is_none());
        }
    }

    #[test]
    fn redact_url_userinfo_strips_credentials_from_urls() {
        let raw = "connect failed via http://alice:s3cr3t@127.0.0.1:8080/path";
        let redacted = redact_url_userinfo(raw);
        assert!(!redacted.contains("s3cr3t"));
        assert!(!redacted.contains("alice"));
        assert_eq!(
            redacted,
            "connect failed via http://<redacted>@127.0.0.1:8080/path"
        );
    }

    #[test]
    fn redact_url_userinfo_strips_passwords_containing_spaces() {
        let raw = "connect failed via socks5h://alice:my secret@127.0.0.1:1080/path (timeout)";
        let redacted = redact_url_userinfo(raw);
        assert!(!redacted.contains("my secret"), "leaked: {redacted}");
        assert_eq!(
            redacted,
            "connect failed via socks5h://<redacted>@127.0.0.1:1080/path (timeout)"
        );
    }

    #[test]
    fn http_proxy_tunnel_status_rejections_map_to_server_error_while_eof_stays_none() {
        let auth_err = WrappedError(Box::new(io::Error::other(
            "tunnel error: proxy authorization required",
        )));
        let mapped_407 = find_http_proxy_tunnel_error(&auth_err).unwrap();
        assert_eq!(mapped_407.exit_code(), WgetExitCode::ServerError);

        let reject_err = WrappedError(Box::new(io::Error::other("tunnel error: unsuccessful")));
        let mapped_reject = find_http_proxy_tunnel_error(&reject_err).unwrap();
        assert_eq!(mapped_reject.exit_code(), WgetExitCode::ServerError);

        let eof_err = WrappedError(Box::new(io::Error::other(
            "tunnel error: unexpected end of file",
        )));
        assert!(find_http_proxy_tunnel_error(&eof_err).is_none());
    }

    #[test]
    fn connection_refused_and_timeout_are_detected_through_nested_wrappers() {
        let refused = WrappedError(Box::new(io::Error::other(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "connection refused",
        ))));
        assert!(is_connection_refused_error(&refused));
        assert!(!is_timeout_error(&refused));

        let timed_out = WrappedError(Box::new(io::Error::other(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out",
        ))));
        assert!(is_timeout_error(&timed_out));
        assert!(!is_connection_refused_error(&timed_out));
    }

    #[test]
    fn build_rustls_client_config_validates_certs_alpn_and_resumption() {
        let default_cfg = TlsConfig::new()
            .with_native_roots(false)
            .build_rustls_client_config(vec![], true)
            .unwrap();
        assert!(default_cfg.alpn_protocols.is_empty());

        let http_cfg = TlsConfig::new()
            .with_native_roots(false)
            .with_insecure_no_check_certificate(true)
            .build_rustls_client_config(vec![b"http/1.1".to_vec()], false)
            .unwrap();
        assert_eq!(http_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);

        let bad_pem = TlsConfig::new()
            .with_native_roots(false)
            .with_extra_ca_pem(b"not a pem".to_vec());
        assert_eq!(
            bad_pem
                .build_rustls_client_config(vec![], true)
                .unwrap_err()
                .exit_code(),
            WgetExitCode::SslVerifyError
        );
    }

    #[test]
    fn classify_rustls_io_error_maps_tls_timeout_refused_and_transient() {
        let cert_io = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        assert_eq!(
            classify_rustls_io_error(&cert_io).exit_code(),
            WgetExitCode::SslVerifyError
        );

        let timeout_io = io::Error::new(io::ErrorKind::TimedOut, "timed out");
        let mapped_timeout = classify_rustls_io_error(&timeout_io);
        assert_eq!(mapped_timeout.exit_code(), WgetExitCode::NetworkError);
        assert_eq!(mapped_timeout.detail(), ErrorDetail::Timeout);

        let refused_io = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        let mapped_refused = classify_rustls_io_error(&refused_io);
        assert_eq!(mapped_refused.exit_code(), WgetExitCode::NetworkError);
        assert_eq!(mapped_refused.detail(), ErrorDetail::ConnectionRefused);
    }
}
