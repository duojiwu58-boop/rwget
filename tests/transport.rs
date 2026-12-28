//! M1a + M1b integration tests: streaming HTTP/HTTPS transport on Windows GNU x64
//! with Rustls + Windows native roots, ephemeral in-memory Test CA fixtures,
//! HTTP proxy (forward + HTTPS CONNECT), SOCKS5 (local DNS), and SOCKS5H (remote DNS).

#[allow(dead_code)]
mod support;

use std::fs::{self, File};
use std::io::BufWriter;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::StatusCode;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use url::Url;

use rwget::error::{RwgetError, WgetExitCode};
use rwget::proxy::{ProxyEndpoint, ProxyRoute, ProxyScheme};
use rwget::tls::TlsConfig;
use rwget::transport::{StreamStats, TransportClient, TransportConfig, TransportRequest};

use support::http::{HttpResponse, HttpTestServer};
use support::http_proxy::{HttpProxyConfig, HttpTestProxy};
use support::sandbox::Sandbox;
use support::sha256::{
    baseline_payload, baseline_payload_sha256, sha256_file, sha256_hex, BASELINE_PAYLOAD_LEN,
};
use support::socks5::{
    Socks5Config, Socks5TestProxy, ATYP_DOMAIN, ATYP_IPV4, CMD_CONNECT, METHOD_NO_ACCEPTABLE,
    METHOD_NO_AUTH, METHOD_USER_PASS, REP_CONNECTION_REFUSED, REP_SUCCEEDED,
};

const SERVER_IO_TIMEOUT: Duration = Duration::from_secs(5);
const TEST_DEADLINE: Duration = Duration::from_secs(20);

/// Ephemeral in-memory certificate bundle generated per test (never touches Windows cert stores).
struct EphemeralCertBundle {
    /// PEM-encoded trusted Test CA certificate for client injection.
    trusted_ca_pem: String,
    /// Cert A: signed by Test CA, valid for `localhost` and `127.0.0.1`.
    cert_valid_loopback: ServerCertKey,
    /// Signed by Test CA, valid ONLY for `download.invalid`.
    cert_valid_download_invalid: ServerCertKey,
    /// Signed by Test CA, valid ONLY for `local-resolve.invalid` (NOT `127.0.0.1`).
    cert_valid_local_resolve: ServerCertKey,
    /// Signed by Test CA, valid for loopback + both proxy test hostnames.
    cert_valid_all_routes: ServerCertKey,
    /// Cert B: signed by Test CA, valid ONLY for `wrong-host.invalid`.
    cert_wrong_hostname: ServerCertKey,
    /// Cert C: signed by an independent untrusted ephemeral CA, valid for loopback and test hostnames.
    cert_untrusted_ca: ServerCertKey,
}

struct ServerCertKey {
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
}

impl EphemeralCertBundle {
    fn generate() -> Self {
        let trusted_ca = generate_ca("rwget-test-trusted-ca");
        let untrusted_ca = generate_ca("rwget-test-untrusted-ca");

        let cert_valid_loopback = sign_leaf_cert(
            &trusted_ca,
            vec!["localhost".to_string(), "127.0.0.1".to_string()],
        );
        let cert_valid_download_invalid =
            sign_leaf_cert(&trusted_ca, vec!["download.invalid".to_string()]);
        let cert_valid_local_resolve =
            sign_leaf_cert(&trusted_ca, vec!["local-resolve.invalid".to_string()]);
        let cert_valid_all_routes = sign_leaf_cert(
            &trusted_ca,
            vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                "download.invalid".to_string(),
                "local-resolve.invalid".to_string(),
            ],
        );
        let cert_wrong_hostname =
            sign_leaf_cert(&trusted_ca, vec!["wrong-host.invalid".to_string()]);
        let cert_untrusted_ca = sign_leaf_cert(
            &untrusted_ca,
            vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                "download.invalid".to_string(),
                "local-resolve.invalid".to_string(),
            ],
        );

        Self {
            trusted_ca_pem: trusted_ca.pem(),
            cert_valid_loopback,
            cert_valid_download_invalid,
            cert_valid_local_resolve,
            cert_valid_all_routes,
            cert_wrong_hostname,
            cert_untrusted_ca,
        }
    }
}

fn generate_ca(common_name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);

    let key = KeyPair::generate().expect("generate ephemeral CA keypair");
    CertifiedIssuer::self_signed(params, key).expect("self-sign ephemeral CA certificate")
}

fn sign_leaf_cert(
    issuer: &CertifiedIssuer<'_, KeyPair>,
    subject_alt_names: Vec<String>,
) -> ServerCertKey {
    let mut params = CertificateParams::new(subject_alt_names).expect("create leaf cert params");
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;

    let leaf_key = KeyPair::generate().expect("generate ephemeral leaf keypair");
    let leaf_cert = params
        .signed_by(&leaf_key, issuer)
        .expect("sign leaf certificate with ephemeral CA");

    ServerCertKey {
        cert_der: leaf_cert.der().clone(),
        key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

#[derive(Clone)]
enum HttpsPayloadMode {
    /// Streams multiple discrete HTTP/1.1 chunked-transfer chunks with small pacing delays.
    ChunkedStream {
        chunks: Vec<Vec<u8>>,
        delay_between_chunks: Duration,
    },
    /// Sends a single fixed-length response body.
    Fixed {
        content_type: &'static str,
        extra_headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
}

/// Async loopback-only HTTPS/1.1 server (`127.0.0.1:0`) backed by `tokio-rustls`.
struct HttpsTestServer {
    addr: SocketAddr,
    request_count: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl HttpsTestServer {
    async fn start(cert: &ServerCertKey, mode: HttpsPayloadMode) -> Self {
        // Match the `ring` crypto provider used by `reqwest`'s `rustls-tls-native-roots`
        // feature without pulling in `aws-lc-rs`.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("configure TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
            .expect("configure TLS server certificate and private key");

        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback HTTPS test server on 127.0.0.1:0");
        let addr = listener
            .local_addr()
            .expect("read bound HTTPS loopback address");
        let request_count = Arc::new(AtomicUsize::new(0));
        let count_for_task = Arc::clone(&request_count);

        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp_stream, _peer)) = listener.accept().await else {
                    break;
                };
                let conn_acceptor = acceptor.clone();
                let conn_mode = mode.clone();
                let conn_count = Arc::clone(&count_for_task);

                tokio::spawn(async move {
                    let _ = tokio::time::timeout(SERVER_IO_TIMEOUT, async move {
                        let mut tls_stream = match conn_acceptor.accept(tcp_stream).await {
                            Ok(s) => s,
                            Err(_) => return,
                        };

                        if read_http_request_head(&mut tls_stream).await.is_err() {
                            return;
                        }
                        conn_count.fetch_add(1, Ordering::SeqCst);

                        match conn_mode {
                            HttpsPayloadMode::ChunkedStream {
                                chunks,
                                delay_between_chunks,
                            } => {
                                let head = concat!(
                                    "HTTP/1.1 200 OK\r\n",
                                    "Content-Type: application/octet-stream\r\n",
                                    "Transfer-Encoding: chunked\r\n",
                                    "Connection: close\r\n\r\n"
                                );
                                if tls_stream.write_all(head.as_bytes()).await.is_err() {
                                    return;
                                }
                                if tls_stream.flush().await.is_err() {
                                    return;
                                }

                                for (idx, chunk) in chunks.iter().enumerate() {
                                    let size_line = format!("{:x}\r\n", chunk.len());
                                    if tls_stream.write_all(size_line.as_bytes()).await.is_err() {
                                        return;
                                    }
                                    if tls_stream.write_all(chunk).await.is_err() {
                                        return;
                                    }
                                    if tls_stream.write_all(b"\r\n").await.is_err() {
                                        return;
                                    }
                                    if tls_stream.flush().await.is_err() {
                                        return;
                                    }
                                    if idx + 1 < chunks.len() && !delay_between_chunks.is_zero() {
                                        tokio::time::sleep(delay_between_chunks).await;
                                    }
                                }

                                let _ = tls_stream.write_all(b"0\r\n\r\n").await;
                                let _ = tls_stream.flush().await;
                            }
                            HttpsPayloadMode::Fixed {
                                content_type,
                                extra_headers,
                                body,
                            } => {
                                let mut head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                    body.len()
                                );
                                for (name, value) in extra_headers {
                                    head.push_str(&format!("{name}: {value}\r\n"));
                                }
                                head.push_str("\r\n");

                                if tls_stream.write_all(head.as_bytes()).await.is_err() {
                                    return;
                                }
                                if tls_stream.write_all(&body).await.is_err() {
                                    return;
                                }
                                let _ = tls_stream.flush().await;
                            }
                        }

                        let _ = tls_stream.shutdown().await;
                    })
                    .await;
                });
            }
        });

        Self {
            addr,
            request_count,
            task,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn url_ip(&self, path: &str) -> Url {
        Url::parse(&format!("https://{}{}", self.addr, path)).expect("valid loopback HTTPS IP URL")
    }

    fn url_localhost(&self, path: &str) -> Url {
        Url::parse(&format!("https://localhost:{}{}", self.addr.port(), path))
            .expect("valid loopback HTTPS localhost URL")
    }

    fn url_host(&self, host: &str, path: &str) -> Url {
        Url::parse(&format!("https://{host}:{}{path}", self.addr.port()))
            .expect("valid HTTPS host URL")
    }

    fn request_count(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }
}

impl Drop for HttpsTestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_http_request_head<S>(stream: &mut S) -> std::io::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() >= 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP request header exceeded limit",
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before HTTP request header completed",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Deterministic loopback resolver mapping `"localhost"` strictly to `127.0.0.1`
/// so tests never depend on host DNS or IPv6 `::1` ordering.
struct LoopbackResolver;

impl Resolve for LoopbackResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_ascii_lowercase();
        Box::pin(async move {
            if host == "localhost" {
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    0,
                )));
                Ok(addrs)
            } else {
                Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("unexpected DNS lookup for '{host}'"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>)
            }
        })
    }
}

/// Generates a deterministic multi-chunk binary payload (256 KiB across 16 chunks of 16 KiB)
/// containing NULs, CRLF/LF/CR, Ctrl+Z (`0x1A`), and high bytes (`0x80..=0xFF`).
fn make_streaming_chunks(chunk_count: usize, chunk_size: usize) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut chunks = Vec::with_capacity(chunk_count);
    let mut full = Vec::with_capacity(chunk_count * chunk_size);
    let mut state: u32 = 0xC0DE_5EED;

    for chunk_idx in 0..chunk_count {
        let mut chunk = Vec::with_capacity(chunk_size);
        let marker = format!("CHUNK-{chunk_idx:02}\x00\r\n\n\r\x1a");
        chunk.extend_from_slice(marker.as_bytes());
        while chunk.len() < chunk_size {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            chunk.push((state & 0xFF) as u8);
        }
        full.extend_from_slice(&chunk);
        chunks.push(chunk);
    }

    (chunks, full)
}

#[tokio::test]
async fn direct_http_streaming_matches_baseline_payload() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let server = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(baseline_payload()),
        )]);
        let sandbox = Sandbox::new("m1a-direct-http");
        let out_path = sandbox.work_dir().join("payload.bin");

        let client = TransportClient::new(
            TransportConfig::new()
                .with_connect_timeout(Duration::from_secs(5))
                .with_read_timeout(Duration::from_secs(5)),
        );
        let url = Url::parse(&server.url("/payload.bin")).expect("parse HTTP server URL");
        let mut response = client
            .send_once(TransportRequest::get(url, ProxyRoute::Direct))
            .await
            .expect("HTTP GET must succeed");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.content_length(), Some(BASELINE_PAYLOAD_LEN as u64));

        let file = File::create(&out_path).expect("create output file");
        let mut writer = BufWriter::new(file);
        let stats = response
            .stream_to_writer(&mut writer)
            .await
            .expect("streaming response to disk must succeed");
        drop(writer);

        assert_eq!(stats.bytes_written, BASELINE_PAYLOAD_LEN as u64);
        assert!(stats.chunk_count >= 1);
        assert_eq!(
            fs::metadata(&out_path).expect("stat output file").len(),
            BASELINE_PAYLOAD_LEN as u64
        );
        assert_eq!(
            sha256_file(&out_path).expect("hash output file"),
            baseline_payload_sha256()
        );
        assert_eq!(server.request_count(), 1);
    })
    .await
    .expect("direct_http_streaming_matches_baseline_payload timed out");
}

#[tokio::test]
async fn direct_https_trusted_test_ca_streaming_matches_payload() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let certs = EphemeralCertBundle::generate();
        // 16 chunks * 16 KiB = 256 KiB total, flushed separately with pacing so
        // the client must receive multiple streaming chunks.
        let (chunks, expected_payload) = make_streaming_chunks(16, 16 * 1024);
        let expected_sha256 = sha256_hex(&expected_payload);

        let server = HttpsTestServer::start(
            &certs.cert_valid_loopback,
            HttpsPayloadMode::ChunkedStream {
                chunks,
                delay_between_chunks: Duration::from_millis(8),
            },
        )
        .await;

        let sandbox = Sandbox::new("m1a-https-trusted");
        let tls = TlsConfig::new()
            .with_native_roots(true)
            .with_extra_ca_pem(certs.trusted_ca_pem.as_bytes());
        assert!(
            !tls.insecure_no_check_certificate,
            "certificate verification must stay enabled"
        );

        let client = TransportClient::new(
            TransportConfig::new()
                .with_tls(tls)
                .with_connect_timeout(Duration::from_secs(5))
                .with_read_timeout(Duration::from_secs(5))
                .with_dns_resolver(Arc::new(LoopbackResolver)),
        );

        // Verify both IP SAN (`127.0.0.1`) and DNS SAN (`localhost`) succeed against Cert A.
        for (label, url) in [
            ("ip-san.bin", server.url_ip("/stream.bin")),
            ("dns-san.bin", server.url_localhost("/stream.bin")),
        ] {
            let out_path = sandbox.work_dir().join(label);
            let mut response = client
                .send_once(TransportRequest::get(url, ProxyRoute::Direct))
                .await
                .unwrap_or_else(|e| panic!("trusted HTTPS GET ({label}) failed: {e}"));

            assert_eq!(response.status(), StatusCode::OK);

            let file = File::create(&out_path).expect("create output file");
            let mut writer = BufWriter::new(file);
            let stats = response
                .stream_to_writer(&mut writer)
                .await
                .expect("streaming HTTPS payload must succeed");
            drop(writer);

            assert_eq!(stats.bytes_written, expected_payload.len() as u64);
            assert!(
                stats.chunk_count >= 2,
                "expected multi-chunk streaming transfer for {label}, observed {} chunk(s)",
                stats.chunk_count
            );
            assert_eq!(
                fs::metadata(&out_path).expect("stat output file").len(),
                expected_payload.len() as u64
            );
            assert_eq!(
                sha256_file(&out_path).expect("hash downloaded HTTPS payload"),
                expected_sha256
            );
        }

        assert_eq!(server.request_count(), 2);
    })
    .await
    .expect("direct_https_trusted_test_ca_streaming_matches_payload timed out");
}

#[tokio::test]
async fn direct_https_untrusted_ca_fails_with_ssl_verify_error() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let certs = EphemeralCertBundle::generate();
        let server = HttpsTestServer::start(
            &certs.cert_untrusted_ca,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: baseline_payload(),
            },
        )
        .await;

        let sandbox = Sandbox::new("m1a-https-untrusted-ca");
        let out_path = sandbox.work_dir().join("should-not-exist.bin");

        // Inject only the *other* Test CA (plus Windows native roots); Cert C's issuer is unknown.
        let tls = TlsConfig::new()
            .with_native_roots(true)
            .with_extra_ca_pem(certs.trusted_ca_pem.as_bytes());
        assert!(!tls.insecure_no_check_certificate);

        let client = TransportClient::new(
            TransportConfig::new()
                .with_tls(tls)
                .with_connect_timeout(Duration::from_secs(5))
                .with_read_timeout(Duration::from_secs(5)),
        );

        let err = client
            .send_once(TransportRequest::get(
                server.url_ip("/secret.bin"),
                ProxyRoute::Direct,
            ))
            .await
            .expect_err("untrusted CA certificate MUST be rejected");

        assert_eq!(
            err.exit_code(),
            WgetExitCode::SslVerifyError,
            "expected SslVerifyError (5), got {} ({})",
            err.exit_code(),
            err.message()
        );
        assert!(
            !out_path.exists(),
            "no bytes or output file should be written on TLS verification failure"
        );
        assert!(sandbox.list_work_files().is_empty());
        assert_eq!(server.request_count(), 0);
    })
    .await
    .expect("direct_https_untrusted_ca_fails_with_ssl_verify_error timed out");
}

#[tokio::test]
async fn direct_https_hostname_mismatch_fails_with_ssl_verify_error() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let certs = EphemeralCertBundle::generate();
        let server = HttpsTestServer::start(
            &certs.cert_wrong_hostname,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: baseline_payload(),
            },
        )
        .await;

        let sandbox = Sandbox::new("m1a-https-hostname-mismatch");

        // Trust the Test CA that signed Cert B, so chain trust succeeds and ONLY
        // hostname / IP SAN verification rejects `127.0.0.1` and `localhost`
        // against `wrong-host.invalid`.
        let tls = TlsConfig::new()
            .with_native_roots(true)
            .with_extra_ca_pem(certs.trusted_ca_pem.as_bytes());
        assert!(!tls.insecure_no_check_certificate);

        let client = TransportClient::new(
            TransportConfig::new()
                .with_tls(tls)
                .with_connect_timeout(Duration::from_secs(5))
                .with_read_timeout(Duration::from_secs(5))
                .with_dns_resolver(Arc::new(LoopbackResolver)),
        );

        for url in [
            server.url_ip("/mismatch.bin"),
            server.url_localhost("/mismatch.bin"),
        ] {
            let err = client
                .send_once(TransportRequest::get(url.clone(), ProxyRoute::Direct))
                .await
                .unwrap_err();

            assert_eq!(
                err.exit_code(),
                WgetExitCode::SslVerifyError,
                "hostname mismatch for {url} expected SslVerifyError (5), got {} ({})",
                err.exit_code(),
                err.message()
            );
        }

        assert!(sandbox.list_work_files().is_empty());
        assert_eq!(server.request_count(), 0);
    })
    .await
    .expect("direct_https_hostname_mismatch_fails_with_ssl_verify_error timed out");
}

#[tokio::test]
async fn transport_disables_automatic_redirects() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let redirect_response = HttpResponse {
            status_code: 302,
            reason: "Found",
            content_type: "text/plain; charset=utf-8",
            body: b"Redirecting\n".to_vec(),
            extra_headers: vec![("Location".to_string(), "/target".to_string())],
        };
        let target_response = HttpResponse::ok_binary(b"should-not-be-fetched".to_vec());

        let server = HttpTestServer::start([
            ("/start".to_string(), redirect_response),
            ("/target".to_string(), target_response),
        ]);

        let client = TransportClient::new(
            TransportConfig::new()
                .with_connect_timeout(Duration::from_secs(5))
                .with_read_timeout(Duration::from_secs(5)),
        );
        let url = Url::parse(&server.url("/start")).expect("parse redirect URL");

        let response = client
            .send_once(TransportRequest::get(url, ProxyRoute::Direct))
            .await
            .expect("302 response should be returned directly");

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/target")
        );

        let recorded = server.requests();
        assert_eq!(
            recorded.len(),
            1,
            "transport must NOT automatically follow redirect to /target"
        );
        assert_eq!(recorded[0].target, "/start");
    })
    .await
    .expect("transport_disables_automatic_redirects timed out");
}

#[tokio::test]
async fn transport_preserves_raw_content_encoding_bytes_without_auto_decompression() {
    tokio::time::timeout(TEST_DEADLINE, async {
        // Minimal valid gzip stream bytes representing "hello\n" plus arbitrary trailing marker;
        // if a client silently auto-decompressed `Content-Encoding: gzip`, these bytes would change
        // or fail decoding.
        let raw_wire_bytes: Vec<u8> = vec![
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9,
            0xc9, 0xe7, 0x02, 0x00, 0x20, 0x30, 0x3a, 0x36, 0x06, 0x00, 0x00, 0x00,
        ];
        let expected_sha = sha256_hex(&raw_wire_bytes);

        let certs = EphemeralCertBundle::generate();
        let server = HttpsTestServer::start(
            &certs.cert_valid_loopback,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: vec![("Content-Encoding".to_string(), "gzip".to_string())],
                body: raw_wire_bytes.clone(),
            },
        )
        .await;

        let tls = TlsConfig::new()
            .with_native_roots(true)
            .with_extra_ca_pem(certs.trusted_ca_pem.as_bytes());
        let client = TransportClient::new(
            TransportConfig::new()
                .with_tls(tls)
                .with_connect_timeout(Duration::from_secs(5))
                .with_read_timeout(Duration::from_secs(5)),
        );

        let mut response = client
            .send_once(TransportRequest::get(
                server.url_ip("/archive.gz"),
                ProxyRoute::Direct,
            ))
            .await
            .expect("HTTPS GET with Content-Encoding: gzip must succeed");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(http::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );

        let mut received = Vec::new();
        let stats = response
            .stream_to_writer(&mut received)
            .await
            .expect("stream raw bytes");

        assert_eq!(stats.bytes_written, raw_wire_bytes.len() as u64);
        assert_eq!(received, raw_wire_bytes);
        assert_eq!(sha256_hex(&received), expected_sha);
    })
    .await
    .expect("transport_preserves_raw_content_encoding_bytes_without_auto_decompression timed out");
}

/// Recording offline DNS resolver for deterministic local-vs-remote DNS tests:
/// - Records every queried hostname.
/// - Actively rejects `download.invalid` (proving SOCKS5H / HTTP proxy never resolves it locally).
/// - Maps `local-resolve.invalid` and `localhost` to `127.0.0.1`.
/// - Resolves numeric IP literals cleanly (since `reqwest`'s `socks5://` local resolver
///   passes even numeric hosts through `Resolve::resolve`).
struct RecordingDnsResolver {
    lookups: Mutex<Vec<String>>,
}

impl RecordingDnsResolver {
    fn new() -> Self {
        Self {
            lookups: Mutex::new(Vec::new()),
        }
    }

    fn lookups(&self) -> Vec<String> {
        self.lookups.lock().expect("lock DNS lookups mutex").clone()
    }

    fn lookup_count(&self, host: &str) -> usize {
        let needle = host.to_ascii_lowercase();
        self.lookups
            .lock()
            .expect("lock DNS lookups mutex")
            .iter()
            .filter(|entry| *entry == &needle)
            .count()
    }
}

impl Resolve for RecordingDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_ascii_lowercase();
        self.lookups
            .lock()
            .expect("lock DNS lookups mutex")
            .push(host.clone());

        Box::pin(async move {
            if host == "download.invalid" {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "local DNS lookup for download.invalid is forbidden",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            if host == "local-resolve.invalid" || host == "localhost" {
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    0,
                )));
                return Ok(addrs);
            }

            if let Ok(ip) = host.parse::<IpAddr>() {
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }

            Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("unexpected offline DNS lookup for '{host}'"),
            )) as Box<dyn std::error::Error + Send + Sync>)
        })
    }
}

// Hold the port without listening. Dropping a listener before the request
// lets another parallel test bind the same port and serve an unrelated reply.
fn reserve_closed_port() -> TcpSocket {
    let socket = TcpSocket::new_v4().expect("create TCP socket");
    socket
        .bind((Ipv4Addr::LOCALHOST, 0).into())
        .expect("reserve ephemeral port");
    socket
}

fn build_test_client(
    certs: &EphemeralCertBundle,
    resolver: Arc<RecordingDnsResolver>,
) -> TransportClient {
    let tls = TlsConfig::new()
        .with_native_roots(true)
        .with_extra_ca_pem(certs.trusted_ca_pem.as_bytes());
    assert!(
        !tls.insecure_no_check_certificate,
        "certificate verification must remain enabled"
    );

    TransportClient::new(
        TransportConfig::new()
            .with_tls(tls)
            .with_connect_timeout(Duration::from_secs(5))
            .with_read_timeout(Duration::from_secs(5))
            .with_dns_resolver(resolver),
    )
}

async fn download_to_file(
    client: &TransportClient,
    request: TransportRequest,
    out_path: &Path,
) -> Result<(StatusCode, StreamStats), RwgetError> {
    let mut response = client.send_once(request).await?;
    let status = response.status();
    let file = File::create(out_path).expect("create output file");
    let mut writer = BufWriter::new(file);
    let stats = response.stream_to_writer(&mut writer).await?;
    drop(writer);
    Ok((status, stats))
}

#[tokio::test]
async fn direct_connection_refused_fails_with_network_error() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let reservation = reserve_closed_port();
        let unused_addr = reservation.local_addr().unwrap();

        let client = TransportClient::new(
            TransportConfig::new()
                .with_connect_timeout(Duration::from_secs(5))
                .with_read_timeout(Duration::from_secs(5)),
        );
        let url = Url::parse(&format!("http://{unused_addr}/unreachable")).expect("parse URL");

        let err = client
            .send_once(TransportRequest::get(url, ProxyRoute::Direct))
            .await
            .expect_err("connection to closed loopback port must fail");

        assert_eq!(
            err.exit_code(),
            WgetExitCode::NetworkError,
            "expected NetworkError (4), got {} ({})",
            err.exit_code(),
            err.message()
        );
    })
    .await
    .expect("direct_connection_refused_fails_with_network_error timed out");
}

// ===========================================================================
// M1b: HTTP proxy (forward + HTTPS CONNECT), SOCKS5 (local DNS), SOCKS5H (remote DNS),
// authentication matrix, TLS verification through proxies, and zero direct fallback.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn byte_equivalence_across_direct_http_proxy_socks5_and_socks5h() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let certs = EphemeralCertBundle::generate();
        let payload = baseline_payload();
        let expected_sha = baseline_payload_sha256();

        let http_origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(payload.clone()),
        )]);
        let https_origin = HttpsTestServer::start(
            &certs.cert_valid_all_routes,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: payload,
            },
        )
        .await;

        let http_port = http_origin.addr().port();
        let https_port = https_origin.addr().port();

        let http_proxy = HttpTestProxy::start(HttpProxyConfig::forward_routes([
            (("download.invalid".to_string(), 80), http_origin.addr()),
            (
                ("download.invalid".to_string(), https_port),
                https_origin.addr(),
            ),
        ]));
        let socks5_proxy = Socks5TestProxy::start(Socks5Config::forward_routes([
            (("127.0.0.1".to_string(), http_port), http_origin.addr()),
            (("127.0.0.1".to_string(), https_port), https_origin.addr()),
        ]));
        let socks5h_proxy = Socks5TestProxy::start(Socks5Config::forward_routes([
            (("download.invalid".to_string(), 80), http_origin.addr()),
            (
                ("download.invalid".to_string(), https_port),
                https_origin.addr(),
            ),
        ]));

        let resolver = Arc::new(RecordingDnsResolver::new());
        let client = build_test_client(&certs, Arc::clone(&resolver));
        let sandbox = Sandbox::new("m1b-byte-equivalence");

        let cases = [
            (
                "direct-http.bin",
                Url::parse(&http_origin.url("/payload.bin")).unwrap(),
                ProxyRoute::Direct,
            ),
            (
                "direct-https.bin",
                https_origin.url_localhost("/payload.bin"),
                ProxyRoute::Direct,
            ),
            (
                "http-proxy-http.bin",
                Url::parse("http://download.invalid/payload.bin").unwrap(),
                ProxyRoute::http(ProxyEndpoint::new(
                    ProxyScheme::Http,
                    "127.0.0.1",
                    http_proxy.addr().port(),
                )),
            ),
            (
                "http-proxy-https.bin",
                https_origin.url_host("download.invalid", "/payload.bin"),
                ProxyRoute::http(ProxyEndpoint::new(
                    ProxyScheme::Http,
                    "127.0.0.1",
                    http_proxy.addr().port(),
                )),
            ),
            (
                "socks5-http.bin",
                Url::parse(&format!(
                    "http://local-resolve.invalid:{http_port}/payload.bin"
                ))
                .unwrap(),
                ProxyRoute::socks5(ProxyEndpoint::new(
                    ProxyScheme::Socks5,
                    "127.0.0.1",
                    socks5_proxy.addr().port(),
                )),
            ),
            (
                "socks5-https.bin",
                https_origin.url_host("local-resolve.invalid", "/payload.bin"),
                ProxyRoute::socks5(ProxyEndpoint::new(
                    ProxyScheme::Socks5,
                    "127.0.0.1",
                    socks5_proxy.addr().port(),
                )),
            ),
            (
                "socks5h-http.bin",
                Url::parse("http://download.invalid/payload.bin").unwrap(),
                ProxyRoute::socks5h(ProxyEndpoint::new(
                    ProxyScheme::Socks5h,
                    "127.0.0.1",
                    socks5h_proxy.addr().port(),
                )),
            ),
            (
                "socks5h-https.bin",
                https_origin.url_host("download.invalid", "/payload.bin"),
                ProxyRoute::socks5h(ProxyEndpoint::new(
                    ProxyScheme::Socks5h,
                    "127.0.0.1",
                    socks5h_proxy.addr().port(),
                )),
            ),
        ];

        for (filename, url, route) in cases {
            let out_path = sandbox.work_dir().join(filename);
            let (status, stats) =
                download_to_file(&client, TransportRequest::get(url, route), &out_path)
                    .await
                    .unwrap_or_else(|e| panic!("download failed for {filename}: {e}"));

            assert_eq!(status, StatusCode::OK, "non-200 status for {filename}");
            assert_eq!(
                stats.bytes_written, BASELINE_PAYLOAD_LEN as u64,
                "byte length mismatch for {filename}"
            );
            assert_eq!(
                fs::metadata(&out_path).unwrap().len(),
                BASELINE_PAYLOAD_LEN as u64,
                "on-disk length mismatch for {filename}"
            );
            assert_eq!(
                sha256_file(&out_path).unwrap(),
                expected_sha,
                "SHA-256 mismatch for {filename}"
            );
        }

        // Verify each proxy actually carried both HTTP and HTTPS traffic.
        let hp_sessions = http_proxy.sessions();
        assert_eq!(hp_sessions.len(), 2);
        assert_eq!(hp_sessions[0].method, "GET");
        assert_eq!(
            hp_sessions[0].target_host.as_deref(),
            Some("download.invalid")
        );
        assert_eq!(hp_sessions[0].target_port, Some(80));
        assert_eq!(hp_sessions[1].method, "CONNECT");
        assert_eq!(
            hp_sessions[1].target_host.as_deref(),
            Some("download.invalid")
        );
        assert_eq!(hp_sessions[1].target_port, Some(https_port));

        let s5_sessions = socks5_proxy.sessions();
        assert_eq!(s5_sessions.len(), 2);
        assert_eq!(s5_sessions[0].atyp, Some(ATYP_IPV4));
        assert_eq!(s5_sessions[0].target_host.as_deref(), Some("127.0.0.1"));
        assert_eq!(s5_sessions[0].target_port, Some(http_port));
        assert_eq!(s5_sessions[1].atyp, Some(ATYP_IPV4));
        assert_eq!(s5_sessions[1].target_host.as_deref(), Some("127.0.0.1"));
        assert_eq!(s5_sessions[1].target_port, Some(https_port));

        let s5h_sessions = socks5h_proxy.sessions();
        assert_eq!(s5h_sessions.len(), 2);
        assert_eq!(s5h_sessions[0].atyp, Some(ATYP_DOMAIN));
        assert_eq!(
            s5h_sessions[0].target_host.as_deref(),
            Some("download.invalid")
        );
        assert_eq!(s5h_sessions[0].target_port, Some(80));
        assert_eq!(s5h_sessions[1].atyp, Some(ATYP_DOMAIN));
        assert_eq!(
            s5h_sessions[1].target_host.as_deref(),
            Some("download.invalid")
        );
        assert_eq!(s5h_sessions[1].target_port, Some(https_port));

        assert_eq!(http_origin.request_count(), 4);
        assert_eq!(https_origin.request_count(), 4);
        assert_eq!(
            resolver.lookup_count("download.invalid"),
            0,
            "download.invalid must never be resolved locally; lookups={:?}",
            resolver.lookups()
        );
        assert!(
            resolver.lookup_count("local-resolve.invalid") >= 2,
            "socks5:// must resolve local-resolve.invalid locally; lookups={:?}",
            resolver.lookups()
        );
    })
    .await
    .expect("byte_equivalence_across_direct_http_proxy_socks5_and_socks5h timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5h_remote_dns_isolation_http_and_https() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let certs = EphemeralCertBundle::generate();
        let payload = baseline_payload();
        let expected_sha = baseline_payload_sha256();

        let http_origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(payload.clone()),
        )]);
        // Server leaf cert is valid ONLY for `download.invalid` (never `127.0.0.1` or `localhost`).
        let https_origin = HttpsTestServer::start(
            &certs.cert_valid_download_invalid,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: payload,
            },
        )
        .await;
        let https_port = https_origin.addr().port();

        let socks5h_proxy = Socks5TestProxy::start(Socks5Config::forward_routes([
            (("download.invalid".to_string(), 80), http_origin.addr()),
            (
                ("download.invalid".to_string(), https_port),
                https_origin.addr(),
            ),
        ]));

        let resolver = Arc::new(RecordingDnsResolver::new());
        let client = build_test_client(&certs, Arc::clone(&resolver));
        let sandbox = Sandbox::new("m1b-socks5h-dns-isolation");

        let route = ProxyRoute::socks5h(ProxyEndpoint::new(
            ProxyScheme::Socks5h,
            "127.0.0.1",
            socks5h_proxy.addr().port(),
        ));

        let http_out = sandbox.work_dir().join("socks5h-http.bin");
        let (http_status, http_stats) = download_to_file(
            &client,
            TransportRequest::get(
                Url::parse("http://download.invalid/payload.bin").unwrap(),
                route.clone(),
            ),
            &http_out,
        )
        .await
        .expect("SOCKS5H HTTP download must succeed");
        assert_eq!(http_status, StatusCode::OK);
        assert_eq!(http_stats.bytes_written, BASELINE_PAYLOAD_LEN as u64);
        assert_eq!(sha256_file(&http_out).unwrap(), expected_sha);

        let https_out = sandbox.work_dir().join("socks5h-https.bin");
        let (https_status, https_stats) = download_to_file(
            &client,
            TransportRequest::get(
                https_origin.url_host("download.invalid", "/payload.bin"),
                route,
            ),
            &https_out,
        )
        .await
        .expect("SOCKS5H HTTPS download must succeed against download.invalid cert");
        assert_eq!(https_status, StatusCode::OK);
        assert_eq!(https_stats.bytes_written, BASELINE_PAYLOAD_LEN as u64);
        assert_eq!(sha256_file(&https_out).unwrap(), expected_sha);

        // Zero local DNS lookups for `download.invalid` (and resolver would have rejected it anyway).
        assert_eq!(
            resolver.lookup_count("download.invalid"),
            0,
            "SOCKS5H must NEVER resolve download.invalid locally; observed {:?}",
            resolver.lookups()
        );

        let sessions = socks5h_proxy.sessions();
        assert_eq!(sessions.len(), 2);

        assert_eq!(sessions[0].selected_method, Some(METHOD_NO_AUTH));
        assert!(!sessions[0].auth_attempted);
        assert_eq!(sessions[0].command, Some(CMD_CONNECT));
        assert_eq!(sessions[0].atyp, Some(ATYP_DOMAIN));
        assert_eq!(sessions[0].target_host.as_deref(), Some("download.invalid"));
        assert_eq!(sessions[0].target_port, Some(80));
        assert_eq!(sessions[0].reply_code, Some(REP_SUCCEEDED));
        assert_eq!(sessions[0].forwarded_to, Some(http_origin.addr()));

        assert_eq!(sessions[1].selected_method, Some(METHOD_NO_AUTH));
        assert!(!sessions[1].auth_attempted);
        assert_eq!(sessions[1].command, Some(CMD_CONNECT));
        assert_eq!(sessions[1].atyp, Some(ATYP_DOMAIN));
        assert_eq!(sessions[1].target_host.as_deref(), Some("download.invalid"));
        assert_eq!(sessions[1].target_port, Some(https_port));
        assert_eq!(sessions[1].reply_code, Some(REP_SUCCEEDED));
        assert_eq!(sessions[1].forwarded_to, Some(https_origin.addr()));

        assert_eq!(http_origin.request_count(), 1);
        assert_eq!(https_origin.request_count(), 1);
    })
    .await
    .expect("socks5h_remote_dns_isolation_http_and_https timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_local_dns_resolution_and_sni_anchoring() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let certs = EphemeralCertBundle::generate();
        let payload = baseline_payload();
        let expected_sha = baseline_payload_sha256();

        let http_origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(payload.clone()),
        )]);
        // Leaf cert is valid ONLY for `local-resolve.invalid` (NOT `127.0.0.1`).
        // Succeeding here proves TLS SNI and hostname verification stay anchored to `local-resolve.invalid`
        // even though SOCKS5 sends `ATYP=0x01` (`127.0.0.1`) on the wire.
        let https_origin = HttpsTestServer::start(
            &certs.cert_valid_local_resolve,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: payload.clone(),
            },
        )
        .await;
        // Independent HTTPS server presenting `wrong-host.invalid` signed by the SAME trusted Test CA.
        let wrong_host_https = HttpsTestServer::start(
            &certs.cert_wrong_hostname,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: payload,
            },
        )
        .await;

        let http_port = http_origin.addr().port();
        let https_port = https_origin.addr().port();
        let wrong_port = wrong_host_https.addr().port();

        // SOCKS5 proxy ONLY allows numeric `127.0.0.1` destinations — if `local-resolve.invalid`
        // were sent as ATYP=0x03 instead of being resolved locally, the proxy would reject it!
        let socks5_proxy = Socks5TestProxy::start(Socks5Config::forward_routes([
            (("127.0.0.1".to_string(), http_port), http_origin.addr()),
            (("127.0.0.1".to_string(), https_port), https_origin.addr()),
            (
                ("127.0.0.1".to_string(), wrong_port),
                wrong_host_https.addr(),
            ),
        ]));

        let resolver = Arc::new(RecordingDnsResolver::new());
        let client = build_test_client(&certs, Arc::clone(&resolver));
        let sandbox = Sandbox::new("m1b-socks5-local-dns");

        let route = ProxyRoute::socks5(ProxyEndpoint::new(
            ProxyScheme::Socks5,
            "127.0.0.1",
            socks5_proxy.addr().port(),
        ));

        // 1) HTTP over socks5://
        let http_out = sandbox.work_dir().join("socks5-http.bin");
        let (http_status, http_stats) = download_to_file(
            &client,
            TransportRequest::get(
                Url::parse(&format!(
                    "http://local-resolve.invalid:{http_port}/payload.bin"
                ))
                .unwrap(),
                route.clone(),
            ),
            &http_out,
        )
        .await
        .expect("SOCKS5 HTTP download must succeed via local DNS");
        assert_eq!(http_status, StatusCode::OK);
        assert_eq!(http_stats.bytes_written, BASELINE_PAYLOAD_LEN as u64);
        assert_eq!(sha256_file(&http_out).unwrap(), expected_sha);

        // 2) HTTPS over socks5:// against `local-resolve.invalid`-only cert
        let https_out = sandbox.work_dir().join("socks5-https.bin");
        let (https_status, https_stats) = download_to_file(
            &client,
            TransportRequest::get(
                https_origin.url_host("local-resolve.invalid", "/payload.bin"),
                route.clone(),
            ),
            &https_out,
        )
        .await
        .expect("SOCKS5 HTTPS download must validate cert against local-resolve.invalid");
        assert_eq!(https_status, StatusCode::OK);
        assert_eq!(https_stats.bytes_written, BASELINE_PAYLOAD_LEN as u64);
        assert_eq!(sha256_file(&https_out).unwrap(), expected_sha);

        // 3) HTTPS over socks5:// against `wrong-host.invalid` cert MUST fail with SslVerifyError (5)
        let mismatch_err = client
            .send_once(TransportRequest::get(
                wrong_host_https.url_host("local-resolve.invalid", "/payload.bin"),
                route.clone(),
            ))
            .await
            .expect_err("SOCKS5 HTTPS hostname mismatch must fail");
        assert_eq!(
            mismatch_err.exit_code(),
            WgetExitCode::SslVerifyError,
            "expected SslVerifyError (5), got {} ({})",
            mismatch_err.exit_code(),
            mismatch_err.message()
        );
        assert_eq!(wrong_host_https.request_count(), 0);

        // 4) Requesting `download.invalid` over socks5:// (local DNS) fails locally before hitting proxy
        let local_dns_fail = client
            .send_once(TransportRequest::get(
                Url::parse("http://download.invalid/payload.bin").unwrap(),
                route,
            ))
            .await
            .expect_err("socks5:// must attempt local DNS for download.invalid and fail");
        assert_eq!(local_dns_fail.exit_code(), WgetExitCode::NetworkError);
        assert!(
            resolver.lookup_count("download.invalid") >= 1,
            "socks5:// should have queried local DNS for download.invalid"
        );

        assert!(
            resolver.lookup_count("local-resolve.invalid") >= 3,
            "expected >= 3 local DNS lookups for local-resolve.invalid, saw {:?}",
            resolver.lookups()
        );

        let sessions = socks5_proxy.sessions();
        assert_eq!(
            sessions.len(),
            3,
            "failed local DNS lookup must not open a SOCKS5 proxy session"
        );
        for (idx, expected_port) in [http_port, https_port, wrong_port].into_iter().enumerate() {
            assert_eq!(sessions[idx].command, Some(CMD_CONNECT));
            assert_eq!(
                sessions[idx].atyp,
                Some(ATYP_IPV4),
                "socks5:// session {idx} must send numeric IPv4 ATYP=0x01"
            );
            assert_eq!(
                sessions[idx].target_host.as_deref(),
                Some("127.0.0.1"),
                "socks5:// session {idx} must send resolved 127.0.0.1"
            );
            assert_eq!(sessions[idx].target_port, Some(expected_port));
            assert_eq!(sessions[idx].reply_code, Some(REP_SUCCEEDED));
        }

        // Verify origin HTTP Host header preserved original hostname rather than `127.0.0.1`.
        let http_reqs = http_origin.requests();
        assert_eq!(http_reqs.len(), 1);
        assert!(
            http_reqs[0]
                .host
                .as_deref()
                .is_some_and(|h| h.starts_with("local-resolve.invalid")),
            "origin Host header should remain local-resolve.invalid, got {:?}",
            http_reqs[0].host
        );
        assert_eq!(https_origin.request_count(), 1);
    })
    .await
    .expect("socks5_local_dns_resolution_and_sni_anchoring timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_verification_enforced_through_http_connect_socks5_and_socks5h() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let certs = EphemeralCertBundle::generate();
        let payload = baseline_payload();

        let untrusted_server = HttpsTestServer::start(
            &certs.cert_untrusted_ca,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: payload.clone(),
            },
        )
        .await;
        let mismatch_server = HttpsTestServer::start(
            &certs.cert_wrong_hostname,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: payload,
            },
        )
        .await;

        let untrusted_port = untrusted_server.addr().port();
        let mismatch_port = mismatch_server.addr().port();

        let http_proxy = HttpTestProxy::start(HttpProxyConfig::forward_routes([
            (
                ("download.invalid".to_string(), untrusted_port),
                untrusted_server.addr(),
            ),
            (
                ("download.invalid".to_string(), mismatch_port),
                mismatch_server.addr(),
            ),
        ]));
        let socks5_proxy = Socks5TestProxy::start(Socks5Config::forward_routes([
            (
                ("127.0.0.1".to_string(), untrusted_port),
                untrusted_server.addr(),
            ),
            (
                ("127.0.0.1".to_string(), mismatch_port),
                mismatch_server.addr(),
            ),
        ]));
        let socks5h_proxy = Socks5TestProxy::start(Socks5Config::forward_routes([
            (
                ("download.invalid".to_string(), untrusted_port),
                untrusted_server.addr(),
            ),
            (
                ("download.invalid".to_string(), mismatch_port),
                mismatch_server.addr(),
            ),
        ]));

        let resolver = Arc::new(RecordingDnsResolver::new());
        let client = build_test_client(&certs, Arc::clone(&resolver));
        let sandbox = Sandbox::new("m1b-tls-over-proxies");

        let cases = [
            (
                "http-connect-untrusted-ca",
                untrusted_server.url_host("download.invalid", "/secret.bin"),
                ProxyRoute::http(ProxyEndpoint::new(
                    ProxyScheme::Http,
                    "127.0.0.1",
                    http_proxy.addr().port(),
                )),
            ),
            (
                "http-connect-hostname-mismatch",
                mismatch_server.url_host("download.invalid", "/secret.bin"),
                ProxyRoute::http(ProxyEndpoint::new(
                    ProxyScheme::Http,
                    "127.0.0.1",
                    http_proxy.addr().port(),
                )),
            ),
            (
                "socks5-untrusted-ca",
                untrusted_server.url_host("local-resolve.invalid", "/secret.bin"),
                ProxyRoute::socks5(ProxyEndpoint::new(
                    ProxyScheme::Socks5,
                    "127.0.0.1",
                    socks5_proxy.addr().port(),
                )),
            ),
            (
                "socks5-hostname-mismatch",
                mismatch_server.url_host("local-resolve.invalid", "/secret.bin"),
                ProxyRoute::socks5(ProxyEndpoint::new(
                    ProxyScheme::Socks5,
                    "127.0.0.1",
                    socks5_proxy.addr().port(),
                )),
            ),
            (
                "socks5h-untrusted-ca",
                untrusted_server.url_host("download.invalid", "/secret.bin"),
                ProxyRoute::socks5h(ProxyEndpoint::new(
                    ProxyScheme::Socks5h,
                    "127.0.0.1",
                    socks5h_proxy.addr().port(),
                )),
            ),
            (
                "socks5h-hostname-mismatch",
                mismatch_server.url_host("download.invalid", "/secret.bin"),
                ProxyRoute::socks5h(ProxyEndpoint::new(
                    ProxyScheme::Socks5h,
                    "127.0.0.1",
                    socks5h_proxy.addr().port(),
                )),
            ),
        ];

        for (label, url, route) in cases {
            let err = client
                .send_once(TransportRequest::get(url, route))
                .await
                .unwrap_err();
            assert_eq!(
                err.exit_code(),
                WgetExitCode::SslVerifyError,
                "{label}: expected SslVerifyError (5), got {} ({})",
                err.exit_code(),
                err.message()
            );
        }

        // Confirm every proxy established the tunnel before TLS rejected the server cert.
        assert_eq!(http_proxy.sessions().len(), 2);
        assert!(http_proxy
            .sessions()
            .iter()
            .all(|s| s.method == "CONNECT" && s.response_status == Some(200)));

        assert_eq!(socks5_proxy.sessions().len(), 2);
        assert!(socks5_proxy
            .sessions()
            .iter()
            .all(|s| s.atyp == Some(ATYP_IPV4) && s.reply_code == Some(REP_SUCCEEDED)));

        assert_eq!(socks5h_proxy.sessions().len(), 2);
        assert!(socks5h_proxy
            .sessions()
            .iter()
            .all(|s| s.atyp == Some(ATYP_DOMAIN) && s.reply_code == Some(REP_SUCCEEDED)));

        // Zero bytes written, zero HTTP requests reached either origin.
        assert!(sandbox.list_work_files().is_empty());
        assert_eq!(untrusted_server.request_count(), 0);
        assert_eq!(mismatch_server.request_count(), 0);
        assert_eq!(resolver.lookup_count("download.invalid"), 0);
    })
    .await
    .expect("tls_verification_enforced_through_http_connect_socks5_and_socks5h timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_proxy_authentication_matrix_forward_and_connect() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let certs = EphemeralCertBundle::generate();
        let payload = baseline_payload();
        let expected_sha = baseline_payload_sha256();

        let http_origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(payload.clone()),
        )]);
        let https_origin = HttpsTestServer::start(
            &certs.cert_valid_all_routes,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: payload,
            },
        )
        .await;
        let http_port = http_origin.addr().port();
        let https_port = https_origin.addr().port();

        // Include `%`, `@`, `:`, `/`, space, and punctuation to verify end-to-end credential fidelity.
        let expected_user = "alice%20user";
        let expected_pass = "P@ss:w/rd%41 !#?";
        let wrong_secret = "WrongHttpSecret!99";

        // 1) No-auth HTTP proxy succeeds for HTTP + HTTPS CONNECT.
        let noauth_proxy = HttpTestProxy::start(HttpProxyConfig::forward_routes([
            (("127.0.0.1".to_string(), http_port), http_origin.addr()),
            (
                ("download.invalid".to_string(), https_port),
                https_origin.addr(),
            ),
        ]));
        // 2) Basic-auth HTTP proxy with special-character credentials.
        let auth_proxy = HttpTestProxy::start(
            HttpProxyConfig::forward_routes([
                (("127.0.0.1".to_string(), http_port), http_origin.addr()),
                (
                    ("download.invalid".to_string(), https_port),
                    https_origin.addr(),
                ),
            ])
            .with_basic_auth(expected_user, expected_pass),
        );
        // 3) Basic-auth HTTP proxy with empty password.
        let empty_pass_proxy = HttpTestProxy::start(
            HttpProxyConfig::forward_routes([
                (("127.0.0.1".to_string(), http_port), http_origin.addr()),
                (
                    ("download.invalid".to_string(), https_port),
                    https_origin.addr(),
                ),
            ])
            .with_basic_auth("bob", ""),
        );

        let resolver = Arc::new(RecordingDnsResolver::new());
        let client = build_test_client(&certs, Arc::clone(&resolver));
        let sandbox = Sandbox::new("m1b-http-proxy-auth");

        let http_live_url = Url::parse(&http_origin.url("/payload.bin")).unwrap();
        let https_url = https_origin.url_host("download.invalid", "/payload.bin");

        // --- No-auth succeeds ---
        let noauth_route = ProxyRoute::http(ProxyEndpoint::new(
            ProxyScheme::Http,
            "127.0.0.1",
            noauth_proxy.addr().port(),
        ));
        for (file, url) in [
            ("noauth-http.bin", http_live_url.clone()),
            ("noauth-https.bin", https_url.clone()),
        ] {
            let out = sandbox.work_dir().join(file);
            let (status, _) = download_to_file(
                &client,
                TransportRequest::get(url, noauth_route.clone()),
                &out,
            )
            .await
            .expect("no-auth HTTP proxy download must succeed");
            assert_eq!(status, StatusCode::OK);
            assert_eq!(sha256_file(&out).unwrap(), expected_sha);
        }
        assert!(noauth_proxy
            .sessions()
            .iter()
            .all(|s| !s.has_proxy_authorization && s.response_status == Some(200)));

        // --- Missing credentials against auth_proxy -> 407 / ServerError(8), zero additional origin hits ---
        let origin_http_before = http_origin.request_count();
        let origin_https_before = https_origin.request_count();

        let missing_creds_route = ProxyRoute::http(ProxyEndpoint::new(
            ProxyScheme::Http,
            "127.0.0.1",
            auth_proxy.addr().port(),
        ));
        let missing_http_resp = client
            .send_once(TransportRequest::get(
                http_live_url.clone(),
                missing_creds_route.clone(),
            ))
            .await
            .expect("plain HTTP 407 returns as HTTP response from proxy");
        assert_eq!(
            missing_http_resp.status(),
            StatusCode::PROXY_AUTHENTICATION_REQUIRED
        );

        let missing_https_err = client
            .send_once(TransportRequest::get(
                https_url.clone(),
                missing_creds_route,
            ))
            .await
            .expect_err("HTTPS CONNECT without credentials must fail");
        assert_eq!(missing_https_err.exit_code(), WgetExitCode::ServerError);

        // --- Wrong credentials against auth_proxy -> 407 / ServerError(8), no direct retry, no password leak ---
        let wrong_creds_route = ProxyRoute::http(
            ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", auth_proxy.addr().port())
                .with_credentials(expected_user, wrong_secret),
        );
        let wrong_http_resp = client
            .send_once(TransportRequest::get(
                http_live_url.clone(),
                wrong_creds_route.clone(),
            ))
            .await
            .expect("plain HTTP 407 returns as HTTP response from proxy");
        assert_eq!(
            wrong_http_resp.status(),
            StatusCode::PROXY_AUTHENTICATION_REQUIRED
        );

        let wrong_https_err = client
            .send_once(TransportRequest::get(https_url.clone(), wrong_creds_route))
            .await
            .expect_err("HTTPS CONNECT with wrong credentials must fail");
        assert_eq!(wrong_https_err.exit_code(), WgetExitCode::ServerError);
        assert!(
            !wrong_https_err.message().contains(wrong_secret),
            "HTTP proxy error leaked plaintext password: {}",
            wrong_https_err.message()
        );

        // Zero direct retries against live reachable loopback origins!
        assert_eq!(http_origin.request_count(), origin_http_before);
        assert_eq!(https_origin.request_count(), origin_https_before);

        // --- Correct credentials (with special chars) succeed ---
        let good_creds_route = ProxyRoute::http(
            ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", auth_proxy.addr().port())
                .with_credentials(expected_user, expected_pass),
        );
        for (file, url) in [
            ("auth-http.bin", http_live_url.clone()),
            ("auth-https.bin", https_url.clone()),
        ] {
            let out = sandbox.work_dir().join(file);
            let (status, _) = download_to_file(
                &client,
                TransportRequest::get(url, good_creds_route.clone()),
                &out,
            )
            .await
            .unwrap_or_else(|e| panic!("HTTP proxy auth download {file} failed: {e}"));
            assert_eq!(status, StatusCode::OK);
            assert_eq!(sha256_file(&out).unwrap(), expected_sha);
        }

        // Verify origin HTTP server never saw Proxy-Authorization header forwarded.
        assert!(
            http_origin
                .requests()
                .iter()
                .all(|r| !r.has_proxy_authorization),
            "origin must never receive Proxy-Authorization"
        );

        // Verify auth_proxy session audit trail (2 missing + 2 wrong + 2 valid = 6).
        let auth_sessions = auth_proxy.sessions();
        assert_eq!(auth_sessions.len(), 6);
        assert_eq!(auth_sessions[0].proxy_authorization_accepted, Some(false));
        assert!(!auth_sessions[0].has_proxy_authorization);
        assert_eq!(auth_sessions[1].proxy_authorization_accepted, Some(false));
        assert!(!auth_sessions[1].has_proxy_authorization);
        assert_eq!(auth_sessions[2].proxy_authorization_accepted, Some(false));
        assert!(auth_sessions[2].has_proxy_authorization);
        assert_eq!(auth_sessions[3].proxy_authorization_accepted, Some(false));
        assert!(auth_sessions[3].has_proxy_authorization);
        assert_eq!(auth_sessions[4].proxy_authorization_accepted, Some(true));
        assert!(auth_sessions[4].has_proxy_authorization);
        assert_eq!(auth_sessions[4].response_status, Some(200));
        assert_eq!(auth_sessions[5].proxy_authorization_accepted, Some(true));
        assert!(auth_sessions[5].has_proxy_authorization);
        assert_eq!(auth_sessions[5].response_status, Some(200));

        // --- Empty password succeeds ---
        let empty_pass_route = ProxyRoute::http(
            ProxyEndpoint::new(
                ProxyScheme::Http,
                "127.0.0.1",
                empty_pass_proxy.addr().port(),
            )
            .with_credentials("bob", ""),
        );
        for (file, url) in [
            ("empty-pass-http.bin", http_live_url),
            ("empty-pass-https.bin", https_url),
        ] {
            let out = sandbox.work_dir().join(file);
            let (status, _) = download_to_file(
                &client,
                TransportRequest::get(url, empty_pass_route.clone()),
                &out,
            )
            .await
            .unwrap_or_else(|e| panic!("HTTP proxy empty-password download {file} failed: {e}"));
            assert_eq!(status, StatusCode::OK);
            assert_eq!(sha256_file(&out).unwrap(), expected_sha);
        }
        assert!(empty_pass_proxy
            .sessions()
            .iter()
            .all(
                |s| s.proxy_authorization_accepted == Some(true) && s.response_status == Some(200)
            ));
    })
    .await
    .expect("http_proxy_authentication_matrix_forward_and_connect timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_and_socks5h_authentication_matrix() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let certs = EphemeralCertBundle::generate();
        let payload = baseline_payload();
        let expected_sha = baseline_payload_sha256();

        let http_origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(payload.clone()),
        )]);
        let https_origin = HttpsTestServer::start(
            &certs.cert_valid_all_routes,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: payload,
            },
        )
        .await;

        let http_port = http_origin.addr().port();
        let https_port = https_origin.addr().port();

        let expected_user = "alice%20socks";
        let expected_pass = "P@ss:w/rd%41 !#?";
        let wrong_secret = "WrongSocksSecret!99";

        let routes_all = [
            (("127.0.0.1".to_string(), http_port), http_origin.addr()),
            (("127.0.0.1".to_string(), https_port), https_origin.addr()),
            (("download.invalid".to_string(), 80), http_origin.addr()),
            (
                ("download.invalid".to_string(), https_port),
                https_origin.addr(),
            ),
        ];

        let noauth_socks = Socks5TestProxy::start(Socks5Config::forward_routes(routes_all.clone()));
        let auth_socks = Socks5TestProxy::start(Socks5Config::forward_routes_with_auth(
            routes_all.clone(),
            expected_user,
            expected_pass,
        ));
        let empty_pass_socks = Socks5TestProxy::start(Socks5Config::forward_routes_with_auth(
            routes_all, "bob", "",
        ));

        let resolver = Arc::new(RecordingDnsResolver::new());
        let client = build_test_client(&certs, Arc::clone(&resolver));
        let sandbox = Sandbox::new("m1b-socks5-auth-matrix");

        // Test BOTH `socks5://` (local DNS -> 127.0.0.1) AND `socks5h://` (remote DNS -> download.invalid)
        for (mode_label, resolve_remotely, http_url, https_url, expected_atyp) in [
            (
                "socks5",
                false,
                Url::parse(&format!(
                    "http://local-resolve.invalid:{http_port}/payload.bin"
                ))
                .unwrap(),
                https_origin.url_host("local-resolve.invalid", "/payload.bin"),
                ATYP_IPV4,
            ),
            (
                "socks5h",
                true,
                Url::parse("http://download.invalid/payload.bin").unwrap(),
                https_origin.url_host("download.invalid", "/payload.bin"),
                ATYP_DOMAIN,
            ),
        ] {
            let make_route = |port: u16, creds: Option<(&str, &str)>| {
                let scheme = if resolve_remotely {
                    ProxyScheme::Socks5h
                } else {
                    ProxyScheme::Socks5
                };
                let mut ep = ProxyEndpoint::new(scheme, "127.0.0.1", port);
                if let Some((u, p)) = creds {
                    ep = ep.with_credentials(u, p);
                }
                if resolve_remotely {
                    ProxyRoute::socks5h(ep)
                } else {
                    ProxyRoute::socks5(ep)
                }
            };

            // 1) No-auth succeeds for HTTP + HTTPS
            let noauth_before = noauth_socks.sessions().len();
            for (proto, url) in [("http", http_url.clone()), ("https", https_url.clone())] {
                let out = sandbox
                    .work_dir()
                    .join(format!("{mode_label}-noauth-{proto}.bin"));
                let (status, _) = download_to_file(
                    &client,
                    TransportRequest::get(url, make_route(noauth_socks.addr().port(), None)),
                    &out,
                )
                .await
                .unwrap_or_else(|e| panic!("{mode_label} no-auth {proto} failed: {e}"));
                assert_eq!(status, StatusCode::OK);
                assert_eq!(sha256_file(&out).unwrap(), expected_sha);
            }
            let new_noauth = &noauth_socks.sessions()[noauth_before..];
            assert_eq!(new_noauth.len(), 2);
            for s in new_noauth {
                assert_eq!(s.selected_method, Some(METHOD_NO_AUTH));
                assert!(!s.auth_attempted);
                assert_eq!(s.atyp, Some(expected_atyp));
                assert_eq!(s.reply_code, Some(REP_SUCCEEDED));
            }

            // 2) Correct RFC 1929 credentials (with special chars) succeed for HTTP + HTTPS
            let auth_before = auth_socks.sessions().len();
            for (proto, url) in [("http", http_url.clone()), ("https", https_url.clone())] {
                let out = sandbox
                    .work_dir()
                    .join(format!("{mode_label}-auth-{proto}.bin"));
                let (status, _) = download_to_file(
                    &client,
                    TransportRequest::get(
                        url,
                        make_route(
                            auth_socks.addr().port(),
                            Some((expected_user, expected_pass)),
                        ),
                    ),
                    &out,
                )
                .await
                .unwrap_or_else(|e| panic!("{mode_label} auth {proto} failed: {e}"));
                assert_eq!(status, StatusCode::OK);
                assert_eq!(sha256_file(&out).unwrap(), expected_sha);
            }
            let new_auth_ok = &auth_socks.sessions()[auth_before..];
            assert_eq!(new_auth_ok.len(), 2);
            for s in new_auth_ok {
                assert_eq!(s.selected_method, Some(METHOD_USER_PASS));
                assert!(s.auth_attempted);
                assert_eq!(s.auth_succeeded, Some(true));
                assert_eq!(s.atyp, Some(expected_atyp));
                assert_eq!(s.reply_code, Some(REP_SUCCEEDED));
            }

            // 3) Empty password succeeds
            let empty_before = empty_pass_socks.sessions().len();
            let out_empty = sandbox
                .work_dir()
                .join(format!("{mode_label}-empty-pass-https.bin"));
            let (status, _) = download_to_file(
                &client,
                TransportRequest::get(
                    https_url.clone(),
                    make_route(empty_pass_socks.addr().port(), Some(("bob", ""))),
                ),
                &out_empty,
            )
            .await
            .unwrap_or_else(|e| panic!("{mode_label} empty-password failed: {e}"));
            assert_eq!(status, StatusCode::OK);
            assert_eq!(sha256_file(&out_empty).unwrap(), expected_sha);
            let empty_session = &empty_pass_socks.sessions()[empty_before];
            assert_eq!(empty_session.selected_method, Some(METHOD_USER_PASS));
            assert!(empty_session.auth_attempted);
            assert_eq!(empty_session.auth_succeeded, Some(true));

            // 4) Missing credentials & wrong credentials MUST fail with NetworkError (4),
            //    ZERO additional origin hits (even against live loopback origins), and ZERO password leak!
            let http_hits_before = http_origin.request_count();
            let https_hits_before = https_origin.request_count();
            let fail_sessions_before = auth_socks.sessions().len();

            // Missing credentials (offers only 0x00, server replies 0xFF)
            let missing_err = client
                .send_once(TransportRequest::get(
                    http_url.clone(),
                    make_route(auth_socks.addr().port(), None),
                ))
                .await
                .expect_err("SOCKS5 without credentials against auth proxy must fail");
            assert_eq!(missing_err.exit_code(), WgetExitCode::NetworkError);

            // Wrong credentials over HTTP and HTTPS (including live 127.0.0.1 target to verify no direct retry)
            let live_http_target = Url::parse(&http_origin.url("/payload.bin")).unwrap();
            for url in [live_http_target, https_url] {
                let wrong_err = client
                    .send_once(TransportRequest::get(
                        url,
                        make_route(
                            auth_socks.addr().port(),
                            Some((expected_user, wrong_secret)),
                        ),
                    ))
                    .await
                    .expect_err("SOCKS5 with wrong credentials must fail");
                assert_eq!(
                    wrong_err.exit_code(),
                    WgetExitCode::NetworkError,
                    "{mode_label} wrong creds expected NetworkError (4), got {} ({})",
                    wrong_err.exit_code(),
                    wrong_err.message()
                );
                assert!(
                    !wrong_err.message().contains(wrong_secret),
                    "{mode_label} error leaked plaintext password: {}",
                    wrong_err.message()
                );
            }

            assert_eq!(
                http_origin.request_count(),
                http_hits_before,
                "{mode_label} auth failure must NEVER fall back to direct HTTP"
            );
            assert_eq!(
                https_origin.request_count(),
                https_hits_before,
                "{mode_label} auth failure must NEVER fall back to direct HTTPS"
            );

            let fail_sessions = &auth_socks.sessions()[fail_sessions_before..];
            assert_eq!(fail_sessions.len(), 3);
            assert_eq!(fail_sessions[0].selected_method, Some(METHOD_NO_ACCEPTABLE));
            assert!(!fail_sessions[0].auth_attempted);
            for s in &fail_sessions[1..] {
                assert_eq!(s.selected_method, Some(METHOD_USER_PASS));
                assert!(s.auth_attempted);
                assert_eq!(s.auth_succeeded, Some(false));
            }
        }

        assert_eq!(resolver.lookup_count("download.invalid"), 0);
    })
    .await
    .expect("socks5_and_socks5h_authentication_matrix timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_refusal_disconnect_and_unreachable_never_fallback_direct() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let certs = EphemeralCertBundle::generate();
        let payload = baseline_payload();

        // Live reachable loopback origins: if ANY proxy failure fell back to direct,
        // `request_count()` would increment above 0 and fail this test!
        let http_origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(payload.clone()),
        )]);
        let https_origin = HttpsTestServer::start(
            &certs.cert_valid_loopback,
            HttpsPayloadMode::Fixed {
                content_type: "application/octet-stream",
                extra_headers: Vec::new(),
                body: payload,
            },
        )
        .await;

        let live_http_url = Url::parse(&http_origin.url("/payload.bin")).unwrap();
        let live_https_url = https_origin.url_ip("/payload.bin");

        let resolver = Arc::new(RecordingDnsResolver::new());
        let client = build_test_client(&certs, Arc::clone(&resolver));
        let reservation = reserve_closed_port();
        let closed_port = reservation.local_addr().unwrap().port();

        // --- 1) SOCKS5 & SOCKS5H: REP=0x05, closed during greeting, closed after CONNECT ---
        let socks_rep05 =
            Socks5TestProxy::start(Socks5Config::reject_connect(REP_CONNECTION_REFUSED));
        let socks_drop_greeting = Socks5TestProxy::start(Socks5Config::drop_during_greeting());
        let socks_drop_connect = Socks5TestProxy::start(Socks5Config::drop_after_connect());

        for (scheme, resolve_remotely) in
            [(ProxyScheme::Socks5, false), (ProxyScheme::Socks5h, true)]
        {
            let mk = |port: u16| {
                let ep = ProxyEndpoint::new(scheme, "127.0.0.1", port);
                if resolve_remotely {
                    ProxyRoute::socks5h(ep)
                } else {
                    ProxyRoute::socks5(ep)
                }
            };

            for (label, port) in [
                ("rep-0x05", socks_rep05.addr().port()),
                ("drop-greeting", socks_drop_greeting.addr().port()),
                ("drop-after-connect", socks_drop_connect.addr().port()),
            ] {
                for url in [live_http_url.clone(), live_https_url.clone()] {
                    let err = client
                        .send_once(TransportRequest::get(url, mk(port)))
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err.exit_code(),
                        WgetExitCode::NetworkError,
                        "{scheme} {label}: expected NetworkError (4), got {} ({})",
                        err.exit_code(),
                        err.message()
                    );
                }
            }
        }

        assert_eq!(socks_rep05.sessions().len(), 4);
        assert!(socks_rep05
            .sessions()
            .iter()
            .all(|s| s.reply_code == Some(REP_CONNECTION_REFUSED)));
        assert_eq!(socks_drop_greeting.sessions().len(), 4);
        assert_eq!(socks_drop_connect.sessions().len(), 4);

        // --- 2) HTTP proxy: 403 / 502 / immediate close on CONNECT and plain HTTP ---
        let http_proxy_403 = HttpTestProxy::start(HttpProxyConfig::reject(403, "Forbidden"));
        let http_proxy_502 = HttpTestProxy::start(HttpProxyConfig::reject(502, "Bad Gateway"));
        let http_proxy_close = HttpTestProxy::start(HttpProxyConfig::close_immediately());

        // HTTPS CONNECT rejections -> ServerError (8)
        for (label, port) in [
            ("connect-403", http_proxy_403.addr().port()),
            ("connect-502", http_proxy_502.addr().port()),
        ] {
            let route = ProxyRoute::http(ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", port));
            let err = client
                .send_once(TransportRequest::get(live_https_url.clone(), route))
                .await
                .unwrap_err();
            assert_eq!(
                err.exit_code(),
                WgetExitCode::ServerError,
                "HTTP proxy {label}: expected ServerError (8), got {} ({})",
                err.exit_code(),
                err.message()
            );
        }

        // HTTPS CONNECT immediate close -> NetworkError (4)
        let err = client
            .send_once(TransportRequest::get(
                live_https_url.clone(),
                ProxyRoute::http(ProxyEndpoint::new(
                    ProxyScheme::Http,
                    "127.0.0.1",
                    http_proxy_close.addr().port(),
                )),
            ))
            .await
            .unwrap_err();
        assert_eq!(
            err.exit_code(),
            WgetExitCode::NetworkError,
            "HTTP proxy connect-close: expected NetworkError (4), got {} ({})",
            err.exit_code(),
            err.message()
        );

        // Plain HTTP proxy 403 and 502 -> returned directly as HTTP 403 / 502 response from proxy
        let resp_403 = client
            .send_once(TransportRequest::get(
                live_http_url.clone(),
                ProxyRoute::http(ProxyEndpoint::new(
                    ProxyScheme::Http,
                    "127.0.0.1",
                    http_proxy_403.addr().port(),
                )),
            ))
            .await
            .expect("plain HTTP proxy 403 returns response from proxy");
        assert_eq!(resp_403.status(), StatusCode::FORBIDDEN);

        let resp_502 = client
            .send_once(TransportRequest::get(
                live_http_url.clone(),
                ProxyRoute::http(ProxyEndpoint::new(
                    ProxyScheme::Http,
                    "127.0.0.1",
                    http_proxy_502.addr().port(),
                )),
            ))
            .await
            .expect("plain HTTP proxy 502 returns response from proxy");
        assert_eq!(resp_502.status(), StatusCode::BAD_GATEWAY);

        // Plain HTTP proxy immediate close -> NetworkError (4)
        let err = client
            .send_once(TransportRequest::get(
                live_http_url.clone(),
                ProxyRoute::http(ProxyEndpoint::new(
                    ProxyScheme::Http,
                    "127.0.0.1",
                    http_proxy_close.addr().port(),
                )),
            ))
            .await
            .unwrap_err();
        assert_eq!(
            err.exit_code(),
            WgetExitCode::NetworkError,
            "HTTP proxy http-close: expected NetworkError (4), got {} ({})",
            err.exit_code(),
            err.message()
        );

        // --- 3) Unreachable proxy port across HTTP proxy, SOCKS5, and SOCKS5H (HTTP + HTTPS) ---
        // Run concurrently because Windows loopback TCP SYN retries take ~2s per closed port.
        let unreachable_http_route = ProxyRoute::http(ProxyEndpoint::new(
            ProxyScheme::Http,
            "127.0.0.1",
            closed_port,
        ));
        let unreachable_socks5_route = ProxyRoute::socks5(ProxyEndpoint::new(
            ProxyScheme::Socks5,
            "127.0.0.1",
            closed_port,
        ));
        let unreachable_socks5h_route = ProxyRoute::socks5h(ProxyEndpoint::new(
            ProxyScheme::Socks5h,
            "127.0.0.1",
            closed_port,
        ));

        let (u1, u2, u3, u4, u5, u6) = tokio::join!(
            client.send_once(TransportRequest::get(
                live_http_url.clone(),
                unreachable_http_route.clone(),
            )),
            client.send_once(TransportRequest::get(
                live_https_url.clone(),
                unreachable_http_route,
            )),
            client.send_once(TransportRequest::get(
                live_http_url.clone(),
                unreachable_socks5_route.clone(),
            )),
            client.send_once(TransportRequest::get(
                live_https_url.clone(),
                unreachable_socks5_route,
            )),
            client.send_once(TransportRequest::get(
                live_http_url.clone(),
                unreachable_socks5h_route.clone(),
            )),
            client.send_once(TransportRequest::get(
                live_https_url.clone(),
                unreachable_socks5h_route,
            )),
        );
        for (label, res) in [
            ("http-proxy-http-unreachable", u1),
            ("http-proxy-connect-unreachable", u2),
            ("socks5-http-unreachable", u3),
            ("socks5-https-unreachable", u4),
            ("socks5h-http-unreachable", u5),
            ("socks5h-https-unreachable", u6),
        ] {
            let err = res.unwrap_err();
            assert_eq!(
                err.exit_code(),
                WgetExitCode::NetworkError,
                "{label}: expected NetworkError (4), got {} ({})",
                err.exit_code(),
                err.message()
            );
        }

        assert_eq!(http_proxy_403.session_count(), 2);
        assert_eq!(http_proxy_502.session_count(), 2);
        assert_eq!(http_proxy_close.session_count(), 2);

        // THE CRITICAL INVARIANT: zero hits on EITHER live reachable loopback origin!
        assert_eq!(
            http_origin.request_count(),
            0,
            "proxy failure must NEVER fall back to direct HTTP origin"
        );
        assert_eq!(
            https_origin.request_count(),
            0,
            "proxy failure must NEVER fall back to direct HTTPS origin"
        );
    })
    .await
    .expect("proxy_refusal_disconnect_and_unreachable_never_fallback_direct timed out");
}
