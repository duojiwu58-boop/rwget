//! M5 integration tests: cookies + Public Suffix List, Netscape load/save,
//! IDNA/Unicode paths over SOCKS5H, origin Basic/Digest auth, cross-origin strip,
//! proxy isolation, POST + redirect 301/302/303/307/308 rules, streaming
//! `--compression`, `--ca-certificate` / `--no-check-certificate`, and HSTS.

#[allow(dead_code)]
mod support;

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::Compression;
use md5::{Digest as _, Md5};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use rwget::batch::run_batch_with_controls;
use rwget::cli::{CompressionMode, OutputDocument, SecretString};
use rwget::config::{resolve, EnvSnapshot, Options, ResolvedCommand, RunContext};
use rwget::download::DownloadControls;
use rwget::error::WgetExitCode;
use rwget::retry::{CancellationToken, SystemClock, WallClock};
use rwget::tls::TlsConfig;
use rwget::transport::{TransportClient, TransportConfig};

use support::http_proxy::{HttpProxyConfig, HttpTestProxy};
use support::sandbox::{Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};
use support::sha256::{baseline_payload, sha256_hex};
use support::socks5::{Socks5Config, Socks5TestProxy, ATYP_DOMAIN, REP_SUCCEEDED};

const TEST_DEADLINE: Duration = Duration::from_secs(20);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

// ===========================================================================
// Deterministic fake UTC wall clock
// ===========================================================================

struct FakeWallClock {
    secs: Mutex<u64>,
}

impl FakeWallClock {
    fn new(initial_unix_secs: u64) -> Self {
        Self {
            secs: Mutex::new(initial_unix_secs),
        }
    }

    fn advance(&self, delta_secs: u64) {
        let mut guard = self.secs.lock().expect("fake wall clock lock");
        *guard = guard.saturating_add(delta_secs);
    }
}

impl WallClock for FakeWallClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(*self.secs.lock().expect("fake wall clock lock"))
    }
}

// ===========================================================================
// Controlled local DNS resolvers (map test domains to loopback or forbid lookup)
// ===========================================================================

struct MapDnsResolver {
    allowed: HashMap<String, IpAddr>,
    queries: Arc<Mutex<Vec<String>>>,
}

impl MapDnsResolver {
    fn new(hosts: &[&str]) -> (Self, Arc<Mutex<Vec<String>>>) {
        let mut allowed = HashMap::new();
        for &h in hosts {
            allowed.insert(h.to_ascii_lowercase(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        let queries = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                allowed,
                queries: Arc::clone(&queries),
            },
            queries,
        )
    }
}

impl Resolve for MapDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_ascii_lowercase();
        self.queries
            .lock()
            .expect("dns queries lock")
            .push(host.clone());
        let addr = self.allowed.get(&host).copied();
        Box::pin(async move {
            match addr {
                Some(ip) => {
                    let iter: Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                    Ok(iter)
                }
                None => Err(Box::new(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("blocked DNS lookup for '{host}'"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>),
            }
        })
    }
}

// ===========================================================================
// Ephemeral Test CA + programmable async HTTP/HTTPS server
// ===========================================================================

struct EphemeralCa {
    ca_pem: String,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl EphemeralCa {
    fn generate(cn: &str) -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        let key = KeyPair::generate().expect("generate CA key");
        let issuer = CertifiedIssuer::self_signed(params, key).expect("self-sign CA");
        let ca_pem = issuer.pem();
        Self { ca_pem, issuer }
    }

    fn sign_leaf(&self, sans: &[&str]) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut params =
            CertificateParams::new(sans.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
                .expect("leaf cert params");
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let leaf_key = KeyPair::generate().expect("leaf key");
        let cert = params
            .signed_by(&leaf_key, &self.issuer)
            .expect("sign leaf cert");
        (
            cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
    }
}

#[derive(Debug, Clone)]
struct CapturedReq {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedReq {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
struct ScriptedResp {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ScriptedResp {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".into(), "application/octet-stream".into())],
            body: body.into(),
        }
    }

    fn status(status: u16, reason: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: body.into(),
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

type HandlerFn = Arc<dyn Fn(&CapturedReq) -> ScriptedResp + Send + Sync>;

struct AsyncTestServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<CapturedReq>>>,
    task: JoinHandle<()>,
}

impl AsyncTestServer {
    async fn start_http(handler: HandlerFn) -> Self {
        Self::start_inner(None, handler).await
    }

    #[allow(deprecated)]
    async fn start_https(
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        handler: HandlerFn,
    ) -> Self {
        let mut tls_cfg =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .expect("server cert");
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self::start_inner(Some(TlsAcceptor::from(Arc::new(tls_cfg))), handler).await
    }

    async fn start_inner(acceptor: Option<TlsAcceptor>, handler: HandlerFn) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback test server");
        let addr = listener.local_addr().expect("local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_bg = Arc::clone(&requests);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                let h = Arc::clone(&handler);
                let rec = Arc::clone(&reqs_bg);
                tokio::spawn(async move {
                    if let Some(tls) = acc {
                        if let Ok(Ok(s)) =
                            tokio::time::timeout(IO_TIMEOUT, tls.accept(stream)).await
                        {
                            let _ = serve_one_http(s, &h, &rec).await;
                        }
                    } else {
                        let _ = serve_one_http(stream, &h, &rec).await;
                    }
                });
            }
        });

        Self {
            addr,
            requests,
            task,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn requests(&self) -> Vec<CapturedReq> {
        self.requests.lock().expect("requests lock").clone()
    }
}

impl Drop for AsyncTestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_one_http<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    handler: &HandlerFn,
    requests: &Arc<Mutex<Vec<CapturedReq>>>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "read head timeout"))??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head_text = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head_text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();

    let mut headers = Vec::new();
    let mut content_len = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_string();
            let val = v.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_len = val.parse::<usize>().unwrap_or(0);
            }
            headers.push((name, val));
        }
    }

    let mut body = buf[head_end..].to_vec();
    while body.len() < content_len {
        let need = (content_len - body.len()).min(chunk.len());
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk[..need]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "read body timeout"))??;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);

    let captured = CapturedReq {
        method: method.clone(),
        target,
        headers,
        body,
    };
    let resp = handler(&captured);
    requests.lock().expect("requests lock").push(captured);

    let mut raw_head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    );
    for (k, v) in &resp.headers {
        raw_head.push_str(k);
        raw_head.push_str(": ");
        raw_head.push_str(v);
        raw_head.push_str("\r\n");
    }
    raw_head.push_str("\r\n");

    stream.write_all(raw_head.as_bytes()).await?;
    if !method.eq_ignore_ascii_case("HEAD") && !resp.body.is_empty() {
        stream.write_all(&resp.body).await?;
    }
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

fn os_urls(items: &[String]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn to_hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[allow(clippy::too_many_arguments)]
fn verify_digest_auth_header(
    header: &str,
    method: &str,
    expected_user: &str,
    expected_pass: &str,
    expected_realm: &str,
    expected_nonce: &str,
    expected_uri: &str,
    expected_opaque: Option<&str>,
    algorithm: &str,
    expect_qop: bool,
) -> bool {
    let Some(rest) = header.strip_prefix("Digest ") else {
        return false;
    };
    let mut map: HashMap<String, String> = HashMap::new();
    for part in rest.split(',') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v
                .trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(v.trim());
            map.insert(k.trim().to_ascii_lowercase(), val.to_string());
        }
    }

    if map.get("username").map(String::as_str) != Some(expected_user)
        || map.get("realm").map(String::as_str) != Some(expected_realm)
        || map.get("nonce").map(String::as_str) != Some(expected_nonce)
        || map.get("uri").map(String::as_str) != Some(expected_uri)
    {
        return false;
    }
    if let Some(op) = expected_opaque {
        if map.get("opaque").map(String::as_str) != Some(op) {
            return false;
        }
    }

    let hash_fn = |data: &str| -> String {
        if algorithm.eq_ignore_ascii_case("SHA-256") {
            to_hex_lower(&Sha256::digest(data.as_bytes()))
        } else {
            to_hex_lower(&Md5::digest(data.as_bytes()))
        }
    };

    let ha1 = hash_fn(&format!("{expected_user}:{expected_realm}:{expected_pass}"));
    let ha2 = hash_fn(&format!("{method}:{expected_uri}"));

    let expected_resp = if expect_qop {
        let Some(nc) = map.get("nc") else {
            return false;
        };
        let Some(cnonce) = map.get("cnonce") else {
            return false;
        };
        if map.get("qop").map(String::as_str) != Some("auth") {
            return false;
        }
        hash_fn(&format!("{ha1}:{expected_nonce}:{nc}:{cnonce}:auth:{ha2}"))
    } else {
        hash_fn(&format!("{ha1}:{expected_nonce}:{ha2}"))
    };

    map.get("response").map(String::as_str) == Some(expected_resp.as_str())
}

// ===========================================================================
// 1. Cookie round-trip: Domain, Path, Secure (HTTPS-only), fake-clock expiry,
//    Max-Age=0 deletion, 401 Set-Cookie persistence, and --no-cookies
// ===========================================================================

#[tokio::test]
async fn cookie_round_trip_domain_path_secure_fake_clock_expiry_delete_and_no_cookies() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let ca = EphemeralCa::generate("rwget-cookie-ca");
        let (cert, key) = ca.sign_leaf(&["app.example.invalid", "api.example.invalid"]);

        let https_server = AsyncTestServer::start_https(
            cert,
            key,
            Arc::new(|req| match req.target.as_str() {
                "/private/set" => ScriptedResp::ok("set-ok")
                    .with_header(
                        "Set-Cookie",
                        "sec=TopSecret1; Domain=.example.invalid; Path=/private; Secure; Max-Age=60; HttpOnly",
                    )
                    .with_header(
                        "Set-Cookie",
                        "plain=PlainVal1; Domain=.example.invalid; Path=/; Max-Age=120",
                    ),
                "/private/check" => ScriptedResp::ok(req.header("cookie").unwrap_or("NONE")),
                "/private2/check" => ScriptedResp::ok(req.header("cookie").unwrap_or("NONE")),
                "/private/del" => ScriptedResp::ok("deleted").with_header(
                    "Set-Cookie",
                    "plain=; Domain=.example.invalid; Path=/; Max-Age=0",
                ),
                "/private/401set" => ScriptedResp::status(401, "Unauthorized", "auth needed")
                    .with_header("Set-Cookie", "from401=kept; Path=/; Max-Age=300"),
                _ => ScriptedResp::status(404, "Not Found", "missing"),
            }),
        )
        .await;

        let http_server = AsyncTestServer::start_http(Arc::new(|req| {
            ScriptedResp::ok(req.header("cookie").unwrap_or("NONE"))
        }))
        .await;

        let (dns, _) = MapDnsResolver::new(&[
            "app.example.invalid",
            "api.example.invalid",
            "other.invalid",
        ]);
        let tls = TlsConfig::new()
            .with_native_roots(false)
            .with_extra_ca_pem(ca.ca_pem.as_bytes().to_vec());
        let client = TransportClient::new(
            TransportConfig::new()
                .with_tls(tls)
                .with_dns_resolver(Arc::new(dns)),
        );

        let sandbox = Sandbox::new("web_cookies_rt");
        let fake_wall = Arc::new(FakeWallClock::new(1_700_000_000));
        let controls = DownloadControls::new(Arc::new(SystemClock::new()), CancellationToken::new())
            .with_wall_clock(Arc::clone(&fake_wall) as Arc<dyn WallClock>);

        let https_p = https_server.port();
        let http_p = http_server.port();

        // Batch 1: set Secure + non-Secure cookies, verify HTTPS subdomain receives both,
        // HTTP receives ONLY non-Secure (NEVER Secure!), wrong path `/private2` omits `/private`
        // cookie, other origin receives NONE, and Max-Age=0 deletes `plain`.
        let cookie_file = sandbox.work_dir().join("cookies_step1.txt");
        let opts = Options {
            hsts: false,
            save_cookies: Some(cookie_file.clone()),
            ..Options::default()
        };

        let urls = os_urls(&[
            format!("https://app.example.invalid:{https_p}/private/set"),
            format!("https://api.example.invalid:{https_p}/private/check"),
            format!("https://api.example.invalid:{https_p}/private2/check"),
            format!("http://api.example.invalid:{http_p}/private/check"),
            format!("http://other.invalid:{http_p}/private/check"),
            format!("https://app.example.invalid:{https_p}/private/del"),
            format!("https://api.example.invalid:{https_p}/private/check"),
            format!("https://app.example.invalid:{https_p}/private/401set"),
        ]);

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_batch_with_controls(
            &client,
            &opts,
            &urls,
            sandbox.work_dir(),
            &controls,
            &mut out,
            &mut err,
        )
        .await;
        // Final URL was 401 -> exit code 6, while earlier downloads and cookie save succeeded!
        assert_eq!(code, WgetExitCode::AuthError);
        assert!(
            !String::from_utf8_lossy(&err).contains("TopSecret1"),
            "cookie value must never appear in stderr"
        );

        let https_reqs = https_server.requests();
        // Req 1: /private/check on api.example.invalid over HTTPS -> receives BOTH sec and plain!
        let c1 = https_reqs[1].header("cookie").expect("HTTPS cookies");
        assert!(c1.contains("sec=TopSecret1"), "got: {c1}");
        assert!(c1.contains("plain=PlainVal1"), "got: {c1}");

        // Req 2: /private2/check -> Path=/private does NOT match /private2! Only `plain` sent.
        let c2 = https_reqs[2].header("cookie").expect("path / cookie");
        assert!(!c2.contains("sec="), "Path=/private leaked into /private2: {c2}");
        assert!(c2.contains("plain=PlainVal1"), "got: {c2}");

        // HTTP server Req 0: http://api.example.invalid/private/check -> MUST NOT send Secure cookie!
        let http_reqs = http_server.requests();
        let c_http = http_reqs[0].header("cookie").expect("non-secure cookie over HTTP");
        assert!(!c_http.contains("sec="), "Secure cookie leaked over HTTP: {c_http}");
        assert!(c_http.contains("plain=PlainVal1"), "got: {c_http}");

        // HTTP server Req 1: http://other.invalid -> ZERO cookies!
        assert_eq!(http_reqs[1].header("cookie"), None);

        // HTTPS Req 4: after /private/del (`Max-Age=0`), `plain` is gone while `sec` remains.
        let c_after_del = https_reqs[4].header("cookie").expect("remaining sec cookie");
        assert!(c_after_del.contains("sec=TopSecret1"));
        assert!(!c_after_del.contains("plain="), "deleted cookie still sent: {c_after_del}");

        // Saved cookie file should contain `sec` AND `from401` (from 401 response), not deleted `plain`.
        let saved_text = fs::read_to_string(&cookie_file).expect("read saved cookies");
        assert!(saved_text.contains("sec\tTopSecret1"));
        assert!(saved_text.contains("from401\tkept"));
        assert!(!saved_text.contains("plain\tPlainVal1"));

        // Advance fake wall clock by 60 seconds: `sec` (Max-Age=60) MUST expire while `from401` (Max-Age=300) lives!
        fake_wall.advance(60);
        let opts_after_exp = Options {
            hsts: false,
            load_cookies: Some(cookie_file.clone()),
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let code2 = run_batch_with_controls(
            &client,
            &opts_after_exp,
            &os_urls(&[format!("https://app.example.invalid:{https_p}/private/check")]),
            sandbox.work_dir(),
            &controls,
            &mut out2,
            &mut err2,
        )
        .await;
        assert_eq!(code2, WgetExitCode::Ok);
        let observed = String::from_utf8(out2).unwrap();
        assert!(!observed.contains("sec="), "expired cookie was sent: {observed}");
        assert!(observed.contains("from401=kept"), "valid cookie missing: {observed}");

        // --no-cookies: neither loads/sends nor stores/saves cookies.
        let no_cookie_save = sandbox.work_dir().join("should_not_exist.txt");
        let opts_no_cookies = Options {
            hsts: false,
            cookies: false,
            load_cookies: Some(cookie_file),
            save_cookies: Some(no_cookie_save.clone()),
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let mut out3 = Vec::new();
        let mut err3 = Vec::new();
        let code3 = run_batch_with_controls(
            &client,
            &opts_no_cookies,
            &os_urls(&[
                format!("https://app.example.invalid:{https_p}/private/set"),
                format!("https://app.example.invalid:{https_p}/private/check"),
            ]),
            sandbox.work_dir(),
            &controls,
            &mut out3,
            &mut err3,
        )
        .await;
        assert_eq!(code3, WgetExitCode::Ok);
        assert_eq!(String::from_utf8(out3).unwrap(), "set-okNONE");
        assert!(!no_cookie_save.exists(), "--no-cookies must not create save file");
    })
    .await
    .expect("cookie round-trip test timed out");
}

// ===========================================================================
// 2. Public Suffix List (PSL) rejection vs valid registrable domain
// ===========================================================================

#[tokio::test]
async fn cookie_psl_rejects_public_suffixes_and_accepts_registrable_domains() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let server = AsyncTestServer::start_http(Arc::new(|req| match req.target.as_str() {
            "/set-com" => ScriptedResp::ok("ok").with_header("Set-Cookie", "evil=1; Domain=com"),
            "/set-couk" => {
                ScriptedResp::ok("ok").with_header("Set-Cookie", "evil=2; Domain=.co.uk")
            }
            "/set-comcn" => {
                ScriptedResp::ok("ok").with_header("Set-Cookie", "evil=3; Domain=com.cn")
            }
            "/set-github" => {
                ScriptedResp::ok("ok").with_header("Set-Cookie", "evil=4; Domain=github.io")
            }
            "/set-valid" => ScriptedResp::ok("ok")
                .with_header("Set-Cookie", "good=ok; Domain=example.invalid; Path=/"),
            "/probe" => ScriptedResp::ok(req.header("cookie").unwrap_or("NONE")),
            _ => ScriptedResp::status(404, "Not Found", ""),
        }))
        .await;

        let (dns, _) = MapDnsResolver::new(&[
            "a.com",
            "b.com",
            "a.co.uk",
            "b.co.uk",
            "a.com.cn",
            "b.com.cn",
            "alice.github.io",
            "bob.github.io",
            "sub.example.invalid",
            "api.example.invalid",
        ]);
        let client = TransportClient::new(TransportConfig::new().with_dns_resolver(Arc::new(dns)));
        let sandbox = Sandbox::new("web_psl");
        let p = server.port();

        let opts = Options {
            hsts: false,
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let urls = os_urls(&[
            format!("http://a.com:{p}/set-com"),
            format!("http://b.com:{p}/probe"),
            format!("http://a.co.uk:{p}/set-couk"),
            format!("http://b.co.uk:{p}/probe"),
            format!("http://a.com.cn:{p}/set-comcn"),
            format!("http://b.com.cn:{p}/probe"),
            format!("http://alice.github.io:{p}/set-github"),
            format!("http://bob.github.io:{p}/probe"),
            format!("http://sub.example.invalid:{p}/set-valid"),
            format!("http://api.example.invalid:{p}/probe"),
        ]);

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_batch_with_controls(
            &client,
            &opts,
            &urls,
            sandbox.work_dir(),
            &DownloadControls::system(),
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code, WgetExitCode::Ok);

        let reqs = server.requests();
        // All 4 public-suffix probes MUST receive ZERO cookies.
        assert_eq!(
            reqs[1].header("cookie"),
            None,
            "Domain=com must be rejected"
        );
        assert_eq!(
            reqs[3].header("cookie"),
            None,
            "Domain=co.uk must be rejected"
        );
        assert_eq!(
            reqs[5].header("cookie"),
            None,
            "Domain=com.cn must be rejected"
        );
        assert_eq!(
            reqs[7].header("cookie"),
            None,
            "Domain=github.io must be rejected"
        );
        // Valid registrable domain `example.invalid` IS round-tripped to sibling subdomain.
        assert_eq!(reqs[9].header("cookie"), Some("good=ok"));
    })
    .await
    .expect("PSL test timed out");
}

// ===========================================================================
// 3. Netscape --load-cookies / --save-cookies / --keep-session-cookies round-trip
// ===========================================================================

#[tokio::test]
async fn netscape_load_save_and_keep_session_cookies_round_trip() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let server = AsyncTestServer::start_http(Arc::new(|req| match req.target.as_str() {
            "/issue" => ScriptedResp::ok("issued")
                .with_header("Set-Cookie", "persist=P1; Path=/; Max-Age=3600; HttpOnly")
                .with_header("Set-Cookie", "session_only=S1; Path=/"),
            "/echo" => ScriptedResp::ok(req.header("cookie").unwrap_or("NONE")),
            _ => ScriptedResp::status(404, "Not Found", ""),
        }))
        .await;

        let sandbox = Sandbox::new("web_netscape_rt");
        let client = TransportClient::with_default_config();
        let fake_wall = Arc::new(FakeWallClock::new(1_700_000_000));
        let controls =
            DownloadControls::new(Arc::new(SystemClock::new()), CancellationToken::new())
                .with_wall_clock(Arc::clone(&fake_wall) as Arc<dyn WallClock>);
        let p = server.port();

        // Run 1A: save WITHOUT --keep-session-cookies -> omits session cookie.
        let file_no_sess = sandbox.work_dir().join("no_sess.txt");
        let opts_a = Options {
            hsts: false,
            save_cookies: Some(file_no_sess.clone()),
            keep_session_cookies: false,
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_a,
                &os_urls(&[format!("http://127.0.0.1:{p}/issue")]),
                sandbox.work_dir(),
                &controls,
                &mut out,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        let text_a = fs::read_to_string(&file_no_sess).unwrap();
        assert!(text_a.contains("#HttpOnly_127.0.0.1\tFALSE\t/\tFALSE\t1700003600\tpersist\tP1"));
        assert!(!text_a.contains("session_only"));

        // Run 1B: save WITH --keep-session-cookies -> persists session cookie with expiry=0.
        let file_with_sess = sandbox.work_dir().join("with_sess.txt");
        let opts_b = Options {
            hsts: false,
            save_cookies: Some(file_with_sess.clone()),
            keep_session_cookies: true,
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        out.clear();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_b,
                &os_urls(&[format!("http://127.0.0.1:{p}/issue")]),
                sandbox.work_dir(),
                &controls,
                &mut out,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        let text_b = fs::read_to_string(&file_with_sess).unwrap();
        assert!(text_b.contains("127.0.0.1\tFALSE\t/\tFALSE\t0\tsession_only\tS1"));

        // Run 2: fresh session loads `with_sess.txt` and sends BOTH cookies back to origin.
        let opts_load = Options {
            hsts: false,
            load_cookies: Some(file_with_sess),
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        out.clear();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_load,
                &os_urls(&[format!("http://127.0.0.1:{p}/echo")]),
                sandbox.work_dir(),
                &controls,
                &mut out,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        let echoed = String::from_utf8(out).unwrap();
        assert!(echoed.contains("persist=P1"), "got: {echoed}");
        assert!(echoed.contains("session_only=S1"), "got: {echoed}");
    })
    .await
    .expect("Netscape cookies test timed out");
}

// ===========================================================================
// 4. IDNA & Unicode paths over SOCKS5H (HTTP + HTTPS punycode SAN + decoded filenames)
// ===========================================================================

#[tokio::test]
async fn idna_and_unicode_paths_over_socks5h_http_and_https() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let payload_http = baseline_payload();
        let payload_https: Vec<u8> = (0..2048u32).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();

        let http_body = payload_http.clone();
        let http_origin =
            AsyncTestServer::start_http(Arc::new(move |_| ScriptedResp::ok(http_body.clone())))
                .await;

        let ca = EphemeralCa::generate("rwget-idna-ca");
        // Leaf cert SAN MUST match ASCII punycode `xn--mnchen-3ya.invalid`.
        let (cert, key) = ca.sign_leaf(&["xn--mnchen-3ya.invalid"]);
        let https_body = payload_https.clone();
        let https_origin = AsyncTestServer::start_https(
            cert,
            key,
            Arc::new(move |_| ScriptedResp::ok(https_body.clone())),
        )
        .await;

        let https_port = https_origin.port();
        let socks = Socks5TestProxy::start(Socks5Config::forward_routes([
            (("xn--fsqu00a.invalid".to_string(), 80), http_origin.addr()),
            (
                ("xn--mnchen-3ya.invalid".to_string(), https_port),
                https_origin.addr(),
            ),
        ]));

        // Local DNS resolver ONLY permits 127.0.0.1 (never target IDN domains!).
        let (dns, dns_queries) = MapDnsResolver::new(&["localhost"]);
        let tls = TlsConfig::new()
            .with_native_roots(false)
            .with_extra_ca_pem(ca.ca_pem.as_bytes().to_vec());
        let client = TransportClient::new(
            TransportConfig::new()
                .with_tls(tls)
                .with_dns_resolver(Arc::new(dns)),
        );

        let sandbox = Sandbox::new("web_idna_socks5h");
        let opts = Options {
            hsts: false,
            use_proxy: true,
            http_proxy: Some(socks.socks5h_url()),
            https_proxy: Some(socks.socks5h_url()),
            ..Options::default()
        };

        let urls = os_urls(&[
            "http://例子.invalid/中文/测试.bin".to_string(),
            format!("https://münchen.invalid:{https_port}/文件.bin"),
        ]);

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_batch_with_controls(
            &client,
            &opts,
            &urls,
            sandbox.work_dir(),
            &DownloadControls::system(),
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(
            code,
            WgetExitCode::Ok,
            "IDNA download failed; stderr: {}",
            String::from_utf8_lossy(&err)
        );

        // Zero local DNS lookups for target Unicode or punycode domains!
        let queries = dns_queries.lock().unwrap().clone();
        assert!(
            queries.is_empty(),
            "SOCKS5H must perform zero local DNS queries for target domains, saw: {queries:?}"
        );

        // SOCKS5H proxy observed exact ASCII punycode domains with ATYP=0x03!
        let sessions = socks.sessions();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].atyp, Some(ATYP_DOMAIN));
        assert_eq!(
            sessions[0].target_host.as_deref(),
            Some("xn--fsqu00a.invalid")
        );
        assert_eq!(sessions[0].target_port, Some(80));
        assert_eq!(sessions[0].reply_code, Some(REP_SUCCEEDED));

        assert_eq!(sessions[1].atyp, Some(ATYP_DOMAIN));
        assert_eq!(
            sessions[1].target_host.as_deref(),
            Some("xn--mnchen-3ya.invalid")
        );
        assert_eq!(sessions[1].target_port, Some(https_port));
        assert_eq!(sessions[1].reply_code, Some(REP_SUCCEEDED));

        // Wire paths were UTF-8 percent-encoded!
        assert_eq!(
            http_origin.requests()[0].target,
            "/%E4%B8%AD%E6%96%87/%E6%B5%8B%E8%AF%95.bin"
        );
        assert_eq!(https_origin.requests()[0].target, "/%E6%96%87%E4%BB%B6.bin");

        // Output files on disk have decoded Unicode names and exact bytes!
        let file1 = sandbox.work_dir().join("测试.bin");
        let file2 = sandbox.work_dir().join("文件.bin");
        assert_eq!(fs::read(&file1).unwrap(), payload_http);
        assert_eq!(fs::read(&file2).unwrap(), payload_https);

        // --no-iri rejects Unicode hostnames with ParseError (2).
        let opts_no_iri = Options {
            iri: false,
            hsts: false,
            ..Options::default()
        };
        let code_no_iri = run_batch_with_controls(
            &client,
            &opts_no_iri,
            &os_urls(&["http://例子.invalid/a".to_string()]),
            sandbox.work_dir(),
            &DownloadControls::system(),
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code_no_iri, WgetExitCode::ParseError);
    })
    .await
    .expect("IDNA SOCKS5H test timed out");
}

// ===========================================================================
// 5. Origin Basic & Digest (MD5 + SHA-256) auth, --auth-no-challenge, wrong pass -> 6,
//    cross-origin redirect strips Authorization (0 leaks), AND proxy/origin auth isolation
// ===========================================================================

#[tokio::test]
async fn origin_basic_digest_auth_cross_origin_strip_and_proxy_isolation() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let expected_basic = format!(
            "Basic {}",
            BASE64_STANDARD.encode("alice:OriginSecret!99")
        );
        let expected_basic_clone = expected_basic.clone();
        let basic_hits = Arc::new(AtomicUsize::new(0));
        let basic_hits_h = Arc::clone(&basic_hits);

        // Origin B (distinct host `localhost` / second loopback server) checks for ZERO Authorization leaks.
        let origin_b = AsyncTestServer::start_http(Arc::new(|req| {
            let leaked = req.header("authorization").is_some();
            ScriptedResp::ok(if leaked { "LEAKED" } else { "CLEAN" })
        }))
        .await;
        let origin_b_port = origin_b.port();

        // Origin A serves Basic, Digest MD5, Digest SHA-256, inline Both (Digest+Basic),
        // and cross-origin redirect to Origin B.
        let origin_a = AsyncTestServer::start_http(Arc::new(move |req| {
            let auth = req.header("authorization");
            match req.target.as_str() {
                "/basic" => {
                    basic_hits_h.fetch_add(1, Ordering::SeqCst);
                    if auth == Some(expected_basic_clone.as_str()) {
                        ScriptedResp::ok("basic-ok")
                    } else {
                        ScriptedResp::status(401, "Unauthorized", "need basic")
                            .with_header("WWW-Authenticate", r#"Basic realm="BasicZone""#)
                    }
                }
                "/digest-md5" => {
                    if let Some(hdr) = auth {
                        if verify_digest_auth_header(
                            hdr,
                            &req.method,
                            "alice",
                            "OriginSecret!99",
                            "Md5Zone",
                            "nonce-md5-42",
                            "/digest-md5",
                            Some("opaque-md5"),
                            "MD5",
                            true,
                        ) {
                            return ScriptedResp::ok("md5-ok");
                        }
                    }
                    // Offer BOTH Basic and Digest MD5 inline: client MUST pick Digest!
                    ScriptedResp::status(401, "Unauthorized", "need digest md5").with_header(
                        "WWW-Authenticate",
                        r#"Basic realm="Md5Zone", Digest realm="Md5Zone", nonce="nonce-md5-42", qop="auth", opaque="opaque-md5", algorithm=MD5"#,
                    )
                }
                "/digest-sha256" => {
                    if let Some(hdr) = auth {
                        if verify_digest_auth_header(
                            hdr,
                            &req.method,
                            "alice",
                            "OriginSecret!99",
                            "ShaZone",
                            "nonce-sha-77",
                            "/digest-sha256",
                            Some("opaque-sha"),
                            "SHA-256",
                            true,
                        ) {
                            return ScriptedResp::ok("sha256-ok");
                        }
                    }
                    ScriptedResp::status(401, "Unauthorized", "need digest sha256").with_header(
                        "WWW-Authenticate",
                        r#"Digest realm="ShaZone", nonce="nonce-sha-77", qop="auth", opaque="opaque-sha", algorithm=SHA-256"#,
                    )
                }
                "/redir-cross" => {
                    if auth == Some(expected_basic_clone.as_str()) {
                        ScriptedResp::status(302, "Found", "")
                            .with_header("Location", format!("http://localhost:{origin_b_port}/dest"))
                    } else {
                        ScriptedResp::status(401, "Unauthorized", "")
                            .with_header("WWW-Authenticate", r#"Basic realm="RedirZone""#)
                    }
                }
                "/proxy-iso" => {
                    // Assert origin got ONLY origin creds and NEVER proxy creds!
                    if req.header("proxy-authorization").is_some() {
                        return ScriptedResp::status(500, "Server Error", "proxy header leaked");
                    }
                    if auth == Some(expected_basic_clone.as_str()) {
                        ScriptedResp::ok("isolated-ok")
                    } else {
                        ScriptedResp::status(401, "Unauthorized", "")
                            .with_header("WWW-Authenticate", r#"Basic realm="IsoZone""#)
                    }
                }
                _ => ScriptedResp::status(404, "Not Found", ""),
            }
        }))
        .await;

        let sandbox = Sandbox::new("web_auth");
        let client = TransportClient::with_default_config();
        let pa = origin_a.port();

        // 5A. Basic (challenge), Digest MD5 (preferred over inline Basic), Digest SHA-256
        let opts_auth = Options {
            hsts: false,
            http_user: Some("alice".to_string()),
            http_password: Some(SecretString::new("OriginSecret!99")),
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_batch_with_controls(
            &client,
            &opts_auth,
            &os_urls(&[
                format!("http://127.0.0.1:{pa}/basic"),
                format!("http://127.0.0.1:{pa}/digest-md5"),
                format!("http://127.0.0.1:{pa}/digest-sha256"),
            ]),
            sandbox.work_dir(),
            &DownloadControls::system(),
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code, WgetExitCode::Ok);
        assert_eq!(String::from_utf8(out).unwrap(), "basic-okmd5-oksha256-ok");
        assert_eq!(basic_hits.load(Ordering::SeqCst), 2, "401 challenge + 1 retry");

        // 5B. --auth-no-challenge sends Basic preemptively in 1 request (zero 401 round-trip).
        basic_hits.store(0, Ordering::SeqCst);
        let opts_pre = Options {
            auth_no_challenge: true,
            ..opts_auth.clone()
        };
        let mut out_pre = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_pre,
                &os_urls(&[format!("http://127.0.0.1:{pa}/basic")]),
                sandbox.work_dir(),
                &DownloadControls::system(),
                &mut out_pre,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert_eq!(String::from_utf8(out_pre).unwrap(), "basic-ok");
        assert_eq!(basic_hits.load(Ordering::SeqCst), 1, "preemptive Basic = 1 request");

        // 5C. Wrong password -> exit 6 (AuthError), no infinite loop, password never logged!
        let wrong_secret = "WrongOriginPass!88";
        let opts_wrong = Options {
            hsts: false,
            user: Some("alice".to_string()),
            password: Some(SecretString::new(wrong_secret)),
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        basic_hits.store(0, Ordering::SeqCst);
        let mut out_wrong = Vec::new();
        let mut err_wrong = Vec::new();
        let code_wrong = run_batch_with_controls(
            &client,
            &opts_wrong,
            &os_urls(&[format!("http://127.0.0.1:{pa}/basic")]),
            sandbox.work_dir(),
            &DownloadControls::system(),
            &mut out_wrong,
            &mut err_wrong,
        )
        .await;
        assert_eq!(code_wrong, WgetExitCode::AuthError);
        assert_eq!(basic_hits.load(Ordering::SeqCst), 2, "must stop after 1 challenge retry");
        assert!(!String::from_utf8_lossy(&err_wrong).contains(wrong_secret));

        // 5D. Cross-origin redirect Origin A -> Origin B strips Authorization (0 leaks!)
        //     even when --auth-no-challenge is enabled!
        let mut out_redir = Vec::new();
        let code_redir = run_batch_with_controls(
            &client,
            &opts_pre,
            &os_urls(&[format!("http://127.0.0.1:{pa}/redir-cross")]),
            sandbox.work_dir(),
            &DownloadControls::system(),
            &mut out_redir,
            &mut err,
        )
        .await;
        assert_eq!(code_redir, WgetExitCode::Ok);
        assert_eq!(String::from_utf8(out_redir).unwrap(), "CLEAN");
        let b_reqs = origin_b.requests();
        assert_eq!(b_reqs.len(), 1);
        assert_eq!(
            b_reqs[0].header("authorization"),
            None,
            "Origin A Authorization leaked to Origin B!"
        );

        // 5E. Simultaneous authenticated HTTP proxy + authenticated origin: strict isolation!
        let http_proxy = HttpTestProxy::start(
            HttpProxyConfig::forward_single("origin-a.invalid", 80, origin_a.addr())
                .with_basic_auth("proxyuser", "ProxySecret!77"),
        );
        let opts_iso = Options {
            hsts: false,
            use_proxy: true,
            http_proxy: Some(http_proxy.http_url()),
            proxy_user: Some("proxyuser".to_string()),
            proxy_password: Some(SecretString::new("ProxySecret!77")),
            http_user: Some("alice".to_string()),
            http_password: Some(SecretString::new("OriginSecret!99")),
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let mut out_iso = Vec::new();
        let mut err_iso = Vec::new();
        let code_iso = run_batch_with_controls(
            &client,
            &opts_iso,
            &os_urls(&["http://origin-a.invalid/proxy-iso".to_string()]),
            sandbox.work_dir(),
            &DownloadControls::system(),
            &mut out_iso,
            &mut err_iso,
        )
        .await;
        assert_eq!(code_iso, WgetExitCode::Ok);
        assert_eq!(String::from_utf8(out_iso).unwrap(), "isolated-ok");
        let proxy_sessions = http_proxy.sessions();
        assert!(!proxy_sessions.is_empty());
        assert!(proxy_sessions
            .iter()
            .all(|s| s.proxy_authorization_accepted == Some(true)));
        let err_iso_str = String::from_utf8_lossy(&err_iso);
        assert!(!err_iso_str.contains("ProxySecret!77"));
        assert!(!err_iso_str.contains("OriginSecret!99"));
    })
    .await
    .expect("origin auth test timed out");
}

// ===========================================================================
// 6. --post-data, --post-file, and redirect 301/302/303/307/308 method/body rules
// ===========================================================================

#[tokio::test]
async fn post_data_post_file_and_redirect_301_302_303_307_308_rules() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let server = AsyncTestServer::start_http(Arc::new(|req| match req.target.as_str() {
            "/echo" => {
                let ct = req.header("content-type").unwrap_or("NONE");
                let summary = format!(
                    "{}|{}|{}",
                    req.method,
                    ct,
                    String::from_utf8_lossy(&req.body)
                );
                ScriptedResp::ok(summary)
            }
            "/r301" => ScriptedResp::status(301, "Moved Permanently", "")
                .with_header("Location", "/echo"),
            "/r302" => ScriptedResp::status(302, "Found", "").with_header("Location", "/echo"),
            "/r303" => ScriptedResp::status(303, "See Other", "").with_header("Location", "/echo"),
            "/r307" => ScriptedResp::status(307, "Temporary Redirect", "")
                .with_header("Location", "/echo"),
            "/r308" => ScriptedResp::status(308, "Permanent Redirect", "")
                .with_header("Location", "/echo"),
            "/post-auth" => {
                let auth = req.header("authorization");
                if let Some(hdr) = auth {
                    if verify_digest_auth_header(
                        hdr,
                        &req.method,
                        "poster",
                        "PostSecret!5",
                        "PostRealm",
                        "nonce-post-1",
                        "/post-auth",
                        None,
                        "SHA-256",
                        true,
                    ) {
                        return ScriptedResp::ok(format!(
                            "{}|{}",
                            req.method,
                            String::from_utf8_lossy(&req.body)
                        ));
                    }
                }
                ScriptedResp::status(401, "Unauthorized", "auth required").with_header(
                    "WWW-Authenticate",
                    r#"Digest realm="PostRealm", nonce="nonce-post-1", qop="auth", algorithm=SHA-256"#,
                )
            }
            _ => ScriptedResp::status(404, "Not Found", ""),
        }))
        .await;

        let sandbox = Sandbox::new("web_post");
        let client = TransportClient::with_default_config();
        let p = server.port();

        // 6A. Direct --post-data
        let opts_post = Options {
            hsts: false,
            post_data: Some("k=v&x=1".to_string()),
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_post,
                &os_urls(&[format!("http://127.0.0.1:{p}/echo")]),
                sandbox.work_dir(),
                &DownloadControls::system(),
                &mut out,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "POST|application/x-www-form-urlencoded|k=v&x=1"
        );

        // 6B. Custom --header="Content-Type: application/json" overrides default POST Content-Type.
        let opts_json = Options {
            hsts: false,
            post_data: Some("{\"a\":1}".to_string()),
            user_headers: vec![rwget::cli::parse_user_header(
                "--header",
                "Content-Type: application/json",
            )
            .unwrap()
            .unwrap()],
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let mut o_json = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_json,
                &os_urls(&[format!("http://127.0.0.1:{p}/echo")]),
                sandbox.work_dir(),
                &DownloadControls::system(),
                &mut o_json,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert_eq!(
            String::from_utf8(o_json).unwrap(),
            "POST|application/json|{\"a\":1}"
        );

        // 6C. 301, 302, and 303 switch POST -> GET and drop body + Content-Type.
        for path in ["/r301", "/r302", "/r303"] {
            let mut o = Vec::new();
            assert_eq!(
                run_batch_with_controls(
                    &client,
                    &opts_post,
                    &os_urls(&[format!("http://127.0.0.1:{p}{path}")]),
                    sandbox.work_dir(),
                    &DownloadControls::system(),
                    &mut o,
                    &mut err,
                )
                .await,
                WgetExitCode::Ok
            );
            assert_eq!(String::from_utf8(o).unwrap(), "GET|NONE|", "path {path}");
        }

        // 6D. 401 Digest challenge on POST retries preserving POST method & request body
        //     (using URL-embedded credentials as origin fallback).
        let mut o_post_auth = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_post,
                &os_urls(&[format!("http://poster:PostSecret!5@127.0.0.1:{p}/post-auth")]),
                sandbox.work_dir(),
                &DownloadControls::system(),
                &mut o_post_auth,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert_eq!(String::from_utf8(o_post_auth).unwrap(), "POST|k=v&x=1");

        // 6C. 307 and 308 preserve POST, Content-Type, and request body!
        for path in ["/r307", "/r308"] {
            let mut o = Vec::new();
            assert_eq!(
                run_batch_with_controls(
                    &client,
                    &opts_post,
                    &os_urls(&[format!("http://127.0.0.1:{p}{path}")]),
                    sandbox.work_dir(),
                    &DownloadControls::system(),
                    &mut o,
                    &mut err,
                )
                .await,
                WgetExitCode::Ok
            );
            assert_eq!(
                String::from_utf8(o).unwrap(),
                "POST|application/x-www-form-urlencoded|k=v&x=1",
                "path {path}"
            );
        }

        // 6D. --post-file sends exact file bytes; missing --post-file exits 3 (FileIoError).
        let post_file = sandbox.work_dir().join("body.dat");
        fs::write(&post_file, b"file-payload-12345").unwrap();
        let opts_file = Options {
            hsts: false,
            post_file: Some(post_file),
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let mut o_file = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_file,
                &os_urls(&[format!("http://127.0.0.1:{p}/echo")]),
                sandbox.work_dir(),
                &DownloadControls::system(),
                &mut o_file,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert_eq!(
            String::from_utf8(o_file).unwrap(),
            "POST|application/x-www-form-urlencoded|file-payload-12345"
        );

        let opts_missing = Options {
            hsts: false,
            post_file: Some(sandbox.work_dir().join("missing_post_file.dat")),
            ..Options::default()
        };
        let code_missing = run_batch_with_controls(
            &client,
            &opts_missing,
            &os_urls(&[format!("http://127.0.0.1:{p}/echo")]),
            sandbox.work_dir(),
            &DownloadControls::system(),
            &mut Vec::new(),
            &mut err,
        )
        .await;
        assert_eq!(code_missing, WgetExitCode::FileIoError);

        // 6E. Mutual exclusion: both --post-data and --post-file exits 1 (GenericError).
        let ctx = RunContext::new(
            vec![
                OsString::from("--no-config"),
                OsString::from("--post-data=a=1"),
                OsString::from("--post-file=body.dat"),
                OsString::from(format!("http://127.0.0.1:{p}/echo")),
            ],
            EnvSnapshot::new(),
            sandbox.bin_dir().to_path_buf(),
            sandbox.work_dir().to_path_buf(),
        );
        let conflict = resolve(&ctx).unwrap_err();
        assert_eq!(conflict.exit_code(), WgetExitCode::GenericError);
    })
    .await
    .expect("POST test timed out");
}

// ===========================================================================
// 7. --compression=gzip / auto vs default none + corrupt stream protection
// ===========================================================================

#[tokio::test]
async fn compression_gzip_auto_deflate_vs_default_none_and_corrupt_stream() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let plain = baseline_payload();
        let plain_sha = sha256_hex(&plain);

        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_enc.write_all(&plain).unwrap();
        let gz_bytes = gz_enc.finish().unwrap();

        let mut zlib_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib_enc.write_all(&plain).unwrap();
        let zlib_bytes = zlib_enc.finish().unwrap();

        let mut raw_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        raw_enc.write_all(&plain).unwrap();
        let raw_deflate_bytes = raw_enc.finish().unwrap();

        let gz_h = gz_bytes.clone();
        let zlib_h = zlib_bytes.clone();
        let raw_h = raw_deflate_bytes.clone();

        let server = AsyncTestServer::start_http(Arc::new(move |req| match req.target.as_str() {
            "/gz" => ScriptedResp::ok(gz_h.clone()).with_header("Content-Encoding", "gzip"),
            "/deflate-zlib" => {
                ScriptedResp::ok(zlib_h.clone()).with_header("Content-Encoding", "deflate")
            }
            "/deflate-raw" => {
                ScriptedResp::ok(raw_h.clone()).with_header("Content-Encoding", "deflate")
            }
            "/corrupt-gz" => ScriptedResp::ok(b"not-a-valid-gzip-stream".to_vec())
                .with_header("Content-Encoding", "gzip"),
            _ => ScriptedResp::status(404, "Not Found", ""),
        }))
        .await;

        let sandbox = Sandbox::new("web_compression");
        let client = TransportClient::with_default_config();
        let p = server.port();

        // 7A. Default (none): preserves raw gzipped bytes untouched!
        let mut raw_out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &Options {
                    hsts: false,
                    compression: CompressionMode::None,
                    output_document: Some(OutputDocument::Stdout),
                    ..Options::default()
                },
                &os_urls(&[format!("http://127.0.0.1:{p}/gz")]),
                sandbox.work_dir(),
                &DownloadControls::system(),
                &mut raw_out,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert_eq!(raw_out, gz_bytes);
        assert_eq!(server.requests()[0].header("accept-encoding"), None);

        // 7B. --compression=gzip: sends Accept-Encoding: gzip and decompresses cleanly.
        let mut gz_out = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &Options {
                    hsts: false,
                    compression: CompressionMode::Gzip,
                    output_document: Some(OutputDocument::Stdout),
                    ..Options::default()
                },
                &os_urls(&[format!("http://127.0.0.1:{p}/gz")]),
                sandbox.work_dir(),
                &DownloadControls::system(),
                &mut gz_out,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert_eq!(sha256_hex(&gz_out), plain_sha);
        assert_eq!(server.requests()[1].header("accept-encoding"), Some("gzip"));

        // 7C. --compression=auto: sends `gzip, deflate` and handles gzip, zlib deflate, & raw deflate!
        for path in ["/gz", "/deflate-zlib", "/deflate-raw"] {
            let mut auto_out = Vec::new();
            assert_eq!(
                run_batch_with_controls(
                    &client,
                    &Options {
                        hsts: false,
                        compression: CompressionMode::Auto,
                        output_document: Some(OutputDocument::Stdout),
                        ..Options::default()
                    },
                    &os_urls(&[format!("http://127.0.0.1:{p}{path}")]),
                    sandbox.work_dir(),
                    &DownloadControls::system(),
                    &mut auto_out,
                    &mut err,
                )
                .await,
                WgetExitCode::Ok,
                "failed on {path}"
            );
            assert_eq!(sha256_hex(&auto_out), plain_sha, "hash mismatch on {path}");
        }
        assert_eq!(
            server.requests()[2].header("accept-encoding"),
            Some("gzip, deflate")
        );

        // 7D. Corrupt gzip stream fails with ProtocolError (7) and preserves existing target file!
        let protected = sandbox.work_dir().join("existing.bin");
        fs::write(&protected, b"KEEP_ME").unwrap();
        let code_bad = run_batch_with_controls(
            &client,
            &Options {
                hsts: false,
                compression: CompressionMode::Gzip,
                output_document: Some(OutputDocument::File(protected.clone())),
                ..Options::default()
            },
            &os_urls(&[format!("http://127.0.0.1:{p}/corrupt-gz")]),
            sandbox.work_dir(),
            &DownloadControls::system(),
            &mut Vec::new(),
            &mut err,
        )
        .await;
        assert_eq!(code_bad, WgetExitCode::ProtocolError);
        assert_eq!(fs::read(&protected).unwrap(), b"KEEP_ME");
    })
    .await
    .expect("compression test timed out");
}

// ===========================================================================
// 8. --ca-certificate=FILE and --no-check-certificate via compiled wget.exe
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ca_certificate_and_no_check_certificate_via_compiled_wget_exe() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let ca = EphemeralCa::generate("rwget-cli-ca");
        let (cert, key) = ca.sign_leaf(&["127.0.0.1", "localhost"]);
        let payload = b"https-verified-via-ca-cert\n".to_vec();
        let body = payload.clone();
        let server = AsyncTestServer::start_https(
            cert,
            key,
            Arc::new(move |_| ScriptedResp::ok(body.clone())),
        )
        .await;

        let sandbox = Sandbox::new("web_ca_cert_exe");
        let exe_path =
            sandbox.prepare_reference_binary(std::path::Path::new(env!("CARGO_BIN_EXE_wget")));
        let ca_file = sandbox.work_dir().join("test-ca.pem");
        fs::write(&ca_file, ca.ca_pem.as_bytes()).unwrap();
        let bad_ca_file = sandbox.work_dir().join("bad-ca.pem");
        fs::write(&bad_ca_file, b"NOT A VALID PEM CERTIFICATE").unwrap();

        let url = format!("https://127.0.0.1:{}/secure.txt", server.port());

        // 8A. Default without --ca-certificate MUST fail with SslVerifyError (5)!
        let out_untrusted = sandbox.work_dir().join("untrusted.txt");
        let run_default = sandbox.run_command(
            &exe_path,
            &[
                "--no-config",
                "--no-hsts",
                "-O",
                out_untrusted.to_str().unwrap(),
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(run_default.exit_code, Some(5));
        assert!(!out_untrusted.exists());

        // 8B. --ca-certificate=test-ca.pem succeeds with exit 0 and exact bytes!
        let out_trusted = sandbox.work_dir().join("trusted.txt");
        let run_trusted = sandbox.run_command(
            &exe_path,
            &[
                "--no-config",
                "--no-hsts",
                "--ca-certificate",
                ca_file.to_str().unwrap(),
                "-O",
                out_trusted.to_str().unwrap(),
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            run_trusted.exit_code,
            Some(0),
            "stderr: {}",
            run_trusted.sanitized_stderr
        );
        assert_eq!(fs::read(&out_trusted).unwrap(), payload);

        // 8C. Missing --ca-certificate fails with FileIoError (3); invalid PEM fails with SslVerifyError (5).
        let run_missing_ca = sandbox.run_command(
            &exe_path,
            &[
                "--no-config",
                "--no-hsts",
                "--ca-certificate=nonexistent_ca.pem",
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(run_missing_ca.exit_code, Some(3));

        let run_bad_ca = sandbox.run_command(
            &exe_path,
            &[
                "--no-config",
                "--no-hsts",
                "--ca-certificate",
                bad_ca_file.to_str().unwrap(),
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(run_bad_ca.exit_code, Some(5));

        // 8D. Explicit --no-check-certificate bypasses verification when opted in.
        let out_nocheck = sandbox.work_dir().join("nocheck.txt");
        let run_nocheck = sandbox.run_command(
            &exe_path,
            &[
                "--no-config",
                "--no-hsts",
                "--no-check-certificate",
                "-O",
                out_nocheck.to_str().unwrap(),
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            run_nocheck.exit_code,
            Some(0),
            "stderr: {}",
            run_nocheck.sanitized_stderr
        );
        assert_eq!(fs::read(&out_nocheck).unwrap(), payload);
    })
    .await
    .expect("CA certificate test timed out");
}

// ===========================================================================
// 9. HSTS upgrade, isolated --hsts-file, max-age=0 removal, fake-clock expiry, --no-hsts
// ===========================================================================

#[tokio::test]
async fn hsts_upgrade_max_age_zero_fake_clock_expiry_and_no_hsts() {
    tokio::time::timeout(TEST_DEADLINE, async {
        let ca = EphemeralCa::generate("rwget-hsts-ca");
        let (cert, key) = ca.sign_leaf(&["hsts.invalid", "sub.hsts.invalid"]);

        let https_server = AsyncTestServer::start_https(
            cert,
            key,
            Arc::new(|req| match req.target.as_str() {
                "/enable" => ScriptedResp::ok("https-enable")
                    .with_header("Strict-Transport-Security", "max-age=60; includeSubDomains"),
                "/upgraded" => ScriptedResp::ok("reached-https"),
                "/clear" => ScriptedResp::ok("https-clear")
                    .with_header("Strict-Transport-Security", "max-age=0"),
                "/plain-https" => ScriptedResp::ok("no-sts-header"),
                _ => ScriptedResp::status(404, "Not Found", ""),
            }),
        )
        .await;

        let http_server =
            AsyncTestServer::start_http(Arc::new(|_| ScriptedResp::ok("reached-http"))).await;

        let (dns, _) = MapDnsResolver::new(&["hsts.invalid", "sub.hsts.invalid"]);
        let tls = TlsConfig::new()
            .with_native_roots(false)
            .with_extra_ca_pem(ca.ca_pem.as_bytes().to_vec());
        let client = TransportClient::new(
            TransportConfig::new()
                .with_tls(tls)
                .with_dns_resolver(Arc::new(dns)),
        );

        let sandbox = Sandbox::new("web_hsts");
        let hsts_file = sandbox.work_dir().join("isolated.hsts");
        let fake_wall = Arc::new(FakeWallClock::new(1_700_000_000));
        let controls =
            DownloadControls::new(Arc::new(SystemClock::new()), CancellationToken::new())
                .with_wall_clock(Arc::clone(&fake_wall) as Arc<dyn WallClock>);
        let https_p = https_server.port();
        let http_p = http_server.port();

        // 9A. Clean HTTPS response WITHOUT STS header must NOT create --hsts-file (dirty flag!).
        let opts_hsts = Options {
            hsts: true,
            hsts_file: Some(hsts_file.clone()),
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_hsts,
                &os_urls(&[format!("https://hsts.invalid:{https_p}/plain-https")]),
                sandbox.work_dir(),
                &controls,
                &mut out,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert!(
            !hsts_file.exists(),
            "HSTS file must not be written when clean"
        );

        // 9B. HTTPS response sets `max-age=60; includeSubDomains` -> saved to --hsts-file,
        //     and subsequent `http://sub.hsts.invalid:<https_p>/upgraded` upgrades to HTTPS!
        out.clear();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_hsts,
                &os_urls(&[
                    format!("https://hsts.invalid:{https_p}/enable"),
                    format!("http://sub.hsts.invalid:{https_p}/upgraded"),
                ]),
                sandbox.work_dir(),
                &controls,
                &mut out,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert_eq!(String::from_utf8(out).unwrap(), "https-enablereached-https");
        assert!(hsts_file.is_file(), "dirty HSTS cache must be written");
        let hsts_db = fs::read_to_string(&hsts_file).unwrap();
        assert!(hsts_db.contains(&format!("hsts.invalid\t{https_p}\t1\t1700000000\t60")));

        // 9C. Fresh run reloads --hsts-file and still upgrades at t+30.
        fake_wall.advance(30);
        let mut out_reload = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_hsts,
                &os_urls(&[format!("http://sub.hsts.invalid:{https_p}/upgraded")]),
                sandbox.work_dir(),
                &controls,
                &mut out_reload,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert_eq!(String::from_utf8(out_reload).unwrap(), "reached-https");

        // 9D. --no-hsts opts out cleanly (HTTP request stays HTTP and reaches http_server).
        let opts_no_hsts = Options {
            hsts: false,
            hsts_file: Some(hsts_file.clone()),
            output_document: Some(OutputDocument::Stdout),
            ..Options::default()
        };
        let mut out_no_hsts = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_no_hsts,
                &os_urls(&[format!("http://hsts.invalid:{http_p}/plain")]),
                sandbox.work_dir(),
                &controls,
                &mut out_no_hsts,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        assert_eq!(String::from_utf8(out_no_hsts).unwrap(), "reached-http");

        // 9E. `max-age=0` removes entry and persists deletion to --hsts-file!
        let mut out_clear = Vec::new();
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_hsts,
                &os_urls(&[format!("https://hsts.invalid:{https_p}/clear")]),
                sandbox.work_dir(),
                &controls,
                &mut out_clear,
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        let cleared_db = fs::read_to_string(&hsts_file).unwrap();
        assert!(
            !cleared_db.contains("hsts.invalid"),
            "max-age=0 must persist deletion: {cleared_db}"
        );

        // 9F. Fake-clock expiration: re-enable at t+30 (expires at t+90), advance to t+90 ->
        //     `http://hsts.invalid:<https_p>` is NO LONGER upgraded (tries HTTP against TLS port -> error, NOT HTTPS 200!).
        assert_eq!(
            run_batch_with_controls(
                &client,
                &opts_hsts,
                &os_urls(&[format!("https://hsts.invalid:{https_p}/enable")]),
                sandbox.work_dir(),
                &controls,
                &mut Vec::new(),
                &mut err,
            )
            .await,
            WgetExitCode::Ok
        );
        fake_wall.advance(60); // now at t+90 == created + max_age -> expired!
        let opts_expired = Options {
            tries: 1,
            ..opts_hsts.clone()
        };
        let code_exp = run_batch_with_controls(
            &client,
            &opts_expired,
            &os_urls(&[format!("http://hsts.invalid:{https_p}/upgraded")]),
            sandbox.work_dir(),
            &controls,
            &mut Vec::new(),
            &mut err,
        )
        .await;
        assert_ne!(
            code_exp,
            WgetExitCode::Ok,
            "expired HSTS entry must not upgrade http:// to https://"
        );
        let expired_db = fs::read_to_string(&hsts_file).unwrap();
        assert!(
            !expired_db.contains("hsts.invalid"),
            "expired HSTS entry must be purged from cache: {expired_db}"
        );
    })
    .await
    .expect("HSTS test timed out");
}

// ===========================================================================
// 10. ResolvedCommand / CLI & .wgetrc parsing coverage for M5 options
// ===========================================================================

#[test]
fn m5_cli_and_wgetrc_options_parse_and_redact_cleanly() {
    let sandbox = Sandbox::new("web_m5_cfg");
    let rc_path = sandbox.work_dir().join("m5.rc");
    fs::write(
        &rc_path,
        "\
cookies = on
load_cookies = in.cookies
save_cookies = out.cookies
keep_session_cookies = yes
hsts_file = custom.hsts
iri = on
local_encoding = UTF-8
remote_encoding = UTF-8
user = baseuser
password = BasePasswordSecret!1
http_user = httpuser
http_password = HttpPasswordSecret!2
auth_no_challenge = on
compression = auto
ca_certificate = ca.pem
check_certificate = on
input_file = urls.txt
",
    )
    .unwrap();

    let ctx = RunContext::new(
        vec![
            OsString::from("--config"),
            rc_path.as_os_str().to_os_string(),
        ],
        EnvSnapshot::new(),
        sandbox.bin_dir().to_path_buf(),
        sandbox.work_dir().to_path_buf(),
    );

    let ResolvedCommand::Download { options, .. } = resolve(&ctx).unwrap() else {
        panic!("expected Download");
    };
    assert!(options.cookies);
    assert!(options.keep_session_cookies);
    assert!(options.auth_no_challenge);
    assert_eq!(options.compression, CompressionMode::Auto);
    assert!(options.check_certificate);
    assert_eq!(options.user.as_deref(), Some("baseuser"));
    assert_eq!(options.http_user.as_deref(), Some("httpuser"));

    let dbg = format!("{options:?}");
    assert!(!dbg.contains("BasePasswordSecret!1"));
    assert!(!dbg.contains("HttpPasswordSecret!2"));
    assert!(dbg.contains("<redacted>"));
}
