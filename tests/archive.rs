//! M7c integration tests: WARC/1.0 archiving, timestamping (`-N`), file-naming/backups,
//! HTTP scripting (`--method`, `--body-data`, `--body-file`, `--start-pos`, `--save-headers`,
//! `--content-on-error`, `--no-cache`, `--no-http-keep-alive`, `--ignore-length`, `-S`),
//! logging/progress/pacing/quota/networking/auth helpers (`-o`, `-a`, `-d`, `-b`, `--progress`,
//! `--show-progress`, `--report-speed`, `-w`, `--random-wait`, `-Q`, `--bind-address`,
//! `--no-dns-cache`, `-4`/`-6`, `--prefer-family`, `.netrc`/`--no-netrc`, `--ask-password`,
//! `--use-askpass`), unified Rustls advanced TLS (mTLS PEM/DER, `--ca-directory`,
//! `--crl-file`, `--pinnedpubkey` hash & PEM file, `--secure-protocol`, `--ciphers`,
//! `--random-file`), frozen M7c fixtures, and optional C-Wget 1.20.3 parity test.

#[allow(dead_code)]
mod support;

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use flate2::read::MultiGzDecoder;
use md5::{Digest as _, Md5};
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams,
    CertifiedIssuer, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod,
    KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams, SerialNumber,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use rwget::batch::run_batch_with_controls;
use rwget::config::{resolve, EnvSnapshot, ResolvedCommand, RunContext};
use rwget::download::DownloadControls;
use rwget::error::WgetExitCode;
use rwget::retry::{CancellationToken, DownloadClock, SleepFuture};
use rwget::tls::{spki_sha256_from_cert_der, TlsConfig};
use rwget::transport::{TransportClient, TransportConfig};
use rwget::warc::sha1_base32;

use support::fixture::{
    load_all_m7c_fixtures, load_m7c_fixture, validate_m7c_fixture, M7cArchiveScenario,
};
use support::ftp::{FtpServerConfig, FtpTestServer};
use support::http::{HttpResponse, HttpTestServer};
use support::sandbox::{require_reference_wget, RunResult, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};

trait RunResultExt {
    fn stderr_str(&self) -> String;
}

impl RunResultExt for RunResult {
    fn stderr_str(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

fn wget_exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_wget"))
}

// ===========================================================================
// WARC/1.0 Record Parser (for verifying uncompressed & multi-member GZIP WARCs)
// ===========================================================================

#[derive(Debug, Clone)]
struct ParsedWarcRecord {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedWarcRecord {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn parse_warc_records(raw: &[u8]) -> Vec<ParsedWarcRecord> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        // Skip any leading blank CRLFs between records.
        while pos < raw.len() && (raw[pos] == b'\r' || raw[pos] == b'\n') {
            pos += 1;
        }
        if pos >= raw.len() {
            break;
        }
        assert!(
            raw[pos..].starts_with(b"WARC/1.0\r\n"),
            "expected WARC/1.0 header at byte {pos}, got {:?}",
            String::from_utf8_lossy(&raw[pos..(pos + 32).min(raw.len())])
        );
        let head_end = raw[pos..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("WARC header terminator")
            + pos;
        let head_str = std::str::from_utf8(&raw[pos..head_end]).expect("UTF-8 WARC headers");
        let mut headers = Vec::new();
        for line in head_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        let content_len: usize = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
            .expect("WARC Content-Length header")
            .1
            .parse()
            .expect("numeric Content-Length");

        let body_start = head_end + 4;
        let body_end = body_start + content_len;
        assert!(body_end <= raw.len(), "truncated WARC record body");
        let body = raw[body_start..body_end].to_vec();
        records.push(ParsedWarcRecord { headers, body });
        pos = body_end;
    }
    records
}

/// Tolerant WARC record splitter used ONLY when inspecting C Wget 1.20.3 on Windows,
/// where upstream `warc_tempfile()` opens temp files in text mode (`"w+"`), causing
/// `warcinfo` `Content-Length` to over-count CRLF bytes relative to `fread()`.
/// All `rwget` assertions use strict `Content-Length`-exact [`parse_warc_records`].
fn parse_warc_records_tolerant(raw: &[u8]) -> Vec<ParsedWarcRecord> {
    let needle = b"WARC/1.0\r\n";
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i + needle.len() <= raw.len() {
        if raw[i..].starts_with(needle) {
            starts.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    let mut records = Vec::new();
    for (idx, &start) in starts.iter().enumerate() {
        let end = starts.get(idx + 1).copied().unwrap_or(raw.len());
        let slice = &raw[start..end];
        let head_end = slice
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("WARC header terminator");
        let head_str = std::str::from_utf8(&slice[..head_end]).expect("UTF-8 WARC headers");
        let mut headers = Vec::new();
        for line in head_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        let body = slice[head_end + 4..].to_vec();
        records.push(ParsedWarcRecord { headers, body });
    }
    records
}

fn decompress_multimember_gzip(gz_bytes: &[u8]) -> Vec<u8> {
    let mut dec = MultiGzDecoder::new(gz_bytes);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .expect("decompress multi-member .warc.gz");
    out
}

/// Counts RFC 1952 GZIP member boundaries by walking independent members cleanly
/// using `flate2::bufread::GzDecoder` (no extra `BufReader` over-reading past member boundaries).
fn count_gzip_members(gz_bytes: &[u8]) -> usize {
    let mut cursor = io::Cursor::new(gz_bytes);
    let mut count = 0usize;
    while (cursor.position() as usize) < gz_bytes.len() {
        let mut dec = flate2::bufread::GzDecoder::new(&mut cursor);
        let mut sink = Vec::new();
        dec.read_to_end(&mut sink).expect("read single gzip member");
        assert!(
            sink.starts_with(b"WARC/1.0\r\n"),
            "each GZIP member should contain a single WARC/1.0 record"
        );
        count += 1;
    }
    count
}

// ===========================================================================
// Programmable Loopback HTTP/1.1 Server (supports 304, HEAD, PUT/PATCH/Range,
// custom status, bogus Content-Length, Basic auth, body capture)
// ===========================================================================

#[derive(Debug, Clone)]
struct ScriptedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ScriptedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
struct ScriptedReply {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Optional explicit Content-Length override (for `--ignore-length` testing).
    override_content_length: Option<u64>,
}

impl ScriptedReply {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
            body: body.into(),
            override_content_length: None,
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

struct ProgrammableHttpServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<ScriptedRequest>>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ProgrammableHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&ScriptedRequest) -> ScriptedReply + Send + Sync + 'static,
    {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind programmable HTTP");
        let addr = listener.local_addr().expect("local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let handler = Arc::new(handler);

        let bg_reqs = Arc::clone(&requests);
        let bg_down = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if bg_down.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else { break };
                let rlog = Arc::clone(&bg_reqs);
                let h = Arc::clone(&handler);
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    let Ok(req) = read_scripted_request(&mut stream) else {
                        return;
                    };
                    let reply = h(&req);
                    rlog.lock().unwrap().push(req.clone());

                    let mut wire = format!("HTTP/1.1 {} {}\r\n", reply.status, reply.reason);
                    let has_cl = reply
                        .headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
                    for (k, v) in &reply.headers {
                        wire.push_str(&format!("{k}: {v}\r\n"));
                    }
                    if let Some(ov) = reply.override_content_length {
                        wire.push_str(&format!("Content-Length: {ov}\r\n"));
                    } else if !has_cl && reply.status != 304 && reply.status != 204 {
                        wire.push_str(&format!("Content-Length: {}\r\n", reply.body.len()));
                    }
                    wire.push_str("Connection: close\r\n\r\n");
                    let _ = stream.write_all(wire.as_bytes());
                    if !req.method.eq_ignore_ascii_case("HEAD")
                        && reply.status != 304
                        && reply.status != 204
                    {
                        let _ = stream.write_all(&reply.body);
                    }
                    let _ = stream.flush();
                });
            }
        });

        Self {
            addr,
            requests,
            shutdown,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn requests(&self) -> Vec<ScriptedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for ProgrammableHttpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_scripted_request(stream: &mut TcpStream) -> io::Result<ScriptedRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut body = buf[head_end + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_string();
            let val = v.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            }
            headers.push((name, val));
        }
    }

    while body.len() < content_length {
        let want = (content_length - body.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..want])?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    Ok(ScriptedRequest {
        method,
        target,
        headers,
        body,
    })
}

// ===========================================================================
// Ephemeral Loopback Advanced HTTPS Server (supports mTLS, TLS1.2/1.3, CRLs)
// ===========================================================================

struct AdvancedHttpsServer {
    addr: SocketAddr,
    shutdown_tx: Option<watch::Sender<bool>>,
    handle: Option<JoinHandle<()>>,
}

impl AdvancedHttpsServer {
    fn start(server_cfg: ServerConfig, body: Vec<u8>) -> Self {
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let (addr_tx, addr_rx) = mpsc::channel::<SocketAddr>();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let handle = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tls test rt");
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls");
                let bound = listener.local_addr().expect("tls local addr");
                let _ = addr_tx.send(bound);
                let mut tasks = Vec::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() { break; }
                        }
                        res = listener.accept() => {
                            let Ok((tcp, _)) = res else { break; };
                            let acc = acceptor.clone();
                            let resp_body = body.clone();
                            tasks.push(tokio::spawn(async move {
                                let Ok(Ok(mut tls)) = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    acc.accept(tcp),
                                ).await else { return; };
                                let mut buf = vec![0u8; 4096];
                                let Ok(Ok(n)) = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    tls.read(&mut buf),
                                ).await else { return; };
                                if n == 0 { return; }
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    resp_body.len()
                                );
                                let _ = tls.write_all(head.as_bytes()).await;
                                let _ = tls.write_all(&resp_body).await;
                                let _ = tls.flush().await;
                                let _ = tls.shutdown().await;
                            }));
                        }
                    }
                }
                for t in tasks {
                    t.abort();
                }
            });
        });

        let addr = addr_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("receive tls server addr");
        Self {
            addr,
            shutdown_tx: Some(shutdown_tx),
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("https://{}{}", self.addr, path)
    }
}

impl Drop for AdvancedHttpsServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn make_ephemeral_ca(cn: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, cn);
    let key = KeyPair::generate().expect("ca key");
    CertifiedIssuer::self_signed(params, key).expect("self-sign ca")
}

fn sign_leaf_cert(
    ca: &CertifiedIssuer<'static, KeyPair>,
    sans: &[&str],
    serial: u64,
    eku: ExtendedKeyUsagePurpose,
) -> (rcgen::Certificate, KeyPair) {
    let mut params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
            .expect("leaf params");
    params.is_ca = IsCa::ExplicitNoCa;
    params.serial_number = Some(SerialNumber::from(serial));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![eku];
    params.use_authority_key_identifier_extension = true;
    let key = KeyPair::generate().expect("leaf key");
    let cert = params.signed_by(&key, ca).expect("sign leaf");
    (cert, key)
}

// ===========================================================================
// Deterministic MockClock (for instant `-w` / `--random-wait` tests)
// ===========================================================================

struct MockClock {
    now: Mutex<Duration>,
    sleeps: Mutex<Vec<Duration>>,
}

impl MockClock {
    fn new() -> Self {
        Self {
            now: Mutex::new(Duration::ZERO),
            sleeps: Mutex::new(Vec::new()),
        }
    }

    fn sleeps(&self) -> Vec<Duration> {
        self.sleeps.lock().unwrap().clone()
    }
}

impl DownloadClock for MockClock {
    fn now(&self) -> Duration {
        *self.now.lock().unwrap()
    }

    fn sleep<'a>(&'a self, duration: Duration, cancel: &'a CancellationToken) -> SleepFuture<'a> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return false;
            }
            self.sleeps.lock().unwrap().push(duration);
            *self.now.lock().unwrap() += duration;
            !cancel.is_cancelled()
        })
    }
}

// ===========================================================================
// 1. Group A: WARC/1.0 Archiving Tests
// ===========================================================================

#[test]
fn warc_uncompressed_and_compressed_multimember_digests_redaction_and_tempdir() {
    let payload = b"WARC test payload body line 1\nline 2\n".to_vec();
    let expected_payload_digest = format!("sha1:{}", sha1_base32(&payload));
    let secret = "WarcS3cr3tPass!88";

    let server = ProgrammableHttpServer::start({
        let payload = payload.clone();
        move |req| {
            assert!(
                req.header("authorization").is_some(),
                "expected preemptive Basic auth header"
            );
            ScriptedReply::ok(payload.clone())
        }
    });

    // 1a. Uncompressed WARC with `--warc-header`, `--warc-tempdir`, and auth redaction.
    let sbx = Sandbox::new("warc-uncompressed");
    let custom_tmp = sbx.work_dir().join("my_warc_tmp");
    fs::create_dir_all(&custom_tmp).unwrap();

    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--http-user=alice",
            &format!("--http-password={secret}"),
            "--auth-no-challenge",
            "--warc-file=archive1",
            "--no-warc-compression",
            "--warc-header=operator: rwget-test-suite",
            &format!("--warc-tempdir={}", custom_tmp.display()),
            &server.url("/doc.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());

    let warc_raw = fs::read(sbx.work_dir().join("archive1.warc")).expect("read archive1.warc");
    let warc_text = String::from_utf8_lossy(&warc_raw);
    assert!(
        !warc_text.contains(secret),
        "plaintext password leaked into WARC!"
    );
    assert!(
        !warc_text.contains("YWxpY2U6V2FyY1MzY3IzdFBhc3MhODg="),
        "base64 Basic auth credential leaked into WARC!"
    );

    let records = parse_warc_records(&warc_raw);
    let types: Vec<&str> = records
        .iter()
        .map(|r| r.header("WARC-Type").unwrap())
        .collect();
    assert_eq!(
        types,
        vec!["warcinfo", "request", "response", "metadata", "resource", "resource"]
    );

    let info_body = String::from_utf8_lossy(&records[0].body);
    assert!(info_body.contains("format: WARC File Format 1.0"));
    assert!(info_body.contains("operator: rwget-test-suite"));
    assert!(info_body.contains("robots: classic"));
    assert!(info_body.contains("wget-arguments:"));
    assert!(!info_body.contains(secret));

    let req_body = String::from_utf8_lossy(&records[1].body);
    assert!(req_body.contains("authorization: <redacted>"));
    assert!(records[1].header("WARC-Block-Digest").is_some());

    assert_eq!(
        records[2].header("WARC-Payload-Digest"),
        Some(expected_payload_digest.as_str())
    );
    assert_eq!(
        records[2].header("WARC-Block-Digest"),
        Some(format!("sha1:{}", sha1_base32(&records[2].body)).as_str())
    );
    assert_eq!(
        records[2].header("WARC-Concurrent-To"),
        records[1].header("WARC-Record-ID")
    );
    assert_eq!(
        records[3].header("WARC-Target-URI"),
        Some("<metadata://gnu.org/software/wget/warc/MANIFEST.txt>")
    );
    assert_eq!(
        records[4].header("WARC-Target-URI"),
        Some("<metadata://gnu.org/software/wget/warc/wget_arguments.txt>")
    );
    assert_eq!(
        records[5].header("WARC-Target-URI"),
        Some("<metadata://gnu.org/software/wget/warc/wget.log>")
    );
    assert!(
        !records[5].body.is_empty(),
        "wget.log resource record should contain captured session log"
    );

    // Tempdir must be completely clean after exit.
    let leftover: Vec<_> = fs::read_dir(&custom_tmp).unwrap().collect();
    assert!(
        leftover.is_empty(),
        "leftover WARC temp files: {leftover:?}"
    );

    // 1b. Compressed multi-member `.warc.gz` + `--no-warc-digests` + `--no-warc-keep-log`.
    let sbx_gz = Sandbox::new("warc-compressed");
    let res_gz = sbx_gz.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--http-user=alice",
            &format!("--http-password={secret}"),
            "--auth-no-challenge",
            "--warc-file=arch_gz",
            "--no-warc-digests",
            "--no-warc-keep-log",
            &server.url("/doc.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_gz.exit_code, Some(0), "stderr: {}", res_gz.stderr_str());

    let gz_bytes = fs::read(sbx_gz.work_dir().join("arch_gz.warc.gz")).expect("read .warc.gz");
    assert_eq!(
        count_gzip_members(&gz_bytes),
        5,
        "each WARC record must be an independent GZIP member (5 records without wget.log)"
    );
    let decompressed = decompress_multimember_gzip(&gz_bytes);
    let gz_records = parse_warc_records(&decompressed);
    assert_eq!(gz_records.len(), 5);
    for rec in &gz_records {
        assert!(rec.header("WARC-Block-Digest").is_none());
        assert!(rec.header("WARC-Payload-Digest").is_none());
        assert_ne!(
            rec.header("WARC-Target-URI"),
            Some("<metadata://gnu.org/software/wget/warc/wget.log>")
        );
    }

    // 1c. Missing `--warc-tempdir` fails cleanly with FileIoError (3).
    let res_bad_tmp = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--warc-file=fail_tmp",
            "--warc-tempdir=nonexistent_warc_tmp_dir_999",
            &server.url("/doc.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_bad_tmp.exit_code, Some(3));
}

#[test]
fn warc_max_size_rotation_cdx_dedup_revisit_and_ftp_resource() {
    let body_a = vec![b'A'; 1200];
    let body_b = vec![b'B'; 1200];
    let http_srv = HttpTestServer::start([
        (
            "/a.bin".to_string(),
            HttpResponse::ok_binary(body_a.clone()),
        ),
        (
            "/b.bin".to_string(),
            HttpResponse::ok_binary(body_b.clone()),
        ),
    ]);

    // 1. Multi-volume rotation (`--warc-max-size=1k`) + `--warc-cdx`.
    let sbx = Sandbox::new("warc-rotate-cdx");
    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--warc-file=vol",
            "--no-warc-compression",
            "--warc-max-size=1k",
            "--warc-cdx",
            &http_srv.url("/a.bin"),
            &http_srv.url("/b.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());

    assert!(sbx.work_dir().join("vol-00000.warc").is_file());
    assert!(sbx.work_dir().join("vol-00001.warc").is_file());
    assert!(sbx.work_dir().join("vol-meta.warc").is_file());
    assert!(sbx.work_dir().join("vol.cdx").is_file());

    let meta_records = parse_warc_records(&fs::read(sbx.work_dir().join("vol-meta.warc")).unwrap());
    let manifest = meta_records
        .iter()
        .find(|r| r.header("WARC-Type") == Some("metadata"))
        .expect("MANIFEST.txt metadata record in -meta.warc");
    let manifest_lines: Vec<&str> = std::str::from_utf8(&manifest.body)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert!(
        manifest_lines.len() >= 3,
        "manifest should list >= 3 warcinfo UUIDs (volumes + meta): {manifest_lines:?}"
    );

    let cdx_text = fs::read_to_string(sbx.work_dir().join("vol.cdx")).unwrap();
    let cdx_lines: Vec<&str> = cdx_text.lines().collect();
    assert!(cdx_lines[0].starts_with(" CDX "));
    assert_eq!(cdx_lines.len(), 3, "header + 2 response rows: {cdx_text}");
    let expected_a_sha1 = sha1_base32(&body_a);
    assert!(cdx_lines[1].contains(&expected_a_sha1));
    let orig_a_uuid = cdx_lines[1].split_whitespace().last().unwrap().to_string();

    // 2. `--warc-dedup=vol.cdx` emits `WARC-Type: revisit` with `WARC-Refers-To` & zero payload.
    let res_dedup = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--warc-file=dedup_run",
            "--no-warc-compression",
            "--warc-dedup=vol.cdx",
            &http_srv.url("/a.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_dedup.exit_code,
        Some(0),
        "stderr: {}",
        res_dedup.stderr_str()
    );

    let dedup_recs = parse_warc_records(&fs::read(sbx.work_dir().join("dedup_run.warc")).unwrap());
    let revisit = dedup_recs
        .iter()
        .find(|r| r.header("WARC-Type") == Some("revisit"))
        .expect("expected WARC-Type: revisit record");
    assert_eq!(revisit.header("WARC-Refers-To"), Some(orig_a_uuid.as_str()));
    assert_eq!(
        revisit.header("WARC-Profile"),
        Some("http://netpreserve.org/warc/1.0/revisit/identical-payload-digest")
    );
    assert_eq!(revisit.header("WARC-Truncated"), Some("length"));
    assert_eq!(
        revisit.header("WARC-Payload-Digest"),
        Some(format!("sha1:{expected_a_sha1}").as_str())
    );
    // Revisit block must contain ONLY HTTP response headers, NOT the 1200-byte payload!
    assert!(
        revisit.body.len() < 512,
        "revisit record must not duplicate 1200-byte payload, got {} bytes",
        revisit.body.len()
    );
    assert!(String::from_utf8_lossy(&revisit.body).starts_with("HTTP/1.1 200 OK\r\n"));

    // 3. Missing `--warc-dedup` file fails before download.
    let res_missing_dedup = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--warc-file=fail_dedup",
            "--warc-dedup=does_not_exist.cdx",
            &http_srv.url("/a.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_ne!(res_missing_dedup.exit_code, Some(0));
    assert!(matches!(res_missing_dedup.exit_code, Some(1) | Some(3)));

    // 4. FTP download records `WARC-Type: resource`.
    let ftp_payload = b"ftp-warc-resource-bytes-12345".to_vec();
    let cfg = FtpServerConfig::new([("/ftp_doc.bin".to_string(), ftp_payload.clone())]);
    let ftp_srv = FtpTestServer::start(cfg);

    let sbx_ftp = Sandbox::new("warc-ftp");
    let res_ftp = sbx_ftp.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--warc-file=ftp_arch",
            "--no-warc-compression",
            &ftp_srv.ftp_url("/ftp_doc.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_ftp.exit_code,
        Some(0),
        "stderr: {}",
        res_ftp.stderr_str()
    );
    let ftp_recs = parse_warc_records(&fs::read(sbx_ftp.work_dir().join("ftp_arch.warc")).unwrap());
    let ftp_res_rec = ftp_recs
        .iter()
        .find(|r| {
            r.header("WARC-Type") == Some("resource")
                && r.header("WARC-Target-URI")
                    .is_some_and(|u| u.starts_with("<ftp://"))
        })
        .expect("expected FTP WARC resource record");
    assert_eq!(ftp_res_rec.body, ftp_payload);
    assert_eq!(
        ftp_res_rec.header("WARC-Block-Digest"),
        Some(format!("sha1:{}", sha1_base32(&ftp_payload)).as_str())
    );
}

// ===========================================================================
// 2. Group B: Timestamping, Filenames, Backups & HTTP Scripting Options
// ===========================================================================

#[test]
fn timestamping_ims_304_200_head_probe_server_timestamps_and_nc_conflict() {
    // Fixed server timestamp: Wed, 21 Oct 2015 07:28:00 GMT (Unix 1445412480).
    let old_http_date = "Wed, 21 Oct 2015 07:28:00 GMT";
    let old_sys_time = UNIX_EPOCH + Duration::from_secs(1_445_412_480);
    let newer_http_date = "Thu, 22 Oct 2015 07:28:00 GMT";

    let mode = Arc::new(Mutex::new("304"));
    let server = ProgrammableHttpServer::start({
        let mode = Arc::clone(&mode);
        move |req| {
            let current = *mode.lock().unwrap();
            match current {
                "304" => {
                    if req.header("if-modified-since").is_some() {
                        ScriptedReply {
                            status: 304,
                            reason: "Not Modified",
                            headers: vec![("Last-Modified".to_string(), old_http_date.to_string())],
                            body: Vec::new(),
                            override_content_length: None,
                        }
                    } else {
                        ScriptedReply::ok(b"initial-server-v1".to_vec())
                            .with_header("Last-Modified", old_http_date)
                    }
                }
                "200_newer" => ScriptedReply::ok(b"updated-server-v2".to_vec())
                    .with_header("Last-Modified", newer_http_date),
                "head_match" => ScriptedReply::ok(b"updated-server-v2".to_vec())
                    .with_header("Last-Modified", old_http_date),
                _ => ScriptedReply::ok(b"fallback".to_vec()),
            }
        }
    });

    let sbx = Sandbox::new("timestamping");

    // 1. `-N -nc` conflicts -> exit 1 (GenericError).
    let res_conflict = sbx.run_command(
        wget_exe(),
        &["--no-config", "-N", "-nc", &server.url("/item.txt")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_conflict.exit_code, Some(1));

    // 2. Initial fetch with `--use-server-timestamps` (default) sets mtime to Last-Modified.
    let res_init = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &server.url("/item.txt")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_init.exit_code,
        Some(0),
        "stderr: {}",
        res_init.stderr_str()
    );
    let item_path = sbx.work_dir().join("item.txt");
    assert_eq!(fs::read(&item_path).unwrap(), b"initial-server-v1");
    let mtime_secs = fs::metadata(&item_path)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(mtime_secs, 1_445_412_480);

    // 3. `--no-use-server-timestamps` leaves mtime at current system time (far after 2015).
    let res_no_ts = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-use-server-timestamps",
            "-O",
            "local_now.txt",
            &server.url("/item.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_no_ts.exit_code, Some(0));
    let now_mtime = fs::metadata(sbx.work_dir().join("local_now.txt"))
        .unwrap()
        .modified()
        .unwrap();
    assert!(now_mtime > old_sys_time + Duration::from_secs(86_400 * 365));

    // 4. `-N` sends `If-Modified-Since`, receives `304`, keeps file untouched, exits 0.
    let res_304 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-N", &server.url("/item.txt")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_304.exit_code,
        Some(0),
        "stderr: {}",
        res_304.stderr_str()
    );
    assert_eq!(fs::read(&item_path).unwrap(), b"initial-server-v1");
    assert!(server
        .requests()
        .last()
        .unwrap()
        .header("if-modified-since")
        .is_some());

    // 5. `-N` when server returns `200 OK` atomically updates existing file.
    *mode.lock().unwrap() = "200_newer";
    let res_200 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-N", &server.url("/item.txt")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_200.exit_code,
        Some(0),
        "stderr: {}",
        res_200.stderr_str()
    );
    assert_eq!(fs::read(&item_path).unwrap(), b"updated-server-v2");

    // 6. `-N --no-if-modified-since`: sends `HEAD`, sees server not newer & size matches -> skips GET!
    let count_before = server.requests().len();
    *mode.lock().unwrap() = "head_match";
    let res_head = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-N",
            "--no-if-modified-since",
            &server.url("/item.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_head.exit_code,
        Some(0),
        "stderr: {}",
        res_head.stderr_str()
    );
    let new_reqs = &server.requests()[count_before..];
    assert_eq!(new_reqs.len(), 1, "expected only HEAD and zero GET");
    assert_eq!(new_reqs[0].method, "HEAD");
}

#[test]
fn trust_server_names_content_disposition_default_page_restrict_backups_and_unlink() {
    let ver = Arc::new(AtomicUsize::new(1));
    let server = ProgrammableHttpServer::start({
        let ver = Arc::clone(&ver);
        move |req| match req.target.as_str() {
            "/redir" => ScriptedReply {
                status: 302,
                reason: "Found",
                headers: vec![("Location".to_string(), "/final_name.txt".to_string())],
                body: b"moved".to_vec(),
                override_content_length: None,
            },
            "/final_name.txt" => ScriptedReply::ok(b"final-redirect-body".to_vec()),
            "/cd_utf8" => ScriptedReply::ok(b"utf8-cd-body".to_vec()).with_header(
                "Content-Disposition",
                "attachment; filename=\"fallback.txt\"; filename*=UTF-8''%E6%B5%8B%E8%AF%95.txt",
            ),
            "/cd_trav" => ScriptedReply::ok(b"safe-trav-body".to_vec()).with_header(
                "Content-Disposition",
                "attachment; filename=\"../../evil.txt\"",
            ),
            "/cd_reserved" => ScriptedReply::ok(b"safe-con-body".to_vec())
                .with_header("Content-Disposition", "attachment; filename=\"CON.txt\""),
            "/" => ScriptedReply::ok(b"root-home-page".to_vec()),
            "/Test-%E4%B8%AD%E6%96%87.TXT" => ScriptedReply::ok(b"restrict-body".to_vec()),
            "/rot.txt" => {
                let n = ver.fetch_add(1, Ordering::SeqCst);
                ScriptedReply::ok(format!("version-{n}").into_bytes())
            }
            _ => ScriptedReply {
                status: 404,
                reason: "Not Found",
                headers: Vec::new(),
                body: b"nope".to_vec(),
                override_content_length: None,
            },
        }
    });

    let sbx = Sandbox::new("file-naming");

    // 1. `--trust-server-names` uses final post-redirect filename.
    let r_tsn = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--trust-server-names",
            &server.url("/redir"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_tsn.exit_code, Some(0));
    assert_eq!(
        fs::read(sbx.work_dir().join("final_name.txt")).unwrap(),
        b"final-redirect-body"
    );

    // 2. `--content-disposition` prefers `filename*=` UTF-8 and neutralizes traversal & CON.txt!
    let r_cd1 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--content-disposition",
            &server.url("/cd_utf8"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_cd1.exit_code, Some(0));
    assert_eq!(
        fs::read(sbx.work_dir().join("测试.txt")).unwrap(),
        b"utf8-cd-body"
    );

    let r_cd2 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--content-disposition",
            &server.url("/cd_trav"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_cd2.exit_code, Some(0));
    assert!(
        !sbx.root().join("evil.txt").exists(),
        "path traversal must never escape work_dir!"
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("evil.txt")).unwrap(),
        b"safe-trav-body"
    );

    let r_cd3 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--content-disposition",
            &server.url("/cd_reserved"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_cd3.exit_code, Some(0));
    assert_eq!(
        fs::read(sbx.work_dir().join("_CON.txt")).unwrap(),
        b"safe-con-body"
    );

    // 3. `--default-page=home.htm`
    let r_dp = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--default-page=home.htm",
            &server.url("/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_dp.exit_code, Some(0));
    assert_eq!(
        fs::read(sbx.work_dir().join("home.htm")).unwrap(),
        b"root-home-page"
    );

    // 4. `--restrict-file-names=lowercase,ascii` (and invalid token -> exit 2)
    let r_rfn = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--restrict-file-names=lowercase,ascii",
            &server.url("/Test-%E4%B8%AD%E6%96%87.TXT"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_rfn.exit_code, Some(0), "stderr: {}", r_rfn.stderr_str());
    assert_eq!(
        fs::read(sbx.work_dir().join("test-%E4%B8%AD%E6%96%87.txt")).unwrap(),
        b"restrict-body"
    );
    let r_bad_rfn = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--restrict-file-names=invalid_mode",
            &server.url("/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_bad_rfn.exit_code, Some(2));

    // 5. `--backups=2` rotation (`.1`, `.2`)
    for _ in 0..3 {
        let r_bk = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--backups=2",
                &server.url("/rot.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r_bk.exit_code, Some(0));
    }
    assert_eq!(
        fs::read(sbx.work_dir().join("rot.txt")).unwrap(),
        b"version-3"
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("rot.txt.1")).unwrap(),
        b"version-2"
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("rot.txt.2")).unwrap(),
        b"version-1"
    );

    // 6. `--unlink` removes existing destination before replacement.
    let r_ul = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--unlink",
            &server.url("/rot.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_ul.exit_code, Some(0));
    assert_eq!(
        fs::read(sbx.work_dir().join("rot.txt")).unwrap(),
        b"version-4"
    );
}

#[test]
fn http_scripting_method_body_save_headers_content_on_error_start_pos_cache_ignore_len_and_s() {
    let full_slice_data: Vec<u8> = (0u8..=255).cycle().take(2048).collect();
    let server = ProgrammableHttpServer::start({
        let full_slice_data = full_slice_data.clone();
        move |req| match req.target.as_str() {
            "/echo" => {
                let body_str = String::from_utf8_lossy(&req.body);
                ScriptedReply::ok(format!("{}:{body_str}", req.method).into_bytes())
                    .with_header("X-Req-Method", &req.method)
            }
            "/err404" => ScriptedReply {
                status: 404,
                reason: "Not Found",
                headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
                body: b"404-error-body-saved".to_vec(),
                override_content_length: None,
            },
            "/err401" => ScriptedReply {
                status: 401,
                reason: "Unauthorized",
                headers: vec![(
                    "WWW-Authenticate".to_string(),
                    "Basic realm=\"r\"".to_string(),
                )],
                body: b"401-error-body-saved".to_vec(),
                override_content_length: None,
            },
            "/range" => {
                if let Some(rng) = req.header("range") {
                    if let Some(start_str) =
                        rng.strip_prefix("bytes=").and_then(|s| s.strip_suffix('-'))
                    {
                        let start: usize = start_str.parse().unwrap_or(0);
                        let slice = full_slice_data[start..].to_vec();
                        let end = full_slice_data.len() - 1;
                        return ScriptedReply {
                            status: 206,
                            reason: "Partial Content",
                            headers: vec![(
                                "Content-Range".to_string(),
                                format!("bytes {start}-{end}/{}", full_slice_data.len()),
                            )],
                            body: slice,
                            override_content_length: None,
                        };
                    }
                }
                ScriptedReply::ok(full_slice_data.clone())
            }
            "/bogus-len" => ScriptedReply {
                status: 200,
                reason: "OK",
                headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
                body: b"short-body".to_vec(),
                override_content_length: Some(999_999),
            },
            _ => ScriptedReply::ok(b"ok".to_vec()).with_header("X-Server-Tag", "M7c-Tag"),
        }
    });

    let sbx = Sandbox::new("http-scripting");

    // 1. `--method=PUT --body-data=... --save-headers`
    let r_put = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--method=put",
            "--body-data=k=v",
            "--save-headers",
            "-O",
            "put.out",
            &server.url("/echo"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_put.exit_code, Some(0), "stderr: {}", r_put.stderr_str());
    let put_out = fs::read_to_string(sbx.work_dir().join("put.out")).unwrap();
    assert!(put_out.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(put_out.contains("x-req-method: PUT\r\n") || put_out.contains("X-Req-Method: PUT\r\n"));
    assert!(put_out.ends_with("\r\n\r\nPUT:k=v"));

    // 2. `--method=PATCH --body-file=...` & missing `--body-file` -> exit 3
    let body_path = sbx.work_dir().join("patch_payload.txt");
    fs::write(&body_path, b"patch-file-content").unwrap();
    let r_patch = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--method=PATCH",
            "--body-file=patch_payload.txt",
            "-O",
            "patch.out",
            &server.url("/echo"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_patch.exit_code, Some(0));
    assert_eq!(
        fs::read_to_string(sbx.work_dir().join("patch.out")).unwrap(),
        "PATCH:patch-file-content"
    );

    let r_missing_bf = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--method=PATCH",
            "--body-file=missing_body.txt",
            &server.url("/echo"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_missing_bf.exit_code, Some(3));

    // 3. Conflicts & invalid `--method`
    assert_eq!(
        sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--method=PUT",
                "--post-data=a=1",
                &server.url("/echo")
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .exit_code,
        Some(1)
    );
    assert_eq!(
        sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--method=PUT",
                "--body-data=a",
                "--body-file=patch_payload.txt",
                &server.url("/echo")
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .exit_code,
        Some(1)
    );
    assert_eq!(
        sbx.run_command(
            wget_exe(),
            &["--no-config", "--method=BAD METHOD", &server.url("/echo")],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .exit_code,
        Some(2)
    );

    // 4. `--content-on-error`: 404 exits 8 & saves body; 401 exits 6 & saves body.
    let r_404 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--content-on-error",
            "-O",
            "err404.out",
            &server.url("/err404"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_404.exit_code, Some(8));
    assert_eq!(
        fs::read(sbx.work_dir().join("err404.out")).unwrap(),
        b"404-error-body-saved"
    );

    let r_401 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--content-on-error",
            "-O",
            "err401.out",
            &server.url("/err401"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_401.exit_code, Some(6));
    assert_eq!(
        fs::read(sbx.work_dir().join("err401.out")).unwrap(),
        b"401-error-body-saved"
    );

    // 5. `--start-pos=1024` (HTTP Range: bytes=1024- AND FTP REST 1024)
    let r_http_sp = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--start-pos=1k",
            "-O",
            "http_slice.bin",
            &server.url("/range"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_http_sp.exit_code,
        Some(0),
        "stderr: {}",
        r_http_sp.stderr_str()
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("http_slice.bin")).unwrap(),
        full_slice_data[1024..]
    );

    let ftp_cfg = FtpServerConfig::new([("/slice.bin".to_string(), full_slice_data.clone())]);
    let ftp_srv = FtpTestServer::start(ftp_cfg);
    let r_ftp_sp = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--start-pos=1024",
            "-S",
            "-O",
            "ftp_slice.bin",
            &ftp_srv.ftp_url("/slice.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_ftp_sp.exit_code,
        Some(0),
        "stderr: {}",
        r_ftp_sp.stderr_str()
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("ftp_slice.bin")).unwrap(),
        full_slice_data[1024..]
    );
    assert!(
        r_ftp_sp.stderr_str().contains("  220 "),
        "-S should print FTP control replies: {}",
        r_ftp_sp.stderr_str()
    );

    // 6. `--no-cache`, `--no-http-keep-alive`, `-S`
    let r_hdrs = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-cache",
            "--no-http-keep-alive",
            "-S",
            "-O",
            "tag.out",
            &server.url("/tag"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_hdrs.exit_code, Some(0));
    let last_req = server.requests().last().unwrap().clone();
    assert_eq!(last_req.header("cache-control"), Some("no-cache"));
    assert_eq!(last_req.header("pragma"), Some("no-cache"));
    assert_eq!(last_req.header("connection"), Some("close"));
    let hdrs_stderr = r_hdrs.stderr_str();
    assert!(hdrs_stderr.contains("  HTTP/1.1 200 OK"));
    assert!(
        hdrs_stderr.contains("x-server-tag: M7c-Tag")
            || hdrs_stderr.contains("X-Server-Tag: M7c-Tag")
    );

    // 7. Without `--ignore-length`, bogus huge Content-Length fails (exit 4);
    //    with `--ignore-length`, streaming to EOF succeeds (exit 0) and saves `"short-body"`.
    let r_no_ign = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-t1",
            "-O",
            "no_ign.out",
            &server.url("/bogus-len"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_no_ign.exit_code, Some(4));

    let r_ign = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-t1",
            "--ignore-length",
            "-O",
            "ign.out",
            &server.url("/bogus-len"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_ign.exit_code, Some(0), "stderr: {}", r_ign.stderr_str());
    assert_eq!(
        fs::read(sbx.work_dir().join("ign.out")).unwrap(),
        b"short-body"
    );
}

// ===========================================================================
// 3. Group C: Logging, Progress, Background, Wait, Quota, Networking & Auth
// ===========================================================================

#[test]
fn logging_output_file_append_debug_redaction_progress_show_progress_and_report_speed() {
    let secret = "DbgS3cr3tPass!77";
    let server = HttpTestServer::start([(
        "/file.bin".to_string(),
        HttpResponse::ok_binary(vec![0x5A; 4096]),
    )]);
    let sbx = Sandbox::new("logging-progress");

    // 1. `-o` truncates log file & keeps `-O -` stdout pure raw bytes; `-d` never leaks passwords!
    let r_o = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-d",
            "--http-user=alice",
            &format!("--http-password={secret}"),
            "--auth-no-challenge",
            "--header=Cookie: sid=SecretCookieVal",
            "-o",
            "session.log",
            "-O",
            "-",
            &server.url("/file.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_o.exit_code, Some(0), "stderr: {}", r_o.stderr_str());
    assert_eq!(r_o.stdout, vec![0x5A; 4096]);
    assert!(r_o.stderr.is_empty(), "logs must go to -o file, not stderr");
    let log1 = fs::read_to_string(sbx.work_dir().join("session.log")).unwrap();
    assert!(log1.contains("DEBUG:"));
    assert!(log1.contains("<redacted>"));
    assert!(!log1.contains(secret), "password leaked into -d log!");
    assert!(
        !log1.contains("SecretCookieVal"),
        "cookie leaked into -d log!"
    );

    // 2. `-a` appends without truncating.
    let r_a = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-a",
            "session.log",
            "--progress=dot:default",
            "--report-speed=bits",
            "-O",
            "f2.bin",
            &server.url("/file.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_a.exit_code, Some(0));
    let log2 = fs::read_to_string(sbx.work_dir().join("session.log")).unwrap();
    assert!(log2.len() > log1.len());
    assert!(log2.starts_with(&log1));
    assert!(
        log2.contains("...."),
        "expected dot progress in log: {log2}"
    );
    assert!(
        log2.contains("b/s") || log2.contains("Kb/s") || log2.contains("Mb/s"),
        "expected bits/sec speed unit in log: {log2}"
    );

    // 3. `-q --show-progress --progress=bar:force` emits progress even under `-q`!
    let r_sp = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-q",
            "--show-progress",
            "--progress=bar:force",
            "-O",
            "f3.bin",
            &server.url("/file.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_sp.exit_code, Some(0));
    assert!(
        r_sp.stderr_str().contains("100%[====================>]"),
        "expected forced progress bar under -q: {}",
        r_sp.stderr_str()
    );

    // 4. Invalid `--progress` and `--report-speed` -> exit 2.
    assert_eq!(
        sbx.run_command(
            wget_exe(),
            &["--no-config", "--progress=bogus", &server.url("/file.bin")],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .exit_code,
        Some(2)
    );
    assert_eq!(
        sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--report-speed=furlongs",
                &server.url("/file.bin")
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .exit_code,
        Some(2)
    );
}

#[test]
fn background_detaches_child_prints_pid_and_writes_wget_log() {
    let server = HttpTestServer::start([(
        "/bg.txt".to_string(),
        HttpResponse::ok_text(b"background-payload-ok".to_vec()),
    )]);
    let sbx = Sandbox::new("background");

    let res = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-b", &server.url("/bg.txt")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
    let stdout = String::from_utf8_lossy(&res.stdout);
    assert!(
        stdout.contains("Continuing in background, pid "),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("Output will be written to 'wget-log'."),
        "stdout: {stdout}"
    );

    // Poll up to 5 seconds for detached child to finish writing `bg.txt` and `wget-log`.
    let deadline = Instant::now() + Duration::from_secs(5);
    let bg_file = sbx.work_dir().join("bg.txt");
    let log_file = sbx.work_dir().join("wget-log");
    loop {
        if bg_file.is_file()
            && log_file.is_file()
            && fs::read(&bg_file).ok().as_deref() == Some(b"background-payload-ok")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "background child did not finish in time"
        );
        thread::sleep(Duration::from_millis(50));
    }
    assert!(!fs::read_to_string(&log_file).unwrap().is_empty());
}

#[tokio::test]
async fn wait_random_wait_and_quota_with_deterministic_mock_clock() {
    let server = HttpTestServer::start([
        ("/1.bin".to_string(), HttpResponse::ok_binary(vec![1u8; 80])),
        ("/2.bin".to_string(), HttpResponse::ok_binary(vec![2u8; 80])),
        ("/3.bin".to_string(), HttpResponse::ok_binary(vec![3u8; 80])),
        ("/4.bin".to_string(), HttpResponse::ok_binary(vec![4u8; 80])),
        ("/5.bin".to_string(), HttpResponse::ok_binary(vec![5u8; 80])),
        ("/6.bin".to_string(), HttpResponse::ok_binary(vec![6u8; 80])),
    ]);
    let sbx = Sandbox::new("wait-quota");

    // 1. `-w 2` sleeps exact [2s, 2s] across 3 URLs instantaneously on MockClock!
    let clock = Arc::new(MockClock::new());
    let controls = DownloadControls::new(clock.clone(), CancellationToken::new());
    let ctx = RunContext::new(
        vec![
            OsString::from("--no-config"),
            OsString::from("--no-hsts"),
            OsString::from("-w"),
            OsString::from("2"),
            OsString::from(server.url("/1.bin")),
            OsString::from(server.url("/2.bin")),
            OsString::from(server.url("/3.bin")),
        ],
        EnvSnapshot::new(),
        sbx.root().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    let ResolvedCommand::Download { options, urls } = resolve(&ctx).unwrap() else {
        panic!("expected Download");
    };
    let client = TransportClient::with_default_config();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_batch_with_controls(
        &client,
        &options,
        &urls,
        sbx.work_dir(),
        &controls,
        &mut out,
        &mut err,
    )
    .await;
    assert_eq!(code, WgetExitCode::Ok);
    assert_eq!(
        clock.sleeps(),
        vec![Duration::from_secs(2), Duration::from_secs(2)]
    );

    // 2. `-w 2 --random-wait` sleeps within [1.0s, 3.0s] for each gap!
    let rclock = Arc::new(MockClock::new());
    let rcontrols = DownloadControls::new(rclock.clone(), CancellationToken::new());
    let rctx = RunContext::new(
        vec![
            OsString::from("--no-config"),
            OsString::from("--no-hsts"),
            OsString::from("-w"),
            OsString::from("2"),
            OsString::from("--random-wait"),
            OsString::from(server.url("/1.bin")),
            OsString::from(server.url("/2.bin")),
            OsString::from(server.url("/3.bin")),
            OsString::from(server.url("/4.bin")),
            OsString::from(server.url("/5.bin")),
            OsString::from(server.url("/6.bin")),
        ],
        EnvSnapshot::new(),
        sbx.root().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    let ResolvedCommand::Download {
        options: ropts,
        urls: rurls,
    } = resolve(&rctx).unwrap()
    else {
        panic!("expected Download");
    };
    let rcode = run_batch_with_controls(
        &client,
        &ropts,
        &rurls,
        sbx.work_dir(),
        &rcontrols,
        &mut out,
        &mut err,
    )
    .await;
    assert_eq!(rcode, WgetExitCode::Ok);
    let rsleeps = rclock.sleeps();
    assert_eq!(rsleeps.len(), 5);
    for s in rsleeps {
        assert!(
            s >= Duration::from_millis(1000) && s <= Duration::from_millis(3000),
            "random-wait out of [0.5*2s, 1.5*2s]: {s:?}"
        );
    }

    // 3. `-Q 100` downloads 1.bin (80B) and 2.bin (80B, total 160B >= 100B), then stops before 3.bin!
    let q_sbx = Sandbox::new("quota-stop");
    let qctx = RunContext::new(
        vec![
            OsString::from("--no-config"),
            OsString::from("--no-hsts"),
            OsString::from("-Q"),
            OsString::from("100"),
            OsString::from(server.url("/1.bin")),
            OsString::from(server.url("/2.bin")),
            OsString::from(server.url("/3.bin")),
        ],
        EnvSnapshot::new(),
        q_sbx.root().to_path_buf(),
        q_sbx.work_dir().to_path_buf(),
    );
    let ResolvedCommand::Download {
        options: qopts,
        urls: qurls,
    } = resolve(&qctx).unwrap()
    else {
        panic!("expected Download");
    };
    let mut qerr = Vec::new();
    let qcode = run_batch_with_controls(
        &client,
        &qopts,
        &qurls,
        q_sbx.work_dir(),
        &DownloadControls::system(),
        &mut out,
        &mut qerr,
    )
    .await;
    assert_eq!(qcode, WgetExitCode::Ok);
    assert_eq!(fs::read(q_sbx.work_dir().join("1.bin")).unwrap().len(), 80);
    assert_eq!(fs::read(q_sbx.work_dir().join("2.bin")).unwrap().len(), 80);
    assert!(
        !q_sbx.work_dir().join("3.bin").exists(),
        "3.bin must not be retrieved after quota exceeded"
    );
}

#[tokio::test]
async fn bind_address_dns_cache_inet4_inet6_and_prefer_family() {
    struct CountingDualStackResolver {
        count: Arc<AtomicUsize>,
    }
    impl Resolve for CountingDualStackResolver {
        fn resolve(&self, _name: Name) -> Resolving {
            self.count.fetch_add(1, Ordering::SeqCst);
            // Return IPv6 first, then IPv4 so `--prefer-family=IPv4` and `-4` prove reordering/filtering!
            let addrs = vec![
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            ];
            Box::pin(async move {
                let iter: Addrs = Box::new(addrs.into_iter());
                Ok(iter)
            })
        }
    }

    let server = HttpTestServer::start([(
        "/ok.txt".to_string(),
        HttpResponse::ok_text(b"dns-family-ok".to_vec()),
    )]);
    let port = server.addr().port();
    let sbx = Sandbox::new("net-dns");

    // 1. `-4 -6` conflict -> exit 1.
    assert_eq!(
        sbx.run_command(
            wget_exe(),
            &["--no-config", "-4", "-6", &server.url("/ok.txt")],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .exit_code,
        Some(1)
    );

    // 2. `--bind-address=127.0.0.1` succeeds; `-6` against IPv4 literal fails with NetworkError (4).
    assert_eq!(
        sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--bind-address=127.0.0.1",
                "-4",
                "-O",
                "bound.txt",
                &server.url("/ok.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .exit_code,
        Some(0)
    );
    assert_eq!(
        sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t1",
                "-6",
                &server.url("/ok.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .exit_code,
        Some(4)
    );

    // 3. `--dns-cache` (default) vs `--no-dns-cache` + `--prefer-family=IPv4`.
    for (cache_flag, expected_lookups) in [(true, 1usize), (false, 2usize)] {
        let count = Arc::new(AtomicUsize::new(0));
        let mut args = vec![
            OsString::from("--no-config"),
            OsString::from("--no-hsts"),
            OsString::from("--prefer-family=IPv4"),
            OsString::from("--no-http-keep-alive"),
        ];
        if !cache_flag {
            args.push(OsString::from("--no-dns-cache"));
        }
        let target_url = format!("http://cached-test.invalid:{port}/ok.txt");
        args.push(OsString::from(target_url.clone()));
        args.push(OsString::from(target_url));

        let ctx = RunContext::new(
            args,
            EnvSnapshot::new(),
            sbx.root().to_path_buf(),
            sbx.work_dir().to_path_buf(),
        );
        let ResolvedCommand::Download { options, urls } = resolve(&ctx).unwrap() else {
            panic!("expected Download");
        };
        let mut tcfg = TransportConfig::from_options(&options, TlsConfig::new()).unwrap();
        tcfg = tcfg.with_dns_resolver(Arc::new(CountingDualStackResolver {
            count: Arc::clone(&count),
        }));
        let client = TransportClient::new(tcfg);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_batch_with_controls(
            &client,
            &options,
            &urls,
            sbx.work_dir(),
            &DownloadControls::system(),
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(
            code,
            WgetExitCode::Ok,
            "err: {}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            expected_lookups,
            "dns_cache={cache_flag}"
        );
    }
}

#[test]
fn netrc_no_netrc_ask_password_and_use_askpass() {
    let expected_netrc_auth = format!("Basic {}", BASE64_STANDARD.encode(b"netrcuser:NetrcPass!1"));
    let expected_ask_auth = format!(
        "Basic {}",
        BASE64_STANDARD.encode(b"askuser:AskStdinPass!2")
    );
    let expected_askpass_auth = format!("Basic {}", BASE64_STANDARD.encode(b"apuser:AskPassCmd!3"));

    let server = ProgrammableHttpServer::start({
        let expected_netrc_auth = expected_netrc_auth.clone();
        let expected_ask_auth = expected_ask_auth.clone();
        let expected_askpass_auth = expected_askpass_auth.clone();
        move |req| {
            let auth = req.header("authorization").unwrap_or("");
            if auth == expected_netrc_auth
                || auth == expected_ask_auth
                || auth == expected_askpass_auth
            {
                ScriptedReply::ok(b"auth-secret-resource".to_vec())
            } else {
                ScriptedReply {
                    status: 401,
                    reason: "Unauthorized",
                    headers: vec![(
                        "WWW-Authenticate".to_string(),
                        "Basic realm=\"protected\"".to_string(),
                    )],
                    body: b"denied".to_vec(),
                    override_content_length: None,
                }
            }
        }
    });

    // 1. `.netrc` (and `--no-netrc` suppression)
    let sbx = Sandbox::new("netrc-auth");
    let netrc_path = sbx.home_dir().join(".netrc");
    fs::write(
        &netrc_path,
        "machine 127.0.0.1 login netrcuser password NetrcPass!1\n",
    )
    .unwrap();

    let r_ok = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "netrc.out",
            &server.url("/secret"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_ok.exit_code, Some(0), "stderr: {}", r_ok.stderr_str());
    assert_eq!(
        fs::read(sbx.work_dir().join("netrc.out")).unwrap(),
        b"auth-secret-resource"
    );
    assert!(!r_ok.stderr_str().contains("NetrcPass!1"));

    let r_no_netrc = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-netrc",
            &server.url("/secret"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_no_netrc.exit_code, Some(6));

    // 1b. Windows `_netrc` fallback (when `.netrc` is absent) works for both HTTP & FTP.
    fs::remove_file(&netrc_path).unwrap();
    let win_netrc_path = sbx.home_dir().join("_netrc");
    fs::write(
        &win_netrc_path,
        "machine 127.0.0.1 login netrcuser password NetrcPass!1\n",
    )
    .unwrap();
    let r_win_netrc = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "win_netrc.out",
            &server.url("/secret"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_win_netrc.exit_code,
        Some(0),
        "stderr: {}",
        r_win_netrc.stderr_str()
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("win_netrc.out")).unwrap(),
        b"auth-secret-resource"
    );
    let ftp_auth_cfg =
        FtpServerConfig::new([("/priv.txt".to_string(), b"ftp-netrc-secret".to_vec())]).with_auth(
            support::ftp::FtpAuthPolicy::RequireCredentials {
                user: "netrcuser".to_string(),
                pass: "NetrcPass!1".to_string(),
            },
        );
    let ftp_auth_srv = FtpTestServer::start(ftp_auth_cfg);
    let r_ftp_netrc = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "-O",
            "ftp_netrc.out",
            &ftp_auth_srv.ftp_url("/priv.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_ftp_netrc.exit_code,
        Some(0),
        "FTP _netrc stderr: {}",
        r_ftp_netrc.stderr_str()
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("ftp_netrc.out")).unwrap(),
        b"ftp-netrc-secret"
    );
    assert!(!r_ftp_netrc.stderr_str().contains("NetrcPass!1"));

    // 2. `--ask-password` via RunContext stdin + conflict with `--password` -> exit 1!
    let mut err_buf = Vec::new();
    let mut out_buf = Vec::new();
    let ctx_conflict = RunContext::new(
        vec![
            OsString::from("--no-config"),
            OsString::from("--ask-password"),
            OsString::from("--password=conflict"),
            OsString::from(server.url("/secret")),
        ],
        EnvSnapshot::new(),
        sbx.root().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    assert_eq!(
        rwget::run_with_context(&ctx_conflict, &mut out_buf, &mut err_buf),
        WgetExitCode::GenericError
    );

    let mut err_ask = Vec::new();
    let mut out_ask = Vec::new();
    let ctx_ask = RunContext::new(
        vec![
            OsString::from("--no-config"),
            OsString::from("--no-hsts"),
            OsString::from("--no-netrc"),
            OsString::from("--user=askuser"),
            OsString::from("--ask-password"),
            OsString::from("-O"),
            OsString::from("ask.out"),
            OsString::from(server.url("/secret")),
        ],
        EnvSnapshot::new(),
        sbx.root().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    )
    .with_stdin(b"AskStdinPass!2\n".to_vec());
    assert_eq!(
        rwget::run_with_context(&ctx_ask, &mut out_ask, &mut err_ask),
        WgetExitCode::Ok,
        "stderr: {}",
        String::from_utf8_lossy(&err_ask)
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("ask.out")).unwrap(),
        b"auth-secret-resource"
    );
    assert!(!String::from_utf8_lossy(&err_ask).contains("AskStdinPass!2"));

    // 3. `--use-askpass=helper.cmd` & `WGET_ASKPASS` env fallback & missing -> exit 2!
    #[cfg(windows)]
    let askpass_script = {
        let path = sbx.work_dir().join("askpass_helper.cmd");
        fs::write(&path, "@echo off\r\necho AskPassCmd!3\r\n").unwrap();
        path
    };
    #[cfg(unix)]
    let askpass_script = {
        use std::os::unix::fs::PermissionsExt;
        let path = sbx.work_dir().join("askpass_helper.sh");
        fs::write(&path, "#!/bin/sh\nprintf '%s\\n' 'AskPassCmd!3'\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    };

    let r_ap_explicit = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-netrc",
            "--user=apuser",
            &format!("--use-askpass={}", askpass_script.display()),
            "-O",
            "ap1.out",
            &server.url("/secret"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_ap_explicit.exit_code,
        Some(0),
        "stderr: {}",
        r_ap_explicit.stderr_str()
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("ap1.out")).unwrap(),
        b"auth-secret-resource"
    );
    assert!(!r_ap_explicit.stderr_str().contains("AskPassCmd!3"));

    let r_ap_env = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-netrc",
            "--user=apuser",
            "--use-askpass",
            "-O",
            "ap2.out",
            &server.url("/secret"),
        ],
        &[(
            "WGET_ASKPASS",
            askpass_script.to_str().expect("utf8 script path"),
        )],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_ap_env.exit_code,
        Some(0),
        "stderr: {}",
        r_ap_env.stderr_str()
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("ap2.out")).unwrap(),
        b"auth-secret-resource"
    );

    let r_ap_missing = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--use-askpass",
            &server.url("/secret"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_ap_missing.exit_code, Some(2));
}

// ===========================================================================
// 4. Group D: Unified Rustls Advanced TLS Tests (real loopback + rcgen CAs!)
// ===========================================================================

#[test]
fn tls_mtls_client_cert_pem_and_der() {
    let server_ca = make_ephemeral_ca("rwget-mtls-server-ca");
    let client_ca = make_ephemeral_ca("rwget-mtls-client-ca");

    let (srv_cert, srv_key) = sign_leaf_cert(
        &server_ca,
        &["127.0.0.1"],
        10,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (cli_cert, cli_key) = sign_leaf_cert(
        &client_ca,
        &["rwget-client"],
        20,
        ExtendedKeyUsagePurpose::ClientAuth,
    );

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_roots = RootCertStore::empty();
    client_roots.add(client_ca.der().clone()).unwrap();
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
            .build()
            .expect("client verifier");

    let srv_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![srv_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
        )
        .unwrap();
    let srv = AdvancedHttpsServer::start(srv_cfg, b"mtls-authorized".to_vec());

    let sbx = Sandbox::new("tls-mtls");
    let ca_path = sbx.work_dir().join("server_ca.pem");
    fs::write(&ca_path, server_ca.pem()).unwrap();
    let cli_cert_pem = sbx.work_dir().join("client.pem");
    let cli_key_pem = sbx.work_dir().join("client.key");
    let cli_combined_pem = sbx.work_dir().join("combined.pem");
    let cli_cert_der = sbx.work_dir().join("client.der");
    let cli_key_der = sbx.work_dir().join("client.key.der");
    fs::write(&cli_cert_pem, cli_cert.pem()).unwrap();
    fs::write(&cli_key_pem, cli_key.serialize_pem()).unwrap();
    fs::write(
        &cli_combined_pem,
        format!("{}\n{}", cli_cert.pem(), cli_key.serialize_pem()),
    )
    .unwrap();
    fs::write(&cli_cert_der, cli_cert.der().as_ref()).unwrap();
    fs::write(&cli_key_der, cli_key.serialize_der()).unwrap();

    // 1. Without client certificate -> fails!
    let r_no_cert = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-t1",
            "--ca-certificate=server_ca.pem",
            &srv.url("/secret"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert!(
        matches!(r_no_cert.exit_code, Some(4) | Some(5)),
        "expected failure without client cert, got {:?}: {}",
        r_no_cert.exit_code,
        r_no_cert.stderr_str()
    );

    // 2. PEM `--certificate` + `--private-key` -> succeeds!
    let r_pem = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate=server_ca.pem",
            "--certificate=client.pem",
            "--certificate-type=PEM",
            "--private-key=client.key",
            "--private-key-type=PEM",
            "-O",
            "pem.out",
            &srv.url("/secret"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_pem.exit_code, Some(0), "stderr: {}", r_pem.stderr_str());
    assert_eq!(
        fs::read(sbx.work_dir().join("pem.out")).unwrap(),
        b"mtls-authorized"
    );

    // 3. Combined PEM `--certificate=combined.pem` (omitting `--private-key`) -> succeeds!
    let r_comb = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate=server_ca.pem",
            "--certificate=combined.pem",
            "-O",
            "comb.out",
            &srv.url("/secret"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_comb.exit_code, Some(0), "stderr: {}", r_comb.stderr_str());
    assert_eq!(
        fs::read(sbx.work_dir().join("comb.out")).unwrap(),
        b"mtls-authorized"
    );

    // 4. DER `--certificate=client.der --certificate-type=DER --private-key=client.key.der --private-key-type=DER` -> succeeds!
    let r_der = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate=server_ca.pem",
            "--certificate=client.der",
            "--certificate-type=DER",
            "--private-key=client.key.der",
            "--private-key-type=DER",
            "-O",
            "der.out",
            &srv.url("/secret"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_der.exit_code, Some(0), "stderr: {}", r_der.stderr_str());
    assert_eq!(
        fs::read(sbx.work_dir().join("der.out")).unwrap(),
        b"mtls-authorized"
    );
}

#[test]
fn tls_ca_directory_crl_file_pinnedpubkey_protocol_ciphers_and_random_file() {
    let ca = make_ephemeral_ca("rwget-adv-tls-ca");
    let (good_leaf, good_key) = sign_leaf_cert(
        &ca,
        &["127.0.0.1"],
        100,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (revoked_leaf, revoked_key) = sign_leaf_cert(
        &ca,
        &["127.0.0.1"],
        200,
        ExtendedKeyUsagePurpose::ServerAuth,
    );

    // Generate signed X.509 CRL revoking ONLY serial 200 (`revoked_leaf`).
    let crl_params = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2035, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(200u64),
            revocation_time: date_time_ymd(2021, 1, 1),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let crl = crl_params.signed_by(&ca).expect("sign CRL");

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let good_srv_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![good_leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(good_key.serialize_der())),
        )
        .unwrap();
    let rev_srv_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![revoked_leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(revoked_key.serialize_der())),
        )
        .unwrap();

    let good_srv = AdvancedHttpsServer::start(good_srv_cfg, b"tls-good-ok".to_vec());
    let rev_srv = AdvancedHttpsServer::start(rev_srv_cfg, b"tls-revoked-secret".to_vec());

    let sbx = Sandbox::new("tls-advanced");
    let ca_dir = sbx.work_dir().join("ca_dir");
    fs::create_dir_all(&ca_dir).unwrap();
    fs::write(ca_dir.join("ephemeral_ca.pem"), ca.pem()).unwrap();
    fs::write(sbx.work_dir().join("ca.pem"), ca.pem()).unwrap();
    fs::write(sbx.work_dir().join("crl.pem"), crl.pem().expect("crl pem")).unwrap();
    fs::write(sbx.work_dir().join("good_leaf.pem"), good_leaf.pem()).unwrap();
    fs::write(sbx.work_dir().join("seed.rnd"), b"entropy-compat-seed").unwrap();

    // 1. `--ca-directory=ca_dir` loads CA from directory; missing dir -> exit 3.
    let r_cadir = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-directory=ca_dir",
            "-O",
            "cadir.out",
            &good_srv.url("/ok"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_cadir.exit_code,
        Some(0),
        "stderr: {}",
        r_cadir.stderr_str()
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("cadir.out")).unwrap(),
        b"tls-good-ok"
    );
    assert_eq!(
        sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--ca-directory=missing_ca_dir",
                &good_srv.url("/ok")
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
        .exit_code,
        Some(3)
    );

    // 2. `--crl-file=crl.pem` rejects revoked cert (exit 5!) and accepts good cert (exit 0!).
    let r_revoked = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-t1",
            "--ca-certificate=ca.pem",
            "--crl-file=crl.pem",
            &rev_srv.url("/ok"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_revoked.exit_code,
        Some(5),
        "revoked cert MUST fail with SslVerifyError(5): {}",
        r_revoked.stderr_str()
    );

    let r_good_crl = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate=ca.pem",
            "--crl-file=crl.pem",
            "-O",
            "crl_good.out",
            &good_srv.url("/ok"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_good_crl.exit_code,
        Some(0),
        "non-revoked cert should pass CRL check: {}",
        r_good_crl.stderr_str()
    );

    // 3. `--pinnedpubkey`: matching sha256// -> 0, mismatched sha256// -> 5, PEM file -> 0!
    let good_pin_hash = spki_sha256_from_cert_der(good_leaf.der().as_ref()).unwrap();
    let good_pin_arg = format!(
        "--pinnedpubkey=sha256//{}",
        BASE64_STANDARD.encode(good_pin_hash)
    );
    let r_pin_ok = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate=ca.pem",
            &good_pin_arg,
            "-O",
            "pin_ok.out",
            &good_srv.url("/ok"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_pin_ok.exit_code,
        Some(0),
        "stderr: {}",
        r_pin_ok.stderr_str()
    );

    let r_pin_bad = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-t1",
            "--ca-certificate=ca.pem",
            "--pinnedpubkey=sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            &good_srv.url("/ok"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_pin_bad.exit_code,
        Some(5),
        "mismatched SPKI pin MUST exit 5: {}",
        r_pin_bad.stderr_str()
    );

    let r_pin_file = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate=ca.pem",
            "--pinnedpubkey=good_leaf.pem",
            "-O",
            "pin_file.out",
            &good_srv.url("/ok"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_pin_file.exit_code,
        Some(0),
        "PEM file pin should succeed: {}",
        r_pin_file.stderr_str()
    );

    // 4. `--secure-protocol=TLSv1_3` & `TLSv1_2` succeed; deprecated `SSLv3`/`TLSv1` -> exit 5!
    for proto in ["TLSv1_3", "TLSv1_2"] {
        let r = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--ca-certificate=ca.pem",
                &format!("--secure-protocol={proto}"),
                "-O",
                &format!("{proto}.out"),
                &good_srv.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r.exit_code, Some(0), "{proto} stderr: {}", r.stderr_str());
    }
    for deprecated in ["SSLv3", "TLSv1", "TLSv1_1"] {
        let r = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--ca-certificate=ca.pem",
                &format!("--secure-protocol={deprecated}"),
                &good_srv.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r.exit_code,
            Some(5),
            "{deprecated} must fail with SslVerifyError(5): {}",
            r.stderr_str()
        );
    }

    // 5. `--ciphers` valid Rustls/OpenSSL alias succeeds; unknown OpenSSL-only suite -> exit 5!
    let r_ciph_ok = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate=ca.pem",
            "--ciphers=TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
            "-O",
            "ciph.out",
            &good_srv.url("/ok"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_ciph_ok.exit_code,
        Some(0),
        "stderr: {}",
        r_ciph_ok.stderr_str()
    );

    let r_ciph_bad = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate=ca.pem",
            "--ciphers=RC4-SHA:DES-CBC3-SHA",
            &good_srv.url("/ok"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_ciph_bad.exit_code, Some(5));

    // 6. `--random-file` accepted when readable; missing file -> exit 3!
    let r_rf_ok = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate=ca.pem",
            "--random-file=seed.rnd",
            "-O",
            "rf.out",
            &good_srv.url("/ok"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_rf_ok.exit_code, Some(0));

    let r_rf_missing = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate=ca.pem",
            "--random-file=missing_seed.rnd",
            &good_srv.url("/ok"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_rf_missing.exit_code, Some(3));
}

// ===========================================================================
// 5. Frozen M7c Fixtures + Optional C-Wget 1.20.3 Reference Comparison
// ===========================================================================

fn run_m7c_fixture_scenarios_against(binary: &Path, label: &str, strict_warc_len: bool) {
    // 1. warc_basic_normalized
    {
        let fx = load_m7c_fixture("warc_basic_normalized");
        let sc: &M7cArchiveScenario = fx.scenario("warc_basic_uncompressed");
        let server = HttpTestServer::start([(
            "/doc.txt".to_string(),
            HttpResponse::ok_text(b"rwget-m7c-warc-payload\n".to_vec()),
        )]);
        let sbx = Sandbox::new(&format!("{label}-warc-basic"));
        let res = sbx.run_command(
            binary,
            &[
                "--no-config",
                "--no-hsts",
                "--warc-file=session",
                "--no-warc-compression",
                &server.url("/doc.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(sc.exit_code),
            "stderr: {}",
            res.stderr_str()
        );
        assert_eq!(res.stdout.is_empty(), sc.stdout_empty);
        assert_eq!(!res.stderr.is_empty(), sc.stderr_non_empty);

        let raw_warc = fs::read(sbx.work_dir().join("session.warc")).unwrap();
        let recs = if strict_warc_len {
            parse_warc_records(&raw_warc)
        } else {
            parse_warc_records_tolerant(&raw_warc)
        };
        let got_types: Vec<String> = recs
            .iter()
            .map(|r| r.header("WARC-Type").unwrap().to_string())
            .collect();
        assert_eq!(got_types, sc.expected_warc_record_types);

        let resp_rec = recs
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .unwrap();
        assert_eq!(
            resp_rec.header("WARC-Payload-Digest"),
            sc.expected_payload_sha1_base32.as_deref()
        );
        if let Some(ref f) = sc.expected_saved_file {
            let content = fs::read_to_string(sbx.work_dir().join(f)).unwrap();
            if let Some(ref exact) = sc.expected_file_exact {
                assert_eq!(&content, exact);
            }
        }
    }

    // 2. timestamping_304
    {
        let fx = load_m7c_fixture("timestamping_304");
        let sc = fx.scenario("timestamping_ims_304_keeps_file");
        let server = ProgrammableHttpServer::start(|req| {
            if req.header("if-modified-since").is_some() {
                ScriptedReply {
                    status: 304,
                    reason: "Not Modified",
                    headers: Vec::new(),
                    body: Vec::new(),
                    override_content_length: None,
                }
            } else {
                ScriptedReply::ok(b"should-not-replace".to_vec())
            }
        });
        let sbx = Sandbox::new(&format!("{label}-ts-304"));
        let target = sbx.work_dir().join("report.txt");
        fs::write(&target, b"existing-local-content").unwrap();

        let res = sbx.run_command(
            binary,
            &["--no-config", "--no-hsts", "-N", &server.url("/report.txt")],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(sc.exit_code),
            "stderr: {}",
            res.stderr_str()
        );
        assert_eq!(res.stdout.is_empty(), sc.stdout_empty);
        assert_eq!(!res.stderr.is_empty(), sc.stderr_non_empty);
        if let Some(ref hdr) = sc.expected_header_seen {
            assert!(server.requests()[0].header(hdr).is_some());
        }
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            sc.expected_file_exact.as_deref().unwrap()
        );
    }

    // 3. method_content_headers
    {
        let fx = load_m7c_fixture("method_content_headers");
        let sc_put = fx.scenario("method_put_with_save_headers");
        let sc_err = fx.scenario("content_on_error_404_saves_body_exits_8");

        let server = ProgrammableHttpServer::start(|req| match req.target.as_str() {
            "/put" => {
                let body = String::from_utf8_lossy(&req.body);
                ScriptedReply::ok(format!("put-body-ok:{body}").into_bytes())
                    .with_header("X-Echo-Method", &req.method)
            }
            "/missing" => ScriptedReply {
                status: 404,
                reason: "Not Found",
                headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
                body: b"custom-404-error-body".to_vec(),
                override_content_length: None,
            },
            _ => ScriptedReply::ok(b"other".to_vec()),
        });

        let sbx = Sandbox::new(&format!("{label}-method-hdrs"));
        let r_put = sbx.run_command(
            binary,
            &[
                "--no-config",
                "--no-hsts",
                "--method=PUT",
                "--body-data=hello=world",
                "--save-headers",
                "-O",
                "put_out.txt",
                &server.url("/put"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_put.exit_code,
            Some(sc_put.exit_code),
            "stderr: {}",
            r_put.stderr_str()
        );
        assert_eq!(
            server.requests()[0].method,
            sc_put.expected_http_method.as_deref().unwrap()
        );
        let put_text = fs::read_to_string(sbx.work_dir().join("put_out.txt")).unwrap();
        let put_lower = put_text.to_ascii_lowercase();
        for needle in &sc_put.expected_file_must_contain {
            assert!(
                put_lower.contains(&needle.to_ascii_lowercase()),
                "put_out.txt missing {needle:?}: {put_text}"
            );
        }

        let r_err = sbx.run_command(
            binary,
            &[
                "--no-config",
                "--no-hsts",
                "--content-on-error",
                "-O",
                "err_404.txt",
                &server.url("/missing"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_err.exit_code,
            Some(sc_err.exit_code),
            "stderr: {}",
            r_err.stderr_str()
        );
        assert_eq!(
            fs::read_to_string(sbx.work_dir().join("err_404.txt")).unwrap(),
            sc_err.expected_file_exact.as_deref().unwrap()
        );
    }
}

#[test]
fn frozen_m7c_fixtures_validate_and_match_rwget() {
    let all = load_all_m7c_fixtures();
    assert_eq!(all.len(), 3, "expected exactly 3 frozen M7c fixtures");
    for (filename, raw, fx) in &all {
        validate_m7c_fixture(filename, raw, fx);
    }
    run_m7c_fixture_scenarios_against(wget_exe(), "rwget-m7c", true);
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn frozen_m7c_fixtures_match_reference_c_wget() {
    let reference = require_reference_wget();
    run_m7c_fixture_scenarios_against(&reference, "cwget-m7c", false);
}

// ===========================================================================
// M8a Defect 3: `--delete-after` must NEVER delete pre-existing skipped files
// ===========================================================================

#[test]
fn delete_after_preserves_skipped_existing_files_for_timestamping_and_no_clobber() {
    // 1a. `-N --delete-after` receiving HTTP 304 Not Modified -> exit 0, file preserved
    {
        let server = ProgrammableHttpServer::start(|req| {
            if req.header("if-modified-since").is_some() {
                ScriptedReply {
                    status: 304,
                    reason: "Not Modified",
                    headers: Vec::new(),
                    body: Vec::new(),
                    override_content_length: None,
                }
            } else {
                ScriptedReply::ok(b"fresh-remote-body".to_vec())
            }
        });
        let sbx = Sandbox::new("m8a-del-after-304");
        let target = sbx.work_dir().join("report.txt");
        fs::write(&target, b"preexisting-304-content").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-N",
                "--delete-after",
                &server.url("/report.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert!(
            target.is_file(),
            "-N --delete-after with HTTP 304 must preserve pre-existing file"
        );
        assert_eq!(
            fs::read(&target).unwrap(),
            b"preexisting-304-content",
            "pre-existing file content must be untouched"
        );
        assert_eq!(server.requests().len(), 1);
        assert!(server.requests()[0].header("if-modified-since").is_some());
    }

    // 1b. `-N --no-if-modified-since --delete-after` skipping via HEAD timestamp match
    {
        let old_http_date = "Mon, 01 Jan 2024 00:00:00 GMT";
        let payload = b"preexisting-head-match";
        let server = ProgrammableHttpServer::start(move |_req| {
            ScriptedReply::ok(payload.to_vec()).with_header("Last-Modified", old_http_date)
        });
        let sbx = Sandbox::new("m8a-del-after-head-ts");
        let target = sbx.work_dir().join("doc.txt");
        fs::write(&target, payload).unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-N",
                "--no-if-modified-since",
                "--delete-after",
                &server.url("/doc.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert!(
            target.is_file(),
            "-N --no-if-modified-since --delete-after must preserve HEAD-matched local file"
        );
        assert_eq!(fs::read(&target).unwrap(), payload);
        let reqs = server.requests();
        assert_eq!(reqs.len(), 1, "should only issue HEAD probe, not GET");
        assert_eq!(reqs[0].method, "HEAD");
    }

    // 1c. `-nc --delete-after` default filename -> exit 0, zero requests, file preserved
    {
        let server =
            ProgrammableHttpServer::start(|_req| ScriptedReply::ok(b"remote-data".to_vec()));
        let sbx = Sandbox::new("m8a-del-after-nc-default");
        let target = sbx.work_dir().join("keep.txt");
        fs::write(&target, b"preexisting-nc-default").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-nc",
                "--delete-after",
                &server.url("/keep.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert!(
            target.is_file(),
            "-nc --delete-after must preserve pre-existing default file"
        );
        assert_eq!(fs::read(&target).unwrap(), b"preexisting-nc-default");
        assert!(
            server.requests().is_empty(),
            "-nc pre-flight skip must not contact server"
        );
    }

    // 1d. `-nc --delete-after -O existing.bin` -> exit 0, zero requests, file preserved
    {
        let server =
            ProgrammableHttpServer::start(|_req| ScriptedReply::ok(b"remote-data".to_vec()));
        let sbx = Sandbox::new("m8a-del-after-nc-output-doc");
        let target = sbx.work_dir().join("existing.bin");
        fs::write(&target, b"preexisting-o-file").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-nc",
                "--delete-after",
                "-O",
                "existing.bin",
                &server.url("/anything.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert!(
            target.is_file(),
            "-nc --delete-after -O FILE must preserve pre-existing target file"
        );
        assert_eq!(fs::read(&target).unwrap(), b"preexisting-o-file");
        assert!(server.requests().is_empty());
    }

    // 1e. Post-header `-nc --content-disposition --delete-after` -> file preserved
    {
        let server = ProgrammableHttpServer::start(|_req| {
            ScriptedReply::ok(b"remote-cd-body".to_vec()).with_header(
                "Content-Disposition",
                r#"attachment; filename="cd_kept.txt""#,
            )
        });
        let sbx = Sandbox::new("m8a-del-after-nc-cd");
        let target = sbx.work_dir().join("cd_kept.txt");
        fs::write(&target, b"preexisting-cd-file").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-nc",
                "--content-disposition",
                "--delete-after",
                &server.url("/download?id=42"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert!(
            target.is_file(),
            "-nc --content-disposition --delete-after must preserve pre-existing target file"
        );
        assert_eq!(fs::read(&target).unwrap(), b"preexisting-cd-file");
    }

    // 1f. Post-header `-nc -E --delete-after` -> file preserved
    {
        let server = ProgrammableHttpServer::start(|_req| ScriptedReply {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "text/html".to_string())],
            body: b"<html><body>remote</body></html>".to_vec(),
            override_content_length: None,
        });
        let sbx = Sandbox::new("m8a-del-after-nc-adjust-ext");
        let target = sbx.work_dir().join("page.html");
        fs::write(&target, b"<html>preexisting-page</html>").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-nc",
                "-E",
                "--delete-after",
                &server.url("/page"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert!(
            target.is_file(),
            "-nc -E --delete-after must preserve pre-existing adjusted-extension file"
        );
        assert_eq!(fs::read(&target).unwrap(), b"<html>preexisting-page</html>");
    }

    // 1g. Normal `--delete-after` on newly downloaded file MUST delete it cleanly
    {
        let server = ProgrammableHttpServer::start(|_req| ScriptedReply::ok(b"ephemeral".to_vec()));
        let sbx = Sandbox::new("m8a-del-after-new-file");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--delete-after",
                &server.url("/ephemeral.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert!(
            !sbx.work_dir().join("ephemeral.txt").exists(),
            "--delete-after must delete newly downloaded file"
        );
        assert!(res.work_files.is_empty());
    }
}

fn verify_delete_after_304_parity_on_exe(exe: &Path, label: &str) {
    let server = ProgrammableHttpServer::start(|req| {
        if req.header("if-modified-since").is_some() {
            ScriptedReply {
                status: 304,
                reason: "Not Modified",
                headers: Vec::new(),
                body: Vec::new(),
                override_content_length: None,
            }
        } else {
            ScriptedReply::ok(b"remote-replacement".to_vec())
        }
    });
    let sbx = Sandbox::new(&format!("{label}-del-after-304"));
    let target = sbx.work_dir().join("existing.txt");
    fs::write(&target, b"local-preserved-304").unwrap();

    let res = sbx.run_command(
        exe,
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-N",
            "--delete-after",
            &server.url("/existing.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res.exit_code,
        Some(0),
        "{label} -N --delete-after 304 stderr: {}",
        res.stderr_str()
    );
    assert!(
        target.is_file(),
        "{label}: -N --delete-after with HTTP 304 must preserve existing file"
    );
    assert_eq!(fs::read(&target).unwrap(), b"local-preserved-304");
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn delete_after_304_timestamping_matches_reference_c_wget() {
    let reference = require_reference_wget();
    let bin_sbx = Sandbox::new("m8a-del-after-ref-bin");
    let copied_ref = bin_sbx.prepare_reference_binary(&reference);

    verify_delete_after_304_parity_on_exe(&copied_ref, "cwget");
    verify_delete_after_304_parity_on_exe(wget_exe(), "rwget");
}

// ===========================================================================
// M8b Defect 5: `--method=HEAD` and HTTP `204` / `304` bodiless response semantics
// ===========================================================================

fn verify_md5_digest_head_auth(
    header: &str,
    expected_method: &str,
    expected_user: &str,
    expected_pass: &str,
    expected_realm: &str,
    expected_nonce: &str,
    expected_uri: &str,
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
    let md5_hex = |s: &str| -> String {
        Md5::digest(s.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let ha1 = md5_hex(&format!("{expected_user}:{expected_realm}:{expected_pass}"));
    let ha2 = md5_hex(&format!("{expected_method}:{expected_uri}"));
    let expected = if map.get("qop").map(String::as_str) == Some("auth") {
        let (Some(nc), Some(cnonce)) = (map.get("nc"), map.get("cnonce")) else {
            return false;
        };
        md5_hex(&format!("{ha1}:{expected_nonce}:{nc}:{cnonce}:auth:{ha2}"))
    } else {
        md5_hex(&format!("{ha1}:{expected_nonce}:{ha2}"))
    };
    map.get("response").map(String::as_str) == Some(expected.as_str())
}

#[test]
fn method_head_bodiless_200_default_stdout_and_output_file_no_retries() {
    let server = ProgrammableHttpServer::start(|req| match req.target.as_str() {
        "/len10.txt" => ScriptedReply::ok(b"0123456789".to_vec()),
        "/len1024.bin" => ScriptedReply::ok(vec![b'X'; 1024]),
        "/gzipped.txt" => {
            ScriptedReply::ok(b"0123456789".to_vec()).with_header("Content-Encoding", "gzip")
        }
        "/second.txt" => ScriptedReply::ok(b"abcdefghij".to_vec()),
        _ => ScriptedReply::ok(b"fallback10".to_vec()),
    });

    // 1a. Exact audit scenario: `--method=HEAD URL` against 200 OK with Content-Length: 10
    // (default tries=20 with `--waitretry=0` so pre-fix retries fail fast and deterministically).
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-len10");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                &server.url("/len10.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(
            res.exit_code,
            Some(0),
            "HEAD 200 Content-Length: 10 must exit 0; stderr: {}",
            res.stderr_str()
        );
        assert_eq!(
            reqs.len(),
            1,
            "HEAD 200 must send exactly 1 request with zero retries, saw {}",
            reqs.len()
        );
        assert_eq!(reqs[0].method, "HEAD");
        assert!(res.stdout.is_empty(), "stdout must be empty");
        assert!(
            res.work_files.is_empty(),
            "HEAD must create NO files, found: {:?}",
            res.work_files
        );
        assert!(
            !res.stderr_str().contains("0%"),
            "HEAD summary must never report 0%: {}",
            res.stderr_str()
        );
    }

    // 1b. `--method=HEAD URL` against 200 OK with Content-Length: 1024
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-len1024");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                &server.url("/len1024.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "HEAD");
        assert!(res.stdout.is_empty());
        assert!(res.work_files.is_empty());
    }

    // 1c. `--method=HEAD --compression=auto` against 200 OK with Content-Encoding: gzip + Content-Length: 10
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-gzip");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                "--method=HEAD",
                &server.url("/gzipped.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(
            res.exit_code,
            Some(0),
            "HEAD with Content-Encoding: gzip must not try to gunzip 0-byte body; stderr: {}",
            res.stderr_str()
        );
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "HEAD");
        assert!(res.stdout.is_empty());
        assert!(res.work_files.is_empty());
    }

    // 1d. `--method=HEAD -O - URL` against 200 OK with Content-Length: 10
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-stdout");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                "-O",
                "-",
                &server.url("/len10.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "HEAD");
        assert!(res.stdout.is_empty(), "HEAD -O - must emit empty stdout");
        assert!(res.work_files.is_empty(), "HEAD -O - must create NO files");
    }

    // 1e. `--method=HEAD -O new_out.txt` creates NO file; pre-existing `-O existing.txt` preserved untouched
    {
        let sbx = Sandbox::new("m8b-head-output-file");
        let existing = sbx.work_dir().join("existing.txt");
        fs::write(&existing, b"preserve-me-intact").unwrap();

        let r_new = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                "-O",
                "new_out.txt",
                &server.url("/len10.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r_new.exit_code, Some(0), "stderr: {}", r_new.stderr_str());
        assert!(
            !sbx.work_dir().join("new_out.txt").exists(),
            "HEAD -O new_out.txt must NOT create output file"
        );

        let r_exist = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                "-O",
                "existing.txt",
                &server.url("/len10.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_exist.exit_code,
            Some(0),
            "stderr: {}",
            r_exist.stderr_str()
        );
        assert_eq!(
            fs::read(&existing).unwrap(),
            b"preserve-me-intact",
            "HEAD -O existing.txt must NOT truncate or overwrite pre-existing file"
        );
    }

    // 1f. Multi-URL `--method=HEAD -O multi.txt URL1 URL2` creates NO file & preserves pre-existing
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-multi-output-file");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                "-O",
                "multi.txt",
                &server.url("/len10.txt"),
                &server.url("/second.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(reqs.len(), 2);
        assert!(reqs.iter().all(|r| r.method == "HEAD"));
        assert!(
            !sbx.work_dir().join("multi.txt").exists(),
            "multi-URL HEAD -O multi.txt must NOT create output file"
        );

        let existing = sbx.work_dir().join("keep_multi.txt");
        fs::write(&existing, b"keep-multi-content").unwrap();
        let res2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                "-O",
                "keep_multi.txt",
                &server.url("/len10.txt"),
                &server.url("/second.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res2.exit_code, Some(0), "stderr: {}", res2.stderr_str());
        assert_eq!(fs::read(&existing).unwrap(), b"keep-multi-content");
    }
}

#[test]
fn method_head_combinations_spider_headers_redirects_auth_warc_errors_and_timestamping() {
    let basic_expected = format!("Basic {}", BASE64_STANDARD.encode("alice:HeadPass1!"));
    let server = ProgrammableHttpServer::start({
        let basic_expected = basic_expected.clone();
        move |req| match req.target.as_str() {
            "/ok" => ScriptedReply::ok(b"0123456789".to_vec())
                .with_header("X-Head-Marker", "Observed-OK")
                .with_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT"),
            "/err405" => ScriptedReply {
                status: 405,
                reason: "Method Not Allowed",
                headers: vec![("Allow".to_string(), "GET".to_string())],
                body: vec![b'E'; 128],
                override_content_length: None,
            },
            "/err501" => ScriptedReply {
                status: 501,
                reason: "Not Implemented",
                headers: Vec::new(),
                body: vec![b'E'; 128],
                override_content_length: None,
            },
            "/redir" => ScriptedReply {
                status: 302,
                reason: "Found",
                headers: vec![("Location".to_string(), "/ok".to_string())],
                body: vec![b'R'; 500],
                override_content_length: Some(500),
            },
            "/auth-basic" => {
                if req.header("authorization") == Some(basic_expected.as_str()) {
                    ScriptedReply::ok(b"0123456789".to_vec())
                } else {
                    ScriptedReply {
                        status: 401,
                        reason: "Unauthorized",
                        headers: vec![(
                            "WWW-Authenticate".to_string(),
                            r#"Basic realm="HeadZone""#.to_string(),
                        )],
                        body: vec![b'A'; 200],
                        override_content_length: Some(200),
                    }
                }
            }
            "/auth-digest" => {
                if let Some(auth_hdr) = req.header("authorization") {
                    if verify_md5_digest_head_auth(
                        auth_hdr,
                        "HEAD",
                        "alice",
                        "HeadPass1!",
                        "DigestHeadZone",
                        "headnonce42",
                        "/auth-digest",
                    ) {
                        return ScriptedReply::ok(b"0123456789".to_vec());
                    }
                }
                ScriptedReply {
                    status: 401,
                    reason: "Unauthorized",
                    headers: vec![(
                        "WWW-Authenticate".to_string(),
                        r#"Digest realm="DigestHeadZone", nonce="headnonce42", qop="auth", algorithm=MD5"#
                            .to_string(),
                    )],
                    body: vec![b'D'; 200],
                    override_content_length: Some(200),
                }
            }
            "/err404" => ScriptedReply {
                status: 404,
                reason: "Not Found",
                headers: vec![
                    ("Content-Type".to_string(), "text/plain".to_string()),
                    ("Content-Encoding".to_string(), "gzip".to_string()),
                ],
                body: vec![b'N'; 500],
                override_content_length: Some(500),
            },
            "/err401-hard" => ScriptedReply {
                status: 401,
                reason: "Unauthorized",
                headers: vec![
                    (
                        "WWW-Authenticate".to_string(),
                        r#"Basic realm="Locked""#.to_string(),
                    ),
                    ("Content-Encoding".to_string(), "gzip".to_string()),
                ],
                body: vec![b'U'; 500],
                override_content_length: Some(500),
            },
            _ => ScriptedReply::ok(b"0123456789".to_vec()),
        }
    });

    // 2a. `--method=HEAD --spider` on 200 -> 1 request, exit 0, no file
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-spider-200");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--spider",
                "--method=HEAD",
                &server.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "HEAD");
        assert!(res.work_files.is_empty());
    }

    // 2b. `--method=HEAD --spider` on 405 & 501 -> exit 8 after ONLY 1 request (no duplicate HEAD!)
    for path in ["/err405", "/err501"] {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-spider-405-501");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--spider",
                "--method=HEAD",
                &server.url(path),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(
            res.exit_code,
            Some(8),
            "--spider --method=HEAD on {path} must exit 8; stderr: {}",
            res.stderr_str()
        );
        assert_eq!(
            reqs.len(),
            1,
            "--spider --method=HEAD on {path} must send ONLY 1 HEAD request, saw {}",
            reqs.len()
        );
        assert_eq!(reqs[0].method, "HEAD");
        assert!(res.work_files.is_empty());
    }

    // 2c. `--method=HEAD -S` -> response headers printed to stderr, exit 0, no file
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-server-response");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                "-S",
                &server.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(reqs.len(), 1);
        let stderr = res.stderr_str();
        assert!(
            stderr.contains("HTTP/1.1 200 OK"),
            "expected status line in -S output: {stderr}"
        );
        assert!(
            stderr
                .to_ascii_lowercase()
                .contains("x-head-marker: observed-ok"),
            "expected response header in -S output: {stderr}"
        );
        assert!(res.stdout.is_empty());
        assert!(res.work_files.is_empty());
    }

    // 2d. `--method=HEAD --save-headers` (default & `-O -`) -> 1 request, exit 0, NO file, empty stdout
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-save-headers");
        let r1 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                "--save-headers",
                &server.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r1.exit_code, Some(0), "stderr: {}", r1.stderr_str());
        assert!(r1.stdout.is_empty());
        assert!(
            r1.work_files.is_empty(),
            "HEAD --save-headers must create NO file, found: {:?}",
            r1.work_files
        );

        let r2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                "--save-headers",
                "-O",
                "-",
                &server.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r2.exit_code, Some(0), "stderr: {}", r2.stderr_str());
        assert!(r2.stdout.is_empty());
        assert!(r2.work_files.is_empty());
        assert_eq!(server.requests()[before..].len(), 2);
    }

    // 2e. `--method=HEAD` redirects: 302 (Content-Length: 500) -> 200 (Content-Length: 10), both HEAD
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-redirect");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                &server.url("/redir"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(reqs.len(), 2, "expected 302 hop + 200 hop");
        assert_eq!(reqs[0].method, "HEAD");
        assert_eq!(reqs[0].target, "/redir");
        assert_eq!(reqs[1].method, "HEAD");
        assert_eq!(reqs[1].target, "/ok");
        assert!(res.stdout.is_empty());
        assert!(res.work_files.is_empty());
    }

    // 2f. `--method=HEAD` with 401 Basic & Digest auth -> authenticated HEAD -> 200, exit 0, no file
    for path in ["/auth-basic", "/auth-digest"] {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-auth");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--http-user=alice",
                "--http-password=HeadPass1!",
                "--method=HEAD",
                &server.url(path),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(
            res.exit_code,
            Some(0),
            "HEAD auth on {path} failed; stderr: {}",
            res.stderr_str()
        );
        assert_eq!(
            reqs.len(),
            2,
            "expected 401 challenge + authenticated HEAD on {path}"
        );
        assert_eq!(reqs[0].method, "HEAD");
        assert_eq!(reqs[1].method, "HEAD");
        assert!(reqs[1].header("authorization").is_some());
        assert!(res.stdout.is_empty());
        assert!(res.work_files.is_empty());
    }

    // 2g. `--method=HEAD --warc-file` (uncompressed `.warc` AND compressed `.warc.gz`):
    //     MUST NOT fail `--spider` + `--warc-file` conflict; records HEAD request + headers-only
    //     response (0-byte HTTP payload), creates NO download file, exits 0!
    {
        let sbx = Sandbox::new("m8b-head-warc-plain");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                "--warc-file=head_arc",
                "--no-warc-compression",
                &server.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert!(
            !sbx.work_dir().join("ok").exists(),
            "HEAD --warc-file must NOT create downloaded file"
        );
        let warc_path = sbx.work_dir().join("head_arc.warc");
        assert!(warc_path.is_file());
        assert_eq!(
            res.work_files.len(),
            1,
            "only head_arc.warc should exist, found: {:?}",
            res.work_files
        );

        let records = parse_warc_records(&fs::read(&warc_path).unwrap());
        let req_rec = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("request"))
            .expect("HEAD WARC request record");
        assert!(
            String::from_utf8_lossy(&req_rec.body).starts_with("HEAD /ok HTTP/1.1\r\n"),
            "expected HEAD request line in WARC: {:?}",
            String::from_utf8_lossy(&req_rec.body)
        );
        let resp_rec = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("HEAD WARC response record");
        let resp_text = String::from_utf8_lossy(&resp_rec.body);
        assert!(resp_text.starts_with("HTTP/1.1 200 OK\r\n"));
        let sep = resp_rec
            .body
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator in WARC response");
        assert_eq!(
            resp_rec.body[sep + 4..].len(),
            0,
            "HEAD WARC response must have 0-byte HTTP payload"
        );
    }
    {
        let sbx = Sandbox::new("m8b-head-warc-gz");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=HEAD",
                "--warc-file=head_arc_gz",
                &server.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(res.work_files.len(), 1);
        let gz_bytes = fs::read(sbx.work_dir().join("head_arc_gz.warc.gz")).unwrap();
        let records = parse_warc_records(&decompress_multimember_gzip(&gz_bytes));
        let req_rec = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("request"))
            .expect("HEAD compressed WARC request");
        assert!(String::from_utf8_lossy(&req_rec.body).starts_with("HEAD /ok HTTP/1.1\r\n"));
        let resp_rec = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("HEAD compressed WARC response");
        let sep = resp_rec
            .body
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        assert_eq!(resp_rec.body[sep + 4..].len(), 0);
    }

    // 2h. `--method=HEAD --content-on-error --compression=auto` on 404 (exit 8) & 401 (exit 6):
    //     1 request each, NO file created, no EOF/gzip errors!
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-coe-404");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                "--content-on-error",
                "--method=HEAD",
                &server.url("/err404"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.stderr_str());
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "HEAD");
        assert!(res.work_files.is_empty());
    }
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-coe-401");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                "--content-on-error",
                "--method=HEAD",
                &server.url("/err401-hard"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(6), "stderr: {}", res.stderr_str());
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "HEAD");
        assert!(res.work_files.is_empty());
    }

    // 2i. `-N --no-if-modified-since --method=HEAD` with pre-existing local file:
    //     ONLY 1 HEAD request (no duplicate timestamp probe!), exit 0, preserves existing file!
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-timestamping");
        let target = sbx.work_dir().join("ok");
        fs::write(&target, b"local-older-content").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "-N",
                "--no-if-modified-since",
                "--method=HEAD",
                &server.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            reqs.len(),
            1,
            "-N --no-if-modified-since --method=HEAD must send ONLY 1 HEAD request, saw {}",
            reqs.len()
        );
        assert_eq!(reqs[0].method, "HEAD");
        assert_eq!(fs::read(&target).unwrap(), b"local-older-content");
    }

    // 2j. `-nc --method=HEAD` with pre-existing local file: sends 1 HEAD, exit 0, preserves file!
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-nc");
        let target = sbx.work_dir().join("ok");
        fs::write(&target, b"local-nc-content").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "-nc",
                "--method=HEAD",
                &server.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            reqs.len(),
            1,
            "-nc --method=HEAD must still send HEAD probe instead of pre-flight skip"
        );
        assert_eq!(reqs[0].method, "HEAD");
        assert_eq!(fs::read(&target).unwrap(), b"local-nc-content");
    }

    // 2k. `-P fresh_subdir --method=HEAD`: sends 1 HEAD, exit 0, does NOT create `fresh_subdir`!
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-head-dir-prefix");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "-P",
                "fresh_subdir",
                "--method=HEAD",
                &server.url("/ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        assert!(
            !sbx.work_dir().join("fresh_subdir").exists(),
            "-P subdir must NOT be created for --method=HEAD"
        );
    }
}

#[test]
fn http_204_no_content_bodiless_file_stdout_warc_and_multi_url_concat() {
    let server = ProgrammableHttpServer::start(|req| match req.target.as_str() {
        "/std204" => ScriptedReply {
            status: 204,
            reason: "No Content",
            headers: Vec::new(),
            body: Vec::new(),
            override_content_length: None,
        },
        "/bogus204" => ScriptedReply {
            status: 204,
            reason: "No Content",
            headers: vec![("Content-Encoding".to_string(), "gzip".to_string())],
            body: Vec::new(),
            override_content_length: Some(10),
        },
        "/ok200" => ScriptedReply::ok(b"hello-200".to_vec()),
        _ => ScriptedReply::ok(b"other".to_vec()),
    });

    // 3a. Standard `204 No Content` in file mode -> 1 request, exit 0, NO file created!
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-204-std");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                &server.url("/std204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        assert!(res.stdout.is_empty());
        assert!(
            res.work_files.is_empty(),
            "204 No Content must create NO file, found: {:?}",
            res.work_files
        );
    }

    // 3b. Bogus `204` with `Content-Length: 10` + `Content-Encoding: gzip` under `--compression=auto`:
    //     file mode, `-O new.txt`, `-O existing.txt`, `-O -`, `--save-headers` -> 1 req, exit 0, NO file, empty stdout!
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-204-bogus-file");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                &server.url("/bogus204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        assert!(res.work_files.is_empty());
    }
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-204-bogus-stdout");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                "-O",
                "-",
                &server.url("/bogus204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        assert!(res.stdout.is_empty(), "204 -O - must emit empty stdout");
        assert!(res.work_files.is_empty());
    }
    {
        let sbx = Sandbox::new("m8b-204-output-file");
        let existing = sbx.work_dir().join("existing204.txt");
        fs::write(&existing, b"keep-existing-204").unwrap();

        let r_new = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                "-O",
                "new204.txt",
                &server.url("/bogus204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r_new.exit_code, Some(0), "stderr: {}", r_new.stderr_str());
        assert!(!sbx.work_dir().join("new204.txt").exists());

        let r_ex = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                "-O",
                "existing204.txt",
                &server.url("/bogus204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r_ex.exit_code, Some(0), "stderr: {}", r_ex.stderr_str());
        assert_eq!(fs::read(&existing).unwrap(), b"keep-existing-204");
    }

    // 3c. `204` with `--warc-file` -> exit 0, NO download file, headers-only WARC response flushed!
    {
        let sbx = Sandbox::new("m8b-204-warc");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--warc-file=arc204",
                "--no-warc-compression",
                &server.url("/bogus204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(res.work_files.len(), 1);
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("arc204.warc")).unwrap());
        let resp_rec = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("204 WARC response record");
        assert!(String::from_utf8_lossy(&resp_rec.body).starts_with("HTTP/1.1 204 No Content\r\n"));
        let sep = resp_rec
            .body
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        assert_eq!(resp_rec.body[sep + 4..].len(), 0);
    }

    // 3d. `--method=DELETE` returning `204 No Content` with `Content-Length: 10`
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-delete-204");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--method=DELETE",
                &server.url("/bogus204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "DELETE");
        assert!(res.work_files.is_empty());
    }

    // 3e. Multi-URL `-O FILE` when ALL URLs return `204`: exit 0, NO file created / existing untouched!
    {
        let sbx = Sandbox::new("m8b-204-multi-all");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "-O",
                "all_204.txt",
                &server.url("/std204"),
                &server.url("/bogus204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert!(
            !sbx.work_dir().join("all_204.txt").exists(),
            "all-204 multi-URL -O must NOT create an empty output file"
        );

        let keep = sbx.work_dir().join("keep_all_204.txt");
        fs::write(&keep, b"untouched-multi-204").unwrap();
        let res2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "-O",
                "keep_all_204.txt",
                &server.url("/std204"),
                &server.url("/bogus204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res2.exit_code, Some(0), "stderr: {}", res2.stderr_str());
        assert_eq!(fs::read(&keep).unwrap(), b"untouched-multi-204");
    }

    // 3f. Multi-URL `-O FILE` mixing `204` + `200`: no FileIoError, writes only the `200` body!
    {
        let sbx = Sandbox::new("m8b-204-multi-mixed");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "-O",
                "mixed.txt",
                &server.url("/std204"),
                &server.url("/ok200"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("mixed.txt")).unwrap(),
            b"hello-200"
        );
    }

    // 3g. `GET 204 No Content` with `--save-headers` (file and `-O -` stdout):
    //     bodiless 204 exits 0, creates NO file, and emits empty stdout!
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8d-204-save-headers");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--save-headers",
                &server.url("/std204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        assert!(res.stdout.is_empty());
        assert!(
            res.work_files.is_empty(),
            "204 --save-headers must not create a file, found: {:?}",
            res.work_files
        );

        let before2 = server.requests().len();
        let res_stdout = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--save-headers",
                "-O",
                "-",
                &server.url("/bogus204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_stdout.exit_code,
            Some(0),
            "stderr: {}",
            res_stdout.stderr_str()
        );
        assert_eq!(server.requests()[before2..].len(), 1);
        assert!(res_stdout.stdout.is_empty());
        assert!(res_stdout.work_files.is_empty());
    }
}

#[test]
fn http_304_not_modified_with_and_without_timestamping_bodiless() {
    let server = ProgrammableHttpServer::start(|req| match req.target.as_str() {
        "/std304.txt" => ScriptedReply {
            status: 304,
            reason: "Not Modified",
            headers: vec![("ETag".to_string(), "\"v1\"".to_string())],
            body: Vec::new(),
            override_content_length: None,
        },
        _ => ScriptedReply {
            status: 304,
            reason: "Not Modified",
            headers: vec![
                ("ETag".to_string(), "\"v1\"".to_string()),
                ("Content-Encoding".to_string(), "gzip".to_string()),
            ],
            body: Vec::new(),
            override_content_length: Some(10),
        },
    });

    // 4a. With `-N`: exit 0, existing file preserved, 1 request, WARC headers-only response flushed!
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-304-with-n");
        let target = sbx.work_dir().join("item.txt");
        fs::write(&target, b"existing-local-v1").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                "-N",
                "--warc-file=arc304_ts",
                "--no-warc-compression",
                &server.url("/item.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        assert_eq!(fs::read(&target).unwrap(), b"existing-local-v1");

        let records = parse_warc_records(&fs::read(sbx.work_dir().join("arc304_ts.warc")).unwrap());
        let resp_rec = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("304 -N WARC response record");
        assert!(
            String::from_utf8_lossy(&resp_rec.body).starts_with("HTTP/1.1 304 Not Modified\r\n")
        );
        let sep = resp_rec
            .body
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        assert_eq!(resp_rec.body[sep + 4..].len(), 0);
    }

    // 4b. Without `-N` (`--header=If-None-Match: "v1"`, with Content-Length: 10 + Content-Encoding: gzip):
    //     plain, `--content-on-error`, `--content-on-error -O -`, and `--warc-file`:
    //     ALL must exit 8 (ServerError), 1 request, NO file created, empty stdout, zero EOF/gzip errors!
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-304-no-n-plain");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                r#"--header=If-None-Match: "v1""#,
                &server.url("/item.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        assert!(res.stdout.is_empty());
        assert!(res.work_files.is_empty());
    }
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-304-no-n-coe");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                "--content-on-error",
                r#"--header=If-None-Match: "v1""#,
                &server.url("/item.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(8),
            "304 without -N under --content-on-error must exit 8; stderr: {}",
            res.stderr_str()
        );
        assert_eq!(server.requests()[before..].len(), 1);
        assert!(res.stdout.is_empty());
        assert!(
            res.work_files.is_empty(),
            "304 without -N under --content-on-error must create NO file, found: {:?}",
            res.work_files
        );
        assert!(
            !res.stderr_str().contains("Saving to:"),
            "304 without -N must not attempt to save a body: {}",
            res.stderr_str()
        );
    }
    {
        // Standard 304 (no Content-Length / no Content-Encoding) under --content-on-error:
        // must STILL exit 8 and create NO file (and preserve any pre-existing `-O` file)!
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-304-std-no-n-coe");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--content-on-error",
                r#"--header=If-None-Match: "v1""#,
                &server.url("/std304.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        assert!(res.stdout.is_empty());
        assert!(
            res.work_files.is_empty(),
            "standard 304 under --content-on-error must create NO file, found: {:?}",
            res.work_files
        );

        let keep = sbx.work_dir().join("existing304.txt");
        fs::write(&keep, b"preserve-on-304-coe").unwrap();
        let res2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--content-on-error",
                "-O",
                "existing304.txt",
                r#"--header=If-None-Match: "v1""#,
                &server.url("/std304.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res2.exit_code, Some(8), "stderr: {}", res2.stderr_str());
        assert_eq!(fs::read(&keep).unwrap(), b"preserve-on-304-coe");
    }
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-304-no-n-coe-stdout");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                "--content-on-error",
                "-O",
                "-",
                r#"--header=If-None-Match: "v1""#,
                &server.url("/item.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        assert!(res.stdout.is_empty());
        assert!(res.work_files.is_empty());
    }
    {
        let before = server.requests().len();
        let sbx = Sandbox::new("m8b-304-no-n-warc");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--waitretry=0",
                "--compression=auto",
                "--content-on-error",
                "--warc-file=arc304_err",
                "--no-warc-compression",
                r#"--header=If-None-Match: "v1""#,
                &server.url("/item.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        assert_eq!(res.work_files.len(), 1);
        let records =
            parse_warc_records(&fs::read(sbx.work_dir().join("arc304_err.warc")).unwrap());
        let resp_rec = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("304 non--N WARC response record");
        assert!(
            String::from_utf8_lossy(&resp_rec.body).starts_with("HTTP/1.1 304 Not Modified\r\n")
        );
        let sep = resp_rec
            .body
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        assert_eq!(resp_rec.body[sep + 4..].len(), 0);
    }
}

fn verify_bodiless_head_204_304_parity_on_exe(exe: &Path, label: &str) {
    let server = ProgrammableHttpServer::start(|req| match req.target.as_str() {
        "/head10.txt" => ScriptedReply::ok(b"0123456789".to_vec()),
        "/no_content" => ScriptedReply {
            status: 204,
            reason: "No Content",
            headers: Vec::new(),
            body: Vec::new(),
            override_content_length: None,
        },
        "/not_modified" => ScriptedReply {
            status: 304,
            reason: "Not Modified",
            headers: vec![("ETag".to_string(), "\"v1\"".to_string())],
            body: Vec::new(),
            override_content_length: None,
        },
        _ => ScriptedReply::ok(b"other".to_vec()),
    });

    // 1. `--method=HEAD` (200 OK with Content-Length: 10)
    {
        let before = server.requests().len();
        let sbx = Sandbox::new(&format!("{label}-bodiless-head"));
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--method=HEAD",
                &server.url("/head10.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(
            res.exit_code,
            Some(0),
            "{label} HEAD stderr: {}",
            res.stderr_str()
        );
        assert_eq!(reqs.len(), 1, "{label} HEAD request count");
        assert_eq!(reqs[0].method, "HEAD");
        assert!(res.stdout.is_empty(), "{label} HEAD stdout must be empty");
        assert!(
            res.work_files.is_empty(),
            "{label} HEAD created files: {:?}",
            res.work_files
        );
    }

    // 2. `--method=HEAD -O -`
    {
        let before = server.requests().len();
        let sbx = Sandbox::new(&format!("{label}-bodiless-head-stdout"));
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--method=HEAD",
                "-O",
                "-",
                &server.url("/head10.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(
            res.exit_code,
            Some(0),
            "{label} HEAD -O - stderr: {}",
            res.stderr_str()
        );
        assert_eq!(reqs.len(), 1, "{label} HEAD -O - request count");
        assert_eq!(reqs[0].method, "HEAD");
        assert!(
            res.stdout.is_empty(),
            "{label} HEAD -O - stdout must be empty"
        );
        assert!(
            res.work_files.is_empty(),
            "{label} HEAD -O - created files: {:?}",
            res.work_files
        );
    }

    // 3. `--method=HEAD --save-headers`
    {
        let before = server.requests().len();
        let sbx = Sandbox::new(&format!("{label}-bodiless-head-save-headers"));
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--method=HEAD",
                "--save-headers",
                &server.url("/head10.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(
            res.exit_code,
            Some(0),
            "{label} HEAD --save-headers stderr: {}",
            res.stderr_str()
        );
        assert_eq!(reqs.len(), 1, "{label} HEAD --save-headers request count");
        assert_eq!(reqs[0].method, "HEAD");
        assert!(
            res.stdout.is_empty(),
            "{label} HEAD --save-headers stdout must be empty"
        );
        assert!(
            res.work_files.is_empty(),
            "{label} HEAD --save-headers created files: {:?}",
            res.work_files
        );
    }

    // 4. `GET 204 No Content`
    {
        let before = server.requests().len();
        let sbx = Sandbox::new(&format!("{label}-bodiless-get-204"));
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                &server.url("/no_content"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(
            res.exit_code,
            Some(0),
            "{label} GET 204 stderr: {}",
            res.stderr_str()
        );
        assert_eq!(reqs.len(), 1, "{label} GET 204 request count");
        assert_eq!(reqs[0].method, "GET");
        assert!(
            res.stdout.is_empty(),
            "{label} GET 204 stdout must be empty"
        );
        assert!(
            res.work_files.is_empty(),
            "{label} GET 204 created files: {:?}",
            res.work_files
        );
    }

    // 5. `GET 304 Not Modified` (without `-N`)
    {
        let before = server.requests().len();
        let sbx = Sandbox::new(&format!("{label}-bodiless-get-304"));
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                r#"--header=If-None-Match: "v1""#,
                &server.url("/not_modified"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let reqs = &server.requests()[before..];
        assert_eq!(
            res.exit_code,
            Some(8),
            "{label} GET 304 stderr: {}",
            res.stderr_str()
        );
        assert_eq!(reqs.len(), 1, "{label} GET 304 request count");
        assert_eq!(reqs[0].method, "GET");
        assert!(
            res.stdout.is_empty(),
            "{label} GET 304 stdout must be empty"
        );
        assert!(
            res.work_files.is_empty(),
            "{label} GET 304 created files: {:?}",
            res.work_files
        );
    }
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn bodiless_head_204_304_matches_reference_c_wget() {
    let reference = require_reference_wget();
    let bin_sbx = Sandbox::new("m8b-bodiless-ref-bin");
    let copied_ref = bin_sbx.prepare_reference_binary(&reference);

    verify_bodiless_head_204_304_parity_on_exe(&copied_ref, "cwget");
    verify_bodiless_head_204_304_parity_on_exe(wget_exe(), "rwget");
}

// ===========================================================================
// M8c Defect 6: WARC Large Redirect & Non-Success Response Body Archiving
// ===========================================================================

struct RawStreamingHttpServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<ScriptedRequest>>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RawStreamingHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&ScriptedRequest, &mut TcpStream, &AtomicBool) + Send + Sync + 'static,
    {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind raw streaming HTTP");
        let addr = listener.local_addr().expect("raw streaming local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let handler = Arc::new(handler);

        let bg_reqs = Arc::clone(&requests);
        let bg_down = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if bg_down.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else { break };
                let rlog = Arc::clone(&bg_reqs);
                let h = Arc::clone(&handler);
                let down = Arc::clone(&bg_down);
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    let Ok(req) = read_scripted_request(&mut stream) else {
                        return;
                    };
                    rlog.lock().unwrap().push(req.clone());
                    h(&req, &mut stream, &down);
                });
            }
        });

        Self {
            addr,
            requests,
            shutdown,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn requests(&self) -> Vec<ScriptedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for RawStreamingHttpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn make_deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            seed.wrapping_add((i % 251) as u8)
                .wrapping_add(((i / 251) % 241) as u8)
        })
        .collect()
}

fn split_http_warc_block(body: &[u8]) -> (&[u8], &[u8]) {
    let sep = body
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header/body separator in WARC response record");
    (&body[..sep + 4], &body[sep + 4..])
}

fn write_chunked_body(stream: &mut TcpStream, body: &[u8], chunk_size: usize) {
    for chunk in body.chunks(chunk_size) {
        let _ = write!(stream, "{:X}\r\n", chunk.len());
        let _ = stream.write_all(chunk);
        let _ = stream.write_all(b"\r\n");
    }
    let _ = stream.write_all(b"0\r\n\r\n");
    let _ = stream.flush();
}

fn stall_until_shutdown(down: &AtomicBool, max_wait: Duration) {
    let start = Instant::now();
    while start.elapsed() < max_wait && !down.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(50));
    }
}

fn assert_complete_warc_response(
    records: &[ParsedWarcRecord],
    target_url: &str,
    expected_status_prefix: &str,
    expected_payload: &[u8],
) -> ParsedWarcRecord {
    let expected_uri = format!("<{target_url}>");
    let req_rec = records
        .iter()
        .find(|r| {
            r.header("WARC-Type") == Some("request")
                && r.header("WARC-Target-URI") == Some(expected_uri.as_str())
        })
        .unwrap_or_else(|| panic!("missing WARC request record for {expected_uri}"));
    let resp_rec = records
        .iter()
        .find(|r| {
            r.header("WARC-Type") == Some("response")
                && r.header("WARC-Target-URI") == Some(expected_uri.as_str())
        })
        .unwrap_or_else(|| panic!("missing WARC response record for {expected_uri}"));

    assert_eq!(
        resp_rec.header("WARC-Concurrent-To"),
        req_rec.header("WARC-Record-ID"),
        "WARC-Concurrent-To must link response to request for {target_url}"
    );
    assert_eq!(
        resp_rec.header("WARC-Truncated"),
        None,
        "complete response for {target_url} must NOT carry WARC-Truncated"
    );

    let (head, payload) = split_http_warc_block(&resp_rec.body);
    let head_str = String::from_utf8_lossy(head);
    assert!(
        head_str.starts_with(expected_status_prefix),
        "expected HTTP status line starting with '{expected_status_prefix}', got: {head_str}"
    );
    assert_eq!(
        payload.len(),
        expected_payload.len(),
        "archived payload length mismatch for {target_url}"
    );
    assert_eq!(
        payload, expected_payload,
        "archived payload bytes mismatch for {target_url}"
    );
    assert_eq!(
        resp_rec.header("Content-Length"),
        Some(resp_rec.body.len().to_string().as_str()),
        "WARC Content-Length must match exact block byte length"
    );
    assert_eq!(
        resp_rec.header("WARC-Payload-Digest"),
        Some(format!("sha1:{}", sha1_base32(expected_payload)).as_str()),
        "WARC-Payload-Digest mismatch for {target_url}"
    );
    assert_eq!(
        resp_rec.header("WARC-Block-Digest"),
        Some(format!("sha1:{}", sha1_base32(&resp_rec.body)).as_str()),
        "WARC-Block-Digest mismatch for {target_url}"
    );
    resp_rec.clone()
}

#[test]
fn warc_large_302_redirect_body_uncompressed_and_gzip_with_cdx() {
    let body_256k = make_deterministic_payload(262_144, 0x31);
    let body_300k = make_deterministic_payload(307_200, 0x73);
    let final_body = make_deterministic_payload(4096, 0xA5);

    let server = ProgrammableHttpServer::start({
        let body_256k = body_256k.clone();
        let body_300k = body_300k.clone();
        let final_body = final_body.clone();
        move |req| match req.target.as_str() {
            "/redir256k" => ScriptedReply {
                status: 302,
                reason: "Found",
                headers: vec![
                    ("Location".to_string(), "/final.bin".to_string()),
                    ("Content-Type".to_string(), "text/html".to_string()),
                ],
                body: body_256k.clone(),
                override_content_length: None,
            },
            "/redir300k" => ScriptedReply {
                status: 302,
                reason: "Found",
                headers: vec![
                    ("Location".to_string(), "/final.bin".to_string()),
                    ("Content-Type".to_string(), "text/html".to_string()),
                ],
                body: body_300k.clone(),
                override_content_length: None,
            },
            "/final.bin" => ScriptedReply::ok(final_body.clone())
                .with_header("Content-Type", "application/octet-stream"),
            _ => ScriptedReply {
                status: 404,
                reason: "Not Found",
                headers: Vec::new(),
                body: b"not found".to_vec(),
                override_content_length: None,
            },
        }
    });

    // 1. Uncompressed `.warc` + `--warc-cdx` with 262,144-byte 302 body.
    {
        let sbx = Sandbox::new("warc-large-302-uncompressed");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--warc-file=arc_raw",
                "--no-warc-compression",
                "--warc-cdx",
                &server.url("/redir256k"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("redir256k")).unwrap(),
            final_body,
            "final 200 target file must be downloaded intact"
        );

        let raw = fs::read(sbx.work_dir().join("arc_raw.warc")).unwrap();
        let records = parse_warc_records(&raw);
        let redir_rec = assert_complete_warc_response(
            &records,
            &server.url("/redir256k"),
            "HTTP/1.1 302 Found\r\n",
            &body_256k,
        );
        assert_complete_warc_response(
            &records,
            &server.url("/final.bin"),
            "HTTP/1.1 200 OK\r\n",
            &final_body,
        );

        let cdx = fs::read_to_string(sbx.work_dir().join("arc_raw.cdx")).unwrap();
        let lines: Vec<&str> = cdx.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "expected CDX header + 302 row + 200 row: {cdx}"
        );
        let cols_302: Vec<&str> = lines[1].split_whitespace().collect();
        assert_eq!(cols_302[0], server.url("/redir256k"));
        assert_eq!(cols_302[4], "302");
        assert_eq!(cols_302[5], sha1_base32(&body_256k));
        assert_eq!(cols_302[6], "/final.bin");
        assert_eq!(cols_302[10], redir_rec.header("WARC-Record-ID").unwrap());
    }

    // 2. Compressed `.warc.gz` + `--warc-cdx` with 300 KiB 302 body & independent GZIP members.
    {
        let sbx = Sandbox::new("warc-large-302-gzip");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--warc-file=arc_gz",
                "--warc-cdx",
                &server.url("/redir300k"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("redir300k")).unwrap(),
            final_body
        );

        let gz_bytes = fs::read(sbx.work_dir().join("arc_gz.warc.gz")).unwrap();
        let member_count = count_gzip_members(&gz_bytes);
        let records = parse_warc_records(&decompress_multimember_gzip(&gz_bytes));
        assert_eq!(
            member_count,
            records.len(),
            "every WARC record must be an independent RFC 1952 GZIP member"
        );
        // warcinfo + (req+resp for 302) + (req+resp for 200) + manifest + args + log = 8
        assert_eq!(records.len(), 8);

        assert_complete_warc_response(
            &records,
            &server.url("/redir300k"),
            "HTTP/1.1 302 Found\r\n",
            &body_300k,
        );
        assert_complete_warc_response(
            &records,
            &server.url("/final.bin"),
            "HTTP/1.1 200 OK\r\n",
            &final_body,
        );

        let cdx = fs::read_to_string(sbx.work_dir().join("arc_gz.cdx")).unwrap();
        let lines: Vec<&str> = cdx.lines().collect();
        assert_eq!(lines.len(), 3);
        let cols_302: Vec<&str> = lines[1].split_whitespace().collect();
        assert_eq!(cols_302[4], "302");
        assert_eq!(cols_302[5], sha1_base32(&body_300k));
        assert_eq!(cols_302[6], "/final.bin");
    }
}

#[test]
fn warc_large_error_responses_404_403_500_and_401_auth_redaction() {
    let body_404 = make_deterministic_payload(270_000, 0x44);
    let body_403 = make_deterministic_payload(265_000, 0x43);
    let body_500 = make_deterministic_payload(265_000, 0x50);
    let body_401 = make_deterministic_payload(265_000, 0x41);
    let ok_authed = make_deterministic_payload(8192, 0x20);
    let secret = "WarcLarge401Pass!99";
    let expected_basic = format!("Basic {}", BASE64_STANDARD.encode(format!("bob:{secret}")));

    let server = ProgrammableHttpServer::start({
        let body_404 = body_404.clone();
        let body_403 = body_403.clone();
        let body_500 = body_500.clone();
        let body_401 = body_401.clone();
        let ok_authed = ok_authed.clone();
        let expected_basic = expected_basic.clone();
        move |req| match req.target.as_str() {
            "/big404" => ScriptedReply {
                status: 404,
                reason: "Not Found",
                headers: vec![("Content-Type".to_string(), "text/html".to_string())],
                body: body_404.clone(),
                override_content_length: None,
            },
            "/big403" => ScriptedReply {
                status: 403,
                reason: "Forbidden",
                headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
                body: body_403.clone(),
                override_content_length: None,
            },
            "/big500" => ScriptedReply {
                status: 500,
                reason: "Internal Server Error",
                headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
                body: body_500.clone(),
                override_content_length: None,
            },
            "/big401-ok" => {
                if req.header("authorization") == Some(expected_basic.as_str()) {
                    ScriptedReply::ok(ok_authed.clone())
                } else {
                    ScriptedReply {
                        status: 401,
                        reason: "Unauthorized",
                        headers: vec![
                            (
                                "WWW-Authenticate".to_string(),
                                r#"Basic realm="WarcLarge""#.to_string(),
                            ),
                            ("Content-Type".to_string(), "text/html".to_string()),
                        ],
                        body: body_401.clone(),
                        override_content_length: None,
                    }
                }
            }
            "/big401-hard" => ScriptedReply {
                status: 401,
                reason: "Unauthorized",
                headers: vec![
                    (
                        "WWW-Authenticate".to_string(),
                        r#"Basic realm="Locked""#.to_string(),
                    ),
                    ("Content-Type".to_string(), "text/html".to_string()),
                ],
                body: body_401.clone(),
                override_content_length: None,
            },
            _ => ScriptedReply::ok(b"fallback".to_vec()),
        }
    });

    // 1. Large 404 without `--content-on-error` -> exit 8, full 270 KB body archived.
    {
        let sbx = Sandbox::new("warc-large-404");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--warc-file=arc404",
                "--no-warc-compression",
                &server.url("/big404"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.stderr_str());
        assert!(!sbx.work_dir().join("big404").exists());
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("arc404.warc")).unwrap());
        assert_complete_warc_response(
            &records,
            &server.url("/big404"),
            "HTTP/1.1 404 Not Found\r\n",
            &body_404,
        );
    }

    // 2. Large 404 WITH `--content-on-error` -> exit 8, full 270 KB body on disk AND in WARC.
    {
        let sbx = Sandbox::new("warc-large-404-coe");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--content-on-error",
                "--warc-file=arc404coe",
                "--no-warc-compression",
                &server.url("/big404"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.stderr_str());
        assert_eq!(fs::read(sbx.work_dir().join("big404")).unwrap(), body_404);
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("arc404coe.warc")).unwrap());
        assert_complete_warc_response(
            &records,
            &server.url("/big404"),
            "HTTP/1.1 404 Not Found\r\n",
            &body_404,
        );
    }

    // 3. Large 403 & 500 -> exit 8, full 265 KB bodies archived.
    for (path, status_prefix, expected) in [
        ("/big403", "HTTP/1.1 403 Forbidden\r\n", &body_403),
        (
            "/big500",
            "HTTP/1.1 500 Internal Server Error\r\n",
            &body_500,
        ),
    ] {
        let sbx = Sandbox::new("warc-large-403-500");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "1",
                "--warc-file=arcerr",
                "--no-warc-compression",
                &server.url(path),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.stderr_str());
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("arcerr.warc")).unwrap());
        assert_complete_warc_response(&records, &server.url(path), status_prefix, expected);
    }

    // 4. Large 401 challenge-retry -> 200 OK: exit 0, BOTH 401 (265 KB) and 200 archived, creds redacted!
    {
        let sbx = Sandbox::new("warc-large-401-retry");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--http-user=bob",
                &format!("--http-password={secret}"),
                "--warc-file=arc401ok",
                "--no-warc-compression",
                &server.url("/big401-ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("big401-ok")).unwrap(),
            ok_authed
        );

        let raw = fs::read(sbx.work_dir().join("arc401ok.warc")).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains(secret), "plaintext secret leaked into WARC!");
        assert!(
            !text.contains(&expected_basic),
            "Basic auth credential leaked into WARC!"
        );

        let records = parse_warc_records(&raw);
        let responses: Vec<&ParsedWarcRecord> = records
            .iter()
            .filter(|r| r.header("WARC-Type") == Some("response"))
            .collect();
        assert_eq!(
            responses.len(),
            2,
            "expected both 401 challenge and 200 authed WARC responses"
        );
        let (h401, p401) = split_http_warc_block(&responses[0].body);
        assert!(String::from_utf8_lossy(h401).starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert_eq!(p401, body_401.as_slice());
        assert_eq!(
            responses[0].header("WARC-Payload-Digest"),
            Some(format!("sha1:{}", sha1_base32(&body_401)).as_str())
        );
        assert_eq!(responses[0].header("WARC-Truncated"), None);

        let (h200, p200) = split_http_warc_block(&responses[1].body);
        assert!(String::from_utf8_lossy(h200).starts_with("HTTP/1.1 200 OK\r\n"));
        assert_eq!(p200, ok_authed.as_slice());
    }

    // 5. Large 401 terminal failure (with and without `--content-on-error`) -> exit 6, full 265 KB archived.
    for coe in [false, true] {
        let sbx = Sandbox::new(if coe {
            "warc-large-401-term-coe"
        } else {
            "warc-large-401-term"
        });
        let mut args = vec![
            "--no-config".to_string(),
            "--no-proxy".to_string(),
            "--no-hsts".to_string(),
            "--http-user=bob".to_string(),
            format!("--http-password={secret}"),
            "--warc-file=arc401term".to_string(),
            "--no-warc-compression".to_string(),
        ];
        if coe {
            args.push("--content-on-error".to_string());
        }
        args.push(server.url("/big401-hard"));
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let res = sbx.run_command(wget_exe(), &arg_refs, &[], DEFAULT_SUBPROCESS_TIMEOUT);
        assert_eq!(res.exit_code, Some(6), "stderr: {}", res.stderr_str());
        if coe {
            assert_eq!(
                fs::read(sbx.work_dir().join("big401-hard")).unwrap(),
                body_401
            );
        } else {
            assert!(!sbx.work_dir().join("big401-hard").exists());
        }

        let raw = fs::read(sbx.work_dir().join("arc401term.warc")).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains(secret));
        assert!(!text.contains(&expected_basic));

        let records = parse_warc_records(&raw);
        let responses: Vec<&ParsedWarcRecord> = records
            .iter()
            .filter(|r| r.header("WARC-Type") == Some("response"))
            .collect();
        assert_eq!(
            responses.len(),
            2,
            "expected initial 401 + retry 401 responses"
        );
        for resp in responses {
            let (head, payload) = split_http_warc_block(&resp.body);
            assert!(String::from_utf8_lossy(head).starts_with("HTTP/1.1 401 Unauthorized\r\n"));
            assert_eq!(payload, body_401.as_slice());
            assert_eq!(
                resp.header("WARC-Payload-Digest"),
                Some(format!("sha1:{}", sha1_base32(&body_401)).as_str())
            );
            assert_eq!(resp.header("WARC-Truncated"), None);
        }
    }
}

#[test]
fn warc_multihop_large_redirects_gzip_tempdir_cdx_redaction_and_early_errors() {
    let body_301 = make_deterministic_payload(131_072, 0x11); // 128 KiB
    let body_302 = make_deterministic_payload(307_200, 0x22); // 300 KiB
    let body_200 = make_deterministic_payload(65_536, 0x33); // 64 KiB
    let loc_secret = "LocCredS3cr3t!42";

    let server_addr_slot: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let server = ProgrammableHttpServer::start({
        let body_301 = body_301.clone();
        let body_302 = body_302.clone();
        let body_200 = body_200.clone();
        let server_addr_slot = Arc::clone(&server_addr_slot);
        move |req| match req.target.as_str() {
            "/hop1" => ScriptedReply {
                status: 301,
                reason: "Moved Permanently",
                headers: vec![
                    ("Location".to_string(), "/hop2".to_string()),
                    ("Content-Type".to_string(), "text/html".to_string()),
                ],
                body: body_301.clone(),
                override_content_length: None,
            },
            "/hop2" => ScriptedReply {
                status: 302,
                reason: "Found",
                headers: vec![
                    ("Location".to_string(), "/final_hop".to_string()),
                    ("Content-Type".to_string(), "text/html".to_string()),
                ],
                body: body_302.clone(),
                override_content_length: None,
            },
            "/cred-redir" => {
                let addr = server_addr_slot.lock().unwrap().unwrap();
                ScriptedReply {
                    status: 302,
                    reason: "Found",
                    headers: vec![(
                        "Location".to_string(),
                        format!("http://alice:{loc_secret}@{addr}/final_hop"),
                    )],
                    body: body_301.clone(),
                    override_content_length: None,
                }
            }
            "/missing-loc" => ScriptedReply {
                status: 302,
                reason: "Found",
                headers: vec![("Content-Type".to_string(), "text/html".to_string())],
                body: body_301.clone(),
                override_content_length: None,
            },
            "/bad-scheme" => ScriptedReply {
                status: 302,
                reason: "Found",
                headers: vec![(
                    "Location".to_string(),
                    "ftp://127.0.0.1/file.bin".to_string(),
                )],
                body: body_301.clone(),
                override_content_length: None,
            },
            "/final_hop" => ScriptedReply::ok(body_200.clone()),
            _ => ScriptedReply {
                status: 404,
                reason: "Not Found",
                headers: Vec::new(),
                body: Vec::new(),
                override_content_length: None,
            },
        }
    });
    *server_addr_slot.lock().unwrap() = Some(server.addr);

    // 1. Multi-hop 301 (128 KiB) -> 302 (300 KiB) -> 200 (64 KiB) in `.warc.gz` with `--warc-tempdir`.
    {
        let sbx = Sandbox::new("warc-multihop-gz");
        let tmpdir = sbx.work_dir().join("warc_tmp");
        fs::create_dir_all(&tmpdir).unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--warc-file=multihop",
                &format!("--warc-tempdir={}", tmpdir.display()),
                &server.url("/hop1"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(fs::read(sbx.work_dir().join("hop1")).unwrap(), body_200);

        let gz = fs::read(sbx.work_dir().join("multihop.warc.gz")).unwrap();
        let member_count = count_gzip_members(&gz);
        let records = parse_warc_records(&decompress_multimember_gzip(&gz));
        // warcinfo + 3*(req+resp) + manifest + args + log = 10
        assert_eq!(records.len(), 10);
        assert_eq!(member_count, 10);

        assert_complete_warc_response(
            &records,
            &server.url("/hop1"),
            "HTTP/1.1 301 Moved Permanently\r\n",
            &body_301,
        );
        assert_complete_warc_response(
            &records,
            &server.url("/hop2"),
            "HTTP/1.1 302 Found\r\n",
            &body_302,
        );
        assert_complete_warc_response(
            &records,
            &server.url("/final_hop"),
            "HTTP/1.1 200 OK\r\n",
            &body_200,
        );

        let leftover: Vec<_> = fs::read_dir(&tmpdir).unwrap().collect();
        assert!(
            leftover.is_empty(),
            "leftover WARC temp files: {leftover:?}"
        );
    }

    // 2. Redirect `Location` with embedded userinfo: credentials MUST be stripped from CDX column `r`.
    {
        let sbx = Sandbox::new("warc-cdx-loc-redaction");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--warc-file=cred_redir",
                "--no-warc-compression",
                "--warc-cdx",
                &server.url("/cred-redir"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        let cdx = fs::read_to_string(sbx.work_dir().join("cred_redir.cdx")).unwrap();
        assert!(
            !cdx.contains(loc_secret),
            "redirect Location password leaked into CDX: {cdx}"
        );
        assert!(
            !cdx.contains("alice:"),
            "redirect Location username leaked into CDX: {cdx}"
        );
        let row_302: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(row_302[6], server.url("/final_hop"));
    }

    // 3. Early redirect errors (`--max-redirect=0`, missing `Location`, unsupported scheme `ftp://`):
    //    must archive complete 302 response (no orphaned `WARC-Type: request`) and return proper exit code!
    for (label, extra_args, path, expected_exit) in [
        ("max-redir", vec!["--max-redirect=0"], "/hop1", 8),
        ("missing-loc", vec![], "/missing-loc", 8),
        ("bad-scheme", vec![], "/bad-scheme", 7),
    ] {
        let sbx = Sandbox::new(&format!("warc-early-redir-{label}"));
        let mut args = vec![
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "--warc-file=early_redir",
            "--no-warc-compression",
        ];
        args.extend(extra_args);
        let target = server.url(path);
        args.push(&target);

        let res = sbx.run_command(wget_exe(), &args, &[], DEFAULT_SUBPROCESS_TIMEOUT);
        assert_eq!(
            res.exit_code,
            Some(expected_exit),
            "{label} stderr: {}",
            res.stderr_str()
        );
        let records =
            parse_warc_records(&fs::read(sbx.work_dir().join("early_redir.warc")).unwrap());
        let status_prefix = if path == "/hop1" {
            "HTTP/1.1 301 Moved Permanently\r\n"
        } else {
            "HTTP/1.1 302 Found\r\n"
        };
        assert_complete_warc_response(&records, &target, status_prefix, &body_301);
    }
}

#[test]
fn warc_chunked_large_302_and_404_responses() {
    let body_302 = make_deterministic_payload(286_720, 0x55); // 280 KiB
    let body_404 = make_deterministic_payload(286_720, 0x66); // 280 KiB
    let body_200 = make_deterministic_payload(8192, 0x77);

    let server = RawStreamingHttpServer::start({
        let body_302 = body_302.clone();
        let body_404 = body_404.clone();
        let body_200 = body_200.clone();
        move |req, stream, _| match req.target.as_str() {
            "/chunked-302" => {
                let head = "HTTP/1.1 302 Found\r\nLocation: /chunked-target\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                write_chunked_body(stream, &body_302, 16_384);
            }
            "/chunked-target" => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_200.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body_200);
                let _ = stream.flush();
            }
            "/chunked-404" => {
                let head = "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                write_chunked_body(stream, &body_404, 13_000);
            }
            _ => {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });

    // 1. Chunked 280 KiB 302 -> 200 OK
    {
        let sbx = Sandbox::new("warc-chunked-302");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--warc-file=chunk302",
                "--no-warc-compression",
                &server.url("/chunked-302"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("chunked-302")).unwrap(),
            body_200
        );
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("chunk302.warc")).unwrap());
        let rec302 = assert_complete_warc_response(
            &records,
            &server.url("/chunked-302"),
            "HTTP/1.1 302 Found\r\n",
            &body_302,
        );
        let (head302, _) = split_http_warc_block(&rec302.body);
        assert!(
            !String::from_utf8_lossy(head302)
                .to_ascii_lowercase()
                .contains("transfer-encoding:"),
            "dechunked WARC HTTP header must not falsely advertise Transfer-Encoding: chunked"
        );
        assert_complete_warc_response(
            &records,
            &server.url("/chunked-target"),
            "HTTP/1.1 200 OK\r\n",
            &body_200,
        );
    }

    // 2. Chunked 280 KiB 404
    {
        let sbx = Sandbox::new("warc-chunked-404");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--warc-file=chunk404",
                "--no-warc-compression",
                &server.url("/chunked-404"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.stderr_str());
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("chunk404.warc")).unwrap());
        let rec404 = assert_complete_warc_response(
            &records,
            &server.url("/chunked-404"),
            "HTTP/1.1 404 Not Found\r\n",
            &body_404,
        );
        let (head404, _) = split_http_warc_block(&rec404.body);
        assert!(
            !String::from_utf8_lossy(head404)
                .to_ascii_lowercase()
                .contains("transfer-encoding:"),
            "dechunked WARC HTTP header must not falsely advertise Transfer-Encoding: chunked"
        );
    }
}

#[test]
fn warc_mid_body_disconnect_and_timeout_truncation_cdx_and_no_false_dedup() {
    let prefix_302 = make_deterministic_payload(65_536, 0x91);
    let prefix_404 = make_deterministic_payload(50_000, 0x92);
    let prefix_200 = make_deterministic_payload(45_000, 0x93);
    let prefix_timeout = make_deterministic_payload(40_960, 0x94);
    let full_302 = make_deterministic_payload(262_144, 0x91); // starts with same 65,536 bytes!
    let target_body = b"final-after-complete-302".to_vec();

    let mode = Arc::new(Mutex::new("trunc"));
    let server = RawStreamingHttpServer::start({
        let prefix_302 = prefix_302.clone();
        let prefix_404 = prefix_404.clone();
        let prefix_200 = prefix_200.clone();
        let prefix_timeout = prefix_timeout.clone();
        let full_302 = full_302.clone();
        let target_body = target_body.clone();
        let mode = Arc::clone(&mode);
        move |req, stream, down| match req.target.as_str() {
            "/cut-302" => {
                let m = *mode.lock().unwrap();
                if m == "trunc" {
                    let head = "HTTP/1.1 302 Found\r\nLocation: /should-not-reach\r\nContent-Type: text/html\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&prefix_302);
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                } else if m == "complete_prefix_len" {
                    // Complete response whose full body equals `prefix_302` (65,536 B).
                    let head = format!(
                        "HTTP/1.1 302 Found\r\nLocation: /target\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        prefix_302.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&prefix_302);
                    let _ = stream.flush();
                } else {
                    // Complete 262,144-byte response.
                    let head = format!(
                        "HTTP/1.1 302 Found\r\nLocation: /target\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        full_302.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&full_302);
                    let _ = stream.flush();
                }
            }
            "/cut-404" => {
                let head = "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&prefix_404);
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
            "/cut-200" => {
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&prefix_200);
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
            "/stall-302" => {
                let head = "HTTP/1.1 302 Found\r\nLocation: /should-not-reach\r\nContent-Type: text/html\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&prefix_timeout);
                let _ = stream.flush();
                stall_until_shutdown(down, Duration::from_secs(5));
            }
            "/cut-chunked-302" => {
                let head = "HTTP/1.1 302 Found\r\nLocation: /should-not-reach\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                for chunk in prefix_timeout[..32_768].chunks(16_384) {
                    let _ = write!(stream, "{:X}\r\n", chunk.len());
                    let _ = stream.write_all(chunk);
                    let _ = stream.write_all(b"\r\n");
                }
                // Deliberately omit terminating `0\r\n\r\n` and close socket!
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
            "/target" | "/should-not-reach" => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    target_body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&target_body);
                let _ = stream.flush();
            }
            _ => {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });

    // 1. Mid-body server disconnect on large 302 (-t 1): exit 4 (NOT 0!), WARC-Truncated: disconnect, CDX checksum `-`.
    let sbx_302 = Sandbox::new("warc-disconnect-302");
    {
        let before = server.requests().len();
        let res = sbx_302.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "1",
                "--warc-file=cut302",
                "--no-warc-compression",
                "--warc-cdx",
                &server.url("/cut-302"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(4),
            "mid-body disconnect on 302 with WARC must exit 4 (NetworkError), not 0! stderr: {}",
            res.stderr_str()
        );
        let reqs = &server.requests()[before..];
        assert_eq!(
            reqs.len(),
            1,
            "must NOT follow redirect target after mid-body 302 disconnect: {reqs:?}"
        );

        let records =
            parse_warc_records(&fs::read(sbx_302.work_dir().join("cut302.warc")).unwrap());
        let resp = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("truncated 302 WARC response record");
        assert_eq!(resp.header("WARC-Truncated"), Some("disconnect"));
        let (_, payload) = split_http_warc_block(&resp.body);
        assert_eq!(payload, prefix_302.as_slice());
        assert_eq!(
            resp.header("WARC-Payload-Digest"),
            Some(format!("sha1:{}", sha1_base32(payload)).as_str())
        );
        assert_eq!(
            resp.header("WARC-Block-Digest"),
            Some(format!("sha1:{}", sha1_base32(&resp.body)).as_str())
        );

        let cdx = fs::read_to_string(sbx_302.work_dir().join("cut302.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[4], "302");
        assert_eq!(
            cols[5], "-",
            "CDX checksum column MUST be '-' for truncated response: {cdx}"
        );
    }

    // 2. Subsequent `--warc-dedup` against truncated CDX MUST NOT emit a false `revisit`!
    {
        *mode.lock().unwrap() = "complete_prefix_len";
        let res_dedup = sbx_302.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--warc-file=after_trunc_dedup",
                "--no-warc-compression",
                "--warc-cdx",
                "--warc-dedup=cut302.cdx",
                &server.url("/cut-302"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_dedup.exit_code,
            Some(0),
            "stderr: {}",
            res_dedup.stderr_str()
        );
        let recs = parse_warc_records(
            &fs::read(sbx_302.work_dir().join("after_trunc_dedup.warc")).unwrap(),
        );
        assert!(
            recs.iter()
                .all(|r| r.header("WARC-Type") != Some("revisit")),
            "must NOT deduplicate against a truncated CDX entry!"
        );
        assert_complete_warc_response(
            &recs,
            &server.url("/cut-302"),
            "HTTP/1.1 302 Found\r\n",
            &prefix_302,
        );

        // Reverse check: even when a VALID prior CDX (`after_trunc_dedup.cdx`) has the exact
        // same SHA-1 as our truncated prefix (65,536 B), a NEW mid-body disconnect at 65,536 B
        // MUST NOT emit a false `WARC-Type: revisit`!
        *mode.lock().unwrap() = "trunc";
        let res_no_revisit = sbx_302.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "1",
                "--warc-file=trunc_vs_valid_cdx",
                "--no-warc-compression",
                "--warc-dedup=after_trunc_dedup.cdx",
                &server.url("/cut-302"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res_no_revisit.exit_code, Some(4));
        let recs_no_rev = parse_warc_records(
            &fs::read(sbx_302.work_dir().join("trunc_vs_valid_cdx.warc")).unwrap(),
        );
        assert!(
            recs_no_rev
                .iter()
                .all(|r| r.header("WARC-Type") != Some("revisit")),
            "truncated response MUST NEVER be deduplicated as identical-payload-digest revisit!"
        );
        let trunc_resp = recs_no_rev
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("truncated response record");
        assert_eq!(trunc_resp.header("WARC-Truncated"), Some("disconnect"));
    }

    // 3. Mid-body server disconnect on large 404 (without & with `--content-on-error`):
    //    exit 4 (NetworkError, NOT masked by 8!), WARC-Truncated: disconnect, CDX checksum `-`.
    for coe in [false, true] {
        let sbx = Sandbox::new(if coe {
            "warc-disconnect-404-coe"
        } else {
            "warc-disconnect-404"
        });
        let mut args = vec![
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-t",
            "1",
            "--warc-file=cut404",
            "--no-warc-compression",
            "--warc-cdx",
        ];
        if coe {
            args.push("--content-on-error");
        }
        let target = server.url("/cut-404");
        args.push(&target);
        let res = sbx.run_command(wget_exe(), &args, &[], DEFAULT_SUBPROCESS_TIMEOUT);
        assert_eq!(
            res.exit_code,
            Some(4),
            "404 disconnect (coe={coe}) must exit 4 (NetworkError), not 8! stderr: {}",
            res.stderr_str()
        );

        let records = parse_warc_records(&fs::read(sbx.work_dir().join("cut404.warc")).unwrap());
        let resp = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("truncated 404 WARC response record");
        assert_eq!(resp.header("WARC-Truncated"), Some("disconnect"));
        let (_, payload) = split_http_warc_block(&resp.body);
        assert_eq!(payload, prefix_404.as_slice());
        assert_eq!(
            resp.header("WARC-Payload-Digest"),
            Some(format!("sha1:{}", sha1_base32(payload)).as_str())
        );
        assert_eq!(
            resp.header("WARC-Block-Digest"),
            Some(format!("sha1:{}", sha1_base32(&resp.body)).as_str())
        );

        let cdx = fs::read_to_string(sbx.work_dir().join("cut404.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[4], "404");
        assert_eq!(cols[5], "-");
    }

    // 4. Mid-body disconnect on 200 OK (-t 1): must flush partial response with WARC-Truncated: disconnect!
    {
        let sbx = Sandbox::new("warc-disconnect-200");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "1",
                "--warc-file=cut200",
                "--no-warc-compression",
                "--warc-cdx",
                &server.url("/cut-200"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(4), "stderr: {}", res.stderr_str());
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("cut200.warc")).unwrap());
        let resp = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect(
                "200 mid-stream disconnect must flush partial WARC response (no orphan request)",
            );
        assert_eq!(resp.header("WARC-Truncated"), Some("disconnect"));
        let (_, payload) = split_http_warc_block(&resp.body);
        assert_eq!(payload, prefix_200.as_slice());
        assert_eq!(
            resp.header("WARC-Payload-Digest"),
            Some(format!("sha1:{}", sha1_base32(payload)).as_str())
        );
        assert_eq!(
            resp.header("WARC-Block-Digest"),
            Some(format!("sha1:{}", sha1_base32(&resp.body)).as_str())
        );
        let cdx = fs::read_to_string(sbx.work_dir().join("cut200.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[5], "-");
    }

    // 5. Mid-body read timeout on 302 (`--read-timeout=0.3 -t 1`): exit 4, WARC-Truncated: time, CDX checksum `-`.
    {
        let sbx = Sandbox::new("warc-timeout-302");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "1",
                "--read-timeout=0.3",
                "--warc-file=stall302",
                "--no-warc-compression",
                "--warc-cdx",
                &server.url("/stall-302"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(4),
            "mid-body timeout on 302 with WARC must exit 4! stderr: {}",
            res.stderr_str()
        );
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("stall302.warc")).unwrap());
        let resp = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("timed-out 302 WARC response record");
        assert_eq!(resp.header("WARC-Truncated"), Some("time"));
        let (_, payload) = split_http_warc_block(&resp.body);
        assert_eq!(payload, prefix_timeout.as_slice());
        assert_eq!(
            resp.header("WARC-Payload-Digest"),
            Some(format!("sha1:{}", sha1_base32(payload)).as_str())
        );
        assert_eq!(
            resp.header("WARC-Block-Digest"),
            Some(format!("sha1:{}", sha1_base32(&resp.body)).as_str())
        );
        let cdx = fs::read_to_string(sbx.work_dir().join("stall302.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[5], "-");
    }

    // 6. Mid-body disconnect on chunked 302 (missing terminating `0\r\n\r\n`):
    //    exit 4 (NetworkError), WARC-Truncated: disconnect, 32 KiB prefix archived, CDX `-`.
    for length_option in ["--no-ignore-length", "--ignore-length"] {
        let before = server.requests().len();
        let sbx = Sandbox::new("warc-disconnect-chunked-302");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "1",
                length_option,
                "--warc-file=cutchunk302",
                "--no-warc-compression",
                "--warc-cdx",
                &server.url("/cut-chunked-302"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(4), "stderr: {}", res.stderr_str());
        assert_eq!(server.requests()[before..].len(), 1);
        let records =
            parse_warc_records(&fs::read(sbx.work_dir().join("cutchunk302.warc")).unwrap());
        let resp = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("truncated chunked 302 WARC response");
        assert_eq!(resp.header("WARC-Truncated"), Some("disconnect"));
        let (_, payload) = split_http_warc_block(&resp.body);
        assert_eq!(payload, &prefix_timeout[..32_768]);
        assert_eq!(
            resp.header("WARC-Payload-Digest"),
            Some(format!("sha1:{}", sha1_base32(payload)).as_str())
        );
        assert_eq!(
            resp.header("WARC-Block-Digest"),
            Some(format!("sha1:{}", sha1_base32(&resp.body)).as_str())
        );
        let cdx = fs::read_to_string(sbx.work_dir().join("cutchunk302.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[5], "-");
    }
}

#[test]
fn warc_non_warc_large_slow_302_fast_drain_preserved() {
    let prefix = make_deterministic_payload(32_768, 0xAB);
    let final_body = b"fast-200-target-body".to_vec();
    let slow302_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let fast200_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let release_stall = Arc::new(AtomicBool::new(false));

    let server = RawStreamingHttpServer::start({
        let prefix = prefix.clone();
        let final_body = final_body.clone();
        let slow302_at = Arc::clone(&slow302_at);
        let fast200_at = Arc::clone(&fast200_at);
        let release_stall = Arc::clone(&release_stall);
        move |req, stream, down| match req.target.as_str() {
            "/slow302" => {
                *slow302_at.lock().unwrap() = Some(Instant::now());
                let head = "HTTP/1.1 302 Found\r\nLocation: /fast200\r\nContent-Type: text/html\r\nContent-Length: 262144\r\nConnection: keep-alive\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&prefix);
                let _ = stream.flush();
                // Stall for 5s — non-WARC drain MUST stop at 16 KiB without waiting!
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(5)
                    && !down.load(Ordering::SeqCst)
                    && !release_stall.load(Ordering::SeqCst)
                {
                    thread::sleep(Duration::from_millis(25));
                }
            }
            "/fast200" => {
                *fast200_at.lock().unwrap() = Some(Instant::now());
                release_stall.store(true, Ordering::SeqCst);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    final_body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&final_body);
                let _ = stream.flush();
            }
            _ => {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });

    let sbx = Sandbox::new("non-warc-fast-drain-302");
    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            &server.url("/slow302"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
    assert_eq!(
        fs::read(sbx.work_dir().join("slow302")).unwrap(),
        final_body
    );

    let t_redir = slow302_at
        .lock()
        .unwrap()
        .expect("/slow302 should have been requested");
    let t_final = fast200_at
        .lock()
        .unwrap()
        .expect("/fast200 should have been requested");
    let hop_latency = t_final.saturating_duration_since(t_redir);
    assert!(
        hop_latency < Duration::from_secs(1),
        "non-WARC slow 302 redirect should follow immediately after 16 KiB drain bound (vs 5s stall), hop took {:?}",
        hop_latency
    );
}

#[test]
fn warc_post_header_skip_existing_and_416_resume_archive_responses() {
    let body_200 = make_deterministic_payload(40_960, 0xC1);
    let body_416 = make_deterministic_payload(32_768, 0xC2);

    let server = ProgrammableHttpServer::start({
        let body_200 = body_200.clone();
        let body_416 = body_416.clone();
        move |req| match req.target.as_str() {
            "/redir-to-existing" => ScriptedReply {
                status: 302,
                reason: "Found",
                headers: vec![("Location".to_string(), "/already_there.bin".to_string())],
                body: b"go".to_vec(),
                override_content_length: None,
            },
            "/already_there.bin" => ScriptedReply::ok(body_200.clone()),
            "/done416.bin" => {
                if req.header("range").is_some() {
                    ScriptedReply {
                        status: 416,
                        reason: "Range Not Satisfiable",
                        headers: vec![
                            ("Content-Range".to_string(), "bytes */10".to_string()),
                            ("ETag".to_string(), "\"v-done\"".to_string()),
                        ],
                        body: body_416.clone(),
                        override_content_length: None,
                    }
                } else {
                    ScriptedReply::ok(b"0123456789".to_vec())
                }
            }
            _ => ScriptedReply {
                status: 404,
                reason: "Not Found",
                headers: Vec::new(),
                body: Vec::new(),
                override_content_length: None,
            },
        }
    });

    // 1. Post-header `SkipExisting` (`-nc --trust-server-names`): local file untouched AND full 40 KiB
    //    200 response body IS archived into WARC (not 0 bytes!).
    {
        let sbx = Sandbox::new("warc-post-header-skip-existing");
        let existing = sbx.work_dir().join("already_there.bin");
        fs::write(&existing, b"keep-local-file").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-nc",
                "--trust-server-names",
                "--warc-file=skip_arc",
                "--no-warc-compression",
                &server.url("/redir-to-existing"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(fs::read(&existing).unwrap(), b"keep-local-file");

        let records = parse_warc_records(&fs::read(sbx.work_dir().join("skip_arc.warc")).unwrap());
        assert_complete_warc_response(
            &records,
            &server.url("/already_there.bin"),
            "HTTP/1.1 200 OK\r\n",
            &body_200,
        );
    }

    // 2. `-c` resume hitting `416 Range Not Satisfiable`: must archive full 32 KiB 416 response!
    {
        let sbx = Sandbox::new("warc-416-resume");
        fs::write(sbx.work_dir().join("done416.bin"), b"0123456789").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-c",
                "--warc-file=arc416",
                "--no-warc-compression",
                &server.url("/done416.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        // Existing target without sidecar validator cannot confirm 416 identity -> exit 8,
        // AND the 416 response MUST still be paired & archived in WARC!
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.stderr_str());
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("arc416.warc")).unwrap());
        assert_complete_warc_response(
            &records,
            &server.url("/done416.bin"),
            "HTTP/1.1 416 Range Not Satisfiable\r\n",
            &body_416,
        );
    }
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn warc_large_302_redirect_body_matches_reference_c_wget() {
    let reference = require_reference_wget();
    let bin_sbx = Sandbox::new("m8c-warc-302-ref-bin");
    let copied_ref = bin_sbx.prepare_reference_binary(&reference);

    // Use printable ASCII (no 0x0A/0x0D/0x1A) because C Wget 1.20.3 on MinGW/Windows opens
    // `warc_tempfile()` in text mode (which treats 0x1A as EOF and translates LF -> CRLF).
    // Non-ignored rwget tests above verify arbitrary binary bytes (0x00..=0xFF) end-to-end.
    let body_302: Vec<u8> = (0..262_144usize)
        .map(|i| b'!' + ((i.wrapping_mul(31) ^ (i >> 7)) % 94) as u8)
        .collect();
    let body_200 = b"reference-parity-final-200-target-payload".to_vec();

    let server = ProgrammableHttpServer::start({
        let body_302 = body_302.clone();
        let body_200 = body_200.clone();
        move |req| match req.target.as_str() {
            "/big302" => ScriptedReply {
                status: 302,
                reason: "Found",
                headers: vec![
                    ("Location".to_string(), "/ok200.txt".to_string()),
                    (
                        "Content-Type".to_string(),
                        "application/octet-stream".to_string(),
                    ),
                ],
                body: body_302.clone(),
                override_content_length: None,
            },
            "/ok200.txt" => ScriptedReply::ok(body_200.clone()),
            _ => ScriptedReply {
                status: 404,
                reason: "Not Found",
                headers: Vec::new(),
                body: Vec::new(),
                override_content_length: None,
            },
        }
    });

    let run_one = |exe: &Path, label: &str, strict: bool| -> Vec<u8> {
        let sbx = Sandbox::new(&format!("m8c-warc-302-parity-{label}"));
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--warc-file=arc",
                "--no-warc-compression",
                &server.url("/big302"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(0),
            "{label} stderr: {}",
            res.stderr_str()
        );
        assert_eq!(
            fs::read(sbx.work_dir().join("big302")).unwrap(),
            body_200,
            "{label} final 200 payload mismatch"
        );
        let raw = fs::read(sbx.work_dir().join("arc.warc")).expect("read arc.warc");
        let records = if strict {
            parse_warc_records(&raw)
        } else {
            parse_warc_records_tolerant(&raw)
        };
        let target_uri = format!("<{}>", server.url("/big302"));
        let resp302 = records
            .iter()
            .find(|r| {
                r.header("WARC-Type") == Some("response")
                    && r.header("WARC-Target-URI") == Some(target_uri.as_str())
            })
            .unwrap_or_else(|| panic!("{label}: missing 302 WARC response record"));
        let (_, payload) = split_http_warc_block(&resp302.body);
        if strict {
            assert_eq!(payload.len(), body_302.len(), "{label}: 302 payload length");
            assert_eq!(payload, body_302.as_slice(), "{label}: 302 payload bytes");
            payload.to_vec()
        } else {
            // Tolerant parser includes trailing `\r\n\r\n` WARC record separator in `body`.
            let trimmed = payload.strip_suffix(b"\r\n\r\n").unwrap_or(payload);
            assert_eq!(trimmed.len(), body_302.len(), "{label}: 302 payload length");
            assert_eq!(trimmed, body_302.as_slice(), "{label}: 302 payload bytes");
            trimmed.to_vec()
        }
    };

    let cwget_302_payload = run_one(&copied_ref, "cwget", false);
    let rwget_302_payload = run_one(wget_exe(), "rwget", true);
    assert_eq!(
        rwget_302_payload, cwget_302_payload,
        "rwget and C Wget 1.20.3 must archive the 262,144-byte 302 body byte-for-byte identically"
    );
}

// ===========================================================================
// M8d Batch 2: WARC/CDX Integrity & Secret Redaction Regression Tests
// ===========================================================================

#[test]
fn warc_bundled_short_exec_and_whitespace_url_password_never_leak() {
    let server = ProgrammableHttpServer::start(|_req| ScriptedReply::ok(b"ok-body".to_vec()));
    let sbx = Sandbox::new("m8d-b2-short-exec-redaction");

    // 1. Quiet bundled `-qe` + attached `-qe...` + debug `-de` + whitespace password in proxy URL.
    let res1 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-qe",
            "password=BundledSecret99",
            "-qeproxy_password=AttachedSecret88",
            "-de",
            "warc_header=Authorization: Bearer WarcTok77",
            "-qe",
            "header=Set-Cookie: sid=SetCookieTok66",
            "-qe",
            "http_proxy=socks5h://alice:my space secret@127.0.0.1:1080",
            "--no-proxy",
            "--warc-file=redacted_cli_q",
            "--no-warc-compression",
            &server.url("/doc.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res1.exit_code, Some(0), "stderr: {}", res1.stderr_str());

    // 2. Verbose bundled `-ve` (without `-q`, since Wget forbids `-q` and `-v` together).
    let res2 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-ve",
            "proxy_password=VerboseSecret55",
            "--warc-file=redacted_cli_v",
            "--no-warc-compression",
            &server.url("/doc.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res2.exit_code, Some(0), "stderr: {}", res2.stderr_str());

    let raw1 =
        fs::read(sbx.work_dir().join("redacted_cli_q.warc")).expect("read redacted_cli_q.warc");
    let records1 = parse_warc_records(&raw1);

    let warcinfo1 = records1
        .iter()
        .find(|r| r.header("WARC-Type") == Some("warcinfo"))
        .expect("warcinfo record 1");
    let warcinfo1_text = String::from_utf8_lossy(&warcinfo1.body);
    let args1_rec = records1
        .iter()
        .find(|r| {
            r.header("WARC-Target-URI")
                == Some("<metadata://gnu.org/software/wget/warc/wget_arguments.txt>")
        })
        .expect("wget_arguments.txt record 1");
    let args1_text = String::from_utf8_lossy(&args1_rec.body);

    for (label, text) in [
        ("warcinfo1", &warcinfo1_text),
        ("wget_arguments1", &args1_text),
    ] {
        for secret in [
            "BundledSecret99",
            "AttachedSecret88",
            "SetCookieTok66",
            "my space secret",
        ] {
            assert!(
                !text.contains(secret),
                "secret '{secret}' leaked into {label}: {text}"
            );
        }
    }
    assert!(
        !args1_text.contains("WarcTok77"),
        "warc_header Authorization token leaked into wget_arguments.txt: {args1_text}"
    );
    let wget_args_line1 = warcinfo1_text
        .lines()
        .find(|l| l.starts_with("wget-arguments:"))
        .expect("wget-arguments line in warcinfo 1");
    assert!(
        !wget_args_line1.contains("WarcTok77"),
        "warc_header Authorization token leaked into warcinfo wget-arguments: {wget_args_line1}"
    );

    let raw2 =
        fs::read(sbx.work_dir().join("redacted_cli_v.warc")).expect("read redacted_cli_v.warc");
    let raw2_text = String::from_utf8_lossy(&raw2);
    assert!(
        !raw2_text.contains("VerboseSecret55"),
        "secret 'VerboseSecret55' from `-ve` leaked into WARC!"
    );
}

#[test]
fn warc_bodiless_head_204_304_and_206_never_poison_digest_cdx_or_revisit() {
    let full_range_payload = b"0123456789abcdefghij".to_vec(); // 20 bytes
    let slice_payload = full_range_payload[5..].to_vec(); // 15 bytes: "56789abcdefghij"

    let server = ProgrammableHttpServer::start({
        let full = full_range_payload.clone();
        move |req| match req.target.as_str() {
            "/head_doc.txt" => ScriptedReply {
                status: 200,
                reason: "OK",
                headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
                body: b"body-that-head-never-sends".to_vec(),
                override_content_length: Some(100),
            },
            "/empty204" => ScriptedReply {
                status: 204,
                reason: "No Content",
                headers: Vec::new(),
                body: Vec::new(),
                override_content_length: None,
            },
            "/notmod.txt" => {
                if req.header("if-modified-since").is_some() {
                    ScriptedReply {
                        status: 304,
                        reason: "Not Modified",
                        headers: vec![(
                            "Last-Modified".to_string(),
                            "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
                        )],
                        body: Vec::new(),
                        override_content_length: None,
                    }
                } else {
                    ScriptedReply::ok(b"fresh-body".to_vec())
                        .with_header("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                }
            }
            "/range.bin" => {
                if req.header("range") == Some("bytes=5-") {
                    let tail = full[5..].to_vec();
                    ScriptedReply {
                        status: 206,
                        reason: "Partial Content",
                        headers: vec![
                            (
                                "Content-Type".to_string(),
                                "application/octet-stream".to_string(),
                            ),
                            (
                                "Content-Range".to_string(),
                                format!("bytes 5-{}/{}", full.len() - 1, full.len()),
                            ),
                        ],
                        body: tail,
                        override_content_length: None,
                    }
                } else {
                    ScriptedReply::ok(full.clone())
                }
            }
            _ => ScriptedReply {
                status: 404,
                reason: "Not Found",
                headers: Vec::new(),
                body: Vec::new(),
                override_content_length: None,
            },
        }
    });

    let empty_sha1 = sha1_base32(b"");
    let slice_sha1 = sha1_base32(&slice_payload);

    // Seed a CDX with valid-looking 200 rows matching empty SHA-1 and 206 slice SHA-1!
    let sbx = Sandbox::new("m8d-b2-bodiless-and-206");
    let seed_cdx = sbx.work_dir().join("seed.cdx");
    fs::write(
        &seed_cdx,
        format!(
            " CDX a b a m s k r M V g u\n\
             {u_head} 20231114221320 {u_head} text/plain 200 {empty_sha1} - - 0 s.warc <urn:uuid:00000000-0000-4000-8000-000000000001>\n\
             {u_204} 20231114221320 {u_204} - 200 {empty_sha1} - - 0 s.warc <urn:uuid:00000000-0000-4000-8000-000000000002>\n\
             {u_304} 20231114221320 {u_304} - 200 {empty_sha1} - - 0 s.warc <urn:uuid:00000000-0000-4000-8000-000000000003>\n\
             {u_206} 20231114221320 {u_206} application/octet-stream 200 {slice_sha1} - - 0 s.warc <urn:uuid:00000000-0000-4000-8000-000000000004>\n",
            u_head = server.url("/head_doc.txt"),
            u_204 = server.url("/empty204"),
            u_304 = server.url("/notmod.txt"),
            u_206 = server.url("/range.bin"),
        ),
    )
    .unwrap();

    // 1. HEAD 200: NO WARC-Payload-Digest, CDX k == "-", NEVER revisit!
    {
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--method=HEAD",
                "--warc-file=head_arc",
                "--no-warc-compression",
                "--warc-cdx",
                "--warc-dedup=seed.cdx",
                &server.url("/head_doc.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        let recs = parse_warc_records(&fs::read(sbx.work_dir().join("head_arc.warc")).unwrap());
        assert!(
            recs.iter()
                .all(|r| r.header("WARC-Type") != Some("revisit")),
            "HEAD must NEVER emit WARC-Type: revisit"
        );
        let resp = recs
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("HEAD response record");
        assert_eq!(
            resp.header("WARC-Payload-Digest"),
            None,
            "HEAD response must NOT emit bogus empty WARC-Payload-Digest"
        );
        assert!(resp.header("WARC-Block-Digest").is_some());
        let cdx = fs::read_to_string(sbx.work_dir().join("head_arc.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[4], "200");
        assert_eq!(
            cols[5], "-",
            "HEAD CDX checksum column k must be '-': {cdx}"
        );
    }

    // 2. GET 204 No Content: NO WARC-Payload-Digest, CDX k == "-", NEVER revisit!
    {
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--warc-file=arc204",
                "--no-warc-compression",
                "--warc-cdx",
                "--warc-dedup=seed.cdx",
                &server.url("/empty204"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        let recs = parse_warc_records(&fs::read(sbx.work_dir().join("arc204.warc")).unwrap());
        assert!(
            recs.iter()
                .all(|r| r.header("WARC-Type") != Some("revisit")),
            "204 No Content must NEVER emit WARC-Type: revisit"
        );
        let resp = recs
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("204 response record");
        assert_eq!(
            resp.header("WARC-Payload-Digest"),
            None,
            "204 response must NOT emit bogus empty WARC-Payload-Digest"
        );
        let cdx = fs::read_to_string(sbx.work_dir().join("arc204.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[4], "204");
        assert_eq!(cols[5], "-", "204 CDX checksum column k must be '-': {cdx}");
    }

    // 3. GET 304 Not Modified (`-N`): NO WARC-Payload-Digest, CDX k == "-", NEVER revisit!
    {
        fs::write(sbx.work_dir().join("notmod.txt"), b"fresh-body").unwrap();
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-N",
                "--warc-file=arc304",
                "--no-warc-compression",
                "--warc-cdx",
                "--warc-dedup=seed.cdx",
                &server.url("/notmod.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        let recs = parse_warc_records(&fs::read(sbx.work_dir().join("arc304.warc")).unwrap());
        assert!(
            recs.iter()
                .all(|r| r.header("WARC-Type") != Some("revisit")),
            "304 Not Modified must NEVER emit WARC-Type: revisit"
        );
        let resp = recs
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("304 response record");
        assert_eq!(
            resp.header("WARC-Payload-Digest"),
            None,
            "304 response must NOT emit bogus empty WARC-Payload-Digest"
        );
        let cdx = fs::read_to_string(sbx.work_dir().join("arc304.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[4], "304");
        assert_eq!(cols[5], "-", "304 CDX checksum column k must be '-': {cdx}");
    }

    // 4. GET 206 Partial Content (`--start-pos=5`): CDX k == "-", NEVER revisit even when
    //    seeded CDX has a 200 entry with matching SHA-1 of the 206 slice!
    {
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--start-pos=5",
                "--warc-file=arc206",
                "--no-warc-compression",
                "--warc-cdx",
                "--warc-dedup=seed.cdx",
                &server.url("/range.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("range.bin")).unwrap(),
            slice_payload
        );
        let recs = parse_warc_records(&fs::read(sbx.work_dir().join("arc206.warc")).unwrap());
        assert!(
            recs.iter()
                .all(|r| r.header("WARC-Type") != Some("revisit")),
            "206 Partial Content must NEVER emit WARC-Type: revisit"
        );
        let resp = recs
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("206 response record");
        let (_, payload) = split_http_warc_block(&resp.body);
        assert_eq!(payload, slice_payload.as_slice());
        let cdx = fs::read_to_string(sbx.work_dir().join("arc206.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[4], "206");
        assert_eq!(cols[5], "-", "206 CDX checksum column k must be '-': {cdx}");
    }
}

#[test]
fn warc_cdx_escapes_whitespace_in_filename_and_content_type_for_dedup() {
    let payload = b"whitespace-cdx-dedup-body-payload".to_vec();
    let server = ProgrammableHttpServer::start({
        let payload = payload.clone();
        move |_req| ScriptedReply {
            status: 200,
            reason: "OK",
            headers: vec![(
                "Content-Type".to_string(),
                "text / html; charset=utf-8".to_string(),
            )],
            body: payload.clone(),
            override_content_length: None,
        }
    });

    let sbx = Sandbox::new("m8d-b2-cdx-escape");

    // Run 1: `--warc-file="my archive"` + spaced `Content-Type: text / html`
    let res1 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "--warc-file=my archive",
            "--no-warc-compression",
            "--warc-cdx",
            &server.url("/spaced.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res1.exit_code, Some(0), "stderr: {}", res1.stderr_str());

    let warc1 = parse_warc_records(&fs::read(sbx.work_dir().join("my archive.warc")).unwrap());
    let orig_uuid = warc1
        .iter()
        .find(|r| r.header("WARC-Type") == Some("response"))
        .expect("run 1 response")
        .header("WARC-Record-ID")
        .expect("run 1 WARC-Record-ID")
        .to_string();

    let cdx_text = fs::read_to_string(sbx.work_dir().join("my archive.cdx")).unwrap();
    let cols: Vec<&str> = cdx_text
        .lines()
        .nth(1)
        .expect("cdx row")
        .split_whitespace()
        .collect();
    assert_eq!(
        cols.len(),
        11,
        "CDX row must have exactly 11 space-delimited columns (no column shifting!): {cdx_text}"
    );
    assert_eq!(cols[3], "text%20/%20html", "mime column m must be escaped");
    assert_eq!(cols[4], "200", "status column s must not shift");
    assert_eq!(cols[5], sha1_base32(&payload), "checksum column k");
    assert_eq!(
        cols[9], "my%20archive.warc",
        "WARC-Filename column g must be escaped"
    );
    assert_eq!(cols[10], orig_uuid, "UUID column u must not shift");

    // Run 2: `--warc-dedup="my archive.cdx"` must emit `WARC-Type: revisit` with exact `WARC-Refers-To`.
    let res2 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "--warc-file=dedup_spaced",
            "--no-warc-compression",
            "--warc-dedup=my archive.cdx",
            &server.url("/spaced.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res2.exit_code, Some(0), "stderr: {}", res2.stderr_str());

    let warc2 = parse_warc_records(&fs::read(sbx.work_dir().join("dedup_spaced.warc")).unwrap());
    let revisit = warc2
        .iter()
        .find(|r| r.header("WARC-Type") == Some("revisit"))
        .expect("expected WARC-Type: revisit when deduping spaced CDX");
    assert_eq!(
        revisit.header("WARC-Refers-To"),
        Some(orig_uuid.as_str()),
        "WARC-Refers-To must match exact original WARC-Record-ID, not corrupted column"
    );
}

#[test]
fn warc_ftp_via_http_proxy_archives_request_response_truncation_and_redacts_proxy_auth() {
    let full_body = make_deterministic_payload(32_768, 0x41);
    let partial_prefix = make_deterministic_payload(8_192, 0x52);
    let err_404_body = b"FTP file not found via proxy".to_vec();
    let err_404_cut_prefix = make_deterministic_payload(4_096, 0x63);
    let proxy_secret = "ProxyFtpS3cr3t!77";
    let expected_proxy_b64 = BASE64_STANDARD.encode(format!("puser:{proxy_secret}"));

    let proxy_srv = RawStreamingHttpServer::start({
        let full_body = full_body.clone();
        let partial_prefix = partial_prefix.clone();
        let err_404_body = err_404_body.clone();
        let err_404_cut_prefix = err_404_cut_prefix.clone();
        move |req, stream, _down| {
            // Request target is full `ftp://...` URI.
            if req.target.ends_with("/ok.bin") {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    full_body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                if req.method != "HEAD" {
                    let _ = stream.write_all(&full_body);
                }
                let _ = stream.flush();
            } else if req.target.ends_with("/startpos200.bin") {
                // Ignores Range and sends full 200 OK body.
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    full_body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&full_body);
                let _ = stream.flush();
            } else if req.target.ends_with("/range206.bin") {
                let tail = &full_body[100..];
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 100-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    full_body.len() - 1,
                    full_body.len(),
                    tail.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(tail);
                let _ = stream.flush();
            } else if req.target.ends_with("/notmod304.bin") {
                let head = "HTTP/1.1 304 Not Modified\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.flush();
            } else if req.target.ends_with("/missing404.bin") {
                let head = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    err_404_body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&err_404_body);
                let _ = stream.flush();
            } else if req.target.ends_with("/cut200.bin") {
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&partial_prefix);
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            } else if req.target.ends_with("/cut404.bin") {
                let head = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&err_404_cut_prefix);
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });

    let proxy_env = format!("http://puser:{proxy_secret}@{}", proxy_srv.addr);

    // 1. Complete 200 OK file download via HTTP proxy: archives request+response, redacts Proxy-Authorization.
    {
        let sbx = Sandbox::new("m8d-b2-ftp-proxy-200");
        let target = "ftp://ftp-origin.invalid/pub/ok.bin";
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--warc-file=ftp_proxy_200",
                "--no-warc-compression",
                "--warc-cdx",
                target,
            ],
            &[("ftp_proxy", proxy_env.as_str())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(fs::read(sbx.work_dir().join("ok.bin")).unwrap(), full_body);

        let raw = fs::read(sbx.work_dir().join("ftp_proxy_200.warc")).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains(proxy_secret), "proxy password leaked!");
        assert!(
            !text.contains(&expected_proxy_b64),
            "base64 Proxy-Authorization leaked!"
        );

        let records = parse_warc_records(&raw);
        let req_rec = records
            .iter()
            .find(|r| r.header("WARC-Type") == Some("request"))
            .expect("FTP-via-HTTP-proxy WARC-Type: request record");
        assert!(
            String::from_utf8_lossy(&req_rec.body).contains("proxy-authorization: <redacted>"),
            "Proxy-Authorization must be redacted in request record: {}",
            String::from_utf8_lossy(&req_rec.body)
        );
        assert_complete_warc_response(&records, target, "HTTP/1.1 200 OK\r\n", &full_body);
        let cdx = fs::read_to_string(sbx.work_dir().join("ftp_proxy_200.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[4], "200");
        assert_eq!(cols[5], sha1_base32(&full_body));
    }

    // 2. `--start-pos=100` when proxy ignores Range and returns 200 OK:
    //    saved file skips first 100 bytes, while WARC archives FULL raw wire payload!
    {
        let sbx = Sandbox::new("m8d-b2-ftp-proxy-startpos-200");
        let target = "ftp://ftp-origin.invalid/pub/startpos200.bin";
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=100",
                "--warc-file=sp200",
                "--no-warc-compression",
                target,
            ],
            &[("ftp_proxy", proxy_env.as_str())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("startpos200.bin")).unwrap(),
            &full_body[100..]
        );
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("sp200.warc")).unwrap());
        assert_complete_warc_response(&records, target, "HTTP/1.1 200 OK\r\n", &full_body);
    }

    // 3. `206 Partial Content` via proxy (`--start-pos=100`): archived cleanly, CDX k == "-".
    {
        let sbx = Sandbox::new("m8d-b2-ftp-proxy-206");
        let target = "ftp://ftp-origin.invalid/pub/range206.bin";
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=100",
                "--warc-file=sp206",
                "--no-warc-compression",
                "--warc-cdx",
                target,
            ],
            &[("ftp_proxy", proxy_env.as_str())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("range206.bin")).unwrap(),
            &full_body[100..]
        );
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("sp206.warc")).unwrap());
        assert_complete_warc_response(
            &records,
            target,
            "HTTP/1.1 206 Partial Content\r\n",
            &full_body[100..],
        );
        let cdx = fs::read_to_string(sbx.work_dir().join("sp206.cdx")).unwrap();
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[4], "206");
        assert_eq!(cols[5], "-");
    }

    // 4. `304 Not Modified` (`-N`), `--spider` (`HEAD 200`), and `Stdout` (`-O -`):
    {
        let sbx = Sandbox::new("m8d-b2-ftp-proxy-304-spider-stdout");
        fs::write(sbx.work_dir().join("notmod304.bin"), b"existing").unwrap();
        let res_304 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-N",
                "--warc-file=p304",
                "--no-warc-compression",
                "--warc-cdx",
                "ftp://ftp-origin.invalid/pub/notmod304.bin",
            ],
            &[("ftp_proxy", proxy_env.as_str())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_304.exit_code,
            Some(0),
            "stderr: {}",
            res_304.stderr_str()
        );
        let recs_304 = parse_warc_records(&fs::read(sbx.work_dir().join("p304.warc")).unwrap());
        let resp_304 = recs_304
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("304 response via FTP HTTP proxy");
        assert_eq!(resp_304.header("WARC-Payload-Digest"), None);
        let cdx_304 = fs::read_to_string(sbx.work_dir().join("p304.cdx")).unwrap();
        assert_eq!(
            cdx_304.lines().nth(1).unwrap().split_whitespace().nth(5),
            Some("-")
        );

        let res_spider = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--spider",
                "--warc-file=pspider",
                "--no-warc-compression",
                "--warc-cdx",
                "ftp://ftp-origin.invalid/pub/ok.bin",
            ],
            &[("ftp_proxy", proxy_env.as_str())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_spider.exit_code,
            Some(0),
            "stderr: {}",
            res_spider.stderr_str()
        );
        let recs_sp = parse_warc_records(&fs::read(sbx.work_dir().join("pspider.warc")).unwrap());
        let resp_sp = recs_sp
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("--spider HEAD response via FTP HTTP proxy");
        assert_eq!(resp_sp.header("WARC-Payload-Digest"), None);

        let res_stdout = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-O",
                "-",
                "--warc-file=pstdout",
                "--no-warc-compression",
                "ftp://ftp-origin.invalid/pub/ok.bin",
            ],
            &[("ftp_proxy", proxy_env.as_str())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_stdout.exit_code,
            Some(0),
            "stderr: {}",
            res_stdout.stderr_str()
        );
        assert_eq!(res_stdout.stdout, full_body);
        let recs_out = parse_warc_records(&fs::read(sbx.work_dir().join("pstdout.warc")).unwrap());
        assert_complete_warc_response(
            &recs_out,
            "ftp://ftp-origin.invalid/pub/ok.bin",
            "HTTP/1.1 200 OK\r\n",
            &full_body,
        );
    }

    // 5. Complete 404 (exit 8) & mid-body disconnects on 200 and 404 (exit 4, WARC-Truncated: disconnect):
    {
        let sbx = Sandbox::new("m8d-b2-ftp-proxy-errors");
        let res_404 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "--warc-file=p404",
                "--no-warc-compression",
                "ftp://ftp-origin.invalid/pub/missing404.bin",
            ],
            &[("ftp_proxy", proxy_env.as_str())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_404.exit_code,
            Some(8),
            "stderr: {}",
            res_404.stderr_str()
        );
        let recs_404 = parse_warc_records(&fs::read(sbx.work_dir().join("p404.warc")).unwrap());
        assert_complete_warc_response(
            &recs_404,
            "ftp://ftp-origin.invalid/pub/missing404.bin",
            "HTTP/1.1 404 Not Found\r\n",
            &err_404_body,
        );

        let res_cut200 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "--warc-file=pcut200",
                "--no-warc-compression",
                "--warc-cdx",
                "ftp://ftp-origin.invalid/pub/cut200.bin",
            ],
            &[("ftp_proxy", proxy_env.as_str())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_cut200.exit_code,
            Some(4),
            "stderr: {}",
            res_cut200.stderr_str()
        );
        let recs_cut200 =
            parse_warc_records(&fs::read(sbx.work_dir().join("pcut200.warc")).unwrap());
        let resp_cut200 = recs_cut200
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("truncated 200 response via proxy");
        assert_eq!(resp_cut200.header("WARC-Truncated"), Some("disconnect"));
        let (_, payload_cut200) = split_http_warc_block(&resp_cut200.body);
        assert_eq!(payload_cut200, partial_prefix.as_slice());

        let res_cut404 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "--warc-file=pcut404",
                "--no-warc-compression",
                "--warc-cdx",
                "ftp://ftp-origin.invalid/pub/cut404.bin",
            ],
            &[("ftp_proxy", proxy_env.as_str())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_cut404.exit_code,
            Some(4),
            "mid-body disconnect on 404 via proxy must exit 4 (lowest nonzero over 8): stderr: {}",
            res_cut404.stderr_str()
        );
        let recs_cut404 =
            parse_warc_records(&fs::read(sbx.work_dir().join("pcut404.warc")).unwrap());
        let resp_cut404 = recs_cut404
            .iter()
            .find(|r| r.header("WARC-Type") == Some("response"))
            .expect("truncated 404 response via proxy");
        assert_eq!(resp_cut404.header("WARC-Truncated"), Some("disconnect"));
        let (_, payload_cut404) = split_http_warc_block(&resp_cut404.body);
        assert_eq!(payload_cut404, err_404_cut_prefix.as_slice());

        // 6. Proxy connection failure MUST NOT leave an orphaned `WARC-Type: request`.
        let dead_proxy = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let dead_proxy_addr = dead_proxy.local_addr().unwrap();
        drop(dead_proxy);
        let dead_proxy_env = format!("http://{dead_proxy_addr}");
        let res_dead = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "--warc-file=pdead",
                "--no-warc-compression",
                "ftp://ftp-origin.invalid/pub/never.bin",
            ],
            &[("ftp_proxy", dead_proxy_env.as_str())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res_dead.exit_code, Some(4));
        let recs_dead = parse_warc_records(&fs::read(sbx.work_dir().join("pdead.warc")).unwrap());
        assert!(
            recs_dead
                .iter()
                .all(|r| r.header("WARC-Type") != Some("request")),
            "failed FTP proxy connection must NOT emit orphaned WARC-Type: request"
        );
    }
}

#[test]
fn warc_ftp_direct_rest_resumed_retried_and_start_pos_archiving() {
    let payload = make_deterministic_payload(16_384, 0x77);

    // 1. In-process retry (`-t 2`): attempt 1 disconnects at 4096 bytes, attempt 2 resumes via REST
    //    and commits complete 16,384-byte file. WARC `resource` MUST contain ALL 16,384 bytes!
    {
        let cfg = FtpServerConfig::new([("/retried.bin".to_string(), payload.clone())])
            .with_truncate_schedule([Some(4096), None]);
        let ftp_srv = FtpTestServer::start(cfg);
        let sbx = Sandbox::new("m8d-b2-ftp-retried-warc");

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "-t",
                "2",
                "--waitretry=0",
                "--warc-file=ftp_retried",
                "--no-warc-compression",
                &ftp_srv.ftp_url("/retried.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("retried.bin")).unwrap(),
            payload
        );

        let records =
            parse_warc_records(&fs::read(sbx.work_dir().join("ftp_retried.warc")).unwrap());
        let target_uri = format!("<{}>", ftp_srv.ftp_url("/retried.bin"));
        let res_rec = records
            .iter()
            .find(|r| {
                r.header("WARC-Type") == Some("resource")
                    && r.header("WARC-Target-URI") == Some(target_uri.as_str())
            })
            .expect("FTP WARC resource record after retry");
        assert_eq!(res_rec.header("WARC-Truncated"), None);
        assert_eq!(
            res_rec.body.len(),
            payload.len(),
            "retried FTP WARC resource must contain complete 0..total payload, not REST tail slice"
        );
        assert_eq!(res_rec.body, payload);
        assert_eq!(
            res_rec.header("WARC-Block-Digest"),
            Some(format!("sha1:{}", sha1_base32(&payload)).as_str())
        );
    }

    // 2. Cross-process `-c` resume: run 1 (`-c -t 1`) stops at 5000 bytes leaving `.rwget.part` +
    //    `.rwget.state`; run 2 (`-c --warc-file=...`) resumes via REST and commits complete file.
    //    WARC `resource` MUST contain ALL 16,384 bytes (no `WARC-Truncated`)!
    {
        let cfg = FtpServerConfig::new([("/resumed.bin".to_string(), payload.clone())])
            .with_truncate_schedule([Some(5000), None]);
        let ftp_srv = FtpTestServer::start(cfg);
        let sbx = Sandbox::new("m8d-b2-ftp-resumed-warc");

        let res1 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "-c",
                "-t",
                "1",
                &ftp_srv.ftp_url("/resumed.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_ne!(res1.exit_code, Some(0));
        assert!(sbx.work_dir().join("resumed.bin.rwget.part").is_file());
        assert!(sbx.work_dir().join("resumed.bin.rwget.state").is_file());

        let res2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "-c",
                "--warc-file=ftp_resumed",
                "--no-warc-compression",
                &ftp_srv.ftp_url("/resumed.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res2.exit_code, Some(0), "stderr: {}", res2.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("resumed.bin")).unwrap(),
            payload
        );

        let records =
            parse_warc_records(&fs::read(sbx.work_dir().join("ftp_resumed.warc")).unwrap());
        let target_uri = format!("<{}>", ftp_srv.ftp_url("/resumed.bin"));
        let res_rec = records
            .iter()
            .find(|r| {
                r.header("WARC-Type") == Some("resource")
                    && r.header("WARC-Target-URI") == Some(target_uri.as_str())
            })
            .expect("FTP WARC resource record after -c resume");
        assert_eq!(res_rec.header("WARC-Truncated"), None);
        assert_eq!(
            res_rec.body.len(),
            payload.len(),
            "-c resumed FTP WARC resource must contain complete 0..total payload, not REST tail"
        );
        assert_eq!(res_rec.body, payload);
    }

    // 3. Direct FTP `--start-pos=4096` to File and to Stdout (`-O -`):
    //    both archive the partial slice WITH `WARC-Truncated: length`!
    {
        let cfg = FtpServerConfig::new([("/slice.bin".to_string(), payload.clone())]);
        let ftp_srv = FtpTestServer::start(cfg);
        let sbx = Sandbox::new("m8d-b2-ftp-startpos-warc");
        let expected_slice = &payload[4096..];
        let target_uri = format!("<{}>", ftp_srv.ftp_url("/slice.bin"));

        let res_file = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--start-pos=4096",
                "--warc-file=ftp_sp_file",
                "--no-warc-compression",
                &ftp_srv.ftp_url("/slice.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_file.exit_code,
            Some(0),
            "stderr: {}",
            res_file.stderr_str()
        );
        assert_eq!(
            fs::read(sbx.work_dir().join("slice.bin")).unwrap(),
            expected_slice
        );
        let recs_file =
            parse_warc_records(&fs::read(sbx.work_dir().join("ftp_sp_file.warc")).unwrap());
        let rec_file = recs_file
            .iter()
            .find(|r| {
                r.header("WARC-Type") == Some("resource")
                    && r.header("WARC-Target-URI") == Some(target_uri.as_str())
            })
            .expect("FTP --start-pos file resource record");
        assert_eq!(
            rec_file.header("WARC-Truncated"),
            Some("length"),
            "FTP --start-pos file resource MUST carry WARC-Truncated: length"
        );
        assert_eq!(rec_file.body, expected_slice);

        let res_stdout = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--start-pos=4096",
                "-O",
                "-",
                "--warc-file=ftp_sp_stdout",
                "--no-warc-compression",
                &ftp_srv.ftp_url("/slice.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_stdout.exit_code,
            Some(0),
            "stderr: {}",
            res_stdout.stderr_str()
        );
        assert_eq!(res_stdout.stdout, expected_slice);
        let recs_out =
            parse_warc_records(&fs::read(sbx.work_dir().join("ftp_sp_stdout.warc")).unwrap());
        let rec_out = recs_out
            .iter()
            .find(|r| {
                r.header("WARC-Type") == Some("resource")
                    && r.header("WARC-Target-URI") == Some(target_uri.as_str())
            })
            .expect("FTP --start-pos stdout resource record");
        assert_eq!(
            rec_out.header("WARC-Truncated"),
            Some("length"),
            "FTP --start-pos stdout resource MUST carry WARC-Truncated: length"
        );
        assert_eq!(rec_out.body, expected_slice);
    }
}

#[test]
fn warc_no_orphan_request_no_cross_volume_split_and_request_content_length() {
    // 1. Connection failure (closed socket before headers / refused port) MUST NOT write
    //    an orphaned `WARC-Type: request` record!
    {
        let dead_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let eof_srv = RawStreamingHttpServer::start(|req, stream, down| {
            if req.target == "/stall-head" {
                // Stall before sending HTTP response headers to trigger header read timeout.
                stall_until_shutdown(down, Duration::from_secs(5));
            } else {
                // Immediately close connection without sending HTTP response headers!
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });

        let sbx = Sandbox::new("m8d-b2-no-orphan-req");
        let res_refused = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "1",
                "--warc-file=orphan_refused",
                "--no-warc-compression",
                &format!("http://{dead_addr}/never.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res_refused.exit_code, Some(4));
        let recs_ref =
            parse_warc_records(&fs::read(sbx.work_dir().join("orphan_refused.warc")).unwrap());
        assert!(
            recs_ref
                .iter()
                .all(|r| r.header("WARC-Type") != Some("request")),
            "connection refused must NOT emit orphaned WARC-Type: request! records: {:?}",
            recs_ref
                .iter()
                .map(|r| r.header("WARC-Type"))
                .collect::<Vec<_>>()
        );

        let res_eof = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "1",
                "--warc-file=orphan_eof",
                "--no-warc-compression",
                &eof_srv.url("/eof.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res_eof.exit_code, Some(4));
        let recs_eof =
            parse_warc_records(&fs::read(sbx.work_dir().join("orphan_eof.warc")).unwrap());
        assert!(
            recs_eof
                .iter()
                .all(|r| r.header("WARC-Type") != Some("request")),
            "premature EOF before headers must NOT emit orphaned WARC-Type: request!"
        );

        let res_timeout = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "1",
                "--read-timeout=0.25",
                "--warc-file=orphan_timeout",
                "--no-warc-compression",
                &eof_srv.url("/stall-head"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res_timeout.exit_code, Some(4));
        let recs_to =
            parse_warc_records(&fs::read(sbx.work_dir().join("orphan_timeout.warc")).unwrap());
        assert!(
            recs_to
                .iter()
                .all(|r| r.header("WARC-Type") != Some("request")),
            "header read timeout must NOT emit orphaned WARC-Type: request!"
        );
    }

    // 2. Cross-volume pair splitting: a POST request whose body alone exceeds `--warc-max-size=1k`
    //    MUST keep its `WARC-Type: request` and `WARC-Concurrent-To` `WARC-Type: response` in the
    //    EXACT SAME volume (and NEVER split them across `-00000.warc` and `-00001.warc`)!
    // 3. `WARC-Type: request` with a request body MUST include `Content-Length: <len>` in its
    //    archived HTTP/1.1 request head (without duplicating if user already passed it)!
    {
        let server =
            ProgrammableHttpServer::start(|_req| ScriptedReply::ok(b"small-reply".to_vec()));
        let big_post = "x".repeat(1500);
        let sbx = Sandbox::new("m8d-b2-nosplit-and-req-cl");

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                &format!("--post-data={big_post}"),
                "--warc-file=nosplit",
                "--no-warc-compression",
                "--warc-max-size=1k",
                &server.url("/one"),
                &server.url("/two"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr_str());

        let vol0 =
            parse_warc_records(&fs::read(sbx.work_dir().join("nosplit-00000.warc")).unwrap());
        let vol1 =
            parse_warc_records(&fs::read(sbx.work_dir().join("nosplit-00001.warc")).unwrap());

        for (vol_name, recs) in [("vol0", &vol0), ("vol1", &vol1)] {
            let reqs: Vec<&ParsedWarcRecord> = recs
                .iter()
                .filter(|r| r.header("WARC-Type") == Some("request"))
                .collect();
            let resps: Vec<&ParsedWarcRecord> = recs
                .iter()
                .filter(|r| r.header("WARC-Type") == Some("response"))
                .collect();
            assert_eq!(
                reqs.len(),
                resps.len(),
                "{vol_name} must contain matched request+response pairs (never split across volumes): reqs={}, resps={}",
                reqs.len(),
                resps.len()
            );
            for req in &reqs {
                let req_id = req.header("WARC-Record-ID").unwrap();
                let resp = resps
                    .iter()
                    .find(|r| r.header("WARC-Concurrent-To") == Some(req_id))
                    .unwrap_or_else(|| {
                        panic!("{vol_name}: request {req_id} missing concurrent response in same volume")
                    });
                assert_eq!(
                    req.header("WARC-Warcinfo-ID"),
                    resp.header("WARC-Warcinfo-ID"),
                    "{vol_name}: request and response must share WARC-Warcinfo-ID"
                );

                // Check `Content-Length: 1500` in archived HTTP/1.1 request head!
                let (req_head, req_body) = split_http_warc_block(&req.body);
                let head_str = String::from_utf8_lossy(req_head);
                let cl_lines: Vec<&str> = head_str
                    .split("\r\n")
                    .filter(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                    .collect();
                assert_eq!(
                    cl_lines.len(),
                    1,
                    "archived POST request must have exactly one Content-Length header, got head:\n{head_str}"
                );
                assert_eq!(
                    cl_lines[0].to_ascii_lowercase(),
                    format!("content-length: {}", big_post.len())
                );
                assert_eq!(req_body, big_post.as_bytes());
            }
        }

        // Also verify explicit user `--header="Content-Length: 5"` is NOT duplicated.
        let res_explicit_cl = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--method=PUT",
                "--body-data=hello",
                "--header=Content-Length: 5",
                "--warc-file=explicit_cl",
                "--no-warc-compression",
                &server.url("/put"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_explicit_cl.exit_code,
            Some(0),
            "stderr: {}",
            res_explicit_cl.stderr_str()
        );
        let recs_cl =
            parse_warc_records(&fs::read(sbx.work_dir().join("explicit_cl.warc")).unwrap());
        let put_req = recs_cl
            .iter()
            .find(|r| r.header("WARC-Type") == Some("request"))
            .expect("PUT request record");
        let (put_head, put_body) = split_http_warc_block(&put_req.body);
        let put_head_str = String::from_utf8_lossy(put_head);
        let put_cl_lines: Vec<&str> = put_head_str
            .split("\r\n")
            .filter(|l| l.to_ascii_lowercase().starts_with("content-length:"))
            .collect();
        assert_eq!(
            put_cl_lines.len(),
            1,
            "explicit Content-Length header must NOT be duplicated: {put_head_str}"
        );
        assert_eq!(put_body, b"hello");
    }
}

#[test]
fn review_head_length_mismatch_forces_unconditional_get() {
    for proxy in [false, true] {
        let server = ProgrammableHttpServer::start(|req| {
            if req.header("if-modified-since").is_some() {
                ScriptedReply {
                    status: 304,
                    reason: "Not Modified",
                    ..ScriptedReply::ok(Vec::new())
                }
            } else {
                ScriptedReply::ok(b"ABCDEFGH")
                    .with_header("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
            }
        });
        let sbx = Sandbox::new("review-head-length");
        let path = sbx.work_dir().join("sample.bin");
        fs::write(&path, b"ABC").unwrap();
        let url = if proxy {
            "ftp://example.invalid/sample.bin".to_string()
        } else {
            server.url("/sample.bin")
        };
        let result = sbx.run_command(
            wget_exe(),
            &["--no-config", "-N", "-c", "-t1", &url],
            &[("ftp_proxy", &server.url("/"))],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(result.exit_code, Some(0), "{}", result.stderr_str());
        let reqs = server.requests();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].method, "HEAD");
        assert_eq!(reqs[1].method, "GET");
        assert!(reqs[1].header("if-modified-since").is_none());
        assert_eq!(fs::read(path).unwrap(), b"ABCDEFGH");
    }
}

#[test]
fn review_cleanup_stops_at_existing_directory() {
    let server = ProgrammableHttpServer::start(|_| ScriptedReply::ok(b"ABC"));
    for flag in ["-x", "-r"] {
        let sbx = Sandbox::new("review-existing-dir");
        let parent = sbx.work_dir().join("user/empty");
        fs::create_dir_all(&parent).unwrap();
        let result = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                flag,
                "-nH",
                "-e",
                "robots=off",
                "--delete-after",
                &server.url("/user/empty/new/item.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(result.exit_code, Some(0), "{}", result.stderr_str());
        assert!(parent.is_dir());
        assert!(!parent.join("new").exists());
    }
}

#[test]
fn review_warc_complete_subranges_are_not_disconnects() {
    for proxy in [false, true] {
        let server = ProgrammableHttpServer::start(|req| {
            let (range, body) = match req.header("range") {
                Some("bytes=2-") => ("bytes 2-4/8", b"CDE"),
                Some("bytes=5-") => ("bytes 5-7/8", b"FGH"),
                other => panic!("unexpected range {other:?}"),
            };
            ScriptedReply {
                status: 206,
                reason: "Partial Content",
                ..ScriptedReply::ok(body).with_header("Content-Range", range)
            }
        });
        let sbx = Sandbox::new("review-warc-subrange");
        let url = if proxy {
            "ftp://example.invalid/sample.bin".to_string()
        } else {
            server.url("/sample.bin")
        };
        let result = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--start-pos=2",
                "-t2",
                "--waitretry=0",
                "--warc-file=test",
                "--no-warc-compression",
                &url,
            ],
            &[("ftp_proxy", &server.url("/"))],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(result.exit_code, Some(0), "{}", result.stderr_str());
        assert_eq!(
            fs::read(sbx.work_dir().join("sample.bin")).unwrap(),
            b"CDEFGH"
        );
        let records = parse_warc_records(&fs::read(sbx.work_dir().join("test.warc")).unwrap());
        let responses: Vec<_> = records
            .iter()
            .filter(|r| r.header("WARC-Type") == Some("response"))
            .collect();
        assert_eq!(responses.len(), 2);
        assert!(responses
            .iter()
            .all(|r| r.header("WARC-Truncated").is_none()));
    }
}

#[test]
fn review_warc_ignore_length_keeps_partial_payload_out_of_cdx_dedup() {
    for (status, reason, exit) in [(404, "Not Found", 8), (200, "OK", 0)] {
        let server = ProgrammableHttpServer::start(move |_| ScriptedReply {
            status,
            reason,
            override_content_length: Some(20),
            ..ScriptedReply::ok(b"abc")
        });
        for proxy in [false, true] {
            let sbx = Sandbox::new("review-warc-short");
            let url = if proxy {
                "ftp://example.invalid/sample.bin".to_string()
            } else {
                server.url("/sample.bin")
            };
            let result = sbx.run_command(
                wget_exe(),
                &[
                    "--no-config",
                    "-t1",
                    "--ignore-length",
                    "--warc-file=test",
                    "--no-warc-compression",
                    "--warc-cdx",
                    &url,
                ],
                &[("ftp_proxy", &server.url("/"))],
                DEFAULT_SUBPROCESS_TIMEOUT,
            );
            assert_eq!(result.exit_code, Some(exit), "{}", result.stderr_str());
            if exit == 0 {
                assert_eq!(fs::read(sbx.work_dir().join("sample.bin")).unwrap(), b"abc");
            }
            let records = parse_warc_records(&fs::read(sbx.work_dir().join("test.warc")).unwrap());
            let response = records
                .iter()
                .find(|r| r.header("WARC-Type") == Some("response"))
                .unwrap();
            assert!(response.body.ends_with(b"abc"));
            assert_eq!(response.header("WARC-Truncated"), Some("disconnect"));
            let cdx = fs::read_to_string(sbx.work_dir().join("test.cdx")).unwrap();
            assert_eq!(
                cdx.lines().nth(1).unwrap().split_whitespace().nth(5),
                Some("-")
            );
        }
    }
}

#[test]
fn review_redirect_credentials_removed_from_warc_and_server_response() {
    let server = ProgrammableHttpServer::start(|req| {
        if req.target.ends_with("/start") {
            let location = format!("//alice:DemoPass912@{}/end", req.header("host").unwrap());
            ScriptedReply {
                status: 302,
                reason: "Found",
                ..ScriptedReply::ok(Vec::new()).with_header("Location", &location)
            }
        } else {
            ScriptedReply::ok(b"done")
        }
    });
    let sbx = Sandbox::new("review-location");
    let result = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "-S",
            "--warc-file=test",
            "--no-warc-compression",
            &server.url("/start"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr_str());
    let data = fs::read(sbx.work_dir().join("test.warc")).unwrap();
    for bytes in [&data, &result.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains("DemoPass912"));
        assert!(!text.contains("alice:"));
        assert!(text.contains(&format!("//{}/end", server.addr)));
    }
}
