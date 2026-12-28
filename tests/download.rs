//! M3 integration tests: end-to-end HTTP download loop, redirects, cross-origin
//! credential stripping, per-hop proxy rerouting, safe Windows filename derivation,
//! atomic sibling temp-file staging, stdout streaming, `-nc`, `--spider`, custom
//! headers, and paced streaming bounded-memory verification.

#[allow(dead_code)]
mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use support::http::{HttpResponse, HttpTestServer};
use support::sandbox::{
    assert_no_sensitive_leaks, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT, ISOLATED_ENV_VARS,
};
use support::sha256::{
    baseline_payload, baseline_payload_sha256, sha256_file, sha256_hex, Sha256,
    BASELINE_PAYLOAD_LEN,
};
use support::socks5::{Socks5Config, Socks5TestProxy, ATYP_DOMAIN, REP_SUCCEEDED};

fn wget_exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_wget"))
}

fn redirect_response(status_code: u16, reason: &'static str, location: &str) -> HttpResponse {
    HttpResponse {
        status_code,
        reason,
        content_type: "text/plain; charset=utf-8",
        body: b"Redirecting...\n".to_vec(),
        extra_headers: vec![("Location".to_string(), location.to_string())],
    }
}

fn status_response(status_code: u16, reason: &'static str, body: Vec<u8>) -> HttpResponse {
    HttpResponse {
        status_code,
        reason,
        content_type: "application/octet-stream",
        body,
        extra_headers: Vec::new(),
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

// ===========================================================================
// 1. Default download, empty 0-byte file, directory -> index.html, numbering
// ===========================================================================

#[test]
fn default_download_empty_file_index_html_and_duplicate_numbering() {
    let payload = baseline_payload();
    let origin = HttpTestServer::start([
        (
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(payload.clone()),
        ),
        (
            "/empty.bin".to_string(),
            HttpResponse::ok_binary(Vec::new()),
        ),
        (
            "/".to_string(),
            HttpResponse::ok_binary(b"root-index".to_vec()),
        ),
        (
            "/sub/".to_string(),
            HttpResponse::ok_binary(b"sub-index".to_vec()),
        ),
    ]);
    let sbx = Sandbox::new("dl-default-numbering");

    // First download -> payload.bin
    let url = origin.url("/payload.bin");
    let r1 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r1.exit_code, Some(0), "stderr: {}", r1.sanitized_stderr);
    assert!(r1.stdout.is_empty());
    assert_eq!(
        sha256_file(&sbx.work_dir().join("payload.bin")).unwrap(),
        baseline_payload_sha256()
    );

    // Second & third downloads -> payload.bin.1 and payload.bin.2 without clobbering
    let r2 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    let r3 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r2.exit_code, Some(0));
    assert_eq!(r3.exit_code, Some(0));
    for name in ["payload.bin", "payload.bin.1", "payload.bin.2"] {
        assert_eq!(
            sha256_file(&sbx.work_dir().join(name)).unwrap(),
            baseline_payload_sha256(),
            "{name} SHA-256 mismatch"
        );
    }

    // Empty 0-byte file
    let empty_url = origin.url("/empty.bin");
    let r_empty = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &empty_url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_empty.exit_code, Some(0));
    let empty_bytes = fs::read(sbx.work_dir().join("empty.bin")).unwrap();
    assert!(empty_bytes.is_empty());

    // Root and trailing-slash directory URLs -> index.html, index.html.1
    let r_root = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &origin.url("/")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    let r_sub = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &origin.url("/sub/")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_root.exit_code, Some(0));
    assert_eq!(r_sub.exit_code, Some(0));
    assert_eq!(
        fs::read(sbx.work_dir().join("index.html")).unwrap(),
        b"root-index"
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("index.html.1")).unwrap(),
        b"sub-index"
    );

    // Verify no stray temp files remain
    let files = sbx.list_work_files();
    assert!(
        !files.iter().any(|f| f.starts_with(".rwget.tmp.")),
        "stray temp files found: {files:?}"
    );
}

// ===========================================================================
// 2. -O FILE, -P DIR, -qO- / -O - stdout streaming & verbosity (-q, -nv, -v)
// ===========================================================================

#[test]
fn output_document_directory_prefix_and_stdout_binary_streaming() {
    let payload = baseline_payload();
    let alt_payload = b"replaced-atomic-content-12345".to_vec();
    let origin = HttpTestServer::start([
        (
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(payload.clone()),
        ),
        (
            "/alt.bin".to_string(),
            HttpResponse::ok_binary(alt_payload.clone()),
        ),
    ]);
    let sbx = Sandbox::new("dl-o-p-stdout");

    // -O FILE writes explicit target and replaces cleanly on second run.
    let res_o1 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "custom.bin",
            &origin.url("/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_o1.exit_code, Some(0));
    assert!(res_o1.stdout.is_empty());
    assert_eq!(
        sha256_file(&sbx.work_dir().join("custom.bin")).unwrap(),
        baseline_payload_sha256()
    );

    let res_o2 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-Ocustom.bin",
            &origin.url("/alt.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_o2.exit_code, Some(0));
    assert_eq!(
        fs::read(sbx.work_dir().join("custom.bin")).unwrap(),
        alt_payload
    );

    // -O FILE ignores -P prefix (matches C Wget).
    let res_op = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-P",
            "unused_prefix",
            "-O",
            "direct_out.bin",
            &origin.url("/alt.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_op.exit_code, Some(0));
    assert!(sbx.work_dir().join("direct_out.bin").is_file());
    assert!(!sbx.work_dir().join("unused_prefix").exists());

    // -P DIR auto-creates nested directories and saves inside.
    let res_p = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-Pnested/sub/dir",
            &origin.url("/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_p.exit_code, Some(0));
    let nested_file = sbx
        .work_dir()
        .join("nested")
        .join("sub")
        .join("dir")
        .join("payload.bin");
    assert_eq!(
        sha256_file(&nested_file).unwrap(),
        baseline_payload_sha256()
    );

    // -qO- writes byte-exact binary payload to stdout, ZERO logs to stdout, ZERO bytes to stderr, ZERO files created.
    let sbx_pipe = Sandbox::new("dl-qo-pipe");
    let res_qpipe = sbx_pipe.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-qO-",
            &origin.url("/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_qpipe.exit_code, Some(0));
    assert_eq!(res_qpipe.stdout.len(), BASELINE_PAYLOAD_LEN);
    assert_eq!(sha256_hex(&res_qpipe.stdout), baseline_payload_sha256());
    assert!(
        res_qpipe.stderr.is_empty(),
        "-qO- must produce empty stderr, got: {}",
        res_qpipe.sanitized_stderr
    );
    assert!(res_qpipe.work_files.is_empty());

    // -nv -O - and -v -O - write raw payload ONLY to stdout, logs ONLY to stderr.
    for flag in ["-nv", "-v"] {
        let res_pipe = sbx_pipe.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                flag,
                "-O",
                "-",
                &origin.url("/payload.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res_pipe.exit_code, Some(0));
        assert_eq!(sha256_hex(&res_pipe.stdout), baseline_payload_sha256());
        assert!(
            !res_pipe.stderr.is_empty(),
            "{flag} -O - must log status to stderr"
        );
        assert!(res_pipe.work_files.is_empty());
    }

    // -q suppresses stderr even on HTTP 404.
    let res_q404 = sbx_pipe.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-q", &origin.url("/missing")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_q404.exit_code, Some(8));
    assert!(res_q404.stdout.is_empty());
    assert!(res_q404.stderr.is_empty());
}

// ===========================================================================
// 3. -nc (--no-clobber) for default filename, -O FILE, fresh -O FILE, and -O -
// ===========================================================================

#[test]
fn no_clobber_skips_existing_default_and_explicit_files_and_exits_zero() {
    let origin = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(baseline_payload()),
    )]);
    let sbx = Sandbox::new("dl-noclobber");

    // Pre-existing default file
    let orig_default = b"ORIGINAL-DEFAULT-BYTES-UNCHANGED";
    fs::write(sbx.work_dir().join("payload.bin"), orig_default).unwrap();

    let res_def = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-nc",
            &origin.url("/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_def.exit_code, Some(0));
    assert_eq!(
        fs::read(sbx.work_dir().join("payload.bin")).unwrap(),
        orig_default
    );
    assert!(!sbx.work_dir().join("payload.bin.1").exists());
    assert_eq!(origin.request_count(), 0, "-nc skip must not hit network");

    // Pre-existing explicit -O file
    let orig_explicit = b"ORIGINAL-EXPLICIT-FILE-UNCHANGED";
    fs::write(sbx.work_dir().join("keep.bin"), orig_explicit).unwrap();

    let res_exp = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-clobber",
            "-O",
            "keep.bin",
            &origin.url("/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_exp.exit_code, Some(0));
    assert_eq!(
        fs::read(sbx.work_dir().join("keep.bin")).unwrap(),
        orig_explicit
    );
    assert_eq!(
        origin.request_count(),
        0,
        "-nc -O skip must not hit network"
    );

    // Non-existing explicit -O file with -nc (mirrors C Wget Test-O-nc.px)
    let res_fresh = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-nc",
            "-O",
            "fresh.bin",
            &origin.url("/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_fresh.exit_code, Some(0));
    assert_eq!(
        sha256_file(&sbx.work_dir().join("fresh.bin")).unwrap(),
        baseline_payload_sha256()
    );
    assert_eq!(origin.request_count(), 1);

    // -nc -O - streams to stdout even if a file named `-` exists or not.
    let res_stdout = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-nc",
            "-qO-",
            &origin.url("/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_stdout.exit_code, Some(0));
    assert_eq!(sha256_hex(&res_stdout.stdout), baseline_payload_sha256());
}

// ===========================================================================
// 4. --spider: 200, 404, redirects, and 405/501 HEAD -> GET fallback
// ===========================================================================

#[test]
fn spider_mode_checks_existence_follows_redirects_falls_back_on_405_and_writes_no_files() {
    let origin = HttpTestServer::start([
        (
            "/exists.bin".to_string(),
            HttpResponse::ok_binary(baseline_payload()),
        ),
        (
            "/redir".to_string(),
            redirect_response(302, "Found", "/exists.bin"),
        ),
    ]);
    let sbx = Sandbox::new("dl-spider");

    // 200 OK
    let r200 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--spider",
            &origin.url("/exists.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r200.exit_code, Some(0));
    assert!(r200.stdout.is_empty());
    assert!(r200.work_files.is_empty());
    assert_eq!(origin.requests()[0].method, "HEAD");

    // 404 Not Found -> exit 8, no files
    let r404 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--spider",
            &origin.url("/missing.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r404.exit_code, Some(8));
    assert!(r404.stdout.is_empty());
    assert!(r404.work_files.is_empty());

    // Redirect followed without writing any files (even if -O is passed!)
    let r_redir = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--spider",
            "-O",
            "must_not_create.bin",
            &origin.url("/redir"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_redir.exit_code, Some(0));
    assert!(r_redir.stdout.is_empty());
    assert!(r_redir.work_files.is_empty());

    // Dedicated server rejecting HEAD with 405 Method Not Allowed, accepting GET with 200 OK
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx_methods, rx_methods) = mpsc::channel();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let head_text = String::from_utf8_lossy(&buf[..n]);
            let method = head_text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().next())
                .unwrap_or("")
                .to_string();
            let _ = tx_methods.send(method.clone());

            if method == "HEAD" {
                let _ = stream.write_all(
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
                );
            }
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    let r405 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--spider",
            &format!("http://{addr}/no-head.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    server.join().unwrap();
    let methods: Vec<String> = rx_methods.try_iter().collect();
    assert_eq!(methods, vec!["HEAD", "GET"]);
    assert_eq!(r405.exit_code, Some(0));
    assert!(r405.stdout.is_empty());
    assert!(r405.work_files.is_empty());
}

// ===========================================================================
// 5. 404, 401, mid-stream failure preserve pre-existing -O file intact
// ===========================================================================

#[test]
fn http_errors_and_truncated_stream_preserve_existing_output_file_and_leave_no_temp_files() {
    let origin = HttpTestServer::start([
        (
            "/auth".to_string(),
            status_response(401, "Unauthorized", b"Auth Required".to_vec()),
        ),
        ("/ok".to_string(), HttpResponse::ok_binary(b"good".to_vec())),
    ]);
    let sbx = Sandbox::new("dl-preserve-existing");
    let sentinel = b"PRE-EXISTING-CONTENT-MUST-SURVIVE-INTACT";
    let target = sbx.work_dir().join("existing.bin");
    fs::write(&target, sentinel).unwrap();

    // 404 Not Found -> exit 8, preserves existing.bin untouched
    let r404 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "existing.bin",
            &origin.url("/missing"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r404.exit_code, Some(8));
    assert_eq!(fs::read(&target).unwrap(), sentinel);
    assert_eq!(sbx.list_work_files(), vec!["existing.bin"]);

    // 401 Unauthorized -> exit 6 (AuthError), preserves existing.bin untouched
    let r401 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "existing.bin",
            &origin.url("/auth"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r401.exit_code, Some(6));
    assert_eq!(fs::read(&target).unwrap(), sentinel);
    assert_eq!(sbx.list_work_files(), vec!["existing.bin"]);

    // Truncated TCP stream (Content-Length: 4096, server sends only 32 bytes then closes) -> exit 4
    let trunc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let trunc_addr = trunc_listener.local_addr().unwrap();
    let trunc_srv = thread::spawn(move || {
        let (mut stream, _) = trunc_listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let mut req = [0u8; 1024];
        let _ = stream.read(&mut req);
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\nshort-partial-body-32-bytes!!!!!",
        );
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Both);
    });

    let r_trunc = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "existing.bin",
            &format!("http://{trunc_addr}/truncated.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    trunc_srv.join().unwrap();
    assert_eq!(
        r_trunc.exit_code,
        Some(4),
        "truncated body must map to NetworkError (4)"
    );
    assert_eq!(fs::read(&target).unwrap(), sentinel);
    assert_eq!(
        sbx.list_work_files(),
        vec!["existing.bin"],
        "aborted transfer must clean up temp file"
    );
}

// ===========================================================================
// 6. Redirects: relative, absolute, multi-hop, loop limit, bad scheme
// ===========================================================================

#[test]
fn redirects_handle_relative_absolute_chains_max_redirect_and_unsupported_scheme() {
    let payload = baseline_payload();
    let target_server = HttpTestServer::start([(
        "/final/actual.bin".to_string(),
        HttpResponse::ok_binary(payload.clone()),
    )]);

    let abs_target = target_server.url("/final/actual.bin");
    let origin = HttpTestServer::start([
        // Multi-hop relative -> relative -> absolute
        (
            "/entry.bin".to_string(),
            redirect_response(302, "Found", "sub/hop2"),
        ),
        (
            "/sub/hop2".to_string(),
            redirect_response(301, "Moved Permanently", "../hop3"),
        ),
        (
            "/hop3".to_string(),
            redirect_response(307, "Temporary Redirect", &abs_target),
        ),
        // Infinite loop
        (
            "/loop-a".to_string(),
            redirect_response(302, "Found", "/loop-b"),
        ),
        (
            "/loop-b".to_string(),
            redirect_response(302, "Found", "/loop-a"),
        ),
        // Unsupported scheme redirect
        (
            "/to-ftp".to_string(),
            redirect_response(302, "Found", "ftp://127.0.0.1/secret.bin"),
        ),
        // Redirect missing Location header
        (
            "/no-loc".to_string(),
            status_response(302, "Found", b"no location".to_vec()),
        ),
    ]);

    // Multi-hop relative + absolute chain saves under INITIAL URL filename `entry.bin` (matching C Wget)
    let sbx_chain = Sandbox::new("dl-redir-chain");
    let r_chain = sbx_chain.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &origin.url("/entry.bin")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_chain.exit_code,
        Some(0),
        "stderr: {}",
        r_chain.sanitized_stderr
    );
    assert_eq!(r_chain.work_files, vec!["entry.bin"]);
    assert_eq!(
        sha256_file(&sbx_chain.work_dir().join("entry.bin")).unwrap(),
        baseline_payload_sha256()
    );

    // Loop exceeding --max-redirect=3 fails cleanly with ServerError (8) and writes no files
    let hits_before_loop = origin.request_count();
    let sbx_loop = Sandbox::new("dl-redir-loop");
    let r_loop = sbx_loop.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--max-redirect=3",
            &origin.url("/loop-a"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_loop.exit_code, Some(8));
    assert!(r_loop.work_files.is_empty());
    // 1 initial request + 3 followed redirects = 4 requests; 4th redirect exceeds limit 3.
    assert_eq!(origin.request_count() - hits_before_loop, 4);

    // --max-redirect=0 rejects even a single redirect
    let r_zero = sbx_loop.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--max-redirect=0",
            &origin.url("/entry.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_zero.exit_code, Some(8));
    assert!(r_zero.work_files.is_empty());

    // Unsupported redirect scheme -> ProtocolError (7), no files written
    let r_ftp = sbx_loop.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &origin.url("/to-ftp")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_ftp.exit_code, Some(7));
    assert!(r_ftp.work_files.is_empty());

    // Redirect missing Location -> ServerError (8), no files written
    let r_noloc = sbx_loop.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &origin.url("/no-loc")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_noloc.exit_code, Some(8));
    assert!(r_noloc.work_files.is_empty());

    // Negative / non-numeric --max-redirect -> ParseError (2)
    for bad in ["--max-redirect=-1", "--max-redirect=abc"] {
        let r_bad = sbx_loop.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", bad, &origin.url("/entry.bin")],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r_bad.exit_code, Some(2), "expected ParseError for {bad}");
    }
}

// ===========================================================================
// 7. Cross-origin credential stripping & per-hop proxy rerouting
// ===========================================================================

#[test]
fn cross_origin_redirect_strips_credentials_and_recomputes_proxy_route_per_hop() {
    let payload = baseline_payload();

    // Part A: Cross-origin redirect (Origin A -> Origin B on different port) strips Authorization & Cookie
    let origin_b = HttpTestServer::start([(
        "/final.bin".to_string(),
        HttpResponse::ok_binary(payload.clone()),
    )]);
    let origin_a = HttpTestServer::start([(
        "/start.bin".to_string(),
        redirect_response(302, "Found", &origin_b.url("/final.bin")),
    )]);

    let sbx = Sandbox::new("dl-cross-origin");
    let auth_secret = "SecretBearerTokenXYZ987";
    let cookie_secret = "SecretSessionCookie456";
    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--header",
            &format!("Authorization: Bearer {auth_secret}"),
            "--header",
            &format!("Cookie: sid={cookie_secret}"),
            "--header",
            "X-Trace-Safe: keep-me",
            &origin_a.url("/start.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert_eq!(
        sha256_file(&sbx.work_dir().join("start.bin")).unwrap(),
        baseline_payload_sha256()
    );
    assert!(!res.sanitized_stderr.contains(auth_secret));
    assert!(!res.sanitized_stderr.contains(cookie_secret));
    assert_no_sensitive_leaks("cross_origin/stderr", &res.sanitized_stderr);

    let reqs_a = origin_a.requests();
    let reqs_b = origin_b.requests();
    assert_eq!(reqs_a.len(), 1);
    assert_eq!(reqs_b.len(), 1);
    assert!(
        reqs_a[0].has_authorization,
        "Origin A must receive Authorization"
    );
    assert_eq!(reqs_a[0].authorization_scheme.as_deref(), Some("Bearer"));
    assert!(
        header_value(&reqs_a[0].headers, "cookie").is_some(),
        "Origin A must receive Cookie"
    );
    assert_eq!(
        header_value(&reqs_a[0].headers, "x-trace-safe"),
        Some("keep-me")
    );

    assert!(
        !reqs_b[0].has_authorization,
        "Origin B MUST NOT receive Authorization across origins!"
    );
    assert!(
        header_value(&reqs_b[0].headers, "cookie").is_none(),
        "Origin B MUST NOT receive Cookie across origins!"
    );
    assert_eq!(
        header_value(&reqs_b[0].headers, "x-trace-safe"),
        Some("keep-me")
    );

    // Part B: Per-hop proxy rerouting: proxied host (`download.invalid`) -> `no_proxy` direct host (`127.0.0.1`)
    let direct_origin =
        HttpTestServer::start([("/direct.bin".to_string(), HttpResponse::ok_binary(payload))]);
    let proxied_origin = HttpTestServer::start([(
        "/hop-start.bin".to_string(),
        redirect_response(302, "Found", &direct_origin.url("/direct.bin")),
    )]);
    let socks_proxy = Socks5TestProxy::start(Socks5Config::forward_single(
        "download.invalid",
        80,
        proxied_origin.addr(),
    ));

    let sbx_route = Sandbox::new("dl-per-hop-route");
    let proxy_directive = format!("http_proxy={}", socks_proxy.socks5h_url());
    let res_route = sbx_route.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-e",
            "use_proxy=on",
            "-e",
            &proxy_directive,
            "-e",
            "no_proxy=127.0.0.1",
            "http://download.invalid/hop-start.bin",
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_route.exit_code,
        Some(0),
        "stderr: {}",
        res_route.sanitized_stderr
    );
    assert_eq!(
        sha256_file(&sbx_route.work_dir().join("hop-start.bin")).unwrap(),
        baseline_payload_sha256()
    );

    // SOCKS5H proxy handled hop 1 (`download.invalid:80`, ATYP=0x03) ONLY;
    // hop 2 (`127.0.0.1`) bypassed proxy directly via `no_proxy`.
    let sessions = socks_proxy.sessions();
    assert_eq!(sessions.len(), 1, "proxy must only see the first hop");
    assert_eq!(sessions[0].atyp, Some(ATYP_DOMAIN));
    assert_eq!(sessions[0].target_host.as_deref(), Some("download.invalid"));
    assert_eq!(sessions[0].reply_code, Some(REP_SUCCEEDED));
    assert_eq!(proxied_origin.request_count(), 1);
    assert_eq!(direct_origin.request_count(), 1);
}

// ===========================================================================
// 8. Custom --header (add/override/remove/clear), -U, --referer, raw gzip bytes
// ===========================================================================

#[test]
fn custom_headers_user_agent_referer_and_raw_gzip_bytes_preserved_verbatim() {
    // Raw gzip-like bytes (real gzip header + binary bytes) that MUST NOT be auto-decompressed.
    let mut raw_gzip_bytes = vec![
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
        0x07, 0x00, 0x86, 0xa6, 0x10, 0x36, 0x05, 0x00, 0x00, 0x00,
    ];
    raw_gzip_bytes.extend_from_slice(&baseline_payload());
    let expected_gzip_sha = sha256_hex(&raw_gzip_bytes);

    let gzip_resp = HttpResponse {
        status_code: 200,
        reason: "OK",
        content_type: "application/octet-stream",
        body: raw_gzip_bytes,
        extra_headers: vec![("Content-Encoding".to_string(), "gzip".to_string())],
    };

    let origin = HttpTestServer::start([
        (
            "/default.bin".to_string(),
            HttpResponse::ok_binary(b"ok".to_vec()),
        ),
        (
            "/custom.bin".to_string(),
            HttpResponse::ok_binary(b"ok".to_vec()),
        ),
        (
            "/no-ua.bin".to_string(),
            HttpResponse::ok_binary(b"ok".to_vec()),
        ),
        (
            "/rm-ua.bin".to_string(),
            HttpResponse::ok_binary(b"ok".to_vec()),
        ),
        ("/gzip.bin".to_string(), gzip_resp),
    ]);
    let sbx = Sandbox::new("dl-headers");

    // 8a. Default headers: User-Agent = rwget/<ver>, no Referer, no Accept-Encoding: gzip
    let r_def = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "a.bin",
            &origin.url("/default.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_def.exit_code, Some(0));

    // 8b. Custom -U, --referer, repeatable --header add/override/remove/clear
    let r_custom = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-U",
            "MyAgent/9.9",
            "--referer=http://ref.invalid/source",
            "--header=X-Cleared: gone",
            "--header=",
            "--header=X-Alpha: first",
            "--header=X-Alpha: second",
            "--header=X-Drop: temp",
            "--header=X-Drop:",
            "-O",
            "b.bin",
            &origin.url("/custom.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_custom.exit_code, Some(0));

    // 8c. Empty -U "" omits User-Agent
    let r_empty_ua = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-U",
            "",
            "-O",
            "c.bin",
            &origin.url("/no-ua.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_empty_ua.exit_code, Some(0));

    // 8d. --header="User-Agent:" removes default User-Agent
    let r_rm_ua = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--header=User-Agent:",
            "-O",
            "d.bin",
            &origin.url("/rm-ua.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_rm_ua.exit_code, Some(0));

    // 8e. Content-Encoding: gzip bytes preserved verbatim
    let r_gzip = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "raw.gz",
            &origin.url("/gzip.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_gzip.exit_code, Some(0));
    assert_eq!(
        sha256_file(&sbx.work_dir().join("raw.gz")).unwrap(),
        expected_gzip_sha,
        "raw Content-Encoding: gzip bytes must not be silently decompressed"
    );

    let reqs = origin.requests();
    assert_eq!(reqs.len(), 5);

    // Check 8a
    assert_eq!(
        header_value(&reqs[0].headers, "user-agent"),
        Some(format!("rwget/{}", env!("CARGO_PKG_VERSION")).as_str())
    );
    assert!(header_value(&reqs[0].headers, "referer").is_none());
    assert!(
        header_value(&reqs[0].headers, "accept-encoding").is_none(),
        "must not send Accept-Encoding by default"
    );

    // Check 8b
    assert_eq!(
        header_value(&reqs[1].headers, "user-agent"),
        Some("MyAgent/9.9")
    );
    assert_eq!(
        header_value(&reqs[1].headers, "referer"),
        Some("http://ref.invalid/source")
    );
    assert!(header_value(&reqs[1].headers, "x-cleared").is_none());
    assert_eq!(header_value(&reqs[1].headers, "x-alpha"), Some("second"));
    assert!(header_value(&reqs[1].headers, "x-drop").is_none());

    // Check 8c & 8d
    assert!(header_value(&reqs[2].headers, "user-agent").is_none());
    assert!(header_value(&reqs[3].headers, "user-agent").is_none());
}

// ===========================================================================
// 9. Windows path & filename safety (traversal, illegal chars, reserved, Unicode)
// ===========================================================================

#[test]
fn windows_filename_safety_blocks_traversal_and_reserved_devices_and_preserves_unicode() {
    let origin = HttpTestServer::start([
        (
            "/..%2f..%2fescape.bin".to_string(),
            HttpResponse::ok_binary(b"trav-slash".to_vec()),
        ),
        (
            "/..%5c..%5cescape2.bin".to_string(),
            HttpResponse::ok_binary(b"trav-backslash".to_vec()),
        ),
        (
            "/C:%5CWindows%5Cevil.bin".to_string(),
            HttpResponse::ok_binary(b"drive-prefix".to_vec()),
        ),
        (
            "/bad%3Aname%3F%2A%3C%3E.bin".to_string(),
            HttpResponse::ok_binary(b"illegal-chars".to_vec()),
        ),
        (
            "/CON".to_string(),
            HttpResponse::ok_binary(b"con-device".to_vec()),
        ),
        (
            "/NUL.txt".to_string(),
            HttpResponse::ok_binary(b"nul-device".to_vec()),
        ),
        (
            "/LPT1".to_string(),
            HttpResponse::ok_binary(b"lpt-device".to_vec()),
        ),
        (
            "/%E6%B5%8B%E8%AF%95-%E4%B8%AD%E6%96%87.bin".to_string(),
            HttpResponse::ok_binary(baseline_payload()),
        ),
    ]);

    let sbx = Sandbox::new("dl-win-safety");
    let cases = [
        (
            "/..%2f..%2fescape.bin",
            ".._.._escape.bin",
            b"trav-slash".as_slice(),
        ),
        (
            "/..%5c..%5cescape2.bin",
            ".._.._escape2.bin",
            b"trav-backslash".as_slice(),
        ),
        (
            "/C:%5CWindows%5Cevil.bin",
            "C__Windows_evil.bin",
            b"drive-prefix".as_slice(),
        ),
        (
            "/bad%3Aname%3F%2A%3C%3E.bin",
            "bad_name____.bin",
            b"illegal-chars".as_slice(),
        ),
        ("/CON", "_CON", b"con-device".as_slice()),
        ("/NUL.txt", "_NUL.txt", b"nul-device".as_slice()),
        ("/LPT1", "_LPT1", b"lpt-device".as_slice()),
    ];

    for (path, expected_name, expected_body) in cases {
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-P",
                "safe_out",
                &origin.url(path),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(0),
            "path {path} failed: {}",
            res.sanitized_stderr
        );
        let saved = sbx.work_dir().join("safe_out").join(expected_name);
        assert!(
            saved.is_file(),
            "expected safe file {} to exist",
            saved.display()
        );
        assert_eq!(fs::read(&saved).unwrap(), expected_body);
    }

    // Unicode / Chinese filename preserved cleanly
    let res_zh = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-P",
            "safe_out",
            &origin.url("/%E6%B5%8B%E8%AF%95-%E4%B8%AD%E6%96%87.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_zh.exit_code,
        Some(0),
        "stderr: {}",
        res_zh.sanitized_stderr
    );
    let zh_file = sbx.work_dir().join("safe_out").join("测试-中文.bin");
    assert!(zh_file.is_file(), "Unicode filename must be preserved");
    assert_eq!(sha256_file(&zh_file).unwrap(), baseline_payload_sha256());

    // Nothing escaped into work_dir (only `safe_out`) or sandbox root
    assert_eq!(sbx.list_work_files(), vec!["safe_out"]);
    assert!(!sbx.root().join("escape.bin").exists());
    assert!(!sbx.root().join("escape2.bin").exists());
}

// ===========================================================================
// 10. Unwritable / invalid output path -> FileIoError (3), zero stray temp files
// ===========================================================================

#[test]
fn invalid_output_paths_fail_with_file_io_error_three_and_zero_stray_temp_files() {
    let origin = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(baseline_payload()),
    )]);
    let sbx = Sandbox::new("dl-file-io-err");

    // 10a. -O missing_parent_dir/out.bin -> FileIoError (3), 0 origin hits
    let r_missing_parent = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "missing_parent_dir/out.bin",
            &origin.url("/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_missing_parent.exit_code, Some(3));
    assert!(r_missing_parent.work_files.is_empty());

    // 10b. -O <existing_directory> -> FileIoError (3), 0 origin hits
    fs::create_dir(sbx.work_dir().join("existing_dir")).unwrap();
    let r_is_dir = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "existing_dir",
            &origin.url("/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_is_dir.exit_code, Some(3));

    // 10c. -P <existing_regular_file> -> FileIoError (3), preserves existing file
    fs::write(sbx.work_dir().join("blocking_file"), b"keep").unwrap();
    let r_bad_prefix = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-P",
            "blocking_file",
            &origin.url("/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_bad_prefix.exit_code, Some(3));
    assert_eq!(
        fs::read(sbx.work_dir().join("blocking_file")).unwrap(),
        b"keep"
    );

    // None of the invalid output path cases should have hit origin or created temp files.
    assert_eq!(origin.request_count(), 0);
    assert_eq!(sbx.list_work_files(), vec!["blocking_file", "existing_dir"]);
}

// ===========================================================================
// 11. True streaming & bounded-memory proof (paced generative 2 MiB server)
// ===========================================================================

#[test]
fn true_streaming_flushes_first_chunk_to_temp_file_before_server_sends_remaining_chunks() {
    const CHUNK_SIZE: usize = 64 * 1024; // 64 KiB
    const TOTAL_CHUNKS: usize = 32; // 2 MiB total
    const TOTAL_BYTES: usize = CHUNK_SIZE * TOTAL_CHUNKS;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind paced streaming server");
    let addr = listener.local_addr().unwrap();

    let (gate_tx, gate_rx) = mpsc::channel::<()>();
    let (sha_tx, sha_rx) = mpsc::channel::<String>();

    let server_thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept streaming client");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();

        let mut req_buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&tmp[..n]);
        }

        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {TOTAL_BYTES}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(header.as_bytes()).unwrap();

        let mut hasher = Sha256::default();
        let make_chunk = |chunk_idx: usize| -> Vec<u8> {
            let mut buf = vec![0u8; CHUNK_SIZE];
            for (i, slot) in buf.iter_mut().enumerate() {
                *slot =
                    ((chunk_idx.wrapping_mul(31).wrapping_add(i.wrapping_mul(17))) & 0xFF) as u8;
            }
            buf
        };

        // Send chunk 0 (64 KiB) immediately and flush.
        let chunk0 = make_chunk(0);
        hasher.update(&chunk0);
        stream.write_all(&chunk0).unwrap();
        stream.flush().unwrap();

        // Pause until test confirms >= 64 KiB has ALREADY reached the sibling temp file on disk!
        gate_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("timed out waiting for client to stream chunk 1 to disk");

        // Generate and stream chunks 1..32 incrementally (never allocating full 2 MiB buffer).
        for idx in 1..TOTAL_CHUNKS {
            let chunk = make_chunk(idx);
            hasher.update(&chunk);
            stream.write_all(&chunk).unwrap();
        }
        stream.flush().unwrap();
        let _ = stream.shutdown(Shutdown::Both);

        let digest = hasher.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let _ = sha_tx.send(hex);
    });

    let sbx = Sandbox::new("dl-paced-stream");
    let url = format!("http://{addr}/streamed.bin");

    let mut cmd = Command::new(wget_exe());
    cmd.current_dir(sbx.work_dir())
        .args(["--no-config", "--no-hsts", &url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for var in ISOLATED_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("HOME", sbx.home_dir());
    cmd.env("USERPROFILE", sbx.home_dir());

    let child = cmd.spawn().expect("spawn wget for streaming proof");

    // Poll work_dir until sibling `.rwget.tmp.*` exists and reading it directly from the OS
    // cache/disk observes >= 64 KiB BEFORE the server is released to send chunks 2..N.
    // (Note: on Windows NTFS, `DirEntry::metadata().len()` reads cached directory-index
    // metadata which can remain 0 while the writer handle is open; reading via `fs::read`
    // queries the live FCB / cache manager directly.)
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut observed_temp_bytes = 0usize;
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(sbx.work_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(".rwget.tmp.") {
                    if let Ok(bytes) = fs::read(entry.path()) {
                        if bytes.len() >= CHUNK_SIZE {
                            observed_temp_bytes = bytes.len();
                            break;
                        }
                    }
                }
            }
        }
        if observed_temp_bytes >= CHUNK_SIZE {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    assert!(
        observed_temp_bytes >= CHUNK_SIZE,
        "expected >= {CHUNK_SIZE} bytes flushed to sibling temp file BEFORE chunks 2..N were sent, observed {observed_temp_bytes}"
    );
    assert!(
        !sbx.work_dir().join("streamed.bin").exists(),
        "final target file must NOT exist before response EOF commit"
    );

    // Release server to stream the remaining chunks 2..N.
    gate_tx.send(()).expect("release streaming server gate");

    let output = child.wait_with_output().expect("wait for streaming wget");
    server_thread.join().expect("join streaming server");
    let expected_sha = sha_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("receive server stream SHA-256");

    assert_eq!(
        output.status.code(),
        Some(0),
        "streaming wget failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    assert_eq!(
        sbx.list_work_files(),
        vec!["streamed.bin"],
        "temp file must be replaced cleanly after commit"
    );

    let final_path = sbx.work_dir().join("streamed.bin");
    assert_eq!(fs::metadata(&final_path).unwrap().len(), TOTAL_BYTES as u64);
    assert_eq!(sha256_file(&final_path).unwrap(), expected_sha);
}

// ===========================================================================
// 12. Multi-URL sequential download & lowest-nonzero exit code aggregation
// ===========================================================================

#[test]
fn multi_url_sequential_download_aggregates_lowest_nonzero_exit_code() {
    let origin = HttpTestServer::start([
        (
            "/first.bin".to_string(),
            HttpResponse::ok_binary(b"first-ok".to_vec()),
        ),
        (
            "/auth-fail".to_string(),
            status_response(401, "Unauthorized", b"denied".to_vec()),
        ),
        (
            "/last.bin".to_string(),
            HttpResponse::ok_binary(b"last-ok".to_vec()),
        ),
    ]);
    let sbx = Sandbox::new("dl-multi-url");

    // Sequence: 200 (0) -> 404 (8) -> 401 (6) -> 200 (0) => final exit code MUST be 6 (lowest non-zero).
    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            &origin.url("/first.bin"),
            &origin.url("/missing.bin"),
            &origin.url("/auth-fail"),
            &origin.url("/last.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(6));
    assert_eq!(sbx.list_work_files(), vec!["first.bin", "last.bin"]);
    assert_eq!(
        fs::read(sbx.work_dir().join("first.bin")).unwrap(),
        b"first-ok"
    );
    assert_eq!(
        fs::read(sbx.work_dir().join("last.bin")).unwrap(),
        b"last-ok"
    );
}

// ===========================================================================
// 13. .wgetrc / -e directives for M3 options end-to-end
// ===========================================================================

#[test]
fn wgetrc_m3_directives_control_prefix_headers_user_agent_referer_and_max_redirect() {
    let payload = baseline_payload();
    let origin = HttpTestServer::start([
        (
            "/step1".to_string(),
            redirect_response(302, "Found", "/step2"),
        ),
        (
            "/step2".to_string(),
            redirect_response(302, "Found", "/done.bin"),
        ),
        ("/done.bin".to_string(), HttpResponse::ok_binary(payload)),
    ]);
    let sbx = Sandbox::new("dl-wgetrc-m3");
    let rc_path = sbx.cfg_dir().join("m3.wgetrc");
    fs::write(
        &rc_path,
        "\
dir_prefix = rc_out
user_agent = ConfigAgent/1.2
referer = http://config-ref.invalid/from
header = X-From-Rc: enabled
max_redirect = 1
",
    )
    .unwrap();

    // With max_redirect = 1 in config, 2 redirects must fail with ServerError (8)
    let cfg_arg = format!("--config={}", rc_path.display());
    let r_fail = sbx.run_command(
        wget_exe(),
        &[&cfg_arg, "--no-hsts", &origin.url("/step1")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_fail.exit_code, Some(8));
    assert!(!sbx.work_dir().join("rc_out").exists());

    // Override max_redirect via CLI to 5 -> succeeds and applies config dir_prefix, UA, Referer, header!
    let r_ok = sbx.run_command(
        wget_exe(),
        &[
            &cfg_arg,
            "--no-hsts",
            "--max-redirect=5",
            &origin.url("/step1"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_ok.exit_code, Some(0), "stderr: {}", r_ok.sanitized_stderr);
    let saved = sbx.work_dir().join("rc_out").join("step1");
    assert!(saved.is_file());
    assert_eq!(sha256_file(&saved).unwrap(), baseline_payload_sha256());

    let reqs = origin.requests();
    let last_req = reqs.last().expect("recorded request");
    assert_eq!(
        header_value(&last_req.headers, "user-agent"),
        Some("ConfigAgent/1.2")
    );
    assert_eq!(
        header_value(&last_req.headers, "referer"),
        Some("http://config-ref.invalid/from")
    );
    assert_eq!(
        header_value(&last_req.headers, "x-from-rc"),
        Some("enabled")
    );
}

#[cfg(unix)]
#[test]
fn unix_output_devices_and_private_state() {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::net::UnixListener;

    let sbx = Sandbox::new("unix-devices");
    let mut response = HttpResponse::ok_binary(b"download this".to_vec());
    response
        .extra_headers
        .push(("Set-Cookie".into(), "token=example; Path=/".into()));
    let origin = HttpTestServer::start([("/file".into(), response)]);
    let url = origin.url("/file");
    let before = fs::metadata("/dev/null").unwrap();
    let result = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "--keep-session-cookies",
            "--save-cookies=jar",
            "-O",
            "/dev/null",
            &url,
            &url,
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(result.exit_code, Some(0), "{}", result.sanitized_stderr);
    assert!(result.stdout.is_empty());
    let after = fs::metadata("/dev/null").unwrap();
    assert!(after.file_type().is_char_device());
    assert_eq!(before.ino(), after.ino());
    assert_eq!(origin.requests().len(), 2);
    assert!(origin.requests().iter().all(|req| req.method == "GET"));
    let jar = sbx.work_dir().join("jar");
    assert_eq!(fs::metadata(&jar).unwrap().mode() & 0o077, 0);
    assert!(fs::read_to_string(&jar).unwrap().contains("example"));
    let path = sbx.work_dir().join("socket");
    let _listener = UnixListener::bind(&path).unwrap();
    let result = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "--unlink", "-O", "socket", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(result.exit_code, Some(3));
    assert!(fs::metadata(path).unwrap().file_type().is_socket());
    assert_eq!(origin.requests().len(), 2);
}
