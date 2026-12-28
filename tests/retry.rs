//! M4 integration tests for retries, linear `--waitretry` backoff, `--retry-on-http-error`,
//! `--retry-connrefused`, `-t 0` infinite retries with cancellation, `--read-timeout` / `-T`
//! inactivity detection, `--limit-rate` throttling (and non-interference with `--read-timeout`),
//! in-process retry resume without byte duplication, and `-O -` stdout non-duplication.

#[allow(dead_code)]
mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rwget::cli::OutputDocument;
use rwget::config::Options;
use rwget::download::{download_url_with_controls, DownloadControls};
use rwget::error::{ErrorDetail, WgetExitCode};
use rwget::retry::{
    CancellationToken, DownloadClock, SleepFuture, SystemClock, INFINITE_RETRY_MIN_BACKOFF,
};
use rwget::transport::{TransportClient, TransportConfig};
use support::sandbox::{Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};
use support::sha256::{sha256_file, sha256_hex};
use url::Url;

fn wget_exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_wget"))
}

fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            ((i.wrapping_mul(41)
                .wrapping_add(seed as usize)
                .wrapping_add(i >> 7))
                & 0xFF) as u8
        })
        .collect()
}

/// Deterministic virtual [`DownloadClock`] recording every requested sleep and advancing
/// virtual monotonic time instantaneously without sleeping real wall-clock time.
struct MockClock {
    now: Mutex<Duration>,
    sleeps: Mutex<Vec<Duration>>,
    cancel_after_sleeps: Option<(usize, CancellationToken)>,
}

impl MockClock {
    fn new() -> Self {
        Self {
            now: Mutex::new(Duration::ZERO),
            sleeps: Mutex::new(Vec::new()),
            cancel_after_sleeps: None,
        }
    }

    fn cancel_on_sleep_count(count: usize, cancel: CancellationToken) -> Self {
        Self {
            now: Mutex::new(Duration::ZERO),
            sleeps: Mutex::new(Vec::new()),
            cancel_after_sleeps: Some((count, cancel)),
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
            let sleep_count = {
                let mut guard = self.sleeps.lock().unwrap();
                guard.push(duration);
                guard.len()
            };
            *self.now.lock().unwrap() += duration;
            if let Some((limit, ref token)) = self.cancel_after_sleeps {
                if sleep_count >= limit {
                    token.cancel();
                    return false;
                }
            }
            !cancel.is_cancelled()
        })
    }
}

#[derive(Debug, Clone)]
struct CapturedReq {
    headers: Vec<(String, String)>,
}

impl CapturedReq {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

type ConnHandler = Box<dyn Fn(usize, &CapturedReq, &mut TcpStream) + Send + Sync>;

struct FlexibleServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<CapturedReq>>>,
    max_conns: usize,
    seen: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl FlexibleServer {
    fn start(max_conns: usize, handler: ConnHandler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind flexible loopback server");
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::new(AtomicUsize::new(0));
        let reqs_clone = Arc::clone(&requests);
        let seen_clone = Arc::clone(&seen);

        let thread = thread::spawn(move || {
            for idx in 0..max_conns {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let Some(req) = read_request_headers(&mut stream) else {
                    break;
                };
                seen_clone.fetch_add(1, Ordering::SeqCst);
                reqs_clone.lock().unwrap().push(req.clone());
                handler(idx, &req, &mut stream);
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Both);
            }
        });

        Self {
            addr,
            requests,
            max_conns,
            seen,
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> Url {
        Url::parse(&format!("http://{}{}", self.addr, path)).unwrap()
    }

    fn requests(&self) -> Vec<CapturedReq> {
        self.requests.lock().unwrap().clone()
    }

    fn shutdown_now(mut self) -> Vec<CapturedReq> {
        if let Some(handle) = self.thread.take() {
            while self.seen.load(Ordering::SeqCst) < self.max_conns && !handle.is_finished() {
                let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
                thread::sleep(Duration::from_millis(5));
            }
            let _ = handle.join();
        }
        self.requests()
    }
}

impl Drop for FlexibleServer {
    fn drop(&mut self) {
        if let Some(handle) = self.thread.take() {
            while !handle.is_finished() {
                let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
                thread::sleep(Duration::from_millis(5));
            }
            let _ = handle.join();
        }
    }
}

fn read_request_headers(stream: &mut TcpStream) -> Option<CapturedReq> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            buf.truncate(pos);
            break;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let _first = lines.next()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Some(CapturedReq { headers })
}

// ===========================================================================
// 1. In-process retry recovers mid-stream disconnect (both 206 resume & 200 reset)
//    with ZERO duplicated bytes
// ===========================================================================

#[tokio::test]
async fn in_process_retry_recovers_mid_stream_disconnect_via_206_and_200_reset_without_duplication()
{
    let payload = deterministic_payload(16_384, 0x1A);
    let expected_sha = sha256_hex(&payload);
    let split = 5_000usize;
    let etag = "\"inproc-v1\"";

    // Part A: Attempt 1 drops at 5000B -> Attempt 2 resumes with Range + If-Range -> 206 completes!
    let p_a = payload.clone();
    let srv_a = FlexibleServer::start(
        2,
        Box::new(move |idx, _req, stream| {
            if idx == 0 {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                    p_a.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&p_a[..split]);
            } else {
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {split}-{}/{}\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                    p_a.len() - 1,
                    p_a.len(),
                    p_a.len() - split
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&p_a[split..]);
            }
        }),
    );

    let sbx_a = Sandbox::new("retry-inproc-206");
    let clock_a = Arc::new(MockClock::new());
    let controls_a = DownloadControls::new(clock_a.clone(), CancellationToken::new());
    let opts_a = Options {
        tries: 3,
        waitretry: Duration::from_secs(2),
        continue_download: false,
        ..Options::default()
    };
    let client = TransportClient::with_default_config();
    let mut out = Vec::new();
    let mut err = Vec::new();

    let outcome_a = download_url_with_controls(
        &client,
        &opts_a,
        srv_a.url("/file206.bin"),
        sbx_a.work_dir(),
        &controls_a,
        &mut out,
        &mut err,
    )
    .await
    .expect("in-process 206 retry should succeed");

    assert_eq!(outcome_a.bytes_written, payload.len() as u64);
    assert_eq!(
        sha256_file(&sbx_a.work_dir().join("file206.bin")).unwrap(),
        expected_sha
    );
    assert_eq!(sbx_a.list_work_files(), vec!["file206.bin"]);
    assert_eq!(clock_a.sleeps(), vec![Duration::from_secs(1)]);

    let reqs_a = srv_a.shutdown_now();
    assert_eq!(reqs_a.len(), 2);
    assert_eq!(reqs_a[0].header("range"), None);
    assert_eq!(reqs_a[1].header("range"), Some("bytes=5000-"));
    assert_eq!(reqs_a[1].header("if-range"), Some(etag));

    // Part B: Attempt 1 drops at 5000B -> Attempt 2 server ignores Range and returns 200 OK
    // -> temp file MUST reset cleanly to byte 0 with ZERO duplicated bytes!
    let p_b = payload.clone();
    let srv_b = FlexibleServer::start(
        2,
        Box::new(move |idx, _req, stream| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                p_b.len()
            );
            let _ = stream.write_all(head.as_bytes());
            if idx == 0 {
                let _ = stream.write_all(&p_b[..split]);
            } else {
                let _ = stream.write_all(&p_b);
            }
        }),
    );

    let sbx_b = Sandbox::new("retry-inproc-200-reset");
    let clock_b = Arc::new(MockClock::new());
    let controls_b = DownloadControls::new(clock_b.clone(), CancellationToken::new());
    let mut out_b = Vec::new();
    let mut err_b = Vec::new();

    let outcome_b = download_url_with_controls(
        &client,
        &opts_a,
        srv_b.url("/file200.bin"),
        sbx_b.work_dir(),
        &controls_b,
        &mut out_b,
        &mut err_b,
    )
    .await
    .expect("in-process 200 reset retry should succeed");

    assert_eq!(outcome_b.bytes_written, payload.len() as u64);
    assert_eq!(
        fs::metadata(sbx_b.work_dir().join("file200.bin"))
            .unwrap()
            .len(),
        payload.len() as u64
    );
    assert_eq!(
        sha256_file(&sbx_b.work_dir().join("file200.bin")).unwrap(),
        expected_sha
    );
    assert_eq!(sbx_b.list_work_files(), vec!["file200.bin"]);
    let reqs_b = srv_b.shutdown_now();
    assert_eq!(reqs_b.len(), 2);
    assert_eq!(reqs_b[1].header("range"), Some("bytes=5000-"));
}

// ===========================================================================
// 2. Retry count (`-t 5`) and linear `--waitretry=3` backoff verified with MockClock
// ===========================================================================

#[tokio::test]
async fn retry_count_and_linear_waitretry_backoff_verified_with_mock_clock() {
    let server = FlexibleServer::start(
        5,
        Box::new(|_idx, _req, stream| {
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\nshort",
            );
        }),
    );

    let sbx = Sandbox::new("retry-backoff-linear");
    let clock = Arc::new(MockClock::new());
    let controls = DownloadControls::new(clock.clone(), CancellationToken::new());
    let opts = Options {
        tries: 5,
        waitretry: Duration::from_secs(3),
        ..Options::default()
    };
    let client = TransportClient::with_default_config();
    let mut out = Vec::new();
    let mut err = Vec::new();

    let started = Instant::now();
    let res = download_url_with_controls(
        &client,
        &opts,
        server.url("/always-drops.bin"),
        sbx.work_dir(),
        &controls,
        &mut out,
        &mut err,
    )
    .await;

    let elapsed = started.elapsed();
    let failure = res.unwrap_err();
    assert_eq!(failure.exit_code(), WgetExitCode::NetworkError);
    assert!(
        elapsed < Duration::from_secs(2),
        "MockClock retry test must complete instantaneously, took {elapsed:?}"
    );
    assert_eq!(
        clock.sleeps(),
        vec![
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(3),
            Duration::from_secs(3),
        ]
    );
    assert!(
        sbx.list_work_files().is_empty(),
        "failed non-`-c` retries must not leave partial target or temp files"
    );

    let reqs = server.shutdown_now();
    assert_eq!(reqs.len(), 5, "expected exactly 5 total attempts");
}

// ===========================================================================
// 3. `--retry-on-http-error=429,503` retries configured codes; 404 & 429 fail
//    immediately after 1 attempt without the flag
// ===========================================================================

#[tokio::test]
async fn retry_on_http_error_retries_listed_codes_and_skips_unlisted_by_default() {
    let payload = deterministic_payload(4_096, 0x3C);
    let expected_sha = sha256_hex(&payload);

    // Part A: 429 -> 503 -> 200 succeeds on attempt 3 with --retry-on-http-error=429,503
    let p_a = payload.clone();
    let srv_retry = FlexibleServer::start(
        3,
        Box::new(move |idx, _req, stream| match idx {
            0 => {
                let _ = stream.write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            1 => {
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            _ => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    p_a.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&p_a);
            }
        }),
    );

    let sbx_a = Sandbox::new("retry-http-429-503");
    let clock_a = Arc::new(MockClock::new());
    let controls_a = DownloadControls::new(clock_a.clone(), CancellationToken::new());
    let opts_a = Options {
        tries: 4,
        waitretry: Duration::from_secs(5),
        retry_on_http_error: vec![429, 503],
        ..Options::default()
    };
    let client = TransportClient::with_default_config();
    let mut out = Vec::new();
    let mut err = Vec::new();

    let outcome = download_url_with_controls(
        &client,
        &opts_a,
        srv_retry.url("/eventual.bin"),
        sbx_a.work_dir(),
        &controls_a,
        &mut out,
        &mut err,
    )
    .await
    .expect("429 & 503 must retry and succeed on attempt 3");

    assert_eq!(outcome.bytes_written, payload.len() as u64);
    assert_eq!(
        sha256_file(&sbx_a.work_dir().join("eventual.bin")).unwrap(),
        expected_sha
    );
    assert_eq!(
        clock_a.sleeps(),
        vec![Duration::from_secs(1), Duration::from_secs(2)]
    );
    assert_eq!(srv_retry.shutdown_now().len(), 3);

    // Part B: Without --retry-on-http-error, 404 and 429 fail immediately on attempt 1 (exit 8)
    for (status_line, label) in [("404 Not Found", "404"), ("429 Too Many Requests", "429")] {
        let sl = status_line.to_string();
        let srv = FlexibleServer::start(
            3,
            Box::new(move |_idx, _req, stream| {
                let resp =
                    format!("HTTP/1.1 {sl}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(resp.as_bytes());
            }),
        );
        let sbx = Sandbox::new(&format!("retry-http-default-{label}"));
        let clock = Arc::new(MockClock::new());
        let controls = DownloadControls::new(clock.clone(), CancellationToken::new());
        let opts = Options {
            tries: 5,
            waitretry: Duration::from_secs(2),
            ..Options::default()
        };
        let mut o = Vec::new();
        let mut e = Vec::new();
        let failure = download_url_with_controls(
            &client,
            &opts,
            srv.url("/err.bin"),
            sbx.work_dir(),
            &controls,
            &mut o,
            &mut e,
        )
        .await
        .unwrap_err();

        assert_eq!(failure.exit_code(), WgetExitCode::ServerError);
        assert!(
            clock.sleeps().is_empty(),
            "{label} must not retry by default"
        );
        assert_eq!(
            srv.requests().len(),
            1,
            "{label} must issue exactly 1 request without --retry-on-http-error"
        );
    }

    // Part C: Invalid --retry-on-http-error codes exit 2 (ParseError) via CLI binary
    let sbx_bad = Sandbox::new("retry-http-invalid-cli");
    for bad in ["99", "600", "abc", "429,"] {
        let res = sbx_bad.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                &format!("--retry-on-http-error={bad}"),
                "http://127.0.0.1:1/never.bin",
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(2),
            "expected ParseError (2) for --retry-on-http-error={bad}"
        );
    }
}

// ===========================================================================
// 4. `--retry-connrefused`: without flag fails on try 1; with flag retries N times
// ===========================================================================

#[tokio::test]
async fn retry_connrefused_controls_whether_closed_port_retries() {
    // Allocate an unused loopback port and drop the listener immediately so TCP connect is refused.
    let closed_addr = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let closed_url = Url::parse(&format!("http://{closed_addr}/refused.bin")).unwrap();
    let client = TransportClient::with_default_config();

    // Without --retry-connrefused: 1 attempt, 0 sleeps, exit 4
    let sbx_no = Sandbox::new("retry-connrefused-off");
    let clock_no = Arc::new(MockClock::new());
    let controls_no = DownloadControls::new(clock_no.clone(), CancellationToken::new());
    let opts_no = Options {
        tries: 3,
        waitretry: Duration::from_secs(2),
        retry_connrefused: false,
        ..Options::default()
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let err_no = download_url_with_controls(
        &client,
        &opts_no,
        closed_url.clone(),
        sbx_no.work_dir(),
        &controls_no,
        &mut out,
        &mut err,
    )
    .await
    .unwrap_err();
    assert_eq!(err_no.exit_code(), WgetExitCode::NetworkError);
    assert_eq!(err_no.detail(), ErrorDetail::ConnectionRefused);
    assert!(
        clock_no.sleeps().is_empty(),
        "without --retry-connrefused, refused connection must fail after 1 attempt with 0 sleeps"
    );

    // With --retry-connrefused + tries=3: 3 attempts, 2 backoff sleeps [1s, 2s], exit 4
    let sbx_yes = Sandbox::new("retry-connrefused-on");
    let clock_yes = Arc::new(MockClock::new());
    let controls_yes = DownloadControls::new(clock_yes.clone(), CancellationToken::new());
    let opts_yes = Options {
        tries: 3,
        waitretry: Duration::from_secs(2),
        retry_connrefused: true,
        ..Options::default()
    };
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let err_yes = download_url_with_controls(
        &client,
        &opts_yes,
        closed_url,
        sbx_yes.work_dir(),
        &controls_yes,
        &mut out2,
        &mut err2,
    )
    .await
    .unwrap_err();
    assert_eq!(err_yes.exit_code(), WgetExitCode::NetworkError);
    assert_eq!(
        clock_yes.sleeps(),
        vec![Duration::from_secs(1), Duration::from_secs(2)]
    );
}

// ===========================================================================
// 5. `-t 0` infinite retries: non-zero backoff floor (no busy loop) & prompt
//    mid-sleep cancellation
// ===========================================================================

#[tokio::test]
async fn infinite_retries_uses_nonzero_backoff_and_cancels_cleanly_mid_sleep() {
    let client = TransportClient::with_default_config();

    // Part A: MockClock with tries=0 AND waitretry=0 proves non-zero backoff floor & cancel
    let srv_a = FlexibleServer::start(
        10,
        Box::new(|_idx, _req, stream| {
            let _ = stream.write_all(
                b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }),
    );
    let cancel_a = CancellationToken::new();
    let clock_a = Arc::new(MockClock::cancel_on_sleep_count(4, cancel_a.clone()));
    let controls_a = DownloadControls::new(clock_a.clone(), cancel_a);
    let opts_a = Options {
        tries: 0,
        waitretry: Duration::ZERO,
        ..Options::default()
    };
    let sbx_a = Sandbox::new("retry-infinite-floor");
    let mut out = Vec::new();
    let mut err = Vec::new();

    let failure_a = download_url_with_controls(
        &client,
        &opts_a,
        srv_a.url("/inf.bin"),
        sbx_a.work_dir(),
        &controls_a,
        &mut out,
        &mut err,
    )
    .await
    .unwrap_err();
    assert_ne!(failure_a.exit_code(), WgetExitCode::Ok);
    assert_eq!(failure_a.detail(), ErrorDetail::Cancelled);
    let sleeps_a = clock_a.sleeps();
    assert_eq!(sleeps_a.len(), 4);
    assert!(
        sleeps_a
            .iter()
            .all(|&d| d == INFINITE_RETRY_MIN_BACKOFF && !d.is_zero()),
        "infinite retry with waitretry=0 must enforce non-zero backoff floor: {sleeps_a:?}"
    );
    assert_eq!(srv_a.requests().len(), 4);

    // Part B: Real SystemClock with tries=0, waitretry=30s -> cancelled mid-sleep after 40ms
    let srv_b = FlexibleServer::start(
        4,
        Box::new(|_idx, _req, stream| {
            let _ = stream.write_all(
                b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }),
    );
    let cancel_b = CancellationToken::new();
    let trigger = cancel_b.clone();
    let controls_b = DownloadControls::new(Arc::new(SystemClock::new()), cancel_b);
    let opts_b = Options {
        tries: 0,
        waitretry: Duration::from_secs(30),
        ..Options::default()
    };
    let sbx_b = Sandbox::new("retry-infinite-midsleep-cancel");
    let mut out_b = Vec::new();
    let mut err_b = Vec::new();

    let canceller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        trigger.cancel();
    });

    let started = Instant::now();
    let failure_b = download_url_with_controls(
        &client,
        &opts_b,
        srv_b.url("/midsleep.bin"),
        sbx_b.work_dir(),
        &controls_b,
        &mut out_b,
        &mut err_b,
    )
    .await
    .unwrap_err();
    let elapsed = started.elapsed();
    let _ = canceller.await;

    assert_ne!(failure_b.exit_code(), WgetExitCode::Ok);
    assert_eq!(failure_b.detail(), ErrorDetail::Cancelled);
    assert!(
        elapsed < Duration::from_millis(500),
        "mid-sleep cancellation must return promptly (not wait full 1s/30s backoff), took {elapsed:?}"
    );
}

// ===========================================================================
// 6. `--read-timeout` / `-T` as no-progress inactivity (trickling succeeds;
//    stalled body & stalled headers fail with NetworkError 4)
// ===========================================================================

#[tokio::test]
async fn read_timeout_allows_steady_trickling_and_fails_on_body_or_header_stall() {
    let client = TransportClient::with_default_config();

    // Part A: Trickling server sends 5 chunks of 1 KiB spaced 40ms apart (total ~160-200ms)
    // under --read-timeout=0.15 -> MUST SUCCEED because every gap < 150ms!
    let full_trickle = deterministic_payload(5 * 1024, 0x6A);
    let trickle_sha = sha256_hex(&full_trickle);
    let trickle_body = full_trickle.clone();
    let srv_trickle = FlexibleServer::start(
        1,
        Box::new(move |_idx, _req, stream| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                trickle_body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.flush();
            for chunk in trickle_body.chunks(1024) {
                let _ = stream.write_all(chunk);
                let _ = stream.flush();
                thread::sleep(Duration::from_millis(40));
            }
        }),
    );

    let sbx_a = Sandbox::new("retry-timeout-trickle");
    let opts_a = Options {
        tries: 1,
        read_timeout: Some(Duration::from_millis(150)),
        ..Options::default()
    };
    let mut out_a = Vec::new();
    let mut err_a = Vec::new();
    let outcome = download_url_with_controls(
        &client,
        &opts_a,
        srv_trickle.url("/trickle.bin"),
        sbx_a.work_dir(),
        &DownloadControls::system(),
        &mut out_a,
        &mut err_a,
    )
    .await
    .expect("steady trickling server within per-chunk read-timeout must succeed");
    assert_eq!(outcome.bytes_written, full_trickle.len() as u64);
    assert_eq!(
        sha256_file(&sbx_a.work_dir().join("trickle.bin")).unwrap(),
        trickle_sha
    );

    // Part B: Stalled body server sends chunk 1 then stalls 350ms under --read-timeout=0.1 -> FAIL (4)
    let srv_stall = FlexibleServer::start(
        1,
        Box::new(|_idx, _req, stream| {
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\nfirst-chunk",
            );
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(350));
        }),
    );
    let sbx_b = Sandbox::new("retry-timeout-stall-body");
    let opts_b = Options {
        tries: 1,
        read_timeout: Some(Duration::from_millis(100)),
        ..Options::default()
    };
    let mut out_b = Vec::new();
    let mut err_b = Vec::new();
    let err_stall = download_url_with_controls(
        &client,
        &opts_b,
        srv_stall.url("/stalled.bin"),
        sbx_b.work_dir(),
        &DownloadControls::system(),
        &mut out_b,
        &mut err_b,
    )
    .await
    .unwrap_err();
    assert_eq!(err_stall.exit_code(), WgetExitCode::NetworkError);
    assert_eq!(err_stall.detail(), ErrorDetail::Timeout);
    assert!(sbx_b.list_work_files().is_empty());

    // Part C: Stalled header server pauses 350ms before sending headers under --read-timeout=0.1 -> FAIL (4)
    let srv_hdr_stall = FlexibleServer::start(
        1,
        Box::new(|_idx, _req, stream| {
            thread::sleep(Duration::from_millis(350));
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }),
    );
    let sbx_c = Sandbox::new("retry-timeout-stall-headers");
    let mut out_c = Vec::new();
    let mut err_c = Vec::new();
    let err_hdr = download_url_with_controls(
        &client,
        &opts_b,
        srv_hdr_stall.url("/stalled-hdr.bin"),
        sbx_c.work_dir(),
        &DownloadControls::system(),
        &mut out_c,
        &mut err_c,
    )
    .await
    .unwrap_err();
    assert_eq!(err_hdr.exit_code(), WgetExitCode::NetworkError);
    assert_eq!(err_hdr.detail(), ErrorDetail::Timeout);
}

// ===========================================================================
// 7. `--limit-rate`: exact sleep recorded on MockClock AND real rate-limit
//    sleep never triggers false `--read-timeout`
// ===========================================================================

#[tokio::test]
async fn limit_rate_throttles_on_mock_clock_and_never_triggers_false_read_timeout() {
    let client = TransportClient::with_default_config();

    // Part A: 64 KiB at --limit-rate=16k on MockClock -> ~4.0s virtual sleep, instant wall time
    let payload_64k = deterministic_payload(64 * 1024, 0x7A);
    let sha_64k = sha256_hex(&payload_64k);
    let p_a = payload_64k.clone();
    let srv_a = FlexibleServer::start(
        1,
        Box::new(move |_idx, _req, stream| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                p_a.len()
            );
            let _ = stream.write_all(head.as_bytes());
            for chunk in p_a.chunks(16 * 1024) {
                let _ = stream.write_all(chunk);
                let _ = stream.flush();
            }
        }),
    );

    let sbx_a = Sandbox::new("retry-rate-mock");
    let clock_a = Arc::new(MockClock::new());
    let controls_a = DownloadControls::new(clock_a.clone(), CancellationToken::new());
    let opts_a = Options {
        tries: 1,
        limit_rate: Some(16 * 1024),
        ..Options::default()
    };
    let mut out_a = Vec::new();
    let mut err_a = Vec::new();

    let started = Instant::now();
    let outcome_a = download_url_with_controls(
        &client,
        &opts_a,
        srv_a.url("/rate64k.bin"),
        sbx_a.work_dir(),
        &controls_a,
        &mut out_a,
        &mut err_a,
    )
    .await
    .expect("rate-limited download on MockClock must succeed");

    assert!(
        started.elapsed() < Duration::from_secs(2),
        "MockClock rate-limit test must run instantaneously"
    );
    assert_eq!(outcome_a.bytes_written, payload_64k.len() as u64);
    assert_eq!(
        sha256_file(&sbx_a.work_dir().join("rate64k.bin")).unwrap(),
        sha_64k
    );
    let total_mock_sleep: Duration = clock_a.sleeps().into_iter().sum();
    assert_eq!(
        total_mock_sleep,
        Duration::from_secs(4),
        "64 KiB at 16 KiB/s must record exact 4.0s throttled sleep"
    );

    // Part B: Real SystemClock throttling sleep (250ms per 4 KiB at 16 KiB/s) > read_timeout (120ms)
    // MUST NOT trigger a false read timeout!
    let payload_8k = deterministic_payload(8 * 1024, 0x7B);
    let sha_8k = sha256_hex(&payload_8k);
    let p_b = payload_8k.clone();
    let srv_b = FlexibleServer::start(
        1,
        Box::new(move |_idx, _req, stream| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                p_b.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&p_b[..4096]);
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(20));
            let _ = stream.write_all(&p_b[4096..]);
            let _ = stream.flush();
        }),
    );

    let sbx_b = Sandbox::new("retry-rate-no-false-timeout");
    let opts_b = Options {
        tries: 1,
        limit_rate: Some(16 * 1024), // 4 KiB => 250ms throttle sleep (> 120ms read_timeout!)
        read_timeout: Some(Duration::from_millis(120)),
        ..Options::default()
    };
    let mut out_b = Vec::new();
    let mut err_b = Vec::new();
    let outcome_b = download_url_with_controls(
        &client,
        &opts_b,
        srv_b.url("/rate8k.bin"),
        sbx_b.work_dir(),
        &DownloadControls::system(),
        &mut out_b,
        &mut err_b,
    )
    .await
    .expect("rate-limit throttling sleep must NEVER trigger false read timeout");

    assert_eq!(outcome_b.bytes_written, payload_8k.len() as u64);
    assert_eq!(
        sha256_file(&sbx_b.work_dir().join("rate8k.bin")).unwrap(),
        sha_8k
    );
}

// ===========================================================================
// 8. `-O -` stdout non-duplication invariant: NEVER retry after emitting bytes
// ===========================================================================

#[tokio::test]
async fn stdout_output_never_retries_or_duplicates_after_bytes_have_been_emitted() {
    let chunk1 = deterministic_payload(128, 0x8A);
    let c1 = chunk1.clone();
    let srv_drop = FlexibleServer::start(
        3,
        Box::new(move |_idx, _req, stream| {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(&c1);
        }),
    );

    let sbx = Sandbox::new("retry-stdout-no-dup");
    let clock = Arc::new(MockClock::new());
    let controls = DownloadControls::new(clock.clone(), CancellationToken::new());
    let opts = Options {
        tries: 3,
        waitretry: Duration::from_secs(2),
        output_document: Some(OutputDocument::Stdout),
        ..Options::default()
    };
    let client = TransportClient::with_default_config();
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();

    let err = download_url_with_controls(
        &client,
        &opts,
        srv_drop.url("/pipe.bin"),
        sbx.work_dir(),
        &controls,
        &mut stdout_buf,
        &mut stderr_buf,
    )
    .await
    .unwrap_err();

    assert_eq!(err.exit_code(), WgetExitCode::NetworkError);
    assert_eq!(
        stdout_buf, chunk1,
        "stdout must contain chunk 1 ONCE and NEVER duplicate it via retry"
    );
    assert!(
        clock.sleeps().is_empty(),
        "stdout drop after emitting bytes must not sleep/retry"
    );
    assert_eq!(
        srv_drop.requests().len(),
        1,
        "server must receive exactly 1 attempt when stdout already emitted bytes"
    );

    // Control: when 0 bytes were emitted to stdout (HTTP 503 under --retry-on-http-error=503),
    // retrying stdout IS safe and writes the full payload cleanly once!
    let full_ok = deterministic_payload(512, 0x8B);
    let f_ok = full_ok.clone();
    let srv_503 = FlexibleServer::start(
        2,
        Box::new(move |idx, _req, stream| {
            if idx == 0 {
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            } else {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    f_ok.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&f_ok);
            }
        }),
    );

    let clock2 = Arc::new(MockClock::new());
    let controls2 = DownloadControls::new(clock2.clone(), CancellationToken::new());
    let opts2 = Options {
        tries: 3,
        waitretry: Duration::from_secs(2),
        retry_on_http_error: vec![503],
        output_document: Some(OutputDocument::Stdout),
        ..Options::default()
    };
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();

    let outcome2 = download_url_with_controls(
        &client,
        &opts2,
        srv_503.url("/pipe503.bin"),
        sbx.work_dir(),
        &controls2,
        &mut stdout2,
        &mut stderr2,
    )
    .await
    .expect("stdout retry before emitting any bytes should succeed");

    assert_eq!(outcome2.bytes_written, full_ok.len() as u64);
    assert_eq!(stdout2, full_ok);
    assert_eq!(clock2.sleeps(), vec![Duration::from_secs(1)]);
}

// ===========================================================================
// 9. End-to-end CLI & `.wgetrc` M4 directives via compiled `wget.exe`
// ===========================================================================

#[test]
fn wgetrc_and_cli_m4_options_work_end_to_end_via_binary() {
    let payload = deterministic_payload(4_096, 0x9C);
    let expected_sha = sha256_hex(&payload);
    let p = payload.clone();
    let server = FlexibleServer::start(
        2,
        Box::new(move |idx, _req, stream| {
            if idx == 0 {
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            } else {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    p.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&p);
            }
        }),
    );

    let sbx = Sandbox::new("retry-wgetrc-m4-e2e");
    let rc_path = sbx.cfg_dir().join("m4.wgetrc");
    fs::write(
        &rc_path,
        "\
tries = 3
waitretry = 0.05
retry_on_http_error = 503
timeout = 5
limit_rate = 1m
continue = on
",
    )
    .unwrap();

    let cfg_arg = format!("--config={}", rc_path.display());
    let url = server.url("/rc_m4.bin").to_string();
    let res = sbx.run_command(
        wget_exe(),
        &[&cfg_arg, "--no-hsts", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert_eq!(
        sha256_file(&sbx.work_dir().join("rc_m4.bin")).unwrap(),
        expected_sha
    );
    assert_eq!(server.shutdown_now().len(), 2);

    // Verify invalid M4 CLI values exit 2 (ParseError) cleanly
    for bad_arg in [
        "--limit-rate=-5k",
        "--limit-rate=badrate",
        "-T-1",
        "--read-timeout=nope",
        "--waitretry=-3",
        "--retry-on-http-error=700",
    ] {
        let r_bad = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", bad_arg, "http://127.0.0.1:1/x"],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_bad.exit_code,
            Some(2),
            "expected ParseError (2) for {bad_arg}, stderr: {}",
            r_bad.sanitized_stderr
        );
    }

    // Verify TransportConfig honors explicit dns_timeout without panicking
    let _cfg = TransportConfig::new()
        .with_dns_timeout(Duration::from_secs(2))
        .with_connect_timeout(Duration::from_secs(3));
}

// ===========================================================================
// 10. `--dns-timeout` enforces DNS lookup deadline cleanly
// ===========================================================================

struct SlowDnsResolver(Duration);

impl reqwest::dns::Resolve for SlowDnsResolver {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let delay = self.0;
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
            let iter: reqwest::dns::Addrs = Box::new(std::iter::once(addr));
            Ok(iter)
        })
    }
}

#[tokio::test]
async fn dns_timeout_aborts_slow_resolution_with_network_timeout_error() {
    let cfg = TransportConfig::new()
        .with_dns_resolver(Arc::new(SlowDnsResolver(Duration::from_millis(350))))
        .with_dns_timeout(Duration::from_millis(60));
    let client = TransportClient::new(cfg);

    let sbx = Sandbox::new("retry-dns-timeout");
    let opts = Options {
        tries: 1,
        dns_timeout: Some(Duration::from_millis(60)),
        ..Options::default()
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let started = Instant::now();
    let failure = download_url_with_controls(
        &client,
        &opts,
        Url::parse("http://slow-dns.invalid/file.bin").unwrap(),
        sbx.work_dir(),
        &DownloadControls::system(),
        &mut out,
        &mut err,
    )
    .await
    .unwrap_err();

    assert_eq!(failure.exit_code(), WgetExitCode::NetworkError);
    assert_eq!(failure.detail(), ErrorDetail::Timeout);
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "DNS timeout should abort promptly before 350ms resolver finishes"
    );
}

// ===========================================================================
// 11. In-process disconnect retry: conflicting 206 validator fails immediately
//     (ServerError 8), cleans up temp files / preserves -O target / persists
//     original `-c` sidecar without splicing versions
// ===========================================================================

#[tokio::test]
async fn in_process_retry_rejects_conflicting_206_validator_immediately_and_preserves_state() {
    let client = TransportClient::with_default_config();

    // Case A: non-`-c`, `-t 3`, default output -> stops at attempt 2, leaves zero files!
    let srv_a = FlexibleServer::start(
        3,
        Box::new(|idx, _req, stream| {
            if idx == 0 {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\nConnection: close\r\n\r\nAAAA",
                );
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nContent-Length: 6\r\nETag: \"v2\"\r\nConnection: close\r\n\r\nBBBBBB",
                );
            }
        }),
    );

    let sbx_a = Sandbox::new("retry-inproc-206-conflict-noc");
    let clock_a = Arc::new(MockClock::new());
    let controls_a = DownloadControls::new(clock_a.clone(), CancellationToken::new());
    let opts_a = Options {
        tries: 3,
        waitretry: Duration::from_secs(2),
        continue_download: false,
        ..Options::default()
    };
    let mut out_a = Vec::new();
    let mut err_a = Vec::new();

    let err_res_a = download_url_with_controls(
        &client,
        &opts_a,
        srv_a.url("/conflict.bin"),
        sbx_a.work_dir(),
        &controls_a,
        &mut out_a,
        &mut err_a,
    )
    .await
    .unwrap_err();

    assert_eq!(err_res_a.exit_code(), WgetExitCode::ServerError);
    assert_eq!(err_res_a.detail(), ErrorDetail::General);
    assert!(
        err_res_a.message().contains("ETag"),
        "expected ETag diagnostic in error: {}",
        err_res_a.message()
    );
    assert_eq!(clock_a.sleeps(), vec![Duration::from_secs(1)]);
    assert!(
        sbx_a.list_work_files().is_empty(),
        "non-`-c` conflict must leave zero target or temp files, found: {:?}",
        sbx_a.list_work_files()
    );
    let reqs_a = srv_a.shutdown_now();
    assert_eq!(
        reqs_a.len(),
        2,
        "must stop immediately on 206 validator conflict without wasting attempt 3"
    );
    assert_eq!(reqs_a[1].header("range"), Some("bytes=4-"));
    assert_eq!(reqs_a[1].header("if-range"), Some("\"v1\""));

    // Case B: non-`-c`, `-t 3`, `-O existing.bin` with pre-existing target file ->
    // stops at attempt 2, cleans up `.rwget.tmp.*`, leaves pre-existing target untouched!
    let srv_b = FlexibleServer::start(
        3,
        Box::new(|idx, _req, stream| {
            if idx == 0 {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\nConnection: close\r\n\r\nAAAA",
                );
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nContent-Length: 6\r\nETag: \"v2\"\r\nConnection: close\r\n\r\nBBBBBB",
                );
            }
        }),
    );

    let sbx_b = Sandbox::new("retry-inproc-206-conflict-o-existing");
    let existing_path = sbx_b.work_dir().join("existing.bin");
    let sentinel = b"PREEXISTING-O-FILE-UNTOUCHED";
    fs::write(&existing_path, sentinel).unwrap();

    let clock_b = Arc::new(MockClock::new());
    let controls_b = DownloadControls::new(clock_b.clone(), CancellationToken::new());
    let opts_b = Options {
        tries: 3,
        waitretry: Duration::from_secs(2),
        continue_download: false,
        output_document: Some(OutputDocument::File(std::path::PathBuf::from(
            "existing.bin",
        ))),
        ..Options::default()
    };
    let mut out_b = Vec::new();
    let mut err_b = Vec::new();

    let err_res_b = download_url_with_controls(
        &client,
        &opts_b,
        srv_b.url("/conflict_o.bin"),
        sbx_b.work_dir(),
        &controls_b,
        &mut out_b,
        &mut err_b,
    )
    .await
    .unwrap_err();

    assert_eq!(err_res_b.exit_code(), WgetExitCode::ServerError);
    assert_eq!(err_res_b.detail(), ErrorDetail::General);
    assert_eq!(
        fs::read(&existing_path).unwrap(),
        sentinel,
        "pre-existing -O target must remain completely untouched"
    );
    assert_eq!(
        sbx_b.list_work_files(),
        vec!["existing.bin"],
        "must clean up .rwget.tmp.* and leave only untouched existing.bin"
    );
    assert_eq!(srv_b.shutdown_now().len(), 2);

    // Case C: `-c`, `-t 3`, in-process retry -> attempt 1 drops with ETag "v1",
    // attempt 2 returns conflicting 206 with ETag "v2" -> fails immediately, target
    // absent, sidecar `.rwget.part` + `.rwget.state` persisted with original `"v1"`!
    let srv_c = FlexibleServer::start(
        3,
        Box::new(|idx, _req, stream| {
            if idx == 0 {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\nConnection: close\r\n\r\nAAAA",
                );
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nContent-Length: 6\r\nETag: \"v2\"\r\nConnection: close\r\n\r\nBBBBBB",
                );
            }
        }),
    );

    let sbx_c = Sandbox::new("retry-inproc-206-conflict-continue");
    let clock_c = Arc::new(MockClock::new());
    let controls_c = DownloadControls::new(clock_c.clone(), CancellationToken::new());
    let opts_c = Options {
        tries: 3,
        waitretry: Duration::from_secs(2),
        continue_download: true,
        ..Options::default()
    };
    let mut out_c = Vec::new();
    let mut err_c = Vec::new();

    let err_res_c = download_url_with_controls(
        &client,
        &opts_c,
        srv_c.url("/continue_conflict.bin"),
        sbx_c.work_dir(),
        &controls_c,
        &mut out_c,
        &mut err_c,
    )
    .await
    .unwrap_err();

    assert_eq!(err_res_c.exit_code(), WgetExitCode::ServerError);
    assert_eq!(err_res_c.detail(), ErrorDetail::General);
    assert_eq!(clock_c.sleeps(), vec![Duration::from_secs(1)]);
    assert!(
        !sbx_c.work_dir().join("continue_conflict.bin").exists(),
        "target must NOT be created on 206 conflict"
    );
    assert_eq!(
        fs::read(sbx_c.work_dir().join("continue_conflict.bin.rwget.part")).unwrap(),
        b"AAAA",
        ".rwget.part must persist the verified prefix from attempt 1"
    );
    let state_c =
        fs::read_to_string(sbx_c.work_dir().join("continue_conflict.bin.rwget.state")).unwrap();
    assert!(
        state_c.contains("etag=\"v1\""),
        ".rwget.state must preserve original ETag \"v1\", got: {state_c}"
    );
    assert!(
        !state_c.contains("\"v2\""),
        ".rwget.state must NEVER store conflicting ETag \"v2\", got: {state_c}"
    );
    assert!(state_c.contains("bytes_written=4"));
    assert!(state_c.contains("expected_total=10"));
    assert_eq!(srv_c.shutdown_now().len(), 2);
}
