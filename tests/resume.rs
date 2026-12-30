//! M4 integration tests for safe HTTP resume (`-c` / `--continue`):
//! - Sidecar persistence (`<target>.rwget.part` + `<target>.rwget.state`) with no-fake-complete guarantee
//! - RFC 9110 `If-Range` validation (strong ETag preferred, weak ETag never sent, `Last-Modified` fallback)
//! - Pre-existing truncated file resume (validator-less, staged safely without mutating original in-place)
//! - Resource change (`200 OK`) resets to byte 0 and NEVER appends onto old bytes
//! - `416 Range Not Satisfiable`: confirmed (matching length + validator via 416 or HEAD) vs unconfirmed
//! - Malformed / mismatched `206 Content-Range` & `Content-Length` rejection preserving original untouched
//! - Pre-flight file I/O errors (directory target, missing parent, read-only target) exiting 3 without retries

#[allow(dead_code)]
mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use support::sandbox::{require_reference_wget, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};
use support::sha256::{sha256_file, sha256_hex};

fn wget_exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_wget"))
}

fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            ((i.wrapping_mul(37)
                .wrapping_add(seed as usize)
                .wrapping_add(i >> 8))
                & 0xFF) as u8
        })
        .collect()
}

#[derive(Debug, Clone)]
struct CapturedReq {
    method: String,
    target: String,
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

/// Scripted per-connection action executed by [`ScriptedServer`].
enum ScriptAction {
    /// Send raw HTTP header block + exact body bytes, then immediately close the socket.
    RawResponse {
        status_line: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Send raw HTTP header block + body written in distinct flushed chunks, then close.
    RawChunks {
        status_line: String,
        headers: Vec<(String, String)>,
        chunks: Vec<Vec<u8>>,
    },
}

/// Deterministic loopback HTTP server executing an ordered queue of scripted responses
/// while recording every incoming request method, target, and headers.
struct ScriptedServer {
    addr: std::net::SocketAddr,
    requests: Arc<Mutex<Vec<CapturedReq>>>,
    thread: Option<JoinHandle<()>>,
}

impl ScriptedServer {
    fn start(actions: Vec<ScriptAction>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind scripted loopback server");
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_clone = Arc::clone(&requests);

        let thread = thread::spawn(move || {
            for action in actions {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let Some(req) = read_request(&mut stream) else {
                    break;
                };
                reqs_clone.lock().unwrap().push(req.clone());

                match action {
                    ScriptAction::RawResponse {
                        status_line,
                        headers,
                        body,
                    } => {
                        let mut head = format!("HTTP/1.1 {status_line}\r\n");
                        for (k, v) in headers {
                            head.push_str(&format!("{k}: {v}\r\n"));
                        }
                        head.push_str("Connection: close\r\n\r\n");
                        let _ = stream.write_all(head.as_bytes());
                        if !req.method.eq_ignore_ascii_case("HEAD") && !body.is_empty() {
                            let _ = stream.write_all(&body);
                        }
                        let _ = stream.flush();
                        let _ = stream.shutdown(Shutdown::Both);
                    }
                    ScriptAction::RawChunks {
                        status_line,
                        headers,
                        chunks,
                    } => {
                        let mut head = format!("HTTP/1.1 {status_line}\r\n");
                        for (k, v) in headers {
                            head.push_str(&format!("{k}: {v}\r\n"));
                        }
                        head.push_str("Connection: close\r\n\r\n");
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.flush();
                        if !req.method.eq_ignore_ascii_case("HEAD") {
                            for chunk in chunks {
                                if !chunk.is_empty() {
                                    let _ = stream.write_all(&chunk);
                                    let _ = stream.flush();
                                }
                            }
                        }
                        let _ = stream.shutdown(Shutdown::Both);
                    }
                }
            }
        });

        Self {
            addr,
            requests,
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn requests(&self) -> Vec<CapturedReq> {
        self.requests.lock().unwrap().clone()
    }

    fn finish(mut self) -> Vec<CapturedReq> {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        self.requests()
    }

    fn shutdown_and_collect(mut self) -> Vec<CapturedReq> {
        if let Some(handle) = self.thread.take() {
            while !handle.is_finished() {
                let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
                thread::sleep(Duration::from_millis(5));
            }
            let _ = handle.join();
        }
        self.requests()
    }
}

impl Drop for ScriptedServer {
    fn drop(&mut self) {
        if let Some(handle) = self.thread.take() {
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
            let _ = handle.join();
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Option<CapturedReq> {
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
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Some(CapturedReq {
        method,
        target,
        headers,
    })
}

// ===========================================================================
// 1. Interrupted `-c` saves sidecar (no fake-complete), resumes with If-Range
//    strong ETag, verifies exact SHA-256, and cleans up sidecar files
// ===========================================================================

#[test]
fn resume_rechecks_local_sidecar_after_waiting_for_response() {
    for (status, busy) in [(206, false), (416, false), (416, true)] {
        let sbx = Sandbox::new(&format!("resume-replaced-{status}"));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/a/file", listener.local_addr().unwrap());
        let part = sbx.work_dir().join("file.rwget.part");
        let state = sbx.work_dir().join("file.rwget.state");
        let total = if status == 416 { 4 } else { 8 };
        let original =
            format!("version=1\nurl={url}\nbytes_written=4\nexpected_total={total}\netag=\"v1\"\n");
        fs::write(&part, b"AAAA").unwrap();
        fs::write(&state, &original).unwrap();

        // Another transfer has finished saving the same number of bytes by the time
        // the response arrives. Length and ETag alone cannot distinguish these files.
        let other = if busy {
            original
        } else {
            original.replace("/a/file", "/b/file")
        };
        let new_state = other.clone();
        let dir = sbx.work_dir().to_path_buf();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_request(&mut stream).unwrap();
            assert_eq!(req.header("Range"), Some("bytes=4-"));
            let part = dir.join("file.rwget.part");
            fs::write(&part, b"BBBB").unwrap();
            fs::write(dir.join("file.rwget.state"), new_state).unwrap();
            let guard = fs::OpenOptions::new().write(true).open(part).unwrap();
            if busy {
                guard.try_lock().unwrap();
            }
            let response = if status == 416 {
                "416 Range Not Satisfiable\r\nContent-Range: bytes */4\r\nContent-Length: 0\r\nETag: \"v1\"\r\n\r\n"
            } else {
                "206 Partial Content\r\nContent-Range: bytes 4-7/8\r\nContent-Length: 4\r\nETag: \"v1\"\r\n\r\nAAAA"
            };
            write!(stream, "HTTP/1.1 {response}").unwrap();
            // Returning the handle keeps it locked until the subprocess exits.
            guard
        });
        let result = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--no-proxy",
                "-c",
                "-t",
                "1",
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        drop(worker.join().unwrap());
        assert_eq!(result.exit_code, Some(3), "{}", result.sanitized_stderr);
        assert!(!sbx.work_dir().join("file").exists());
        assert_eq!(fs::read(&part).unwrap(), b"BBBB");
        assert_eq!(fs::read_to_string(&state).unwrap(), other);
    }
}

#[test]
fn resume_shorter_failed_restart_preserves_only_compatible_progress() {
    let response = |etag: &str, body: &[u8]| ScriptAction::RawResponse {
        status_line: "200 OK".into(),
        headers: vec![
            ("Content-Length".into(), "16".into()),
            ("ETag".into(), etag.into()),
        ],
        body: body.to_vec(),
    };
    let server = ScriptedServer::start(vec![
        response("\"v1\"", b"abcdefgh"),
        response("\"v1\"", b"abcd"), // Shorter retry in the same process.
        response("\"v1\"", b"ab"),   // Shorter restart in a new process.
        response("\"v2\"", b"XY"),
    ]);
    let sbx = Sandbox::new("resume-shorter");
    let url = server.url("/file");
    for (tries, bytes, etag) in [
        ("2", b"abcdefgh".as_slice(), "v1"),
        ("1", b"abcdefgh", "v1"),
        ("1", b"XY", "v2"),
    ] {
        let result = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-c",
                "-t",
                tries,
                "--waitretry=0",
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(result.exit_code, Some(4), "{}", result.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("file.rwget.part")).unwrap(),
            bytes
        );
        let state = fs::read_to_string(sbx.work_dir().join("file.rwget.state")).unwrap();
        assert!(state.contains(&format!("bytes_written={}\n", bytes.len())));
        assert!(state.contains(&format!("etag=\"{etag}\"")));
    }
    let requests = server.finish();
    for req in &requests[1..] {
        assert_eq!(req.header("Range"), Some("bytes=8-"));
    }
}

#[test]
fn resume_adjusted_extension_finds_saved_progress_on_restart() {
    for (mime, name) in [("text/html", "page.html"), ("text/css", "page.css")] {
        let sbx = Sandbox::new(name);
        let headers = vec![
            ("Content-Type".into(), mime.into()),
            ("ETag".into(), "\"v1\"".into()),
        ];
        let mut first = headers.clone();
        first.push(("Content-Length".into(), "8".into()));
        let mut second = headers;
        if mime == "text/css" {
            second.remove(0); // A 206 with If-Range can omit Content-Type.
        }
        second.push(("Content-Range".into(), "bytes 4-7/8".into()));
        second.push(("Content-Length".into(), "4".into()));
        let server = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".into(),
                headers: first,
                body: b"abcd".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".into(),
                headers: second,
                body: b"efgh".to_vec(),
            },
        ]);
        let url = server.url("/page");
        for code in [4, 0] {
            let result = sbx.run_command(
                wget_exe(),
                &["--no-config", "--no-hsts", "-c", "-E", "-t", "1", &url],
                &[],
                DEFAULT_SUBPROCESS_TIMEOUT,
            );
            assert_eq!(result.exit_code, Some(code), "{}", result.sanitized_stderr);
        }
        let requests = server.finish();
        assert_eq!(requests[1].header("Range"), Some("bytes=4-"));
        assert_eq!(requests[1].header("If-Range"), Some("\"v1\""));
        assert_eq!(fs::read(sbx.work_dir().join(name)).unwrap(), b"abcdefgh");
        assert_eq!(sbx.list_work_files(), vec![name]);
    }
}

#[test]
fn interrupted_continue_saves_sidecar_and_resumes_with_strong_etag_if_range() {
    let payload = deterministic_payload(16_384, 0x11);
    let expected_sha = sha256_hex(&payload);
    let split = 5_000usize;
    let etag = "\"strong-etag-v1\"";

    let server = ScriptedServer::start(vec![
        // Run 1: sends only first 5000 bytes of 16384 and closes TCP socket.
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), payload.len().to_string()),
                ("ETag".to_string(), etag.to_string()),
            ],
            body: payload[..split].to_vec(),
        },
        // Run 2: serves 206 Partial Content for bytes 5000-16383/16384.
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                (
                    "Content-Range".to_string(),
                    format!("bytes {split}-{}/{}", payload.len() - 1, payload.len()),
                ),
                (
                    "Content-Length".to_string(),
                    (payload.len() - split).to_string(),
                ),
                ("ETag".to_string(), etag.to_string()),
            ],
            body: payload[split..].to_vec(),
        },
        // Run 3 (non-`-c` control): drops at 5000 bytes -> must leave ZERO files!
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![("Content-Length".to_string(), payload.len().to_string())],
            body: payload[..split].to_vec(),
        },
    ]);

    let sbx = Sandbox::new("resume-sidecar-etag");
    let url = server.url("/artifact.bin");

    // Run 1: `-c -t 1` drops mid-stream -> exit 4, NO fake-complete target, sidecar saved!
    let r1 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r1.exit_code, Some(4), "stderr: {}", r1.sanitized_stderr);
    assert!(
        !sbx.work_dir().join("artifact.bin").exists(),
        "interrupted -c download must NEVER leave a fake-complete target file"
    );
    let part_path = sbx.work_dir().join("artifact.bin.rwget.part");
    let state_path = sbx.work_dir().join("artifact.bin.rwget.state");
    assert_eq!(fs::metadata(&part_path).unwrap().len(), split as u64);
    let state_text = fs::read_to_string(&state_path).unwrap();
    assert!(state_text.contains(&format!("bytes_written={split}")));
    assert!(state_text.contains(&format!("etag={etag}")));
    assert!(state_text.contains(&format!("expected_total={}", payload.len())));

    // Run 2: restarted `-c -t 1` sends Range + If-Range, completes cleanly, removes sidecars!
    let r2 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r2.exit_code, Some(0), "stderr: {}", r2.sanitized_stderr);
    let final_path = sbx.work_dir().join("artifact.bin");
    assert_eq!(sha256_file(&final_path).unwrap(), expected_sha);
    assert!(!part_path.exists(), ".rwget.part must be removed on commit");
    assert!(
        !state_path.exists(),
        ".rwget.state must be removed on commit"
    );
    assert_eq!(sbx.list_work_files(), vec!["artifact.bin"]);

    // Run 3 (control without `-c`): drops mid-stream -> exit 4, ZERO target or temp files left!
    let sbx_noc = Sandbox::new("resume-no-c-cleanup");
    let r3 = sbx_noc.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r3.exit_code, Some(4));
    assert!(
        sbx_noc.list_work_files().is_empty(),
        "non-`-c` failure must leave zero files, found: {:?}",
        sbx_noc.list_work_files()
    );

    let reqs = server.finish();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].target, "/artifact.bin");
    assert_eq!(reqs[0].header("range"), None);
    assert_eq!(reqs[1].target, "/artifact.bin");
    assert_eq!(reqs[1].header("range"), Some("bytes=5000-"));
    assert_eq!(reqs[1].header("if-range"), Some(etag));
}

// ===========================================================================
// 2. Pre-existing truncated file on disk (no sidecar) resumes cleanly with `-c`
// ===========================================================================

#[test]
fn preexisting_truncated_file_resumes_without_if_range_and_matches_full_sha256() {
    let payload = deterministic_payload(12_288, 0x22);
    let expected_sha = sha256_hex(&payload);
    let prefix_len = 4_096usize;

    let server = ScriptedServer::start(vec![ScriptAction::RawResponse {
        status_line: "206 Partial Content".to_string(),
        headers: vec![
            (
                "Content-Range".to_string(),
                format!("bytes {prefix_len}-{}/{}", payload.len() - 1, payload.len()),
            ),
            (
                "Content-Length".to_string(),
                (payload.len() - prefix_len).to_string(),
            ),
        ],
        body: payload[prefix_len..].to_vec(),
    }]);

    let sbx = Sandbox::new("resume-preexisting");
    let target = sbx.work_dir().join("existing.bin");
    fs::write(&target, &payload[..prefix_len]).unwrap();

    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-c",
            "-t",
            "1",
            &server.url("/existing.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert_eq!(sha256_file(&target).unwrap(), expected_sha);
    assert_eq!(
        sbx.list_work_files(),
        vec!["existing.bin"],
        "must update target in place without creating .1 or leaving sidecar"
    );

    let reqs = server.finish();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].header("range"), Some("bytes=4096-"));
    assert_eq!(
        reqs[0].header("if-range"),
        None,
        "validator-less pre-existing file must not fabricate If-Range"
    );
}

// ===========================================================================
// 3. Resource changed on server (200 OK) writes fresh file from byte 0 (NEVER appends!)
// ===========================================================================

#[test]
fn resource_changed_returning_200_writes_fresh_file_and_never_appends_to_old_bytes() {
    let old_payload = deterministic_payload(10_000, 0x33);
    // Deliberately choose a SHORTER new payload (2000B < old 5000B) to prove we don't
    // fall into C Wget's broken `restval >= contlen` shortcut AND never append!
    let new_payload_short = deterministic_payload(2_000, 0x99);
    let new_payload_long = deterministic_payload(14_000, 0xAA);
    let split = 5_000usize;

    let server = ScriptedServer::start(vec![
        // First run: drops at 5000B with strong ETag "v1"
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), old_payload.len().to_string()),
                ("ETag".to_string(), "\"v1\"".to_string()),
            ],
            body: old_payload[..split].to_vec(),
        },
        // Second run: ETag changed to "v2", server replies 200 OK with shorter new payload
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                (
                    "Content-Length".to_string(),
                    new_payload_short.len().to_string(),
                ),
                ("ETag".to_string(), "\"v2\"".to_string()),
            ],
            body: new_payload_short.clone(),
        },
        // Third run (pre-existing target on disk, server ignores Range -> 200 OK with larger payload)
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![(
                "Content-Length".to_string(),
                new_payload_long.len().to_string(),
            )],
            body: new_payload_long.clone(),
        },
    ]);

    // Case A: sidecar with ETag "v1" -> 200 OK with shorter "v2"
    let sbx_a = Sandbox::new("resume-200-changed-sidecar");
    let url = server.url("/changed.bin");
    let r1 = sbx_a.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r1.exit_code, Some(4));

    let r2 = sbx_a.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r2.exit_code, Some(0), "stderr: {}", r2.sanitized_stderr);
    let saved_a = fs::read(sbx_a.work_dir().join("changed.bin")).unwrap();
    assert_eq!(saved_a.len(), new_payload_short.len());
    assert_eq!(sha256_hex(&saved_a), sha256_hex(&new_payload_short));
    assert_eq!(
        sbx_a.list_work_files(),
        vec!["changed.bin"],
        "stale sidecar files must be removed after fresh 200 OK commit"
    );

    // Case B: pre-existing file on disk -> server ignores Range and returns 200 OK
    let sbx_b = Sandbox::new("resume-200-changed-existing");
    fs::write(sbx_b.work_dir().join("changed.bin"), &old_payload[..3_000]).unwrap();
    let r3 = sbx_b.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r3.exit_code, Some(0), "stderr: {}", r3.sanitized_stderr);
    let saved_b = fs::read(sbx_b.work_dir().join("changed.bin")).unwrap();
    assert_eq!(saved_b.len(), new_payload_long.len());
    assert_eq!(sha256_hex(&saved_b), sha256_hex(&new_payload_long));

    let reqs = server.finish();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[1].header("range"), Some("bytes=5000-"));
    assert_eq!(reqs[1].header("if-range"), Some("\"v1\""));
    assert_eq!(reqs[2].header("range"), Some("bytes=3000-"));
}

// ===========================================================================
// 4. Weak ETag (`W/"weak"`) is NEVER sent in `If-Range` (falls back to Last-Modified)
// ===========================================================================

#[test]
fn weak_etag_is_not_sent_in_if_range_and_falls_back_to_last_modified() {
    let payload = deterministic_payload(8_192, 0x44);
    let expected_sha = sha256_hex(&payload);
    let split = 2_048usize;
    let last_mod = "Wed, 21 Oct 2015 07:28:00 GMT";

    let server = ScriptedServer::start(vec![
        // Case A run 1: Weak ETag + Last-Modified, disconnects at 2048
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), payload.len().to_string()),
                ("ETag".to_string(), "W/\"weak-etag-1\"".to_string()),
                ("Last-Modified".to_string(), last_mod.to_string()),
            ],
            body: payload[..split].to_vec(),
        },
        // Case A run 2: 206 completion
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                (
                    "Content-Range".to_string(),
                    format!("bytes {split}-{}/{}", payload.len() - 1, payload.len()),
                ),
                (
                    "Content-Length".to_string(),
                    (payload.len() - split).to_string(),
                ),
            ],
            body: payload[split..].to_vec(),
        },
        // Case B run 1: Weak ETag ONLY (no Last-Modified), disconnects at 2048
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), payload.len().to_string()),
                ("ETag".to_string(), "W/\"weak-only\"".to_string()),
            ],
            body: payload[..split].to_vec(),
        },
        // Case B run 2: 206 completion
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                (
                    "Content-Range".to_string(),
                    format!("bytes {split}-{}/{}", payload.len() - 1, payload.len()),
                ),
                (
                    "Content-Length".to_string(),
                    (payload.len() - split).to_string(),
                ),
            ],
            body: payload[split..].to_vec(),
        },
    ]);

    // Case A: weak ETag + Last-Modified -> If-Range uses Last-Modified
    let sbx_a = Sandbox::new("resume-weak-etag-lm");
    let url_a = server.url("/weak_lm.bin");
    assert_eq!(
        sbx_a
            .run_command(
                wget_exe(),
                &["--no-config", "--no-hsts", "-c", "-t", "1", &url_a],
                &[],
                DEFAULT_SUBPROCESS_TIMEOUT,
            )
            .exit_code,
        Some(4)
    );
    assert_eq!(
        sbx_a
            .run_command(
                wget_exe(),
                &["--no-config", "--no-hsts", "-c", "-t", "1", &url_a],
                &[],
                DEFAULT_SUBPROCESS_TIMEOUT,
            )
            .exit_code,
        Some(0)
    );
    assert_eq!(
        sha256_file(&sbx_a.work_dir().join("weak_lm.bin")).unwrap(),
        expected_sha
    );

    // Case B: weak ETag only -> NO If-Range sent at all
    let sbx_b = Sandbox::new("resume-weak-etag-only");
    let url_b = server.url("/weak_only.bin");
    assert_eq!(
        sbx_b
            .run_command(
                wget_exe(),
                &["--no-config", "--no-hsts", "-c", "-t", "1", &url_b],
                &[],
                DEFAULT_SUBPROCESS_TIMEOUT,
            )
            .exit_code,
        Some(4)
    );
    assert_eq!(
        sbx_b
            .run_command(
                wget_exe(),
                &["--no-config", "--no-hsts", "-c", "-t", "1", &url_b],
                &[],
                DEFAULT_SUBPROCESS_TIMEOUT,
            )
            .exit_code,
        Some(0)
    );
    assert_eq!(
        sha256_file(&sbx_b.work_dir().join("weak_only.bin")).unwrap(),
        expected_sha
    );

    let reqs = server.finish();
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[1].header("range"), Some("bytes=2048-"));
    assert_eq!(
        reqs[1].header("if-range"),
        Some(last_mod),
        "must fall back to Last-Modified when ETag is weak"
    );
    assert_eq!(reqs[3].header("range"), Some("bytes=2048-"));
    assert_eq!(
        reqs[3].header("if-range"),
        None,
        "weak ETag alone MUST NOT be sent in If-Range"
    );
}

// ===========================================================================
// 5. `416 Range Not Satisfiable`: confirmed complete vs unconfirmed preservation
// ===========================================================================

#[test]
fn status_416_commits_only_when_length_and_validator_confirmed_else_preserves_and_advises() {
    let payload = deterministic_payload(4_096, 0x55);
    let expected_sha = sha256_hex(&payload);
    let etag = "\"confirm-416-v1\"";

    let server = ScriptedServer::start(vec![
        // 5a: 416 with matching Content-Range AND matching strong ETag directly on 416
        ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes */4096".to_string()),
                ("ETag".to_string(), etag.to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        },
        // 5b: 416 omitting ETag -> followed by HEAD confirming Content-Length=4096 & ETag
        ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes */4096".to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        },
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), "4096".to_string()),
                ("ETag".to_string(), etag.to_string()),
            ],
            body: Vec::new(),
        },
        // 5c: Unconfirmed 416 on pre-existing validator-less file (same length, no validator)
        ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes */4096".to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        },
        // 5d: Unconfirmed 416 with validator mismatch (server now has "v2", local stored "v1")
        ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes */4096".to_string()),
                ("ETag".to_string(), "\"confirm-416-v2\"".to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        },
        // 5e: Unconfirmed 416 where local length (5000) > remote total (4096)
        ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes */4096".to_string()),
                ("ETag".to_string(), etag.to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        },
        // 5f: Unconfirmed 416 missing Content-Range header entirely
        ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                ("ETag".to_string(), etag.to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        },
    ]);

    let write_sidecar = |dir: &Path, name: &str, url: &str, bytes: &[u8], stored_etag: &str| {
        let part = dir.join(format!("{name}.rwget.part"));
        let state = dir.join(format!("{name}.rwget.state"));
        fs::write(&part, bytes).unwrap();
        fs::write(
            &state,
            format!(
                "version=1\nurl={url}\nbytes_written={}\nexpected_total={}\netag={stored_etag}\n",
                bytes.len(),
                bytes.len()
            ),
        )
        .unwrap();
    };

    // 5a: Confirmed directly from 416 headers -> exit 0, commits file, removes sidecars
    let sbx_5a = Sandbox::new("resume-416-direct");
    let url_5a = server.url("/ok_direct.bin");
    write_sidecar(sbx_5a.work_dir(), "ok_direct.bin", &url_5a, &payload, etag);
    let r5a = sbx_5a.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", &url_5a],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r5a.exit_code, Some(0), "stderr: {}", r5a.sanitized_stderr);
    assert_eq!(
        sha256_file(&sbx_5a.work_dir().join("ok_direct.bin")).unwrap(),
        expected_sha
    );
    assert_eq!(sbx_5a.list_work_files(), vec!["ok_direct.bin"]);

    // 5b: Confirmed via confirmation HEAD -> exit 0, commits file, removes sidecars
    let sbx_5b = Sandbox::new("resume-416-head");
    let url_5b = server.url("/ok_head.bin");
    write_sidecar(sbx_5b.work_dir(), "ok_head.bin", &url_5b, &payload, etag);
    let r5b = sbx_5b.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", &url_5b],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r5b.exit_code, Some(0), "stderr: {}", r5b.sanitized_stderr);
    assert_eq!(
        sha256_file(&sbx_5b.work_dir().join("ok_head.bin")).unwrap(),
        expected_sha
    );
    assert_eq!(sbx_5b.list_work_files(), vec!["ok_head.bin"]);

    // 5c: Unconfirmed (pre-existing file without validator) -> exit 8, file preserved, advice printed
    let sbx_5c = Sandbox::new("resume-416-novalidator");
    let url_5c = server.url("/no_val.bin");
    let orig_5c = deterministic_payload(4_096, 0x77);
    fs::write(sbx_5c.work_dir().join("no_val.bin"), &orig_5c).unwrap();
    let r5c = sbx_5c.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", &url_5c],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r5c.exit_code, Some(8), "stderr: {}", r5c.sanitized_stderr);
    assert_eq!(
        fs::read(sbx_5c.work_dir().join("no_val.bin")).unwrap(),
        orig_5c
    );
    assert!(
        r5c.sanitized_stderr.contains("re-download"),
        "expected re-download advice in stderr: {}",
        r5c.sanitized_stderr
    );

    // 5d: Unconfirmed (validator mismatch) -> exit 8, sidecar preserved, no target committed
    let sbx_5d = Sandbox::new("resume-416-mismatch");
    let url_5d = server.url("/mismatch.bin");
    write_sidecar(sbx_5d.work_dir(), "mismatch.bin", &url_5d, &payload, etag);
    let r5d = sbx_5d.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", &url_5d],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r5d.exit_code, Some(8), "stderr: {}", r5d.sanitized_stderr);
    assert!(!sbx_5d.work_dir().join("mismatch.bin").exists());
    assert!(sbx_5d.work_dir().join("mismatch.bin.rwget.part").is_file());
    assert!(sbx_5d.work_dir().join("mismatch.bin.rwget.state").is_file());
    assert!(r5d.sanitized_stderr.contains("re-download"));

    // 5e: Unconfirmed (local length > remote total) -> exit 8, original preserved untouched
    let sbx_5e = Sandbox::new("resume-416-oversize");
    let url_5e = server.url("/oversize.bin");
    let oversize = deterministic_payload(5_000, 0x88);
    fs::write(sbx_5e.work_dir().join("oversize.bin"), &oversize).unwrap();
    let r5e = sbx_5e.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", &url_5e],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r5e.exit_code, Some(8), "stderr: {}", r5e.sanitized_stderr);
    assert_eq!(
        fs::read(sbx_5e.work_dir().join("oversize.bin")).unwrap(),
        oversize
    );
    assert!(r5e.sanitized_stderr.contains("re-download"));

    // 5f: Unconfirmed 416 missing Content-Range -> exit 8, sidecar preserved, no target committed
    let sbx_5f = Sandbox::new("resume-416-missing-cr");
    let url_5f = server.url("/missing_cr.bin");
    write_sidecar(sbx_5f.work_dir(), "missing_cr.bin", &url_5f, &payload, etag);
    let r5f = sbx_5f.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", &url_5f],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r5f.exit_code, Some(8), "stderr: {}", r5f.sanitized_stderr);
    assert!(!sbx_5f.work_dir().join("missing_cr.bin").exists());
    assert!(sbx_5f
        .work_dir()
        .join("missing_cr.bin.rwget.part")
        .is_file());
    assert!(r5f.sanitized_stderr.contains("re-download"));

    let reqs = server.finish();
    assert_eq!(reqs.len(), 7);
    // Verify 5b sent GET with Range followed by HEAD without Range/If-Range
    assert_eq!(reqs[1].method, "GET");
    assert_eq!(reqs[1].header("range"), Some("bytes=4096-"));
    assert_eq!(reqs[2].method, "HEAD");
    assert_eq!(reqs[2].header("range"), None);
    assert_eq!(reqs[2].header("if-range"), None);
}

// ===========================================================================
// 6. Bad `Content-Range` / `Content-Length` in `206` fails cleanly & preserves original
// ===========================================================================

#[test]
fn bad_content_range_on_206_rejects_without_corrupting_or_retrying() {
    let original = deterministic_payload(2_048, 0x66);
    let server = ScriptedServer::start(vec![
        // 6a: Wrong start offset (100 instead of 2048)
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                (
                    "Content-Range".to_string(),
                    "bytes 100-4095/4096".to_string(),
                ),
                ("Content-Length".to_string(), "3996".to_string()),
            ],
            body: vec![0xEE; 3996],
        },
        // 6b: Mismatched total (8192 instead of sidecar expected_total 4096)
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                (
                    "Content-Range".to_string(),
                    "bytes 2048-8191/8192".to_string(),
                ),
                ("Content-Length".to_string(), "6144".to_string()),
            ],
            body: vec![0xEE; 6144],
        },
        // 6c: Mismatched Content-Length (1000 != span 2048)
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                (
                    "Content-Range".to_string(),
                    "bytes 2048-4095/4096".to_string(),
                ),
                ("Content-Length".to_string(), "1000".to_string()),
            ],
            body: vec![0xEE; 1000],
        },
        // 6d: Unparseable Content-Range header
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes=garbage".to_string()),
                ("Content-Length".to_string(), "2048".to_string()),
            ],
            body: vec![0xEE; 2048],
        },
    ]);

    // 6a, 6c, 6d against pre-existing target file; 6b against sidecar with expected_total=4096
    let sbx_a = Sandbox::new("resume-bad206-start");
    fs::write(sbx_a.work_dir().join("a.bin"), &original).unwrap();
    let ra = sbx_a.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-c",
            "-t",
            "5",
            &server.url("/a.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(ra.exit_code, Some(8), "stderr: {}", ra.sanitized_stderr);
    assert_eq!(fs::read(sbx_a.work_dir().join("a.bin")).unwrap(), original);
    assert_eq!(sbx_a.list_work_files(), vec!["a.bin"]);

    let sbx_b = Sandbox::new("resume-bad206-total");
    let url_b = server.url("/b.bin");
    fs::write(sbx_b.work_dir().join("b.bin.rwget.part"), &original).unwrap();
    fs::write(
        sbx_b.work_dir().join("b.bin.rwget.state"),
        format!("version=1\nurl={url_b}\nbytes_written=2048\nexpected_total=4096\netag=\"v1\"\n"),
    )
    .unwrap();
    let rb = sbx_b.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "5", &url_b],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(rb.exit_code, Some(8), "stderr: {}", rb.sanitized_stderr);
    assert!(!sbx_b.work_dir().join("b.bin").exists());
    assert_eq!(
        fs::read(sbx_b.work_dir().join("b.bin.rwget.part")).unwrap(),
        original
    );

    let sbx_c = Sandbox::new("resume-bad206-cl");
    fs::write(sbx_c.work_dir().join("c.bin"), &original).unwrap();
    let rc = sbx_c.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-c",
            "-t",
            "5",
            &server.url("/c.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(rc.exit_code, Some(8), "stderr: {}", rc.sanitized_stderr);
    assert_eq!(fs::read(sbx_c.work_dir().join("c.bin")).unwrap(), original);
    assert_eq!(sbx_c.list_work_files(), vec!["c.bin"]);

    let sbx_d = Sandbox::new("resume-bad206-syntax");
    fs::write(sbx_d.work_dir().join("d.bin"), &original).unwrap();
    let rd = sbx_d.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-c",
            "-t",
            "5",
            &server.url("/d.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(rd.exit_code, Some(8), "stderr: {}", rd.sanitized_stderr);
    assert_eq!(fs::read(sbx_d.work_dir().join("d.bin")).unwrap(), original);
    assert_eq!(sbx_d.list_work_files(), vec!["d.bin"]);

    // Verify each bad 206 failed immediately on attempt 1 (4 total requests, never retried!)
    let reqs = server.finish();
    assert_eq!(reqs.len(), 4);
}

// ===========================================================================
// 7. File I/O errors exit 3 immediately without retrying & preserve existing files
// ===========================================================================

#[test]
fn unwritable_or_directory_targets_exit_three_without_retrying_and_preserve_files() {
    let origin = support::http::HttpTestServer::start([(
        "/file.bin".to_string(),
        support::http::HttpResponse::ok_binary(b"payload".to_vec()),
    )]);
    let sbx = Sandbox::new("resume-io-errors");

    // 7a: -c -O <existing directory> -> exit 3, 0 requests
    fs::create_dir(sbx.work_dir().join("is_dir")).unwrap();
    let r_dir = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-c",
            "-t",
            "5",
            "-O",
            "is_dir",
            &origin.url("/file.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_dir.exit_code, Some(3));

    // 7b: -c -O missing_dir/out.bin -> exit 3, 0 requests
    let r_parent = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-c",
            "-t",
            "5",
            "-O",
            "missing_dir/out.bin",
            &origin.url("/file.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_parent.exit_code, Some(3));

    // 7c: -c with derived filename colliding with an existing directory -> exit 3, 0 requests
    fs::create_dir(sbx.work_dir().join("file.bin")).unwrap();
    let r_def_dir = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-c",
            "-t",
            "5",
            &origin.url("/file.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_def_dir.exit_code, Some(3));

    // 7d: -c -O readonly.bin where target is read-only -> exit 3, 0 requests, file preserved!
    let ro_path = sbx.work_dir().join("readonly.bin");
    let sentinel = b"READONLY-ORIGINAL-PRESERVED";
    fs::write(&ro_path, sentinel).unwrap();
    let mut perms = fs::metadata(&ro_path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_path, perms).unwrap();

    let r_ro = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-c",
            "-t",
            "5",
            "-O",
            "readonly.bin",
            &origin.url("/file.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    let ro_after = fs::read(&ro_path).unwrap();
    // Clear readonly attribute so Sandbox Drop cleanly removes temp directory on Windows.
    let mut restore_perms = fs::metadata(&ro_path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    restore_perms.set_readonly(false);
    let _ = fs::set_permissions(&ro_path, restore_perms);

    assert_eq!(r_ro.exit_code, Some(3), "stderr: {}", r_ro.sanitized_stderr);
    assert_eq!(ro_after, sentinel);
    assert_eq!(
        origin.request_count(),
        0,
        "pre-flight FileIoError must not hit network or retry"
    );
}

// ===========================================================================
// 8. HTTP 206 validator conflict protection (strong ETag, weak ETag,
//    Last-Modified, omitted-ETag fallback, duplicates, and sidecar preservation)
// ===========================================================================

#[test]
fn strong_etag_conflict_on_206_aborts_without_splicing_and_preserves_sidecar() {
    let server = ScriptedServer::start(vec![
        // Audit scenario run 1: 200 OK ETag "v1", CL 10, sends "AAAA" then disconnects.
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), "10".to_string()),
                ("ETag".to_string(), "\"v1\"".to_string()),
            ],
            body: b"AAAA".to_vec(),
        },
        // Audit scenario run 2: server ignores If-Range: "v1" and sends 206 with ETag "v2".
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                ("Content-Length".to_string(), "6".to_string()),
                ("ETag".to_string(), "\"v2\"".to_string()),
            ],
            body: b"BBBBBB".to_vec(),
        },
        // Trap action if run 2 erroneously retried after validator conflict.
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![("Content-Length".to_string(), "10".to_string())],
            body: b"SHOULDNOT!".to_vec(),
        },
    ]);

    let sbx = Sandbox::new("resume-206-etag-conflict");
    let url = server.url("/audit.bin");

    let r1 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r1.exit_code, Some(4), "stderr: {}", r1.sanitized_stderr);
    let target = sbx.work_dir().join("audit.bin");
    let part = sbx.work_dir().join("audit.bin.rwget.part");
    let state = sbx.work_dir().join("audit.bin.rwget.state");
    assert!(!target.exists());
    assert_eq!(fs::read(&part).unwrap(), b"AAAA");
    let state_before = fs::read_to_string(&state).unwrap();
    assert!(state_before.contains("etag=\"v1\""));

    let r2 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "3", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r2.exit_code,
        Some(8),
        "conflicting strong ETag on 206 MUST exit 8, stderr: {}",
        r2.sanitized_stderr
    );
    assert!(
        r2.sanitized_stderr.contains("ETag"),
        "expected ETag diagnostic in stderr: {}",
        r2.sanitized_stderr
    );
    assert!(
        !target.exists(),
        "MUST NOT commit spliced AAAABBBBBB target file on ETag conflict"
    );
    assert_eq!(
        fs::read(&part).unwrap(),
        b"AAAA",
        ".rwget.part must remain untouched with original prefix"
    );
    let state_after = fs::read_to_string(&state).unwrap();
    assert!(
        state_after.contains("etag=\"v1\""),
        "sidecar state must preserve original ETag \"v1\", got: {state_after}"
    );
    assert!(
        !state_after.contains("\"v2\""),
        "sidecar state must NEVER be overwritten with conflicting ETag \"v2\": {state_after}"
    );

    let reqs = server.shutdown_and_collect();
    assert_eq!(
        reqs.len(),
        2,
        "validator conflict must fail immediately without retrying"
    );
    assert_eq!(reqs[1].header("range"), Some("bytes=4-"));
    assert_eq!(reqs[1].header("if-range"), Some("\"v1\""));

    // Duplicate conflicting ETag headers ("v1" + "v2") in the same 206 response must also fail!
    let dup_server = ScriptedServer::start(vec![
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                ("Content-Length".to_string(), "6".to_string()),
                ("ETag".to_string(), "\"v1\"".to_string()),
                ("ETag".to_string(), "\"v2\"".to_string()),
            ],
            body: b"BBBBBB".to_vec(),
        },
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![("Content-Length".to_string(), "0".to_string())],
            body: Vec::new(),
        },
    ]);

    let sbx_dup = Sandbox::new("resume-206-dup-etag-conflict");
    let dup_url = dup_server.url("/dup.bin");
    fs::write(sbx_dup.work_dir().join("dup.bin.rwget.part"), b"AAAA").unwrap();
    fs::write(
        sbx_dup.work_dir().join("dup.bin.rwget.state"),
        format!("version=1\nurl={dup_url}\nbytes_written=4\nexpected_total=10\netag=\"v1\"\n"),
    )
    .unwrap();

    let r_dup = sbx_dup.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "3", &dup_url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_dup.exit_code,
        Some(8),
        "duplicate conflicting ETags on 206 MUST exit 8, stderr: {}",
        r_dup.sanitized_stderr
    );
    assert!(!sbx_dup.work_dir().join("dup.bin").exists());
    assert_eq!(
        fs::read(sbx_dup.work_dir().join("dup.bin.rwget.part")).unwrap(),
        b"AAAA"
    );
    assert!(
        fs::read_to_string(sbx_dup.work_dir().join("dup.bin.rwget.state"))
            .unwrap()
            .contains("etag=\"v1\"")
    );
    assert_eq!(dup_server.shutdown_and_collect().len(), 1);
}

#[test]
fn strong_etag_downgraded_to_weak_or_malformed_etag_on_206_fails_and_preserves_state() {
    for (label, bad_etag) in [
        ("weak-same", "W/\"v1\""),
        ("weak-diff", "W/\"v2\""),
        ("malformed", "unquoted-v1"),
    ] {
        let server = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Content-Length".to_string(), "6".to_string()),
                    ("ETag".to_string(), bad_etag.to_string()),
                ],
                body: b"BBBBBB".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![("Content-Length".to_string(), "0".to_string())],
                body: Vec::new(),
            },
        ]);

        let sbx = Sandbox::new(&format!("resume-206-etag-{label}"));
        let url = server.url("/downgrade.bin");
        let part = sbx.work_dir().join("downgrade.bin.rwget.part");
        let state = sbx.work_dir().join("downgrade.bin.rwget.state");
        fs::write(&part, b"AAAA").unwrap();
        fs::write(
            &state,
            format!("version=1\nurl={url}\nbytes_written=4\nexpected_total=10\netag=\"v1\"\n"),
        )
        .unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-t", "3", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(8),
            "[{label}] expected exit 8 for 206 ETag {bad_etag}, stderr: {}",
            res.sanitized_stderr
        );
        assert!(
            res.sanitized_stderr.contains("ETag"),
            "[{label}] expected ETag message in stderr: {}",
            res.sanitized_stderr
        );
        assert!(!sbx.work_dir().join("downgrade.bin").exists());
        assert_eq!(fs::read(&part).unwrap(), b"AAAA");
        let state_after = fs::read_to_string(&state).unwrap();
        assert!(state_after.contains("etag=\"v1\""));
        assert_eq!(server.shutdown_and_collect().len(), 1);
    }
}

#[test]
fn last_modified_conflict_on_206_rejects_both_standalone_and_etag_omitted_fallback() {
    let lm_t1 = "Wed, 21 Oct 2015 07:28:00 GMT";
    let lm_t2 = "Thu, 22 Oct 2015 08:00:00 GMT";

    // Case A: Last-Modified-only stored -> 206 sends conflicting Last-Modified T2
    let srv_a = ScriptedServer::start(vec![
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), "10".to_string()),
                ("Last-Modified".to_string(), lm_t1.to_string()),
            ],
            body: b"AAAA".to_vec(),
        },
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                ("Content-Length".to_string(), "6".to_string()),
                ("Last-Modified".to_string(), lm_t2.to_string()),
            ],
            body: b"BBBBBB".to_vec(),
        },
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![("Content-Length".to_string(), "0".to_string())],
            body: Vec::new(),
        },
    ]);

    let sbx_a = Sandbox::new("resume-206-lm-only-conflict");
    let url_a = srv_a.url("/lm_only.bin");
    let r1 = sbx_a.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url_a],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r1.exit_code, Some(4));

    let r2 = sbx_a.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "3", &url_a],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r2.exit_code,
        Some(8),
        "Last-Modified-only conflict on 206 MUST exit 8, stderr: {}",
        r2.sanitized_stderr
    );
    assert!(
        r2.sanitized_stderr.contains("Last-Modified"),
        "expected Last-Modified diagnostic in stderr: {}",
        r2.sanitized_stderr
    );
    assert!(!sbx_a.work_dir().join("lm_only.bin").exists());
    assert_eq!(
        fs::read(sbx_a.work_dir().join("lm_only.bin.rwget.part")).unwrap(),
        b"AAAA"
    );
    let state_a = fs::read_to_string(sbx_a.work_dir().join("lm_only.bin.rwget.state")).unwrap();
    assert!(state_a.contains(&format!("last_modified={lm_t1}")));
    assert!(!state_a.contains(lm_t2));
    let reqs_a = srv_a.shutdown_and_collect();
    assert_eq!(reqs_a.len(), 2);
    assert_eq!(reqs_a[1].header("if-range"), Some(lm_t1));

    // Case B: Both strong ETag "v1" AND Last-Modified T1 stored; 206 OMITS ETag
    // and sends conflicting Last-Modified T2 -> MUST still detect conflict!
    let srv_b = ScriptedServer::start(vec![
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), "10".to_string()),
                ("ETag".to_string(), "\"v1\"".to_string()),
                ("Last-Modified".to_string(), lm_t1.to_string()),
            ],
            body: b"AAAA".to_vec(),
        },
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                ("Content-Length".to_string(), "6".to_string()),
                ("Last-Modified".to_string(), lm_t2.to_string()),
            ],
            body: b"BBBBBB".to_vec(),
        },
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![("Content-Length".to_string(), "0".to_string())],
            body: Vec::new(),
        },
    ]);

    let sbx_b = Sandbox::new("resume-206-etag-omitted-lm-conflict");
    let url_b = srv_b.url("/etag_lm.bin");
    let rb1 = sbx_b.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url_b],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(rb1.exit_code, Some(4));

    let rb2 = sbx_b.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "3", &url_b],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        rb2.exit_code,
        Some(8),
        "206 omitting ETag with conflicting Last-Modified MUST exit 8, stderr: {}",
        rb2.sanitized_stderr
    );
    assert!(
        rb2.sanitized_stderr.contains("Last-Modified"),
        "expected Last-Modified diagnostic in stderr: {}",
        rb2.sanitized_stderr
    );
    assert!(!sbx_b.work_dir().join("etag_lm.bin").exists());
    assert_eq!(
        fs::read(sbx_b.work_dir().join("etag_lm.bin.rwget.part")).unwrap(),
        b"AAAA"
    );
    let state_b = fs::read_to_string(sbx_b.work_dir().join("etag_lm.bin.rwget.state")).unwrap();
    assert!(state_b.contains("etag=\"v1\""));
    assert!(state_b.contains(&format!("last_modified={lm_t1}")));
    assert!(!state_b.contains(lm_t2));
    let reqs_b = srv_b.shutdown_and_collect();
    assert_eq!(reqs_b.len(), 2);
    assert_eq!(reqs_b[1].header("if-range"), Some("\"v1\""));

    // Case C: Duplicate conflicting Last-Modified headers (T1 + T2) on 206 -> MUST reject!
    let srv_c = ScriptedServer::start(vec![
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                ("Content-Length".to_string(), "6".to_string()),
                ("Last-Modified".to_string(), lm_t1.to_string()),
                ("Last-Modified".to_string(), lm_t2.to_string()),
            ],
            body: b"BBBBBB".to_vec(),
        },
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![("Content-Length".to_string(), "0".to_string())],
            body: Vec::new(),
        },
    ]);

    let sbx_c = Sandbox::new("resume-206-dup-lm-conflict");
    let url_c = srv_c.url("/dup_lm.bin");
    fs::write(sbx_c.work_dir().join("dup_lm.bin.rwget.part"), b"AAAA").unwrap();
    fs::write(
        sbx_c.work_dir().join("dup_lm.bin.rwget.state"),
        format!(
            "version=1\nurl={url_c}\nbytes_written=4\nexpected_total=10\nlast_modified={lm_t1}\n"
        ),
    )
    .unwrap();
    let rc = sbx_c.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "3", &url_c],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        rc.exit_code,
        Some(8),
        "duplicate conflicting Last-Modified headers MUST exit 8, stderr: {}",
        rc.sanitized_stderr
    );
    assert!(!sbx_c.work_dir().join("dup_lm.bin").exists());
    assert_eq!(
        fs::read(sbx_c.work_dir().join("dup_lm.bin.rwget.part")).unwrap(),
        b"AAAA"
    );
    assert_eq!(srv_c.shutdown_and_collect().len(), 1);
}

#[test]
fn matching_or_omitted_validator_on_206_resumes_cleanly() {
    let payload = deterministic_payload(8_192, 0xA5);
    let expected_sha = sha256_hex(&payload);
    let split = 3_000usize;
    let etag = "\"same-v1\"";
    let lm_t1 = "Wed, 21 Oct 2015 07:28:00 GMT";

    struct CompatCase<'a> {
        label: &'a str,
        hdrs_200: &'a [(&'a str, &'a str)],
        hdrs_206: &'a [(&'a str, &'a str)],
    }

    let cases = [
        // 1: Same strong ETag on 206
        CompatCase {
            label: "same-etag",
            hdrs_200: &[("ETag", etag), ("Last-Modified", lm_t1)],
            hdrs_206: &[("ETag", etag), ("Last-Modified", lm_t1)],
        },
        // 2: Stored strong ETag, 206 omits both validators (compatible resume)
        CompatCase {
            label: "etag-206-omits",
            hdrs_200: &[("ETag", etag)],
            hdrs_206: &[],
        },
        // 3: Stored Last-Modified, 206 omits both validators (compatible resume)
        CompatCase {
            label: "lm-206-omits",
            hdrs_200: &[("Last-Modified", lm_t1)],
            hdrs_206: &[],
        },
        // 4: Stored strong ETag + Last-Modified, 206 omits ETag and sends matching Last-Modified
        CompatCase {
            label: "etag-lm-206-matching-lm",
            hdrs_200: &[("ETag", etag), ("Last-Modified", lm_t1)],
            hdrs_206: &[("Last-Modified", lm_t1)],
        },
    ];

    for CompatCase {
        label,
        hdrs_200,
        hdrs_206,
    } in cases
    {
        let mut h1 = vec![("Content-Length".to_string(), payload.len().to_string())];
        h1.extend(hdrs_200.iter().map(|(k, v)| (k.to_string(), v.to_string())));

        let mut h2 = vec![
            (
                "Content-Range".to_string(),
                format!("bytes {split}-{}/{}", payload.len() - 1, payload.len()),
            ),
            (
                "Content-Length".to_string(),
                (payload.len() - split).to_string(),
            ),
        ];
        h2.extend(hdrs_206.iter().map(|(k, v)| (k.to_string(), v.to_string())));

        let server = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: h1,
                body: payload[..split].to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: h2,
                body: payload[split..].to_vec(),
            },
        ]);

        let sbx = Sandbox::new(&format!("resume-206-compat-{label}"));
        let url = server.url("/compat.bin");

        let r1 = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r1.exit_code, Some(4), "[{label}] run 1 failed");

        let r2 = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r2.exit_code,
            Some(0),
            "[{label}] compatible 206 resume should succeed, stderr: {}",
            r2.sanitized_stderr
        );
        assert_eq!(
            sha256_file(&sbx.work_dir().join("compat.bin")).unwrap(),
            expected_sha
        );
        assert_eq!(sbx.list_work_files(), vec!["compat.bin"]);
        assert_eq!(server.finish().len(), 2);
    }
}

#[test]
fn cross_process_continue_preserves_preexisting_target_and_valid_sidecar_after_conflict() {
    let server = ScriptedServer::start(vec![
        // Attempt 1: conflicting 206 with ETag "v2" -> MUST fail and preserve BOTH target & sidecar
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                ("Content-Length".to_string(), "6".to_string()),
                ("ETag".to_string(), "\"v2\"".to_string()),
            ],
            body: b"BBBBBB".to_vec(),
        },
        // Attempt 2 (subsequent recovery run): matching 206 with ETag "v1" -> completes cleanly!
        ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                ("Content-Length".to_string(), "6".to_string()),
                ("ETag".to_string(), "\"v1\"".to_string()),
            ],
            body: b"CCCCCC".to_vec(),
        },
    ]);

    let sbx = Sandbox::new("resume-206-preexisting-and-sidecar");
    let url = server.url("/target.bin");
    let target = sbx.work_dir().join("target.bin");
    let part = sbx.work_dir().join("target.bin.rwget.part");
    let state = sbx.work_dir().join("target.bin.rwget.state");

    let existing_sentinel = b"PREEXISTING-TARGET-UNTOUCHED";
    fs::write(&target, existing_sentinel).unwrap();
    fs::write(&part, b"AAAA").unwrap();
    fs::write(
        &state,
        format!("version=1\nurl={url}\nbytes_written=4\nexpected_total=10\netag=\"v1\"\n"),
    )
    .unwrap();

    // Run 1: conflicting 206 MUST fail with exit 8 and leave existing target AND sidecar intact!
    let r1 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "3", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r1.exit_code, Some(8), "stderr: {}", r1.sanitized_stderr);
    assert_eq!(
        fs::read(&target).unwrap(),
        existing_sentinel,
        "pre-existing target alongside sidecar must remain completely untouched after conflict"
    );
    assert_eq!(fs::read(&part).unwrap(), b"AAAA");
    let state_after_conflict = fs::read_to_string(&state).unwrap();
    assert!(state_after_conflict.contains("etag=\"v1\""));
    assert!(!state_after_conflict.contains("\"v2\""));

    // Run 2: subsequent `-c` against matching "v1" recovers cleanly from the intact sidecar!
    let r2 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r2.exit_code, Some(0), "stderr: {}", r2.sanitized_stderr);
    assert_eq!(fs::read(&target).unwrap(), b"AAAACCCCCC");
    assert_eq!(sbx.list_work_files(), vec!["target.bin"]);

    let reqs = server.finish();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].header("if-range"), Some("\"v1\""));
    assert_eq!(reqs[1].header("if-range"), Some("\"v1\""));
}

#[test]
fn status_416_rejects_expected_total_mismatch_and_omitted_etag_last_modified_conflict_without_head()
{
    let payload = deterministic_payload(4_096, 0xB7);
    let lm_t1 = "Wed, 21 Oct 2015 07:28:00 GMT";
    let lm_t2 = "Thu, 22 Oct 2015 08:00:00 GMT";

    // Case A: 416 where remote_total == bytes_written (4096) AND Last-Modified matches T1,
    // BUT recorded expected_total was 10000 (shrunk file within 1s Last-Modified window) -> REJECT!
    let srv_a = ScriptedServer::start(vec![
        ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes */4096".to_string()),
                ("Last-Modified".to_string(), lm_t1.to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        },
        // Trap HEAD response that should NEVER be requested
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), "4096".to_string()),
                ("Last-Modified".to_string(), lm_t1.to_string()),
            ],
            body: Vec::new(),
        },
    ]);

    let sbx_a = Sandbox::new("resume-416-shrunk-expected-total");
    let url_a = srv_a.url("/shrunk.bin");
    fs::write(sbx_a.work_dir().join("shrunk.bin.rwget.part"), &payload).unwrap();
    fs::write(
        sbx_a.work_dir().join("shrunk.bin.rwget.state"),
        format!(
            "version=1\nurl={url_a}\nbytes_written=4096\nexpected_total=10000\nlast_modified={lm_t1}\n"
        ),
    )
    .unwrap();
    let ra = sbx_a.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", &url_a],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        ra.exit_code,
        Some(8),
        "416 with expected_total != bytes_written must be rejected, stderr: {}",
        ra.sanitized_stderr
    );
    assert!(!sbx_a.work_dir().join("shrunk.bin").exists());
    assert!(sbx_a.work_dir().join("shrunk.bin.rwget.part").is_file());
    assert_eq!(srv_a.shutdown_and_collect().len(), 1);

    // Case B: 416 omitting ETag when sidecar has strong ETag "v1" + Last-Modified T1,
    // and 416 sends conflicting Last-Modified T2 -> MUST reject immediately WITHOUT HEAD!
    let srv_b = ScriptedServer::start(vec![
        ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes */4096".to_string()),
                ("Last-Modified".to_string(), lm_t2.to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        },
        // Trap HEAD response: if an unnecessary HEAD is sent, reqs.len() will be 2 (or it might falsely confirm!)
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), "4096".to_string()),
                ("ETag".to_string(), "\"v1\"".to_string()),
            ],
            body: Vec::new(),
        },
    ]);

    let sbx_b = Sandbox::new("resume-416-omitted-etag-lm-conflict");
    let url_b = srv_b.url("/omitted_etag.bin");
    fs::write(
        sbx_b.work_dir().join("omitted_etag.bin.rwget.part"),
        &payload,
    )
    .unwrap();
    fs::write(
        sbx_b.work_dir().join("omitted_etag.bin.rwget.state"),
        format!(
            "version=1\nurl={url_b}\nbytes_written=4096\nexpected_total=4096\netag=\"v1\"\nlast_modified={lm_t1}\n"
        ),
    )
    .unwrap();
    let rb = sbx_b.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", &url_b],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        rb.exit_code,
        Some(8),
        "416 omitting ETag with conflicting Last-Modified must reject, stderr: {}",
        rb.sanitized_stderr
    );
    assert!(!sbx_b.work_dir().join("omitted_etag.bin").exists());
    assert!(sbx_b
        .work_dir()
        .join("omitted_etag.bin.rwget.part")
        .is_file());
    let reqs_b = srv_b.shutdown_and_collect();
    assert_eq!(
        reqs_b.len(),
        1,
        "conflicting Last-Modified on 416 must reject immediately without issuing a HEAD request"
    );

    // Case C: 416 with duplicate conflicting ETags ("v1" + "v2") -> MUST reject immediately WITHOUT HEAD!
    let srv_c = ScriptedServer::start(vec![
        ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes */4096".to_string()),
                ("ETag".to_string(), "\"v1\"".to_string()),
                ("ETag".to_string(), "\"v2\"".to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        },
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), "4096".to_string()),
                ("ETag".to_string(), "\"v1\"".to_string()),
            ],
            body: Vec::new(),
        },
    ]);

    let sbx_c = Sandbox::new("resume-416-dup-etag");
    let url_c = srv_c.url("/dup416.bin");
    fs::write(sbx_c.work_dir().join("dup416.bin.rwget.part"), &payload).unwrap();
    fs::write(
        sbx_c.work_dir().join("dup416.bin.rwget.state"),
        format!("version=1\nurl={url_c}\nbytes_written=4096\nexpected_total=4096\netag=\"v1\"\n"),
    )
    .unwrap();
    let rc = sbx_c.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", &url_c],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        rc.exit_code,
        Some(8),
        "416 with duplicate conflicting ETags must reject, stderr: {}",
        rc.sanitized_stderr
    );
    assert!(!sbx_c.work_dir().join("dup416.bin").exists());
    assert_eq!(srv_c.shutdown_and_collect().len(), 1);
}

// ===========================================================================
// M8b Defect 4: `--start-pos` offset downloads, 200 OK fallback, and retry position
// ===========================================================================

fn encode_http_chunk(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

#[test]
fn start_pos_200_ok_ignores_range_file_stdout_save_headers_and_chunked_streaming() {
    // 1. Scenario A (file): server ignores `Range: bytes=4-` and returns `200 OK` `"0123456789"`.
    {
        let srv = ScriptedServer::start(vec![ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![("Content-Length".to_string(), "10".to_string())],
            body: b"0123456789".to_vec(),
        }]);
        let sbx = Sandbox::new("startpos-200-file");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=4",
                "-O",
                "slice.txt",
                &srv.url("/file.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("slice.txt")).unwrap(),
            b"456789",
            "200 OK ignoring Range must stream-skip first 4 bytes"
        );
        let reqs = srv.finish();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].header("range"), Some("bytes=4-"));
    }

    // 2. Scenario A (stdout): `--start-pos=4 -O -` with `200 OK` + retry when disconnect occurs
    //    BEFORE `start_pos` bytes arrive (must not emit duplicate stdout).
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![("Content-Length".to_string(), "10".to_string())],
                body: b"0123456789".to_vec(),
            },
            // Attempt 1 drops after 2 wire bytes ("01", still inside skip window of 4 bytes).
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![("Content-Length".to_string(), "10".to_string())],
                body: b"01".to_vec(),
            },
            // Attempt 2 succeeds with full body.
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![("Content-Length".to_string(), "10".to_string())],
                body: b"0123456789".to_vec(),
            },
        ]);
        let sbx = Sandbox::new("startpos-200-stdout");
        let r1 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-q",
                "--start-pos=4",
                "-O",
                "-",
                &srv.url("/stdout.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r1.exit_code, Some(0), "stderr: {}", r1.sanitized_stderr);
        assert_eq!(r1.stdout, b"456789");

        let r2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-q",
                "-t",
                "2",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "-",
                &srv.url("/stdout-retry.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r2.exit_code, Some(0), "stderr: {}", r2.sanitized_stderr);
        assert_eq!(
            r2.stdout, b"456789",
            "stdout retry after disconnect inside skip prefix must emit exact tail without duplicates"
        );
        let reqs = srv.finish();
        assert_eq!(reqs.len(), 3);
        assert_eq!(reqs[1].header("range"), Some("bytes=4-"));
        assert_eq!(reqs[2].header("range"), Some("bytes=4-"));
    }

    // 3. Scenario A (`--save-headers`) on BOTH `200 OK` AND `206` (including `206` disconnect retry).
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), "10".to_string()),
                    ("X-Marker".to_string(), "hdr-200".to_string()),
                ],
                body: b"0123456789".to_vec(),
            },
            // Attempt 1 for 206 + --save-headers drops after 2 bytes ("45").
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Content-Length".to_string(), "6".to_string()),
                    ("X-Marker".to_string(), "hdr-206".to_string()),
                ],
                body: b"45".to_vec(),
            },
            // Attempt 2 must restart cleanly from bytes=4- so headers are emitted once.
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Content-Length".to_string(), "6".to_string()),
                    ("X-Marker".to_string(), "hdr-206".to_string()),
                ],
                body: b"456789".to_vec(),
            },
        ]);
        let sbx = Sandbox::new("startpos-save-headers");

        let r200 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--save-headers",
                "--start-pos=4",
                "-O",
                "hdr200.out",
                &srv.url("/h200"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r200.exit_code, Some(0), "stderr: {}", r200.sanitized_stderr);
        let raw200 = fs::read(sbx.work_dir().join("hdr200.out")).unwrap();
        let split200 = raw200
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("saved 200 headers delimiter");
        let head200 = String::from_utf8_lossy(&raw200[..split200]);
        assert!(
            head200.starts_with("HTTP/1.1 200 OK\r\n"),
            "head: {head200}"
        );
        assert!(head200.to_ascii_lowercase().contains("x-marker: hdr-200"));
        assert_eq!(
            &raw200[split200 + 4..],
            b"456789",
            "headers must stay intact and only body bytes skipped"
        );

        let r206 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "2",
                "--waitretry=0",
                "--save-headers",
                "--start-pos=4",
                "-O",
                "hdr206.out",
                &srv.url("/h206"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r206.exit_code, Some(0), "stderr: {}", r206.sanitized_stderr);
        let raw206 = fs::read(sbx.work_dir().join("hdr206.out")).unwrap();
        let split206 = raw206
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("saved 206 headers delimiter");
        let head206 = String::from_utf8_lossy(&raw206[..split206]);
        assert!(
            head206.starts_with("HTTP/1.1 206 Partial Content\r\n"),
            "head: {head206}"
        );
        assert_eq!(
            raw206.windows(8).filter(|w| *w == b"HTTP/1.1").count(),
            1,
            "HTTP headers must be written exactly once even after retry"
        );
        assert_eq!(&raw206[split206 + 4..], b"456789");

        let reqs = srv.finish();
        assert_eq!(reqs.len(), 3);
        assert_eq!(reqs[1].header("range"), Some("bytes=4-"));
        assert_eq!(
            reqs[2].header("range"),
            Some("bytes=4-"),
            "--save-headers retry must restart cleanly from start_pos"
        );
    }

    // 4. Chunked / unknown-length `200 OK` streamed in small multi-chunk frames (>128 KiB payload,
    //    `--start-pos=70000` crossing chunk boundaries).
    {
        let payload = deterministic_payload(140 * 1024, 0x5A);
        let start_pos: usize = 70_000;
        let mut wire_chunks: Vec<Vec<u8>> = payload.chunks(1024).map(encode_http_chunk).collect();
        wire_chunks.push(b"0\r\n\r\n".to_vec());

        let srv = ScriptedServer::start(vec![ScriptAction::RawChunks {
            status_line: "200 OK".to_string(),
            headers: vec![("Transfer-Encoding".to_string(), "chunked".to_string())],
            chunks: wire_chunks,
        }]);
        let sbx = Sandbox::new("startpos-chunked-200");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=70000",
                "-O",
                "tail.bin",
                &srv.url("/stream.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        let got = fs::read(sbx.work_dir().join("tail.bin")).unwrap();
        assert_eq!(got.len(), payload.len() - start_pos);
        assert_eq!(sha256_hex(&got), sha256_hex(&payload[start_pos..]));
        let reqs = srv.finish();
        assert_eq!(reqs[0].header("range"), Some("bytes=70000-"));
    }

    // 5. WARC capture on `200 OK` fallback with `--start-pos=4`:
    //    output file has `"456789"`, while WARC response archives the full unmodified `"0123456789"`.
    {
        let srv = ScriptedServer::start(vec![ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![("Content-Length".to_string(), "10".to_string())],
            body: b"0123456789".to_vec(),
        }]);
        let sbx = Sandbox::new("startpos-200-warc");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--no-warc-compression",
                "--warc-file=capture",
                "--start-pos=4",
                "-O",
                "warc_slice.txt",
                &srv.url("/warc.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("warc_slice.txt")).unwrap(),
            b"456789"
        );
        let warc_raw = fs::read(sbx.work_dir().join("capture.warc")).unwrap();
        assert!(
            warc_raw.windows(10).any(|w| w == b"0123456789"),
            "WARC response record must preserve full unmodified HTTP 200 wire body"
        );
        let _ = srv.finish();
    }
}

#[test]
fn start_pos_206_disconnect_retry_and_subrange_continuation() {
    // 1. Scenario B: `206` disconnect mid-body (`--start-pos=4`, receives 2 bytes "45", drops ->
    //    Attempt 2 MUST send `Range: bytes=6-` + `If-Range: "v1"`, receives "6789" -> saves "456789").
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Content-Length".to_string(), "6".to_string()),
                    ("ETag".to_string(), "\"v1\"".to_string()),
                ],
                body: b"45".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 6-9/10".to_string()),
                    ("Content-Length".to_string(), "4".to_string()),
                    ("ETag".to_string(), "\"v1\"".to_string()),
                ],
                body: b"6789".to_vec(),
            },
        ]);
        let sbx = Sandbox::new("startpos-206-retry");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "3",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "resumed.bin",
                &srv.url("/data.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("resumed.bin")).unwrap(),
            b"456789"
        );
        let reqs = srv.finish();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].header("range"), Some("bytes=4-"));
        assert_eq!(reqs[0].header("if-range"), None);
        assert_eq!(
            reqs[1].header("range"),
            Some("bytes=6-"),
            "Attempt 2 must resume at remote_base_offset(4) + bytes_written(2) = 6"
        );
        assert_eq!(reqs[1].header("if-range"), Some("\"v1\""));
    }

    // 2. Scenario B variant 2: server returns clean sub-range `206` (`bytes 4-5/10`, `Content-Length: 2`),
    //    must NOT falsely commit 2-byte truncated file; Attempt 2 fetches `Range: bytes=6-` (`bytes 6-9/10`).
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-5/10".to_string()),
                    ("Content-Length".to_string(), "2".to_string()),
                    ("ETag".to_string(), "\"sub1\"".to_string()),
                ],
                body: b"45".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 6-9/10".to_string()),
                    ("Content-Length".to_string(), "4".to_string()),
                    ("ETag".to_string(), "\"sub1\"".to_string()),
                ],
                body: b"6789".to_vec(),
            },
        ]);
        let sbx = Sandbox::new("startpos-206-subrange");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "3",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "subrange.bin",
                &srv.url("/sub.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("subrange.bin")).unwrap(),
            b"456789"
        );
        let reqs = srv.finish();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].header("range"), Some("bytes=4-"));
        assert_eq!(reqs[1].header("range"), Some("bytes=6-"));
        assert_eq!(reqs[1].header("if-range"), Some("\"sub1\""));
    }

    // 3. `--start-pos=4 --content-disposition` on `206` with disconnect retry commits under CD filename.
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Content-Length".to_string(), "6".to_string()),
                    (
                        "Content-Disposition".to_string(),
                        "attachment; filename=\"sliced_cd.bin\"".to_string(),
                    ),
                ],
                body: b"45".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 6-9/10".to_string()),
                    ("Content-Length".to_string(), "4".to_string()),
                ],
                body: b"6789".to_vec(),
            },
        ]);
        let sbx = Sandbox::new("startpos-206-cd");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "3",
                "--waitretry=0",
                "--content-disposition",
                "--start-pos=4",
                &srv.url("/download?id=9"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("sliced_cd.bin")).unwrap(),
            b"456789"
        );
        let reqs = srv.finish();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[1].header("range"), Some("bytes=6-"));
    }
}

#[test]
fn start_pos_200_mid_body_disconnect_retry_206_200_fallback_and_conflict() {
    // 3a. Attempt 1 gets `200 OK` (ETag "v1", len 10), drops after 6 wire bytes (4 skipped + 2 written "45")
    //     -> Attempt 2 sends `Range: bytes=6-` + `If-Range: "v1"`, gets `206` "6789" -> saves "456789".
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), "10".to_string()),
                    ("ETag".to_string(), "\"v1\"".to_string()),
                ],
                body: b"012345".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 6-9/10".to_string()),
                    ("Content-Length".to_string(), "4".to_string()),
                    ("ETag".to_string(), "\"v1\"".to_string()),
                ],
                body: b"6789".to_vec(),
            },
        ]);
        let sbx = Sandbox::new("startpos-200-then-206");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "3",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "out.bin",
                &srv.url("/file.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(sbx.work_dir().join("out.bin")).unwrap(), b"456789");
        let reqs = srv.finish();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].header("range"), Some("bytes=4-"));
        assert_eq!(reqs[1].header("range"), Some("bytes=6-"));
        assert_eq!(reqs[1].header("if-range"), Some("\"v1\""));
    }

    // 3b. Attempt 1 gets `200 OK` (ETag "v1", len 10), drops after 6 wire bytes ("012345") ->
    //     Attempt 2 gets `200 OK` AGAIN ("0123456789") -> must restart fresh and save exact "456789"
    //     with ZERO duplicate bytes!
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), "10".to_string()),
                    ("ETag".to_string(), "\"v1\"".to_string()),
                ],
                body: b"012345".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), "10".to_string()),
                    ("ETag".to_string(), "\"v2\"".to_string()),
                ],
                body: b"0123456789".to_vec(),
            },
        ]);
        let sbx = Sandbox::new("startpos-200-then-200");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "3",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "out.bin",
                &srv.url("/file.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(sbx.work_dir().join("out.bin")).unwrap(), b"456789");
        let reqs = srv.finish();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[1].header("range"), Some("bytes=6-"));
        assert_eq!(reqs[1].header("if-range"), Some("\"v1\""));
    }

    // 3c. Attempt 1 gets `200 OK` (ETag "v1"), drops after 6 wire bytes ("012345") ->
    //     Attempt 2 sends `Range: bytes=6-` + `If-Range: "v1"`, non-compliant server returns
    //     conflicting `206` with `ETag: "v2"` -> MUST reject with exit 8, no file created!
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), "10".to_string()),
                    ("ETag".to_string(), "\"v1\"".to_string()),
                ],
                body: b"012345".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 6-9/10".to_string()),
                    ("Content-Length".to_string(), "4".to_string()),
                    ("ETag".to_string(), "\"v2\"".to_string()),
                ],
                body: b"6789".to_vec(),
            },
        ]);
        let sbx = Sandbox::new("startpos-200-then-206-conflict");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "3",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "conflict.bin",
                &srv.url("/file.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(8),
            "conflicting ETag on --start-pos retry must reject with exit 8, stderr: {}",
            res.sanitized_stderr
        );
        assert!(!sbx.work_dir().join("conflict.bin").exists());
        let reqs = srv.finish();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[1].header("range"), Some("bytes=6-"));
        assert_eq!(reqs[1].header("if-range"), Some("\"v1\""));
    }

    // 3d. Attempt 1 gets `200 OK` (ETag "v1", len 10), drops after 2 wire bytes ("01", BEFORE start_pos=4)
    //     -> must NOT save partial; Attempt 2 sends `Range: bytes=4-` (NO If-Range), succeeds with "456789".
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), "10".to_string()),
                    ("ETag".to_string(), "\"v1\"".to_string()),
                ],
                body: b"01".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![("Content-Length".to_string(), "10".to_string())],
                body: b"0123456789".to_vec(),
            },
        ]);
        let sbx = Sandbox::new("startpos-200-drop-in-prefix");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "3",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "prefix_drop.bin",
                &srv.url("/file.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("prefix_drop.bin")).unwrap(),
            b"456789"
        );
        let reqs = srv.finish();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].header("range"), Some("bytes=4-"));
        assert_eq!(
            reqs[1].header("range"),
            Some("bytes=4-"),
            "disconnect before skip_remaining reaches 0 must resend Range: bytes=4-"
        );
        assert_eq!(reqs[1].header("if-range"), None);
    }

    // 3e. `416` confirmation on `--start-pos=4` retry:
    //     Attempt 1 gets chunked `200 OK` with ETag "v1", sends all 10 bytes `"0123456789"`
    //     and drops before terminating `0\r\n\r\n` -> Attempt 2 sends `Range: bytes=10-` +
    //     `If-Range: "v1"`, server replies `416 Content-Range: bytes */10` + `ETag: "v1"` ->
    //     commits exact `"456789"` with exit 0!
    {
        let incomplete_chunked = encode_http_chunk(b"0123456789");
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Transfer-Encoding".to_string(), "chunked".to_string()),
                    ("ETag".to_string(), "\"v1\"".to_string()),
                ],
                body: incomplete_chunked,
            },
            ScriptAction::RawResponse {
                status_line: "416 Range Not Satisfiable".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes */10".to_string()),
                    ("ETag".to_string(), "\"v1\"".to_string()),
                    ("Content-Length".to_string(), "0".to_string()),
                ],
                body: Vec::new(),
            },
        ]);
        let sbx = Sandbox::new("startpos-retry-416-confirm");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "3",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "confirmed416.bin",
                &srv.url("/c416.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("confirmed416.bin")).unwrap(),
            b"456789"
        );
        let reqs = srv.finish();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].header("range"), Some("bytes=4-"));
        assert_eq!(reqs[1].header("range"), Some("bytes=10-"));
        assert_eq!(reqs[1].header("if-range"), Some("\"v1\""));
    }
}

#[test]
fn start_pos_strict_206_validation_and_edge_cases() {
    // 1. Strict `206` rejections on Attempt 1 `--start-pos=4`:
    //    (a) missing Content-Range, (b) wrong start offset, (c) Content-Length mismatch,
    //    (d) unknown total (`*`), (e) truncated sub-range on `-O -` stdout -> ALL exit 8, no output!
    {
        struct Bad206Case {
            label: &'static str,
            headers: Vec<(String, String)>,
            body: Vec<u8>,
            is_stdout: bool,
        }

        let bad_cases = vec![
            Bad206Case {
                label: "missing-cr",
                headers: vec![("Content-Length".to_string(), "6".to_string())],
                body: b"456789".to_vec(),
                is_stdout: false,
            },
            Bad206Case {
                label: "wrong-start",
                headers: vec![
                    ("Content-Range".to_string(), "bytes 2-9/10".to_string()),
                    ("Content-Length".to_string(), "8".to_string()),
                ],
                body: b"23456789".to_vec(),
                is_stdout: false,
            },
            Bad206Case {
                label: "cl-mismatch",
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Content-Length".to_string(), "5".to_string()),
                ],
                body: b"45678".to_vec(),
                is_stdout: false,
            },
            Bad206Case {
                label: "unknown-total",
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/*".to_string()),
                    ("Content-Length".to_string(), "6".to_string()),
                ],
                body: b"456789".to_vec(),
                is_stdout: false,
            },
            Bad206Case {
                label: "stdout-subrange",
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-5/10".to_string()),
                    ("Content-Length".to_string(), "2".to_string()),
                ],
                body: b"45".to_vec(),
                is_stdout: true,
            },
        ];

        let actions = bad_cases
            .iter()
            .map(|case| ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: case.headers.clone(),
                body: case.body.clone(),
            })
            .collect();
        let srv = ScriptedServer::start(actions);
        let sbx = Sandbox::new("startpos-bad-206");

        for case in &bad_cases {
            let label = case.label;
            let out_arg = if case.is_stdout {
                "-".to_string()
            } else {
                format!("{label}.bin")
            };
            let res = sbx.run_command(
                wget_exe(),
                &[
                    "--no-config",
                    "--no-hsts",
                    "-t",
                    "2",
                    "--waitretry=0",
                    "--start-pos=4",
                    "-O",
                    &out_arg,
                    &srv.url(&format!("/{label}")),
                ],
                &[],
                DEFAULT_SUBPROCESS_TIMEOUT,
            );
            assert_eq!(
                res.exit_code,
                Some(8),
                "case '{label}' must fail with ServerError(8), stderr: {}",
                res.sanitized_stderr
            );
            if case.is_stdout {
                assert!(
                    res.stdout.is_empty(),
                    "case '{label}' must not emit partial stdout bytes"
                );
            } else {
                assert!(
                    !sbx.work_dir().join(&out_arg).exists(),
                    "case '{label}' must not create target file"
                );
            }
        }
        let reqs = srv.finish();
        assert_eq!(reqs.len(), bad_cases.len());
    }

    // 2. Chunked `206` (no `Content-Length`): validates received bytes against `Content-Range` span.
    //    - Full 6 bytes -> exit 0, saves "456789".
    //    - Short 3 bytes ("456") with `-t 1` -> exit 4, no file created!
    //    - Short 3 bytes ("456") with `-t 2` -> retries `Range: bytes=7-` and completes "456789"!
    {
        let mut full_chunked = encode_http_chunk(b"456");
        full_chunked.extend_from_slice(&encode_http_chunk(b"789"));
        full_chunked.extend_from_slice(b"0\r\n\r\n");

        let mut short_chunked = encode_http_chunk(b"456");
        short_chunked.extend_from_slice(b"0\r\n\r\n");

        let mut tail_chunked = encode_http_chunk(b"789");
        tail_chunked.extend_from_slice(b"0\r\n\r\n");

        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Transfer-Encoding".to_string(), "chunked".to_string()),
                ],
                body: full_chunked,
            },
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Transfer-Encoding".to_string(), "chunked".to_string()),
                ],
                body: short_chunked.clone(),
            },
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Transfer-Encoding".to_string(), "chunked".to_string()),
                ],
                body: short_chunked,
            },
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 7-9/10".to_string()),
                    ("Transfer-Encoding".to_string(), "chunked".to_string()),
                ],
                body: tail_chunked,
            },
        ]);
        let sbx = Sandbox::new("startpos-chunked-206");

        let r_ok = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=4",
                "-O",
                "chunked_ok.bin",
                &srv.url("/c206-ok"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r_ok.exit_code, Some(0), "stderr: {}", r_ok.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("chunked_ok.bin")).unwrap(),
            b"456789"
        );

        let r_short_fail = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "--start-pos=4",
                "-O",
                "chunked_short.bin",
                &srv.url("/c206-short"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_short_fail.exit_code,
            Some(4),
            "short chunked 206 must fail with NetworkError(4), stderr: {}",
            r_short_fail.sanitized_stderr
        );
        assert!(!sbx.work_dir().join("chunked_short.bin").exists());

        let r_short_retry = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "2",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "chunked_retry.bin",
                &srv.url("/c206-retry"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_short_retry.exit_code,
            Some(0),
            "stderr: {}",
            r_short_retry.sanitized_stderr
        );
        assert_eq!(
            fs::read(sbx.work_dir().join("chunked_retry.bin")).unwrap(),
            b"456789"
        );

        let reqs = srv.finish();
        assert_eq!(reqs.len(), 4);
        assert_eq!(reqs[3].header("range"), Some("bytes=7-"));
    }

    // 3. `206` MUST NEVER be gzip-decompressed even when `--compression=gzip` and unsolicited
    //    `Content-Encoding: gzip` is returned.
    {
        let srv = ScriptedServer::start(vec![ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                ("Content-Length".to_string(), "6".to_string()),
                ("Content-Encoding".to_string(), "gzip".to_string()),
            ],
            body: b"456789".to_vec(),
        }]);
        let sbx = Sandbox::new("startpos-206-no-gzip");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--compression=gzip",
                "--start-pos=4",
                "-O",
                "raw_slice.bin",
                &srv.url("/gzslice"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("raw_slice.bin")).unwrap(),
            b"456789"
        );
        let _ = srv.finish();
    }

    // 4. Edge cases: `start_pos == total` on `200 OK`, `start_pos > total` on `200 OK`,
    //    empty 0-byte `200 OK`, and `416` on initial `--start-pos`.
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![("Content-Length".to_string(), "10".to_string())],
                body: b"0123456789".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![("Content-Length".to_string(), "10".to_string())],
                body: b"0123456789".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![("Content-Length".to_string(), "0".to_string())],
                body: Vec::new(),
            },
            ScriptAction::RawResponse {
                status_line: "416 Range Not Satisfiable".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes */10".to_string()),
                    ("Content-Length".to_string(), "0".to_string()),
                ],
                body: Vec::new(),
            },
        ]);
        let sbx = Sandbox::new("startpos-edges");

        let r_eq = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=10",
                "-O",
                "eq.bin",
                &srv.url("/eq"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r_eq.exit_code, Some(0), "stderr: {}", r_eq.sanitized_stderr);
        assert_eq!(fs::read(sbx.work_dir().join("eq.bin")).unwrap(), b"");

        let r_gt = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=25",
                "-O",
                "gt.bin",
                &srv.url("/gt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r_gt.exit_code, Some(0), "stderr: {}", r_gt.sanitized_stderr);
        assert_eq!(fs::read(sbx.work_dir().join("gt.bin")).unwrap(), b"");

        let r_empty = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=4",
                "-O",
                "empty.bin",
                &srv.url("/empty"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_empty.exit_code,
            Some(0),
            "stderr: {}",
            r_empty.sanitized_stderr
        );
        assert_eq!(fs::read(sbx.work_dir().join("empty.bin")).unwrap(), b"");

        let r_416 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=20",
                "-O",
                "r416.bin",
                &srv.url("/r416"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_416.exit_code,
            Some(8),
            "initial --start-pos 416 must return ServerError(8), stderr: {}",
            r_416.sanitized_stderr
        );
        assert!(!sbx.work_dir().join("r416.bin").exists());
        let _ = srv.finish();
    }

    // 5. `-c --start-pos=4`: warns and disables `-c`, honors `--start-pos=4`, and NEVER creates
    //    `.rwget.part` or `.rwget.state` sidecars even when interrupted!
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Content-Length".to_string(), "6".to_string()),
                ],
                body: b"456789".to_vec(),
            },
            // Truncated transfer with `-t 1` must NOT persist `-c` sidecars.
            ScriptAction::RawResponse {
                status_line: "206 Partial Content".to_string(),
                headers: vec![
                    ("Content-Range".to_string(), "bytes 4-9/10".to_string()),
                    ("Content-Length".to_string(), "6".to_string()),
                ],
                body: b"45".to_vec(),
            },
        ]);
        let sbx = Sandbox::new("startpos-plus-continue");

        let r1 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-c",
                "--start-pos=4",
                "-O",
                "both.bin",
                &srv.url("/both"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r1.exit_code, Some(0), "stderr: {}", r1.sanitized_stderr);
        assert!(
            r1.sanitized_stderr.contains(
                "Specifying both --start-pos and --continue is not recommended; --continue will be disabled."
            ),
            "expected GNU Wget warning in stderr, got: {}",
            r1.sanitized_stderr
        );
        assert_eq!(
            fs::read(sbx.work_dir().join("both.bin")).unwrap(),
            b"456789"
        );

        let r2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "-c",
                "--start-pos=4",
                "-O",
                "interrupted.bin",
                &srv.url("/interrupted"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r2.exit_code, Some(4), "stderr: {}", r2.sanitized_stderr);
        assert!(!sbx.work_dir().join("interrupted.bin").exists());
        assert!(
            !sbx.work_dir().join("interrupted.bin.rwget.part").exists(),
            "--start-pos with -c must not write .rwget.part sidecar"
        );
        assert!(
            !sbx.work_dir().join("interrupted.bin.rwget.state").exists(),
            "--start-pos with -c must not write .rwget.state sidecar"
        );

        let reqs = srv.finish();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].header("range"), Some("bytes=4-"));
        assert_eq!(reqs[1].header("range"), Some("bytes=4-"));
    }
}

#[test]
#[ignore = "requires RWGET_REFERENCE pointing to GNU Wget 1.20.3 wget.exe"]
fn start_pos_200_ok_fallback_matches_reference_wget() {
    let ref_exe = require_reference_wget();

    let srv = ScriptedServer::start(vec![
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![("Content-Length".to_string(), "10".to_string())],
            body: b"0123456789".to_vec(),
        },
        ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![("Content-Length".to_string(), "10".to_string())],
            body: b"0123456789".to_vec(),
        },
    ]);

    let sbx_ref = Sandbox::new("startpos-ref-200");
    let sbx_our = Sandbox::new("startpos-our-200");
    let url = srv.url("/item.txt");

    let r_ref = sbx_ref.run_command(
        &ref_exe,
        &[
            "--no-config",
            "--no-hsts",
            "--start-pos=4",
            "-O",
            "out.txt",
            &url,
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    let r_our = sbx_our.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--start-pos=4",
            "-O",
            "out.txt",
            &url,
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );

    assert_eq!(
        r_ref.exit_code,
        Some(0),
        "ref stderr: {}",
        r_ref.sanitized_stderr
    );
    assert_eq!(
        r_our.exit_code,
        Some(0),
        "our stderr: {}",
        r_our.sanitized_stderr
    );
    let ref_bytes = fs::read(sbx_ref.work_dir().join("out.txt")).unwrap();
    let our_bytes = fs::read(sbx_our.work_dir().join("out.txt")).unwrap();
    assert_eq!(ref_bytes, b"456789");
    assert_eq!(our_bytes, ref_bytes);
    let _ = srv.finish();
}

// ===========================================================================
// M8d Batch 1: HTTP `-N -c` / `-m -c` mixed-version splicing, `-c` with
// `--trust-server-names` / `--content-disposition` / `-E` / `-nc`, and
// HTTP `416` sidecar commit `--backups` / `--unlink` / server mtime
// ===========================================================================

#[test]
fn http_timestamping_continue_prevents_mixed_version_splicing() {
    use support::ftp::{utc_time, write_file_with_mtime};

    let t1 = utc_time(2024, 1, 1, 0, 0, 0);
    let t2 = utc_time(2025, 6, 1, 12, 0, 0);
    let lm_t1 = httpdate::fmt_http_date(t1);
    let lm_t2 = httpdate::fmt_http_date(t2);
    let v1 = b"AAAAAAAAAA".to_vec(); // 10 bytes
    let v2 = b"BBBBBBBBBBBBBBBBBBBB".to_vec(); // 20 bytes

    // 3a. `-N -c` with existing local V1 and newer larger remote V2:
    //     MUST send HEAD, reset OnDiskExistingTarget, send GET WITHOUT Range,
    //     and save exact V2 (NEVER splice V1[0..10] + V2[10..20]!).
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), v2.len().to_string()),
                    ("Last-Modified".to_string(), lm_t2.clone()),
                    ("ETag".to_string(), "\"v2\"".to_string()),
                ],
                body: Vec::new(),
            },
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), v2.len().to_string()),
                    ("Last-Modified".to_string(), lm_t2.clone()),
                    ("ETag".to_string(), "\"v2\"".to_string()),
                ],
                body: v2.clone(),
            },
        ]);
        let sbx = Sandbox::new("m8d-http-nc-v2-newer");
        let target = sbx.work_dir().join("file.bin");
        write_file_with_mtime(&target, &v1, t1);

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-N",
                "-c",
                &srv.url("/file.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(&target).unwrap(),
            v2,
            "HTTP -N -c must download V2 cleanly from byte 0 without splicing V1+V2"
        );
        let reqs = srv.shutdown_and_collect();
        assert_eq!(reqs.len(), 2, "expected HEAD then GET, got: {reqs:?}");
        assert_eq!(reqs[0].method, "HEAD");
        assert_eq!(reqs[1].method, "GET");
        assert_eq!(
            reqs[1].header("range"),
            None,
            "GET after -N HEAD detected newer remote must NOT send Range"
        );
    }

    // 3b. `-N -c` with existing local V1 and unchanged remote V1:
    //     MUST send HEAD and skip cleanly with exit 0 (NOT 416 exit 8!).
    {
        let srv = ScriptedServer::start(vec![ScriptAction::RawResponse {
            status_line: "200 OK".to_string(),
            headers: vec![
                ("Content-Length".to_string(), v1.len().to_string()),
                ("Last-Modified".to_string(), lm_t1.clone()),
            ],
            body: Vec::new(),
        }]);
        let sbx = Sandbox::new("m8d-http-nc-unchanged");
        let target = sbx.work_dir().join("file.bin");
        write_file_with_mtime(&target, &v1, t1);

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-N",
                "-c",
                &srv.url("/file.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(&target).unwrap(), v1);
        let reqs = srv.shutdown_and_collect();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "HEAD");
    }

    // 3c. `-N -c` with existing local V1 AND stale V1 `.rwget.part`/`.rwget.state` sidecar
    //     while remote is newer V2: MUST clear stale OnDiskSidecar and download V2 cleanly!
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), v2.len().to_string()),
                    ("Last-Modified".to_string(), lm_t2.clone()),
                    ("ETag".to_string(), "\"v2\"".to_string()),
                ],
                body: Vec::new(),
            },
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), v2.len().to_string()),
                    ("Last-Modified".to_string(), lm_t2.clone()),
                    ("ETag".to_string(), "\"v2\"".to_string()),
                ],
                body: v2.clone(),
            },
        ]);
        let sbx = Sandbox::new("m8d-http-nc-stale-sidecar");
        let url = srv.url("/file.bin");
        let target = sbx.work_dir().join("file.bin");
        write_file_with_mtime(&target, &v1, t1);
        fs::write(sbx.work_dir().join("file.bin.rwget.part"), b"AAAAA").unwrap();
        fs::write(
            sbx.work_dir().join("file.bin.rwget.state"),
            format!(
                "version=1\nurl={url}\nbytes_written=5\nexpected_total=10\netag=\"v1\"\nlast_modified={lm_t1}\n"
            ),
        )
        .unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-N", "-c", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(&target).unwrap(), v2);
        assert!(!sbx.work_dir().join("file.bin.rwget.part").exists());
        assert!(!sbx.work_dir().join("file.bin.rwget.state").exists());
        let reqs = srv.shutdown_and_collect();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].method, "HEAD");
        assert_eq!(reqs[1].method, "GET");
        assert_eq!(reqs[1].header("range"), None);
    }

    // 3d. `-N -c` when server rejects HEAD with 405 Method Not Allowed and local file is
    //     validator-less OnDiskExistingTarget: MUST fall back to GET with If-Modified-Since
    //     and NO Range header (so 304 skips cleanly and 200 V2 never splices)!
    {
        let srv_304 = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "405 Method Not Allowed".to_string(),
                headers: vec![("Content-Length".to_string(), "0".to_string())],
                body: Vec::new(),
            },
            ScriptAction::RawResponse {
                status_line: "304 Not Modified".to_string(),
                headers: vec![("Last-Modified".to_string(), lm_t1.clone())],
                body: Vec::new(),
            },
        ]);
        let sbx_304 = Sandbox::new("m8d-http-nc-head-405-304");
        let target_304 = sbx_304.work_dir().join("file.bin");
        write_file_with_mtime(&target_304, &v1, t1);

        let r_304 = sbx_304.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-N",
                "-c",
                &srv_304.url("/file.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_304.exit_code,
            Some(0),
            "stderr: {}",
            r_304.sanitized_stderr
        );
        assert_eq!(fs::read(&target_304).unwrap(), v1);
        let reqs_304 = srv_304.shutdown_and_collect();
        assert_eq!(reqs_304.len(), 2);
        assert_eq!(reqs_304[0].method, "HEAD");
        assert_eq!(reqs_304[1].method, "GET");
        assert_eq!(reqs_304[1].header("range"), None);
        assert!(
            reqs_304[1].header("if-modified-since").is_some(),
            "fallback GET after HEAD 405 under -N -c must send If-Modified-Since"
        );

        let srv_200 = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "405 Method Not Allowed".to_string(),
                headers: vec![("Content-Length".to_string(), "0".to_string())],
                body: Vec::new(),
            },
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), v2.len().to_string()),
                    ("Last-Modified".to_string(), lm_t2.clone()),
                ],
                body: v2.clone(),
            },
        ]);
        let sbx_200 = Sandbox::new("m8d-http-nc-head-405-200");
        let target_200 = sbx_200.work_dir().join("file.bin");
        write_file_with_mtime(&target_200, &v1, t1);

        let r_200 = sbx_200.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-N",
                "-c",
                &srv_200.url("/file.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_200.exit_code,
            Some(0),
            "stderr: {}",
            r_200.sanitized_stderr
        );
        assert_eq!(fs::read(&target_200).unwrap(), v2);
        let reqs_200 = srv_200.shutdown_and_collect();
        assert_eq!(reqs_200.len(), 2);
        assert_eq!(reqs_200[1].header("range"), None);
        assert!(reqs_200[1].header("if-modified-since").is_some());
    }
}

#[test]
fn http_resume_trust_server_names_content_disposition_adjust_ext_and_nc() {
    // 4a. `-c -x --trust-server-names` cross-directory redirect truncated on attempt 1:
    //     MUST exit 4 (NetworkError, NOT 3 FileIoError) and persist sidecar inside dirB!
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "302 Found".to_string(),
                headers: vec![
                    ("Location".to_string(), "/dirB/final.bin".to_string()),
                    ("Content-Length".to_string(), "0".to_string()),
                ],
                body: Vec::new(),
            },
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), "100".to_string()),
                    ("ETag".to_string(), "\"redir-v1\"".to_string()),
                ],
                body: b"0123456789".to_vec(), // truncated at 10/100
            },
        ]);
        let sbx = Sandbox::new("m8d-resume-tsn-crossdir");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-c",
                "-x",
                "-t",
                "1",
                "--trust-server-names",
                &srv.url("/dirA/start.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(4),
            "cross-dir --trust-server-names truncation must exit 4 (NetworkError), NOT 3 (FileIoError); stderr: {}",
            res.sanitized_stderr
        );
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", srv.addr.port()));
        let dir_b_part = host_dir.join("dirB").join("final.bin.rwget.part");
        let dir_b_state = host_dir.join("dirB").join("final.bin.rwget.state");
        assert!(
            dir_b_part.is_file(),
            "sidecar .part must be persisted in resolved dirB"
        );
        assert!(
            dir_b_state.is_file(),
            "sidecar .state must be persisted in resolved dirB"
        );
        assert_eq!(fs::read(&dir_b_part).unwrap(), b"0123456789");
        let _ = srv.shutdown_and_collect();
    }

    // 4b. `-c --content-disposition` with pre-existing unrelated `download` file when server
    //     responds `206` with `Content-Disposition: attachment; filename="archive.tar.gz"`:
    //     MUST reject with exit 8 (ServerError), NEVER splice `download` into `archive.tar.gz`!
    {
        let srv = ScriptedServer::start(vec![ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes 5-9/10".to_string()),
                ("Content-Length".to_string(), "5".to_string()),
                (
                    "Content-Disposition".to_string(),
                    "attachment; filename=\"archive.tar.gz\"".to_string(),
                ),
            ],
            body: b"56789".to_vec(),
        }]);
        let sbx = Sandbox::new("m8d-resume-cd-mismatch");
        let local_dl = sbx.work_dir().join("download");
        fs::write(&local_dl, b"UNREL").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-c",
                "--content-disposition",
                &srv.url("/download"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(8),
            "206 Content-Disposition targeting different file than pre-existing resume source must exit 8; stderr: {}",
            res.sanitized_stderr
        );
        assert_eq!(
            fs::read(&local_dl).unwrap(),
            b"UNREL",
            "pre-existing unrelated `download` file must remain untouched"
        );
        assert!(
            !sbx.work_dir().join("archive.tar.gz").exists(),
            "must NOT create spliced archive.tar.gz"
        );
        let _ = srv.shutdown_and_collect();
    }

    // 4c. `-c -E` with pre-existing unrelated `page` file when server responds `206` with
    //     `Content-Type: text/html` (resolving to `page.html` != `page`): MUST reject with exit 8!
    {
        let srv = ScriptedServer::start(vec![ScriptAction::RawResponse {
            status_line: "206 Partial Content".to_string(),
            headers: vec![
                ("Content-Range".to_string(), "bytes 5-9/10".to_string()),
                ("Content-Length".to_string(), "5".to_string()),
                ("Content-Type".to_string(), "text/html".to_string()),
            ],
            body: b"</html>"[..5].to_vec(),
        }]);
        let sbx = Sandbox::new("m8d-resume-adjust-ext-mismatch");
        let local_page = sbx.work_dir().join("page");
        fs::write(&local_page, b"UNREL").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-E", &srv.url("/page")],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(8),
            "206 with -E resolving to page.html != page must exit 8; stderr: {}",
            res.sanitized_stderr
        );
        assert_eq!(fs::read(&local_page).unwrap(), b"UNREL");
        assert!(!sbx.work_dir().join("page.html").exists());
        let _ = srv.shutdown_and_collect();
    }

    // 4d. Post-header `-nc` on `OutputPlan::ResumeFile` (`-nc -c --content-disposition` and `-nc -c -E`):
    //     when resolved target already exists on disk, MUST skip and NOT clobber existing target!
    {
        let srv = ScriptedServer::start(vec![
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), "9".to_string()),
                    (
                        "Content-Disposition".to_string(),
                        "attachment; filename=\"archive.tar.gz\"".to_string(),
                    ),
                ],
                body: b"OVERWRITE".to_vec(),
            },
            ScriptAction::RawResponse {
                status_line: "200 OK".to_string(),
                headers: vec![
                    ("Content-Length".to_string(), "13".to_string()),
                    ("Content-Type".to_string(), "text/html".to_string()),
                ],
                body: b"<html>N</html>"[..13].to_vec(),
            },
        ]);
        let sbx = Sandbox::new("m8d-resume-nc-post-header");
        let existing_cd = sbx.work_dir().join("archive.tar.gz");
        fs::write(&existing_cd, b"KEEP-ARCHIVE").unwrap();
        let existing_ext = sbx.work_dir().join("page.html");
        fs::write(&existing_ext, b"KEEP-HTML").unwrap();

        let r_cd = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-nc",
                "-c",
                "--content-disposition",
                &srv.url("/download"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r_cd.exit_code, Some(0), "stderr: {}", r_cd.sanitized_stderr);
        assert_eq!(
            fs::read(&existing_cd).unwrap(),
            b"KEEP-ARCHIVE",
            "-nc -c --content-disposition must NOT clobber pre-existing resolved target"
        );

        let r_ext = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-nc",
                "-c",
                "-E",
                &srv.url("/page"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_ext.exit_code,
            Some(0),
            "stderr: {}",
            r_ext.sanitized_stderr
        );
        assert_eq!(
            fs::read(&existing_ext).unwrap(),
            b"KEEP-HTML",
            "-nc -c -E must NOT clobber pre-existing adjusted target"
        );
        let _ = srv.shutdown_and_collect();
    }
}

#[test]
fn http_416_already_complete_sidecar_honors_backups_unlink_and_server_mtime() {
    use support::ftp::{unix_secs, utc_time};

    let t_server = utc_time(2023, 5, 10, 8, 30, 0);
    let lm_server = httpdate::fmt_http_date(t_server);
    let full_payload = b"COMPLETE-SIDECAR-BODY".to_vec();

    // 10-HTTP-a: `--backups=2` + server mtime on 416 verified sidecar commit
    {
        let srv = ScriptedServer::start(vec![ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                (
                    "Content-Range".to_string(),
                    format!("bytes */{}", full_payload.len()),
                ),
                ("ETag".to_string(), "\"v-complete\"".to_string()),
                ("Last-Modified".to_string(), lm_server.clone()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        }]);
        let sbx = Sandbox::new("m8d-416-backups-mtime");
        let url = srv.url("/target.bin");
        let target = sbx.work_dir().join("target.bin");
        fs::write(&target, b"PREVIOUS-VERSION").unwrap();
        fs::write(sbx.work_dir().join("target.bin.rwget.part"), &full_payload).unwrap();
        fs::write(
            sbx.work_dir().join("target.bin.rwget.state"),
            format!(
                "version=1\nurl={url}\nbytes_written={}\nexpected_total={}\netag=\"v-complete\"\nlast_modified={lm_server}\n",
                full_payload.len(),
                full_payload.len()
            ),
        )
        .unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "--backups=2", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(&target).unwrap(), full_payload);
        assert_eq!(
            fs::read(sbx.work_dir().join("target.bin.1")).unwrap(),
            b"PREVIOUS-VERSION",
            "416 verified sidecar commit MUST rotate pre-existing target into target.bin.1 under --backups=2"
        );
        let actual_mtime = unix_secs(fs::metadata(&target).unwrap().modified().unwrap());
        assert_eq!(
            actual_mtime,
            unix_secs(t_server),
            "416 verified sidecar commit MUST apply server Last-Modified timestamp"
        );
        let _ = srv.shutdown_and_collect();
    }

    // 10-HTTP-b: `--unlink` on 416 verified sidecar commit unlinks existing target before replace
    {
        let srv = ScriptedServer::start(vec![ScriptAction::RawResponse {
            status_line: "416 Range Not Satisfiable".to_string(),
            headers: vec![
                (
                    "Content-Range".to_string(),
                    format!("bytes */{}", full_payload.len()),
                ),
                ("ETag".to_string(), "\"v-unlink\"".to_string()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        }]);
        let sbx = Sandbox::new("m8d-416-unlink");
        let url = srv.url("/target.bin");
        let target = sbx.work_dir().join("target.bin");
        let hardlink_alias = sbx.work_dir().join("hardlink_alias.bin");
        fs::write(&target, b"ORIGINAL-LINKED").unwrap();
        fs::hard_link(&target, &hardlink_alias).unwrap();
        fs::write(sbx.work_dir().join("target.bin.rwget.part"), &full_payload).unwrap();
        fs::write(
            sbx.work_dir().join("target.bin.rwget.state"),
            format!(
                "version=1\nurl={url}\nbytes_written={}\nexpected_total={}\netag=\"v-unlink\"\n",
                full_payload.len(),
                full_payload.len()
            ),
        )
        .unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "--unlink", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(&target).unwrap(), full_payload);
        assert_eq!(
            fs::read(&hardlink_alias).unwrap(),
            b"ORIGINAL-LINKED",
            "416 sidecar commit under --unlink must preserve hardlinked peer"
        );
        let _ = srv.shutdown_and_collect();
    }
}
