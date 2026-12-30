//! `--segments`: ranges of one file overlap on separate connections, only ever combine bytes of
//! one version, and fall back to an ordinary download when the server cannot support that.

#[allow(dead_code)]
mod support;

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use rwget::batch::run_batch_with_controls;
use rwget::config::Options;
use rwget::download::DownloadControls;
use rwget::error::WgetExitCode;
use rwget::transport::{TransportClient, TransportConfig};
use support::concurrent_http::{GatedHttpServer, GatedReply, GatedRequest};
use support::sandbox::{RunResult, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};
use support::sha256::sha256_hex;

const ETAG: &str = "\"v1\"";
const SIZE: usize = 16 * 1024 * 1024 + 3;

fn payload(size: usize) -> Arc<Vec<u8>> {
    Arc::new(
        (0..size)
            .map(|i| (i ^ (i >> 8) ^ (i >> 17)) as u8)
            .collect(),
    )
}

fn run(sandbox: &Sandbox, args: &[&str]) -> RunResult {
    let mut all = vec!["--no-config", "--no-hsts", "--no-proxy", "--waitretry=0"];
    all.extend(args);
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));
    sandbox.run_command(exe, &all, &[], DEFAULT_SUBPROCESS_TIMEOUT)
}

fn assert_ok(run: &RunResult) {
    assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
}

fn is_probe(req: &GatedRequest) -> bool {
    req.range() == Some((0, Some(0)))
}

/// Requested ranges without the probe, in arrival order.
fn segments(server: &GatedHttpServer) -> Vec<(u64, u64)> {
    let requests = server.requests();
    let ranged = requests.iter().filter(|req| !is_probe(req));
    ranged
        .filter_map(|req| req.range())
        .map(|(start, end)| (start, end.expect("segments have fixed ends")))
        .collect()
}

fn assert_covers(mut ranges: Vec<(u64, u64)>, size: usize) {
    ranges.sort();
    assert_eq!(ranges[0].0, 0);
    for pair in ranges.windows(2) {
        assert_eq!(pair[0].1 + 1, pair[1].0, "{ranges:?}");
    }
    assert_eq!(ranges[ranges.len() - 1].1, size as u64 - 1);
}

#[test]
fn four_segments_overlap_on_separate_connections_in_any_order() {
    let body = payload(SIZE);
    let served = Arc::clone(&body);
    let server = GatedHttpServer::start(move |req| {
        let reply = GatedReply::ranged(req, &served, ETAG);
        match req.range() {
            Some((start, _)) if !is_probe(req) => reply.with_gate(start.to_string()),
            _ => reply,
        }
    });
    let sandbox = Sandbox::new("segments-overlap");
    let sum = format!("--sha256={}", sha256_hex(&body));
    let url = server.url("/big.bin");
    thread::scope(|scope| {
        let running = scope.spawn(|| run(&sandbox, &["--segments=4", &sum, &url]));
        assert!(server.wait_for_active(4));
        let mut starts: Vec<_> = segments(&server).iter().map(|range| range.0).collect();
        starts.sort();
        for start in starts.iter().rev() {
            server.release(&start.to_string());
        }
        assert_ok(&running.join().unwrap());
    });

    assert_eq!(server.peak(), 4);
    assert_eq!(server.requests().len(), 5, "one probe and four segments");
    assert_covers(segments(&server), SIZE);
    let requests = &server.requests()[1..];
    let peers: HashSet<_> = requests.iter().map(|req| req.peer).collect();
    assert_eq!(peers.len(), 4);
    for req in requests {
        assert_eq!(req.header("if-range"), Some(ETAG));
        assert_eq!(req.header("accept-encoding"), Some("identity"));
    }
    assert!(fs::read(sandbox.work_dir().join("big.bin")).unwrap() == *body);
    assert_eq!(sandbox.list_work_files(), ["big.bin"]);
}

#[test]
fn broken_segment_continues_from_its_last_byte() {
    const CUT: usize = 1_234_567;
    let body = payload(SIZE);
    let served = Arc::clone(&body);
    let second_start = (SIZE as u64).div_ceil(4);
    let server = GatedHttpServer::start(move |req| {
        let reply = GatedReply::ranged(req, &served, ETAG);
        match req.range() {
            Some((start, _)) if start == second_start => reply.with_cut_after(CUT),
            _ => reply,
        }
    });
    let sandbox = Sandbox::new("segments-cut");
    assert_ok(&run(
        &sandbox,
        &["--segments=4", "-t2", &server.url("/big.bin")],
    ));
    assert!(fs::read(sandbox.work_dir().join("big.bin")).unwrap() == *body);

    let ranges = segments(&server);
    assert_eq!(ranges.len(), 5, "only the broken segment is retried");
    let (_, end) = *ranges.iter().find(|range| range.0 == second_start).unwrap();
    assert!(
        ranges.contains(&(second_start + CUT as u64, end)),
        "{ranges:?}"
    );
}

#[test]
fn unsuitable_servers_get_one_ordinary_download() {
    let big = payload(SIZE);
    let small = payload(100_000);
    let (served_big, served_small) = (Arc::clone(&big), Arc::clone(&small));
    let server = GatedHttpServer::start(move |req| {
        let ranged = GatedReply::ranged(req, &served_big, ETAG);
        let without_etag = |mut reply: GatedReply| {
            reply.headers.retain(|(name, _)| name != "ETag");
            reply
        };
        match req.target.as_str() {
            "/no-ranges" => GatedReply::new(200, served_big.as_slice()),
            "/small" => GatedReply::ranged(req, &served_small, ETAG),
            "/weak" => without_etag(ranged).with_header("ETag", format!("W/{ETAG}")),
            "/no-etag" => without_etag(ranged),
            "/unknown-size" if is_probe(req) => {
                GatedReply::new(206, "x").with_header("Content-Range", "bytes 0-0/*")
            }
            "/encoded" if is_probe(req) => ranged.with_header("Content-Encoding", "br"),
            "/empty" => GatedReply::ranged(req, b"", ETAG),
            _ => ranged,
        }
    });
    for (path, requests, expected) in [
        ("/no-ranges", 1, &big[..]),
        ("/small", 2, &small[..]),
        ("/weak", 2, &big[..]),
        ("/no-etag", 2, &big[..]),
        ("/unknown-size", 2, &big[..]),
        ("/encoded", 2, &big[..]),
        ("/empty", 2, &[]),
    ] {
        let sandbox = Sandbox::new("segments-fallback");
        let before = server.requests().len();
        assert_ok(&run(&sandbox, &["--segments=4", &server.url(path)]));
        let sent = &server.requests()[before..];
        assert_eq!(sent.len(), requests, "{path}");
        assert!(is_probe(&sent[0]));
        assert!(sent[1..].iter().all(|req| req.range().is_none()), "{path}");
        let saved = fs::read(sandbox.work_dir().join(&path[1..])).unwrap();
        assert!(saved == expected, "{path}");
    }
}

#[test]
fn contradictory_answers_fail_without_touching_the_old_file() {
    let body = payload(SIZE);
    let served = Arc::clone(&body);
    let server = GatedHttpServer::start(move |req| {
        let ranged = GatedReply::ranged(req, &served, ETAG);
        let last = req
            .range()
            .is_some_and(|(start, _)| start > SIZE as u64 / 2);
        let content_range = |start: u64, end: u64, total: usize| {
            GatedReply::new(206, &served[start as usize..=end as usize])
                .with_header("Content-Range", format!("bytes {start}-{end}/{total}"))
        };
        match (req.target.as_str(), req.range()) {
            ("/probe-416", _) => GatedReply::new(416, "").with_header("Content-Range", "bytes */5"),
            ("/probe-long", _) if is_probe(req) => {
                content_range(0, 9, SIZE).with_header("ETag", ETAG)
            }
            ("/probe-malformed", _) if is_probe(req) => {
                GatedReply::new(206, "x").with_header("Content-Range", "bytes zero")
            }
            ("/new-version", _) if last => {
                GatedReply::ranged(req, &served, "\"v2\"").with_header("X-Changed", "1")
            }
            ("/ignores-if-range", Some((start, Some(end)))) if last => {
                content_range(start, end, SIZE).with_header("ETag", "\"v2\"")
            }
            ("/no-segment-etag", Some((start, Some(end)))) if last => {
                content_range(start, end, SIZE)
            }
            ("/other-size", Some((start, Some(end)))) if last => {
                content_range(start, end, SIZE + 1).with_header("ETag", ETAG)
            }
            ("/short-range", Some((start, Some(end)))) if last => {
                content_range(start, end - 1, SIZE).with_header("ETag", ETAG)
            }
            ("/redirects", _) if last => {
                GatedReply::new(302, "").with_header("Location", "/elsewhere")
            }
            ("/rejects", _) if last => GatedReply::new(416, ""),
            _ => ranged,
        }
    });
    for path in [
        "/probe-416",
        "/probe-long",
        "/probe-malformed",
        "/new-version",
        "/ignores-if-range",
        "/no-segment-etag",
        "/other-size",
        "/short-range",
        "/redirects",
        "/rejects",
    ] {
        let sandbox = Sandbox::new("segments-contradiction");
        let target = sandbox.work_dir().join("out.bin");
        fs::write(&target, "old").unwrap();
        let before = server.requests().len();
        let result = run(
            &sandbox,
            &["--segments=4", "-t3", "-O", "out.bin", &server.url(path)],
        );
        assert_eq!(
            result.exit_code,
            Some(8),
            "{path}: {}",
            result.sanitized_stderr
        );
        assert_eq!(fs::read(&target).unwrap(), b"old", "{path}");
        assert_eq!(result.work_files, ["out.bin"], "{path}");
        assert!(server.requests().len() - before <= 5, "{path} was retried");
    }
    assert!(!server.targets().contains(&"/elsewhere".to_string()));
}

#[test]
fn jobs_and_segments_together_stay_within_the_request_limit() {
    const FILE: usize = 8 * 1024 * 1024;
    let body = payload(FILE);
    let served = Arc::clone(&body);
    let server = GatedHttpServer::start(move |req| {
        let reply = GatedReply::ranged(req, &served, ETAG);
        if is_probe(req) {
            reply
        } else {
            reply.with_gate("segments")
        }
    });
    let sandbox = Sandbox::new("segments-limit");
    let targets: Vec<String> = (0..8).map(|n| server.url(&format!("/{n}"))).collect();
    let mut args = vec!["-q", "--jobs=8", "--segments=8"];
    args.extend(targets.iter().map(String::as_str));
    thread::scope(|scope| {
        let running = scope.spawn(|| run(&sandbox, &args));
        assert!(server.wait_for_active(32));
        thread::sleep(std::time::Duration::from_millis(200));
        server.release_all();
        assert_ok(&running.join().unwrap());
    });
    assert_eq!(server.peak(), 32);
    assert_eq!(segments(&server).len(), 64);
    for n in 0..8 {
        assert!(fs::read(sandbox.work_dir().join(n.to_string())).unwrap() == *body);
    }
}

#[test]
fn exhausted_segment_retries_are_final() {
    let body = payload(SIZE);
    let attempts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&attempts);
    let server = GatedHttpServer::start(move |req| {
        let reply = GatedReply::ranged(req, &body, ETAG);
        if is_probe(req) || req.range().is_some_and(|(start, _)| start > 0) {
            return reply;
        }
        seen.fetch_add(1, Ordering::SeqCst);
        reply.with_cut_after(0)
    });
    let sandbox = Sandbox::new("segments-exhausted");
    let result = run(&sandbox, &["--segments=2", "-t3", &server.url("/big.bin")]);
    assert_eq!(result.exit_code, Some(4), "{}", result.sanitized_stderr);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    let probes = server.requests().iter().filter(|r| is_probe(r)).count();
    assert_eq!(probes, 1);
    assert!(result.work_files.is_empty(), "{:?}", result.work_files);
}

#[test]
fn one_failed_file_or_digest_leaves_other_segmented_files_alone() {
    let body = payload(SIZE);
    let served = Arc::clone(&body);
    let server = GatedHttpServer::start(move |req| match (req.target.as_str(), req.range()) {
        ("/broken", Some((start, _))) if start > 0 => GatedReply::new(404, ""),
        _ => GatedReply::ranged(req, &served, ETAG),
    });
    let sandbox = Sandbox::new("segments-batch");
    let good = format!("--sha256={}", sha256_hex(&body));
    let bad = format!("--sha256={}", "0".repeat(64));
    let result = run(
        &sandbox,
        &[
            "--jobs=4",
            "--segments=4",
            &good,
            &good,
            &bad,
            &good,
            &server.url("/a"),
            &server.url("/broken"),
            &server.url("/wrong"),
            &server.url("/b"),
        ],
    );
    assert_eq!(result.exit_code, Some(8), "{}", result.sanitized_stderr);
    assert!(result.sanitized_stderr.contains("mismatch for URL 3"));
    assert_eq!(result.work_files, ["a", "b"]);
    for name in ["a", "b"] {
        assert!(fs::read(sandbox.work_dir().join(name)).unwrap() == *body);
    }
}

#[test]
fn segments_use_the_redirected_url_credentials_cookies_and_response_name() {
    let body = payload(SIZE);
    let served = Arc::clone(&body);
    let server = GatedHttpServer::start(move |req| match req.target.as_str() {
        "/start" => GatedReply::new(302, "")
            .with_header("Location", "/final")
            .with_header("Set-Cookie", "sid=7; Path=/"),
        _ if req.header("authorization").is_none() => {
            GatedReply::new(401, "").with_header("WWW-Authenticate", "Basic realm=\"x\"")
        }
        _ => GatedReply::ranged(req, &served, ETAG)
            .with_header("Content-Disposition", "attachment; filename=named.bin"),
    });
    let sandbox = Sandbox::new("segments-redirect");
    let url = server.url("/start");
    let args = [
        "--segments=4",
        "--content-disposition",
        "--user=u",
        "--password=p",
        "-nc",
        &url,
    ];
    assert_ok(&run(&sandbox, &args));
    assert!(fs::read(sandbox.work_dir().join("named.bin")).unwrap() == *body);
    let requests = server.requests();
    // Redirect, challenge, probe, then four segments that need no challenge of their own.
    assert_eq!(requests.len(), 7);
    for req in &requests[3..] {
        assert_eq!(req.target, "/final");
        assert_eq!(req.header("cookie"), Some("sid=7"));
    }

    // The name is known after the probe, so `-nc` stops before any segment.
    assert_ok(&run(&sandbox, &args));
    assert_eq!(server.requests().len(), 7 + 3);
    assert_eq!(sandbox.list_work_files(), ["named.bin"]);
}

#[tokio::test]
async fn cancelling_stops_all_segments_and_removes_the_temporary_file() {
    let body = payload(SIZE);
    let server = GatedHttpServer::start(move |req| {
        let reply = GatedReply::ranged(req, &body, ETAG);
        if is_probe(req) {
            reply
        } else {
            reply.with_pause(100_000, "never")
        }
    });
    let sandbox = Sandbox::new("segments-cancel");
    let options = Options {
        segments: 4,
        hsts: false,
        ..Options::default()
    };
    let client = TransportClient::new(TransportConfig::default());
    let controls = DownloadControls::system();
    let batch = [server.url("/big.bin").into()];
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let download = run_batch_with_controls(
        &client,
        &options,
        &batch,
        sandbox.work_dir(),
        &controls,
        &mut out,
        &mut err,
    );
    let cancel = async {
        while server.requests().len() < 5 || sandbox.list_work_files().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        controls.cancel.cancel();
    };
    let (code, ()) = tokio::join!(download, cancel);
    assert_eq!(code, WgetExitCode::GenericError);
    assert!(sandbox.list_work_files().is_empty());
}

#[test]
fn incompatible_options_keep_one_connection_and_say_why() {
    let body = payload(SIZE);
    let served = Arc::clone(&body);
    let server = GatedHttpServer::start(move |req| GatedReply::ranged(req, &served, ETAG));
    let url = server.url("/big.bin");
    for options in [
        &["-c"][..],
        &["-N"],
        &["--start-pos=1"],
        &["--compression=gzip"],
        &["--header=Accept-Encoding: br"],
        &["--ignore-length"],
        &["--save-headers"],
        &["--content-on-error"],
        &["--warc-file=archive"],
        &["-O", "-"],
        &["-O", "all", &url],
        &["--spider"],
        &["--post-data=x"],
        &["--method=GET", "--body-data=x"],
    ] {
        let sandbox = Sandbox::new("segments-options");
        let mut args = vec!["--segments=4"];
        args.extend(options);
        args.push(&url);
        let result = run(&sandbox, &args);
        assert_ok(&result);
        let notices = result.sanitized_stderr.matches("--segments ignored");
        assert_eq!(notices.count(), 1, "{options:?}");
    }
    assert!(server.requests().iter().all(|req| !is_probe(req)));

    let sandbox = Sandbox::new("segments-values");
    for bad in ["--segments=0", "--segments=17", "--segments=x"] {
        assert_eq!(run(&sandbox, &[bad, &url]).exit_code, Some(2), "{bad}");
    }
}
