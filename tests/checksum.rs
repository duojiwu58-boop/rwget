//! `--sha256`: a file is compared with its expected digest before it replaces anything, and a
//! rejected file leaves the earlier target, backups and `-c` progress untouched.

#[allow(dead_code)]
mod support;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::thread;
use std::time::{Duration, SystemTime};

use flate2::{write::GzEncoder, Compression};

use support::concurrent_http::{GatedHttpServer, GatedReply, GatedRequest};
use support::ftp::{write_file_with_mtime, FtpServerConfig, FtpTestServer};
use support::sandbox::{RunResult, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};
use support::sha256::sha256_hex;

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const ETAG: &str = "\"v1\"";

fn run(sandbox: &Sandbox, args: &[&str], env: &[(&str, &str)]) -> RunResult {
    let mut all = vec!["--no-config", "--no-hsts"];
    all.extend(args);
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));
    sandbox.run_command(exe, &all, env, DEFAULT_SUBPROCESS_TIMEOUT)
}

fn digest_arg(content: &[u8]) -> String {
    format!("--sha256={}", sha256_hex(content))
}

fn assert_mismatch(run: &RunResult) {
    assert_eq!(run.exit_code, Some(8), "stderr: {}", run.sanitized_stderr);
    assert!(
        run.sanitized_stderr.contains("SHA-256 mismatch for URL 1"),
        "{}",
        run.sanitized_stderr
    );
}

fn payload() -> Vec<u8> {
    (0..50_000u32).map(|i| (i * 31 % 253) as u8).collect()
}

/// Serves [`payload`] the way an origin or an FTP-over-HTTP proxy would.
fn payload_server() -> GatedHttpServer {
    GatedHttpServer::start(|req: &GatedRequest| {
        if req.target.ends_with("/empty-success.bin") {
            return GatedReply::new(204, "");
        }
        if req.header("if-modified-since").is_some() {
            return GatedReply::new(304, "");
        }
        GatedReply::ranged(req, &payload(), ETAG)
    })
}

/// The same file reached directly over HTTP and as `ftp://` through an HTTP proxy.
fn routes(server: &GatedHttpServer, path: &str) -> [(String, Vec<(&'static str, String)>); 2] {
    [
        (server.url(path), vec![]),
        (
            format!("ftp://files.invalid{path}"),
            vec![("ftp_proxy", server.url(""))],
        ),
    ]
}

fn for_each_route(path: &str, check: impl Fn(&GatedHttpServer, &str, &[(&str, &str)])) {
    let server = payload_server();
    for (url, env) in routes(&server, path) {
        let env: Vec<_> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        check(&server, &url, &env);
    }
}

fn write_sidecar(dir: &Path, name: &str, url: &str, data: &[u8], total: usize) -> String {
    fs::write(dir.join(format!("{name}.rwget.part")), data).unwrap();
    let state = format!(
        "version=1\nurl={url}\nbytes_written={}\nexpected_total={total}\netag={ETAG}\n",
        data.len()
    );
    fs::write(dir.join(format!("{name}.rwget.state")), &state).unwrap();
    state
}

#[test]
fn new_file_is_checked_before_backups_and_replacement() {
    for_each_route("/file.bin", |server, url, env| {
        let sandbox = Sandbox::new("sha256-fresh");
        let target = sandbox.work_dir().join("file.bin");
        fs::write(&target, "old").unwrap();
        fs::write(sandbox.work_dir().join("file.bin.1"), "older").unwrap();

        let before = server.requests().len();
        let bad = run(
            &sandbox,
            &["-t3", "--backups=2", &digest_arg(b"other"), url],
            env,
        );
        assert_mismatch(&bad);
        assert_eq!(
            server.requests().len(),
            before + 1,
            "a mismatch is not retried"
        );
        assert_eq!(bad.work_files, ["file.bin", "file.bin.1"]);
        assert_eq!(fs::read(&target).unwrap(), b"old");
        let backup = fs::read(sandbox.work_dir().join("file.bin.1")).unwrap();
        assert_eq!(backup, b"older");

        let upper = digest_arg(&payload())
            .to_uppercase()
            .replace("--SHA256", "--sha256");
        let good = run(&sandbox, &["--backups=2", &upper, url], env);
        assert_eq!(good.exit_code, Some(0), "stderr: {}", good.sanitized_stderr);
        assert_eq!(good.work_files, ["file.bin", "file.bin.1", "file.bin.2"]);
        assert!(fs::read(&target).unwrap() == payload());
    });
}

#[test]
fn resumed_file_is_checked_whole_and_rolls_back_to_the_saved_prefix() {
    for_each_route("/part.bin", |_, url, env| {
        let sandbox = Sandbox::new("sha256-resume");
        let dir = sandbox.work_dir();
        fs::write(dir.join("part.bin"), "old").unwrap();
        let mut prefix = payload()[..20_000].to_vec();
        prefix[7] ^= 1;
        let state = write_sidecar(dir, "part.bin", url, &prefix, payload().len());

        // The server's bytes are fine, but the damaged prefix makes the whole file wrong.
        let args = ["-c", &digest_arg(&payload()), url];
        assert_mismatch(&run(&sandbox, &args, env));
        assert_eq!(fs::read(dir.join("part.bin")).unwrap(), b"old");
        assert!(fs::read(dir.join("part.bin.rwget.part")).unwrap() == prefix);
        let kept = fs::read_to_string(dir.join("part.bin.rwget.state")).unwrap();
        assert_eq!(kept, state);

        prefix[7] ^= 1;
        write_sidecar(dir, "part.bin", url, &prefix, payload().len());
        let good = run(&sandbox, &args, env);
        assert_eq!(good.exit_code, Some(0), "stderr: {}", good.sanitized_stderr);
        assert_eq!(good.work_files, ["part.bin"]);
        assert!(fs::read(dir.join("part.bin")).unwrap() == payload());
    });
}

#[test]
fn rejected_first_download_leaves_no_resume_progress() {
    for_each_route("/file.bin", |_, url, env| {
        let sandbox = Sandbox::new("sha256-first-continue");
        assert_mismatch(&run(&sandbox, &["-c", &digest_arg(b"other"), url], env));
        assert!(sandbox.list_work_files().is_empty());

        // Same when an existing shorter target seeds the transfer.
        let seed = payload()[..100].to_vec();
        fs::write(sandbox.work_dir().join("file.bin"), &seed).unwrap();
        assert_mismatch(&run(&sandbox, &["-c", &digest_arg(b"other"), url], env));
        assert_eq!(sandbox.list_work_files(), ["file.bin"]);
        assert_eq!(fs::read(sandbox.work_dir().join("file.bin")).unwrap(), seed);
    });
}

/// Progress of an earlier run plus an old target, and the check that neither has changed.
fn with_earlier_progress(url: &str, check: impl FnOnce(&Sandbox)) {
    let sandbox = Sandbox::new("sha256-earlier");
    let dir = sandbox.work_dir();
    fs::write(dir.join("file.bin"), "old").unwrap();
    let prefix = payload()[..20_000].to_vec();
    let state = write_sidecar(dir, "file.bin", url, &prefix, payload().len());
    check(&sandbox);
    assert_eq!(fs::read(dir.join("file.bin")).unwrap(), b"old");
    assert!(fs::read(dir.join("file.bin.rwget.part")).unwrap() == prefix);
    let kept = fs::read_to_string(dir.join("file.bin.rwget.state")).unwrap();
    assert_eq!(kept, state);
    let names = ["file.bin", "file.bin.rwget.part", "file.bin.rwget.state"];
    assert_eq!(sandbox.list_work_files(), names);
}

/// The restarted transfer runs past the first checkpoint, which must not claim the part.
#[test]
fn slow_restart_with_a_wrong_digest_keeps_earlier_progress() {
    // A new version ignores the range and sends everything, in two pieces.
    let server = GatedHttpServer::start(|req| {
        GatedReply::new(200, payload())
            .with_header("ETag", "\"v2\"")
            .with_pause(30_000, req.index.to_string())
    });
    for (index, (url, env)) in routes(&server, "/file.bin").iter().enumerate() {
        let env: Vec<_> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        with_earlier_progress(url, |sandbox| {
            let args = ["-c", "-t1", &digest_arg(b"other"), url];
            thread::scope(|scope| {
                let running = scope.spawn(|| run(sandbox, &args, &env));
                assert!(server.wait_for_requests(index + 1));
                thread::sleep(Duration::from_millis(1_500));
                server.release(&index.to_string());
                assert_mismatch(&running.join().unwrap());
            });
        });
    }

    // Direct FTP restarts when the server refuses REST.
    let files = [("/file.bin".to_string(), payload())];
    let server = FtpTestServer::start(FtpServerConfig::new(files).with_allow_rest(false));
    let url = server.ftp_url("/file.bin");
    with_earlier_progress(&url, |sandbox| {
        let args = ["-c", "--limit-rate=20k", &digest_arg(b"other"), &url];
        assert_mismatch(&run(sandbox, &args, &[]));
    });
}

#[test]
fn first_download_with_a_digest_still_saves_checkpoints() {
    let server = GatedHttpServer::start(|req| {
        GatedReply::ranged(req, &payload(), ETAG).with_pause(30_000, "rest")
    });
    let sandbox = Sandbox::new("sha256-checkpoint");
    let url = server.url("/file.bin");
    // Throttling after the second piece leaves time to see the checkpoint.
    let args = ["-c", "--limit-rate=20k", &digest_arg(b"other"), &url];
    thread::scope(|scope| {
        let running = scope.spawn(|| run(&sandbox, &args, &[]));
        assert!(server.wait_for_requests(1));
        thread::sleep(Duration::from_millis(1_200));
        server.release("rest");
        let mut saved = false;
        while !running.is_finished() {
            saved |= sandbox.work_dir().join("file.bin.rwget.state").exists();
            thread::sleep(Duration::from_millis(10));
        }
        assert_mismatch(&running.join().unwrap());
        assert!(saved, "a killed first download must stay resumable");
    });
    assert!(sandbox.list_work_files().is_empty());
}

#[test]
fn mismatch_after_retries_restores_what_the_command_started_with() {
    // The first attempt appends 10,000 bytes and breaks, then the script continues.
    for (script, route) in [
        ("rest", 0),
        ("rest", 1),
        ("restart", 0),
        ("restart", 1),
        ("broken restart", 0),
        ("broken restart", 1),
    ] {
        let server = GatedHttpServer::start(move |req| {
            let restarted = GatedReply::new(200, payload()).with_header("ETag", "\"v2\"");
            match (script, req.index) {
                (_, 0) => GatedReply::ranged(req, &payload(), ETAG).with_cut_after(10_000),
                ("rest", _) => GatedReply::ranged(req, &payload(), ETAG),
                ("broken restart", 1) => restarted.with_cut_after(35_000),
                _ => restarted,
            }
        });
        let (url, env) = &routes(&server, "/file.bin")[route];
        let env: Vec<_> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        with_earlier_progress(url, |sandbox| {
            let bad = digest_arg(b"other");
            let args = ["-c", "-t3", "--waitretry=0", &bad, url];
            assert_mismatch(&run(sandbox, &args, &env));
        });
        let sent = server.requests();
        let expected = if script == "broken restart" { 3 } else { 2 };
        assert_eq!(sent.len(), expected, "{script}: {url}");
        assert_eq!(sent[0].range(), Some((20_000, None)));
        assert_eq!(sent[1].range(), Some((30_000, None)));
    }

    // Without earlier progress nothing may remain either, not even an intact first attempt.
    let server = GatedHttpServer::start(|req| {
        let reply = GatedReply::new(200, payload()).with_header("ETag", ETAG);
        match req.index {
            0 => reply.with_cut_after(10_000),
            _ => reply,
        }
    });
    let sandbox = Sandbox::new("sha256-retry-fresh");
    let bad = digest_arg(b"other");
    let args = ["-c", "-t2", "--waitretry=0", &bad, &server.url("/f")];
    assert_mismatch(&run(&sandbox, &args, &[]));
    assert!(sandbox.list_work_files().is_empty());

    let files = [("/file.bin".to_string(), payload())];
    let config = FtpServerConfig::new(files).with_truncate_schedule([Some(10_000), None]);
    let server = FtpTestServer::start(config);
    let url = server.ftp_url("/file.bin");
    with_earlier_progress(&url, |sandbox| {
        let args = ["-c", "-t2", "--waitretry=0", &bad, &url];
        assert_mismatch(&run(sandbox, &args, &[]));
    });
    assert_eq!(server.record().rest_offsets, [20_000, 30_000]);
}

#[test]
fn complete_ftp_target_is_checked_before_anything_changes() {
    let data = payload();
    let files = [("/file.bin".to_string(), data.clone())];
    let listing = format!(
        "-r--r--r-- 1 ftp ftp {} Jan 01 2024 file.bin\r\n",
        data.len()
    );
    let config = FtpServerConfig::new(files).with_listing("/", listing);
    let server = FtpTestServer::start(config);
    let url = server.ftp_url("/file.bin");
    let sandbox = Sandbox::new("sha256-ftp-complete");
    let target = sandbox.work_dir().join("file.bin");
    fs::write(&target, &data).unwrap();
    // Progress of another URL is not used here and only goes away with a verified file.
    write_sidecar(sandbox.work_dir(), "file.bin", "ftp://other/x", b"abc", 9);
    let files = sandbox.list_work_files();
    let is_readonly = || fs::metadata(&target).unwrap().permissions().readonly();

    let run_with = |digest: &str| {
        let args = ["-c", "--preserve-permissions", digest, &url];
        run(&sandbox, &args, &[])
    };
    let bad = run_with(&digest_arg(b"other"));
    assert_mismatch(&bad);
    assert!(!bad.sanitized_stderr.contains("already fully retrieved"));
    assert_eq!(bad.sanitized_stderr.matches("SHA-256 mismatch").count(), 1);
    assert_eq!(sandbox.list_work_files(), files);
    assert!(!is_readonly());

    let good = run_with(&digest_arg(&data));
    assert_eq!(good.exit_code, Some(0), "stderr: {}", good.sanitized_stderr);
    assert_eq!(good.work_files, ["file.bin"]);
    assert!(is_readonly());
    assert!(server.record().retr_targets.is_empty());

    let mut permissions = fs::metadata(&target).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    fs::set_permissions(&target, permissions).unwrap();
}

#[tokio::test]
async fn verified_complete_ftp_target_is_reported_as_skipped() {
    use rwget::checksum::{ExpectedSha256, Sha256Digest};
    use rwget::config::Options;
    use rwget::download::{download_url_with_session, DownloadControls, SessionState};
    use rwget::transport::{TransportClient, TransportConfig};

    let files = [("/file.bin".to_string(), b"abc".to_vec())];
    let server = FtpTestServer::start(FtpServerConfig::new(files));
    let sandbox = Sandbox::new("sha256-ftp-outcome");
    let dir = sandbox.work_dir();
    fs::write(dir.join("file.bin"), b"abc").unwrap();
    let options = Options {
        continue_download: true,
        expected_sha256: Some(ExpectedSha256 {
            url_number: 1,
            digest: Sha256Digest::parse("--sha256", ABC).unwrap(),
        }),
        hsts: false,
        use_proxy: false,
        ..Options::default()
    };
    let mut stderr = Vec::new();
    let mut session = SessionState::from_options(&options, dir, SystemTime::now(), &mut stderr);
    let outcome = download_url_with_session(
        &TransportClient::new(TransportConfig::default()),
        &options,
        server.ftp_url("/file.bin").parse().unwrap(),
        dir,
        &DownloadControls::system(),
        &mut session,
        &mut Vec::new(),
        &mut stderr,
    )
    .await
    .unwrap();
    assert!(outcome.skipped_existing);
    assert_eq!(outcome.bytes_written, 0);
    assert!(server.record().retr_targets.is_empty());
}

#[test]
fn already_complete_partial_file_is_checked_before_commit() {
    let server = payload_server();
    let url = server.url("/done.bin");
    let sandbox = Sandbox::new("sha256-416");
    let dir = sandbox.work_dir();
    let mut data = payload();
    data[9] ^= 1;
    fs::write(dir.join("done.bin"), "old").unwrap();
    let state = write_sidecar(dir, "done.bin", &url, &data, data.len());

    let args = ["-c", &digest_arg(&payload()), url.as_str()];
    assert_mismatch(&run(&sandbox, &args, &[]));
    assert_eq!(fs::read(dir.join("done.bin")).unwrap(), b"old");
    assert!(fs::read(dir.join("done.bin.rwget.part")).unwrap() == data);
    let kept = fs::read_to_string(dir.join("done.bin.rwget.state")).unwrap();
    assert_eq!(kept, state);

    data[9] ^= 1;
    write_sidecar(dir, "done.bin", &url, &data, data.len());
    let good = run(&sandbox, &args, &[]);
    assert_eq!(good.exit_code, Some(0), "stderr: {}", good.sanitized_stderr);
    assert_eq!(good.work_files, ["done.bin"]);
    assert_eq!(server.requests()[1].range(), Some((50_000, None)));
}

#[test]
fn skipped_downloads_still_check_the_local_file() {
    for_each_route("/local.bin", |_, url, env| {
        for skip in ["-nc", "-N"] {
            let sandbox = Sandbox::new("sha256-skip");
            let target = sandbox.work_dir().join("local.bin");
            fs::write(&target, "abc").unwrap();
            let good = run(&sandbox, &[skip, &format!("--sha256={ABC}"), url], env);
            assert_eq!(good.exit_code, Some(0), "stderr: {}", good.sanitized_stderr);
            assert_mismatch(&run(&sandbox, &[skip, &digest_arg(b"abd"), url], env));
            assert_eq!(fs::read(&target).unwrap(), b"abc");
            assert_eq!(sandbox.list_work_files(), ["local.bin"]);
        }
    });
}

#[test]
fn success_without_a_file_fails() {
    for_each_route("/empty-success.bin", |_, url, env| {
        let sandbox = Sandbox::new("sha256-204");
        let result = run(&sandbox, &[&format!("--sha256={ABC}"), url], env);
        assert_eq!(result.exit_code, Some(8), "{}", result.sanitized_stderr);
        assert!(result.sanitized_stderr.contains("no file to compare"));
        assert!(result.work_files.is_empty());
    });
}

#[test]
fn direct_ftp_checks_new_resumed_complete_and_skipped_files() {
    let data = payload();
    let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let server = FtpTestServer::start(
        FtpServerConfig::new([("/f.bin".to_string(), data.clone())])
            .with_file_mtime("/f.bin", mtime),
    );
    let url = server.ftp_url("/f.bin");
    let good = digest_arg(&data);
    let bad = digest_arg(b"other");
    let state_for = |len: usize| {
        format!(
            "version=1\nurl={url}\nbytes_written={len}\nexpected_total={}\nlast_modified={}\n",
            data.len(),
            httpdate::fmt_http_date(mtime)
        )
    };

    // Partial (REST) and complete (no transfer) sidecars, each first with a damaged byte.
    for len in [20_000, data.len()] {
        let sandbox = Sandbox::new("sha256-ftp-resume");
        let dir = sandbox.work_dir();
        let part = dir.join("f.bin.rwget.part");
        let state = dir.join("f.bin.rwget.state");
        let mut prefix = data[..len].to_vec();
        prefix[3] ^= 1;
        fs::write(dir.join("f.bin"), "old").unwrap();
        fs::write(&part, &prefix).unwrap();
        fs::write(&state, state_for(len)).unwrap();
        assert_mismatch(&run(&sandbox, &["-c", &good, &url], &[]));
        assert_eq!(fs::read(dir.join("f.bin")).unwrap(), b"old");
        assert!(fs::read(&part).unwrap() == prefix, "prefix of {len} bytes");
        assert_eq!(fs::read_to_string(&state).unwrap(), state_for(len));

        prefix[3] ^= 1;
        fs::write(&part, &prefix).unwrap();
        let ok = run(&sandbox, &["-c", &good, &url], &[]);
        assert_eq!(ok.exit_code, Some(0), "stderr: {}", ok.sanitized_stderr);
        assert_eq!(ok.work_files, ["f.bin"]);
        assert!(fs::read(dir.join("f.bin")).unwrap() == data);
    }

    let sandbox = Sandbox::new("sha256-ftp");
    let target = sandbox.work_dir().join("f.bin");
    let retrs = server.record().retr_targets.len();
    assert_mismatch(&run(&sandbox, &["-t3", &bad, &url], &[]));
    assert!(sandbox.list_work_files().is_empty());
    assert_eq!(server.record().retr_targets.len(), retrs + 1);
    assert_eq!(run(&sandbox, &[&good, &url], &[]).exit_code, Some(0));

    // A complete target without a sidecar (-c), an existing one (-nc) and a current one (-N).
    write_file_with_mtime(&target, &data, mtime);
    for skip in ["-c", "-nc", "-N"] {
        let ok = run(&sandbox, &[skip, &good, &url], &[]);
        assert_eq!(ok.exit_code, Some(0), "{skip}: {}", ok.sanitized_stderr);
        assert_mismatch(&run(&sandbox, &[skip, &bad, &url], &[]));
        assert!(fs::read(&target).unwrap() == data);
    }
    assert_eq!(server.record().retr_targets.len(), retrs + 2);
}

#[test]
fn digest_covers_the_saved_bytes_after_decompression_and_empty_files() {
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(b"abc").unwrap();
    let gzip = gzip.finish().unwrap();
    let server = GatedHttpServer::start(move |req| match req.target.as_str() {
        "/empty" => GatedReply::new(200, ""),
        _ => GatedReply::new(200, gzip.clone()).with_header("Content-Encoding", "gzip"),
    });
    let sandbox = Sandbox::new("sha256-gzip");
    let args = [
        "--compression=auto",
        &format!("--sha256={ABC}"),
        &digest_arg(b""),
        &server.url("/packed"),
        &server.url("/empty"),
    ];
    let result = run(&sandbox, &args, &[]);
    assert_eq!(result.exit_code, Some(0), "{}", result.sanitized_stderr);
    assert_eq!(fs::read(sandbox.work_dir().join("packed")).unwrap(), b"abc");
}

#[test]
fn digests_follow_input_order_even_when_downloads_finish_in_reverse() {
    let server = GatedHttpServer::start(|req| {
        let reply = GatedReply::new(200, req.target.as_bytes());
        match req.target.as_str() {
            "/a" => reply.with_gate("a"),
            _ => reply,
        }
    });
    let list = format!("{}\n{}\n", server.url("/b"), server.url("/c"));
    let first = server.url("/a");
    let digests = [digest_arg(b"/a"), digest_arg(b"/wrong"), digest_arg(b"/c")];
    // The parallel run comes first: it needs the gate that both runs leave open.
    for jobs in ["--jobs=3", "--jobs=1"] {
        let sandbox = Sandbox::new("sha256-batch");
        let dir = sandbox.cfg_dir().join("list.txt");
        fs::write(&dir, &list).unwrap();
        let list_arg = format!("--input-file={}", dir.display());
        let args = [
            jobs,
            &digests[0],
            &digests[1],
            &digests[2],
            &list_arg,
            &first,
        ];
        let result = thread::scope(|scope| {
            let running = scope.spawn(|| run(&sandbox, &args, &[]));
            if jobs == "--jobs=3" {
                assert!(server.wait_for_requests(3));
            }
            server.release("a");
            running.join().unwrap()
        });
        assert_eq!(result.exit_code, Some(8), "{}", result.sanitized_stderr);
        assert!(result.sanitized_stderr.contains("mismatch for URL 2"));
        assert_eq!(result.work_files, ["a", "c"], "{jobs}");
    }
}

#[test]
fn invalid_or_uncheckable_requests_fail_before_any_traffic() {
    let server = GatedHttpServer::start(|_| GatedReply::new(200, "abc"));
    let url = server.url("/f");
    let ftp_dir = format!("ftp://{}/dir/", server.addr());
    let ftp_glob = format!("ftp://{}/*.bin", server.addr());
    let sandbox = Sandbox::new("sha256-conflicts");
    fs::write(
        sandbox.work_dir().join("two.txt"),
        format!("{url}\n{url}\n"),
    )
    .unwrap();
    fs::write(sandbox.work_dir().join("none.txt"), "\n").unwrap();
    let sum = format!("--sha256={ABC}");
    let sum = sum.as_str();

    let short = &sum[..sum.len() - 1];
    let prefixed = format!("--sha256=sha256:{ABC}");
    let not_hex = format!("--sha256={}", "g".repeat(64));
    let null_device = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let cases: Vec<Vec<&str>> = vec![
        vec![short, &url],
        vec![&prefixed, &url],
        vec![&not_hex, &url],
        vec!["--sha256=", &url],
        vec![sum, sum, &url],
        vec![sum, &url, &url],
        vec![sum, sum, "-O", "both", "-i", "two.txt"],
        vec![sum, "-i", "none.txt"],
        vec![sum, "-O", "-", &url],
        vec![sum, "-O", null_device, &url],
        vec![sum, "-r", &url],
        vec![sum, "-p", &url],
        vec![sum, "--spider", &url],
        vec![sum, "--method=HEAD", &url],
        vec![sum, "-k", &url],
        vec![sum, "--delete-after", &url],
        vec![sum, "--save-headers", &url],
        vec![sum, "--content-on-error", &url],
        vec![sum, "--start-pos=1", &url],
        vec![sum, "--header=Range: bytes=0-1", &url],
        vec![sum, &ftp_dir],
        vec![sum, &ftp_glob],
    ];
    for args in cases {
        let result = run(&sandbox, &args, &[]);
        assert_eq!(
            result.exit_code,
            Some(2),
            "{args:?}: {}",
            result.sanitized_stderr
        );
    }
    assert!(server.requests().is_empty());
    assert_eq!(sandbox.list_work_files(), ["none.txt", "two.txt"]);
}
