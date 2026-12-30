//! Overlap of requests across the URLs of one batch, observed by a server that holds responses.

#[allow(dead_code)]
mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use rwget::batch::run_batch_with_controls;
use rwget::config::Options;
use rwget::download::DownloadControls;
use rwget::error::WgetExitCode;
use rwget::transport::{TransportClient, TransportConfig};

use support::concurrent_http::{GatedHttpServer, GatedReply};
use support::sandbox::{RunResult, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};

/// Long enough for a premature request to show up on loopback, short enough to repeat.
const SETTLE: Duration = Duration::from_millis(150);

fn wget_exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_wget"))
}

fn run_wget(sandbox: &Sandbox, args: &[&str], urls: &[String]) -> RunResult {
    let mut all = vec!["--no-config", "--no-hsts", "--no-proxy"];
    all.extend(args);
    all.extend(urls.iter().map(String::as_str));
    sandbox.run_command(wget_exe(), &all, &[], DEFAULT_SUBPROCESS_TIMEOUT)
}

fn urls(server: &GatedHttpServer, paths: &[&str]) -> Vec<String> {
    paths.iter().map(|path| server.url(path)).collect()
}

/// Answers every path with its own name and holds each response at a gate of the same name.
fn gated_echo_server() -> GatedHttpServer {
    GatedHttpServer::start(|req| {
        GatedReply::new(200, req.target.as_bytes()).with_gate(req.target.clone())
    })
}

#[test]
fn gated_server_observes_overlapping_clients() {
    let server = gated_echo_server();
    let addr = server.addr();
    let clients: Vec<_> = ["/a", "/b"]
        .into_iter()
        .map(|path| {
            thread::spawn(move || {
                let mut stream = TcpStream::connect(addr).unwrap();
                write!(stream, "GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).unwrap();
                assert!(response.ends_with(path), "{response}");
            })
        })
        .collect();
    assert!(server.wait_for_active(2));
    server.release_all();
    for client in clients {
        client.join().unwrap();
    }
    assert_eq!(server.peak(), 2);
}

#[test]
fn default_batch_requests_one_url_at_a_time_in_input_order() {
    let server = gated_echo_server();
    let sandbox = Sandbox::new("parallel-default-serial");
    let paths = ["/1.bin", "/2.bin", "/3.bin", "/4.bin"];
    fs::write(
        sandbox.work_dir().join("list.txt"),
        format!("{}\n{}\n", server.url(paths[2]), server.url(paths[3])),
    )
    .unwrap();
    let (first, second) = (server.url(paths[0]), server.url(paths[1]));

    thread::scope(|scope| {
        let run = scope.spawn(|| {
            sandbox.run_command(
                wget_exe(),
                &[
                    "--no-config",
                    "--no-hsts",
                    "-i",
                    "list.txt",
                    &first,
                    &second,
                ],
                &[],
                DEFAULT_SUBPROCESS_TIMEOUT,
            )
        });
        for (done, path) in paths.iter().enumerate() {
            assert!(server.wait_for_requests(done + 1));
            assert!(
                server.stays_at(done + 1, SETTLE),
                "a request started before {path} was answered"
            );
            server.release(path);
        }
        let run = run.join().unwrap();
        assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
    });

    assert_eq!(server.targets(), paths);
    assert_eq!(server.peak(), 1);
    for path in paths {
        let saved = fs::read(sandbox.work_dir().join(&path[1..])).unwrap();
        assert_eq!(saved, path.as_bytes());
    }
}

#[test]
fn jobs_limit_overlap_and_refill_in_input_order() {
    let server = gated_echo_server();
    let sandbox = Sandbox::new("parallel-jobs");
    let paths = ["/1.bin", "/2.bin", "/3.bin", "/4.bin"];
    let targets = urls(&server, &paths);

    thread::scope(|scope| {
        let run = scope.spawn(|| run_wget(&sandbox, &["--jobs=2", "-P", "out"], &targets));
        assert!(server.wait_for_active(2));
        assert!(server.stays_at(2, SETTLE), "--jobs=2 exceeded its limit");
        server.release("/2.bin");
        assert!(server.wait_for_requests(3));
        assert!(server.stays_at(3, SETTLE));
        assert_eq!(server.requests()[2].target, "/3.bin");
        server.release_all();
        let run = run.join().unwrap();
        assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
        for line in run.sanitized_stderr.lines() {
            assert!(line.starts_with('['), "unlabelled log line: {line}");
        }
    });

    assert_eq!(server.peak(), 2);
    for path in paths {
        let saved = fs::read(sandbox.work_dir().join("out").join(&path[1..])).unwrap();
        assert_eq!(saved, path.as_bytes());
    }
}

#[test]
fn one_failure_keeps_other_files_and_the_lowest_exit_code_wins() {
    let server = GatedHttpServer::start(|req| match req.target.as_str() {
        "/missing.bin" => GatedReply::new(404, "missing"),
        path => GatedReply::new(200, path),
    });
    let sandbox = Sandbox::new("parallel-failures");
    fs::create_dir(sandbox.work_dir().join("dir.bin")).unwrap();
    let mut batch = urls(
        &server,
        &["/missing.bin", "/dir.bin", "/first.bin", "/last.bin"],
    );
    batch.insert(1, "gopher://127.0.0.1/file.bin".to_string());

    // `-N` plans a fixed name, so the directory called dir.bin is a file error (3).
    let run = run_wget(&sandbox, &["-N", "--jobs=3"], &batch);
    assert_eq!(run.exit_code, Some(3), "stderr: {}", run.sanitized_stderr);
    for name in ["first.bin", "last.bin"] {
        let saved = fs::read_to_string(sandbox.work_dir().join(name)).unwrap();
        assert_eq!(saved, format!("/{name}"));
    }

    batch.push("http://[::1/file.bin".to_string());
    let run = run_wget(&sandbox, &["-N", "--jobs=3"], &batch);
    assert_eq!(run.exit_code, Some(2), "stderr: {}", run.sanitized_stderr);
}

#[test]
fn shared_or_colliding_outputs_stay_sequential_with_one_notice() {
    let server = GatedHttpServer::start(|req| GatedReply::new(200, req.target.as_bytes()));
    let batch = urls(&server, &["/x/same.bin", "/y/same.bin", "/z/other.bin"]);

    let sandbox = Sandbox::new("parallel-collision");
    let run = run_wget(&sandbox, &["--jobs=3"], &batch);
    assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
    assert_eq!(run.sanitized_stderr.matches("--jobs ignored").count(), 1);
    assert_eq!(run.work_files, ["other.bin", "same.bin", "same.bin.1"]);
    let first = fs::read_to_string(sandbox.work_dir().join("same.bin")).unwrap();
    assert_eq!(first, "/x/same.bin");

    let sandbox = Sandbox::new("parallel-concat");
    let run = run_wget(&sandbox, &["-nv", "--jobs=3", "-O", "all"], &batch);
    assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
    assert_eq!(run.sanitized_stderr.matches("--jobs ignored").count(), 1);
    let all = fs::read_to_string(sandbox.work_dir().join("all")).unwrap();
    assert_eq!(all, "/x/same.bin/y/same.bin/z/other.bin");
    assert_eq!(server.peak(), 1);
}

#[test]
fn cookies_from_a_finished_download_reach_later_ones() {
    let server = GatedHttpServer::start(|req| {
        let reply = GatedReply::new(200, req.target.as_bytes());
        match req.target.as_str() {
            "/login" => reply.with_header("Set-Cookie", "sid=42; Path=/"),
            "/slow" => reply.with_gate("slow"),
            _ => reply,
        }
    });
    let sandbox = Sandbox::new("parallel-cookies");
    let batch = urls(&server, &["/login", "/slow", "/profile"]);
    thread::scope(|scope| {
        let run = scope.spawn(|| {
            run_wget(
                &sandbox,
                &["--jobs=2", "--keep-session-cookies", "--save-cookies=jar"],
                &batch,
            )
        });
        assert!(server.wait_for_requests(3));
        server.release_all();
        assert_eq!(run.join().unwrap().exit_code, Some(0));
    });
    let requests = server.requests();
    let profile = requests.iter().find(|r| r.target == "/profile").unwrap();
    assert_eq!(profile.header("cookie"), Some("sid=42"));
    let jar = fs::read_to_string(sandbox.work_dir().join("jar")).unwrap();
    assert!(jar.contains("sid\t42"), "{jar}");
}

#[test]
fn jobs_values_are_validated_and_configurable() {
    let sandbox = Sandbox::new("parallel-values");
    for bad in ["0", "33", "-1", "two", ""] {
        let run = run_wget(
            &sandbox,
            &[&format!("--jobs={bad}")],
            &["http://127.0.0.1:9/".to_string()],
        );
        assert_eq!(run.exit_code, Some(2), "--jobs={bad}");
    }

    let server = gated_echo_server();
    let batch = urls(&server, &["/a", "/b"]);
    thread::scope(|scope| {
        let run = scope.spawn(|| run_wget(&sandbox, &["-e", "jobs = 2"], &batch));
        assert!(server.wait_for_active(2));
        server.release_all();
        assert_eq!(run.join().unwrap().exit_code, Some(0));
    });
}

/// Runs a batch in-process so a test can set internal limits and cancel it.
fn run_batch(
    client: &TransportClient,
    options: &Options,
    controls: &DownloadControls,
    sandbox: &Sandbox,
    batch: &[String],
) -> WgetExitCode {
    let batch: Vec<_> = batch.iter().map(Into::into).collect();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run_batch_with_controls(
            client,
            options,
            &batch,
            sandbox.work_dir(),
            controls,
            &mut Vec::new(),
            &mut Vec::new(),
        ))
}

#[test]
fn requests_queue_for_a_free_slot_when_jobs_exceed_the_limit() {
    let server = gated_echo_server();
    let sandbox = Sandbox::new("parallel-slots");
    let batch = urls(&server, &["/1", "/2", "/3", "/4"]);
    thread::scope(|scope| {
        let run = scope.spawn(|| {
            let client = TransportClient::new(TransportConfig::default()).with_request_limit(2);
            let options = Options {
                jobs: 4,
                hsts: false,
                ..Options::default()
            };
            run_batch(
                &client,
                &options,
                &DownloadControls::system(),
                &sandbox,
                &batch,
            )
        });
        assert!(server.wait_for_active(2));
        assert!(server.stays_at(2, SETTLE));
        server.release(&server.targets()[0]);
        assert!(
            server.wait_for_requests(3),
            "a finished response frees its slot"
        );
        server.release_all();
        assert_eq!(run.join().unwrap(), WgetExitCode::Ok);
    });
    assert_eq!(server.peak(), 2);
}

#[test]
fn cancelling_overlapping_resumable_downloads_saves_each_one() {
    const SENT: usize = 300_000;
    let body: Vec<u8> = (0..1_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let served = body.clone();
    let server = GatedHttpServer::start(move |req| {
        GatedReply::ranged(req, &served, "\"v1\"").with_pause(SENT, "rest")
    });
    let sandbox = Sandbox::new("parallel-cancel");
    let batch = urls(&server, &["/a.bin", "/b.bin", "/c.bin"]);
    let options = Options {
        jobs: 2,
        continue_download: true,
        hsts: false,
        ..Options::default()
    };
    let controls = DownloadControls::system();
    let dir = sandbox.work_dir();

    thread::scope(|scope| {
        let run = scope.spawn(|| {
            let client = TransportClient::new(TransportConfig::default());
            run_batch(&client, &options, &controls, &sandbox, &batch)
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        let received = || {
            let sizes = fs::read_dir(dir).unwrap().filter_map(|entry| {
                // A directory entry reports a stale size while Windows has the file open.
                let len = fs::metadata(entry.ok()?.path()).ok()?.len();
                (len == SENT as u64).then_some(())
            });
            sizes.count()
        };
        while received() < 2 {
            assert!(Instant::now() < deadline, "transfers did not start");
            thread::sleep(Duration::from_millis(10));
        }
        controls.cancel.cancel();
        assert_eq!(run.join().unwrap(), WgetExitCode::GenericError);
    });
    let mut started = server.targets();
    started.sort();
    assert_eq!(
        started,
        ["/a.bin", "/b.bin"],
        "no download starts after cancel"
    );
    for name in ["a.bin", "b.bin"] {
        let part = fs::read(dir.join(format!("{name}.rwget.part"))).unwrap();
        assert!(part == body[..SENT]);
        let state = fs::read_to_string(dir.join(format!("{name}.rwget.state"))).unwrap();
        assert!(
            state.contains(&format!("bytes_written={SENT}\n")),
            "{state}"
        );
    }

    server.release_all();
    let run = run_wget(&sandbox, &["-c", "--jobs=2"], &batch);
    assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
    assert_eq!(run.work_files, ["a.bin", "b.bin", "c.bin"]);
    for name in ["a.bin", "b.bin", "c.bin"] {
        assert!(fs::read(dir.join(name)).unwrap() == body);
    }
    let resumed = server.requests().split_off(2);
    let offsets: Vec<_> = resumed.iter().filter_map(|r| r.range()).collect();
    assert_eq!(offsets, [(SENT as u64, None); 2]);
}
