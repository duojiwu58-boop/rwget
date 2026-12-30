//! Overlap of requests across the URLs of one batch, observed by a server that holds responses.

#[allow(dead_code)]
mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::thread;
use std::time::Duration;

use support::concurrent_http::{GatedHttpServer, GatedReply};
use support::sandbox::{Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};

/// Long enough for a premature request to show up on loopback, short enough to repeat.
const SETTLE: Duration = Duration::from_millis(150);

fn wget_exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_wget"))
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
