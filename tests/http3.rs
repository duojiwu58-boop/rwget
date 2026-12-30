//! `--http-version=3`: real QUIC downloads, and failures that never fall back to TCP or bypass
//! a proxy.

#[allow(dead_code)]
mod support;

use std::path::Path;
#[cfg(feature = "http3")]
use std::time::Duration;

use support::sandbox::{RunResult, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};
use support::tls::TestCa;

fn run(sandbox: &Sandbox, ca: &TestCa, args: &[&str], env: &[(&str, &str)]) -> RunResult {
    let ca = ca.write_arg(sandbox.cfg_dir());
    let mut all = vec!["--no-config", "--no-hsts", "--waitretry=0", &ca];
    all.push("--http-version=3");
    all.extend(args);
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));
    tokio::task::block_in_place(|| sandbox.run_command(exe, &all, env, DEFAULT_SUBPROCESS_TIMEOUT))
}

/// The first run of a new executable may wait for a virus scan, which would distort timings.
#[cfg(feature = "http3")]
fn warm_up(sandbox: &Sandbox) {
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));
    tokio::task::block_in_place(|| {
        sandbox.run_command(exe, &["--version"], &[], Duration::from_secs(60))
    });
}

/// A TCP listener and a UDP socket on the same port, both only counting what reaches them.
struct SilentPort {
    port: u16,
    tcp: std::net::TcpListener,
    udp: std::net::UdpSocket,
}

impl SilentPort {
    fn new() -> Self {
        loop {
            let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
                tcp.set_nonblocking(true).unwrap();
                udp.set_nonblocking(true).unwrap();
                return Self { port, tcp, udp };
            }
        }
    }

    fn received_tcp(&self) -> bool {
        self.tcp.accept().is_ok()
    }

    fn received_udp(&self) -> bool {
        self.udp.recv_from(&mut [0u8; 2048]).is_ok()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proxied_plain_and_conflicting_requests_fail_without_any_packet() {
    let ca = TestCa::new();
    let silent = SilentPort::new();
    let proxy = SilentPort::new();
    let url = format!("https://127.0.0.1:{}/f", silent.port);
    let plain = format!("http://127.0.0.1:{}/f", silent.port);
    let sandbox = Sandbox::new("http3-refused");
    for scheme in ["http", "socks5", "socks5h"] {
        let proxy_url = format!("{scheme}://127.0.0.1:{}", proxy.port);
        // The name does not resolve, so a lookup would turn this into a network error.
        for target in [url.as_str(), "https://unresolvable.invalid/f"] {
            let env = [("https_proxy", proxy_url.as_str())];
            let result = run(&sandbox, &ca, &["-t3", target], &env);
            assert_eq!(result.exit_code, Some(7), "{}", result.sanitized_stderr);
        }
    }
    let result = run(&sandbox, &ca, &["-t3", &plain], &[]);
    assert_eq!(result.exit_code, Some(7), "{}", result.sanitized_stderr);
    for conflict in [
        "--secure-protocol=TLSv1_2",
        "--post-data=x",
        "--method=PUT",
        "--warc-file=archive",
        "--no-http-keep-alive",
        "--header=Connection: close",
    ] {
        let result = run(&sandbox, &ca, &[conflict, &url], &[]);
        assert_eq!(result.exit_code, Some(2), "{conflict}");
    }
    assert!(!silent.received_udp() && !silent.received_tcp());
    assert!(!proxy.received_udp() && !proxy.received_tcp());
}

#[cfg(not(feature = "http3"))]
#[tokio::test(flavor = "multi_thread")]
async fn build_without_http3_says_so_and_sends_nothing() {
    let ca = TestCa::new();
    let silent = SilentPort::new();
    let sandbox = Sandbox::new("http3-missing");
    for host in ["127.0.0.1", "unresolvable.invalid"] {
        let url = format!("https://{host}:{}/f", silent.port);
        let result = run(&sandbox, &ca, &["-t3", &url], &[]);
        assert_eq!(result.exit_code, Some(7), "{}", result.sanitized_stderr);
        assert!(result.sanitized_stderr.contains("not included"));
    }
    assert!(!silent.received_udp() && !silent.received_tcp());
}

#[cfg(feature = "http3")]
mod with_http3 {
    use std::fs;
    use std::sync::Arc;
    use std::time::Instant;

    use super::*;
    use support::concurrent_http::GatedReply;
    use support::h3_server::Http3Server;
    use support::sha256::sha256_hex;

    const ETAG: &str = "\"v1\"";

    fn payload(size: usize) -> Arc<Vec<u8>> {
        Arc::new((0..size).map(|i| (i * 13 % 249) as u8).collect())
    }

    fn assert_ok(result: &RunResult) {
        assert_eq!(result.exit_code, Some(0), "{}", result.sanitized_stderr);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn downloads_resumes_and_follows_redirects_on_one_connection() {
        let body = payload(1_000_003);
        let served = body.clone();
        let ca = TestCa::new();
        let server =
            Http3Server::start(
                ca.server_config(&["127.0.0.1"], &["h3"]),
                move |req| match req.target.as_str() {
                    "/moved" => GatedReply::new(302, "").with_header("Location", "/file"),
                    "/missing" => GatedReply::new(404, "gone"),
                    "/empty" => GatedReply::new(200, ""),
                    "/cut" if req.range().is_none() => {
                        GatedReply::ranged(req, &served, ETAG).with_cut_after(300_000)
                    }
                    _ => GatedReply::ranged(req, &served, ETAG),
                },
            );
        let sandbox = Sandbox::new("http3-download");
        let sum = format!("--sha256={}", sha256_hex(&body));
        warm_up(&sandbox);
        let started = Instant::now();
        let result = run(&sandbox, &ca, &["-S", &sum, &server.url("/moved")], &[]);
        assert_ok(&result);
        assert!(result.sanitized_stderr.contains("HTTP/3.0 200"));
        assert!(fs::read(sandbox.work_dir().join("moved")).unwrap() == *body);
        assert_eq!(
            server.connections(),
            1,
            "the redirect reuses the connection"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "an idle connection must not delay the exit"
        );

        let result = run(&sandbox, &ca, &["-t2", &sum, &server.url("/cut")], &[]);
        assert_ok(&result);
        assert!(fs::read(sandbox.work_dir().join("cut")).unwrap() == *body);
        let last = server.observed.requests().pop().unwrap();
        assert_eq!(last.range(), Some((300_000, None)));

        assert_ok(&run(
            &sandbox,
            &ca,
            &["--spider", &server.url("/file")],
            &[],
        ));
        assert_ok(&run(&sandbox, &ca, &[&server.url("/empty")], &[]));
        let result = run(&sandbox, &ca, &[&server.url("/missing")], &[]);
        assert_eq!(result.exit_code, Some(8));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn certificates_ciphers_and_bind_address_are_enforced() {
        let ca = TestCa::new();
        let config = |alpn: &str| ca.server_config(&["127.0.0.1"], &[alpn]);
        let server = Http3Server::start(config("h3"), |_| GatedReply::new(200, "ok"));
        let other_protocol = Http3Server::start(config("hq"), |_| GatedReply::new(200, "ok"));
        let wrong_name =
            Http3Server::start(ca.server_config(&["elsewhere.invalid"], &["h3"]), |_| {
                GatedReply::new(200, "ok")
            });
        let sandbox = Sandbox::new("http3-security");
        let url = server.url("/f");
        let pin = "--pinnedpubkey=sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let untrusted = TestCa::new();
        for (ca, args, code) in [
            (&untrusted, vec![url.as_str()], 5),
            (&ca, vec![pin, &url], 5),
            (&ca, vec!["--ciphers=ECDHE-RSA-AES128-GCM-SHA256", &url], 5),
            (&ca, vec!["--bind-address=::1", &url], 4),
            (&ca, vec![&wrong_name.url("/f")], 5),
            (&ca, vec![&other_protocol.url("/f")], 7),
        ] {
            let mut all = vec!["-t3"];
            all.extend(&args);
            let result = run(&sandbox, ca, &all, &[]);
            assert_eq!(
                result.exit_code,
                Some(code),
                "{args:?}: {}",
                result.sanitized_stderr
            );
        }
        assert!(server.observed.requests().is_empty());
        for accepted in ["--no-check-certificate", "--bind-address=127.0.0.1"] {
            assert_ok(&run(&sandbox, &ca, &[accepted, &url], &[]));
        }
        assert_ok(&run(
            &sandbox,
            &untrusted,
            &["--no-check-certificate", &url],
            &[],
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn silent_network_times_out_without_trying_tcp() {
        let ca = TestCa::new();
        let silent = SilentPort::new();
        let sandbox = Sandbox::new("http3-silent");
        let url = format!("https://127.0.0.1:{}/f", silent.port);
        warm_up(&sandbox);
        let started = Instant::now();
        let result = run(&sandbox, &ca, &["-t1", "--connect-timeout=1", &url], &[]);
        assert_eq!(result.exit_code, Some(4), "{}", result.sanitized_stderr);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(silent.received_udp());
        assert!(!silent.received_tcp());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn redirect_to_plain_http_is_refused() {
        let ca = TestCa::new();
        let silent = SilentPort::new();
        let location = format!("http://127.0.0.1:{}/f", silent.port);
        let server = Http3Server::start(ca.server_config(&["127.0.0.1"], &["h3"]), move |_| {
            GatedReply::new(302, "").with_header("Location", location.clone())
        });
        let sandbox = Sandbox::new("http3-downgrade");
        let result = run(&sandbox, &ca, &["-t3", &server.url("/f")], &[]);
        assert_eq!(result.exit_code, Some(7), "{}", result.sanitized_stderr);
        assert_eq!(server.observed.requests().len(), 1);
        assert!(!silent.received_tcp());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn jobs_and_segments_overlap_and_only_the_wrong_digest_fails() {
        let body = payload(9_000_001);
        let served = body.clone();
        let ca = TestCa::new();
        let server = Http3Server::start(ca.server_config(&["127.0.0.1"], &["h3"]), move |req| {
            let reply = GatedReply::ranged(req, &served, ETAG);
            match req.range() {
                Some((0, Some(0))) | None => reply,
                _ => reply.with_gate("16"),
            }
        });
        let sandbox = Sandbox::new("http3-segments");
        let good = format!("--sha256={}", sha256_hex(&body));
        let bad = format!("--sha256={}", "0".repeat(64));
        let args = [
            "--jobs=4",
            "--segments=4",
            &good,
            &bad,
            &good,
            &good,
            &server.url("/a"),
            &server.url("/b"),
            &server.url("/c"),
            &server.url("/d"),
        ];
        let result = run(&sandbox, &ca, &args, &[]);
        assert_eq!(result.exit_code, Some(8), "{}", result.sanitized_stderr);
        assert!(result.sanitized_stderr.contains("mismatch for URL 2"));
        assert_eq!(result.work_files, ["a", "c", "d"]);
        for name in result.work_files {
            assert!(fs::read(sandbox.work_dir().join(name)).unwrap() == *body);
        }
        assert_eq!(server.observed.peak(), 16);
        assert_eq!(server.connections(), 1);
    }
}
