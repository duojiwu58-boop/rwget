//! `--http-version`: HTTP/2 over TLS, its refusal without any HTTP/1.1 request, and the
//! unchanged HTTP/1.1 default.

#[allow(dead_code)]
mod support;

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use support::concurrent_http::{GatedHttpServer, GatedReply};
use support::h2_server::{TlsHttpServer, WithoutAlpn};
use support::http_proxy::{HttpProxyConfig, HttpTestProxy};
use support::sandbox::{RunResult, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};
use support::sha256::sha256_hex;
use support::socks5::{Socks5Config, Socks5TestProxy, ATYP_DOMAIN};
use support::tls::TestCa;

const HOST: &str = "download.invalid";
const NAMES: &[&str] = &["127.0.0.1", HOST];

fn run(sandbox: &Sandbox, ca: &TestCa, args: &[&str], env: &[(&str, &str)]) -> RunResult {
    let ca = ca.write_arg(sandbox.cfg_dir());
    let mut all = vec!["--no-config", "--no-hsts", "--waitretry=0", &ca];
    all.extend(args);
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));
    tokio::task::block_in_place(|| sandbox.run_command(exe, &all, env, DEFAULT_SUBPROCESS_TIMEOUT))
}

async fn echo_server(ca: &TestCa, alpn: &[&str], without_alpn: WithoutAlpn) -> TlsHttpServer {
    TlsHttpServer::start(ca.server_config(NAMES, alpn), without_alpn, |req| {
        GatedReply::new(200, req.target.as_bytes())
    })
    .await
}

fn h2() -> Option<Vec<u8>> {
    Some(b"h2".to_vec())
}

#[tokio::test(flavor = "multi_thread")]
async fn version_policy_decides_what_is_negotiated() {
    let ca = TestCa::new();
    let both = echo_server(&ca, &["h2", "http/1.1"], WithoutAlpn::ErrorPage).await;
    let old = echo_server(&ca, &["http/1.1"], WithoutAlpn::ErrorPage).await;
    let http1 = Some(b"http/1.1".to_vec());
    for (server, args, protocol, status_line) in [
        (&both, vec![], http1.clone(), "HTTP/1.1 200"),
        (
            &both,
            vec!["--http-version=1.1"],
            http1.clone(),
            "HTTP/1.1 200",
        ),
        (&both, vec!["--http-version=AUTO"], h2(), "HTTP/2.0 200"),
        (&both, vec!["--http-version=2"], h2(), "HTTP/2.0 200"),
        (&both, vec!["-e", "http_version=2"], h2(), "HTTP/2.0 200"),
        (
            &old,
            vec!["--http-version=auto"],
            http1.clone(),
            "HTTP/1.1 200",
        ),
        // These options only exist in HTTP/1.1, so `auto` does not offer anything else.
        (
            &both,
            vec!["--http-version=auto", "--no-http-keep-alive"],
            http1.clone(),
            "HTTP/1.1 200",
        ),
        (
            &both,
            vec!["--http-version=auto", "--header=TE: gzip"],
            http1.clone(),
            "HTTP/1.1 200",
        ),
        (
            &both,
            vec!["--http-version=auto", "--warc-file=archive"],
            http1.clone(),
            "HTTP/1.1 200",
        ),
    ] {
        let sandbox = Sandbox::new("http2-policy");
        let url = server.url("/file");
        let mut all = vec!["-S"];
        all.extend(&args);
        all.push(&url);
        let result = run(&sandbox, &ca, &all, &[]);
        assert_eq!(
            result.exit_code,
            Some(0),
            "{args:?}: {}",
            result.sanitized_stderr
        );
        assert_eq!(server.protocols().last(), Some(&protocol), "{args:?}");
        assert!(result.sanitized_stderr.contains(status_line), "{args:?}");
        assert_eq!(fs::read(sandbox.work_dir().join("file")).unwrap(), b"/file");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn required_http2_never_sends_an_http1_request() {
    let ca = TestCa::new();
    // (offered protocols, reaction without ALPN, exit code, attempts with -t3)
    for (alpn, reaction, code, connections) in [
        (&["http/1.1"][..], WithoutAlpn::ErrorPage, 7, 0),
        (&[][..], WithoutAlpn::ErrorPage, 7, 1),
        // Indistinguishable from an HTTP/2 connection that broke, so it stays retryable.
        (&[][..], WithoutAlpn::Disconnect, 4, 3),
    ] {
        let server = echo_server(&ca, alpn, reaction).await;
        let sandbox = Sandbox::new("http2-required");
        let url = server.url("/file");
        let result = run(&sandbox, &ca, &["--http-version=2", "-t3", &url], &[]);
        assert_eq!(result.exit_code, Some(code), "{}", result.sanitized_stderr);
        assert!(result.sanitized_stderr.contains("HTTP/2"));
        assert_eq!(server.protocols().len(), connections);
        assert!(server.observed.requests().is_empty());
        for first in server.first_bytes.lock().unwrap().iter() {
            assert!(first.starts_with(b"PRI * HTTP/2.0"), "{first:?}");
        }
        assert!(result.work_files.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn required_http2_rejects_plain_http_and_http1_options() {
    let ca = TestCa::new();
    let plain = GatedHttpServer::start(|_| GatedReply::new(200, "plain"));
    let plain_url = plain.url("/file");
    let location = plain_url.clone();
    let server = TlsHttpServer::start(
        ca.server_config(NAMES, &["h2"]),
        WithoutAlpn::ErrorPage,
        move |_| GatedReply::new(302, "").with_header("Location", location.clone()),
    )
    .await;
    let https_url = server.url("/downgrade");
    let proxy = plain.url("");
    let sandbox = Sandbox::new("http2-plain");
    for (url, env) in [
        (plain_url.as_str(), vec![]),
        (https_url.as_str(), vec![]),
        ("ftp://files.invalid/f", vec![("ftp_proxy", proxy.as_str())]),
    ] {
        let result = run(&sandbox, &ca, &["--http-version=2", "-t3", url], &env);
        assert_eq!(
            result.exit_code,
            Some(7),
            "{url}: {}",
            result.sanitized_stderr
        );
    }
    assert_eq!(server.observed.requests().len(), 1);

    for option in [
        "--no-http-keep-alive",
        "--header=Connection: close",
        "--header=Upgrade: x",
        "--header=TE: gzip",
        "--warc-file=archive",
        "--http-version=9",
    ] {
        let result = run(
            &sandbox,
            &ca,
            &["--http-version=2", option, &https_url],
            &[],
        );
        assert_eq!(result.exit_code, Some(2), "{option}");
    }
    assert_eq!(server.observed.requests().len(), 1);
    assert!(plain.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn hsts_upgrade_happens_before_the_plain_http_check() {
    let ca = TestCa::new();
    let server = echo_server(&ca, &["h2"], WithoutAlpn::ErrorPage).await;
    let socks = Socks5TestProxy::start(Socks5Config::forward_single(
        HOST,
        server.addr.port(),
        server.addr,
    ));
    let sandbox = Sandbox::new("http2-hsts");
    let port = server.addr.port();
    let hsts = sandbox.hsts_file();
    fs::write(
        &hsts,
        format!("{HOST}\t{port}\t0\t1700000000\t9000000000\n"),
    )
    .unwrap();
    let ca_arg = ca.write_arg(sandbox.cfg_dir());
    let hsts_arg = format!("--hsts-file={}", hsts.display());
    let url = format!("http://{HOST}:{port}/file");
    let args = ["--no-config", "--http-version=2", &ca_arg, &hsts_arg, &url];
    let proxy = socks.socks5h_url();
    let result = tokio::task::block_in_place(|| {
        sandbox.run_command(
            Path::new(env!("CARGO_BIN_EXE_wget")),
            &args,
            &[("http_proxy", &proxy), ("https_proxy", &proxy)],
            DEFAULT_SUBPROCESS_TIMEOUT,
        )
    });
    assert_eq!(result.exit_code, Some(0), "{}", result.sanitized_stderr);
    assert_eq!(server.protocols(), [h2()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn proxies_carry_http2_and_certificates_are_still_checked() {
    let ca = TestCa::new();
    let server = echo_server(&ca, &["h2", "http/1.1"], WithoutAlpn::ErrorPage).await;
    let port = server.addr.port();
    let connect = HttpTestProxy::start(HttpProxyConfig::forward_single(HOST, port, server.addr));
    let socks = Socks5TestProxy::start(Socks5Config::forward_single(HOST, port, server.addr));
    let url = format!("https://{HOST}:{port}/file");
    for proxy in [connect.http_url(), socks.socks5h_url()] {
        for version in ["--http-version=auto", "--http-version=2"] {
            let sandbox = Sandbox::new("http2-proxy");
            let result = run(&sandbox, &ca, &[version, &url], &[("https_proxy", &proxy)]);
            assert_eq!(
                result.exit_code,
                Some(0),
                "{proxy}: {}",
                result.sanitized_stderr
            );
            assert_eq!(server.protocols().last(), Some(&h2()));
        }
    }
    // SOCKS5H hands the name to the proxy, which is the only one able to resolve it.
    let sessions = socks.sessions();
    assert_eq!(sessions.len(), 2);
    assert!(sessions.iter().all(|s| s.atyp == Some(ATYP_DOMAIN)));

    let before = server.observed.requests().len();
    let sandbox = Sandbox::new("http2-untrusted");
    let other_ca = TestCa::new();
    let direct = server.url("/file");
    let result = run(
        &sandbox,
        &other_ca,
        &["--http-version=2", "-t3", &direct],
        &[],
    );
    assert_eq!(result.exit_code, Some(5), "{}", result.sanitized_stderr);
    assert_eq!(server.observed.requests().len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn segments_share_one_http2_connection_and_recover_from_a_reset() {
    let body: Arc<Vec<u8>> = Arc::new((0..9_000_001u32).map(|i| (i * 7 % 255) as u8).collect());
    let served = body.clone();
    let ca = TestCa::new();
    let server = TlsHttpServer::start(
        ca.server_config(NAMES, &["h2"]),
        WithoutAlpn::ErrorPage,
        move |req| {
            let reply = GatedReply::ranged(req, &served, "\"v1\"");
            match req.range() {
                Some((0, Some(0))) => reply,
                Some((0, _)) if req.target == "/reset" => reply.with_cut_after(10_000),
                _ if req.target == "/overlap" => reply.with_gate("4"),
                _ => reply,
            }
        },
    )
    .await;
    let sandbox = Sandbox::new("http2-segments");
    let sum = format!("--sha256={}", sha256_hex(&body));
    let url = server.url("/overlap");
    let result = run(
        &sandbox,
        &ca,
        &["--http-version=2", "--segments=4", &sum, &url],
        &[],
    );
    assert_eq!(result.exit_code, Some(0), "{}", result.sanitized_stderr);
    assert_eq!(server.observed.peak(), 4);
    let requests = server.observed.requests();
    assert_eq!(requests.len(), 5);
    let peers: HashSet<_> = requests.iter().map(|req| req.peer).collect();
    assert_eq!(peers.len(), 1, "HTTP/2 multiplexes the segments");

    let sandbox = Sandbox::new("http2-jobs");
    let wrong = format!("--sha256={}", "0".repeat(64));
    let targets: Vec<String> = ["/a", "/b", "/c", "/d"].map(|p| server.url(p)).to_vec();
    let mut args = vec!["--http-version=2", "--jobs=4", "--segments=4"];
    args.extend([&sum, &sum, &wrong, &sum].map(|digest| digest.as_str()));
    args.extend(targets.iter().map(String::as_str));
    let result = run(&sandbox, &ca, &args, &[]);
    assert_eq!(result.exit_code, Some(8), "{}", result.sanitized_stderr);
    assert!(result.sanitized_stderr.contains("mismatch for URL 3"));
    assert_eq!(result.work_files, ["a", "b", "d"]);

    let url = server.url("/reset");
    let result = run(
        &sandbox,
        &ca,
        &["--http-version=2", "--segments=2", "-t2", &sum, &url],
        &[],
    );
    assert_eq!(result.exit_code, Some(0), "{}", result.sanitized_stderr);
    assert!(fs::read(sandbox.work_dir().join("reset")).unwrap() == *body);
}
