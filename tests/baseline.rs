mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use support::fixture::{
    load_all_fixtures, load_fixture, validate_fixture, ScenarioExpectation, Socks5Expectation,
};
use support::http::{HttpResponse, HttpTestServer};
use support::sandbox::{
    assert_no_sensitive_leaks, find_sensitive_leak, require_reference_wget, resolve_reference_wget,
    sanitize_text, RunResult, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT,
};
use support::sha256::{
    baseline_payload, baseline_payload_sha256, sha256_file, sha256_hex, Sha256,
    BASELINE_PAYLOAD_LEN,
};
use support::socks5::{
    RecordedSocks5Session, Socks5AuthMode, Socks5Behavior, Socks5Config, Socks5TestProxy,
    ATYP_DOMAIN, CMD_CONNECT, METHOD_NO_ACCEPTABLE, METHOD_NO_AUTH, METHOD_USER_PASS,
    REP_CONNECTION_REFUSED, REP_SUCCEEDED,
};

const REQUIRED_FIXTURE_IDS: &[&str] = &[
    "config_conflict",
    "invalid_option",
    "not_found_404",
    "proxy_refused",
    "socks5h_remote_domain",
    "success_download",
];

// ===========================================================================
// Regular offline tests (run by `cargo test --locked`, no C reference needed)
// ===========================================================================

#[test]
fn sha256_matches_standard_nist_vectors_and_payload_properties() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // Verify incremental streaming matches single-shot digest across block boundaries.
    let payload = baseline_payload();
    assert_eq!(payload.len(), BASELINE_PAYLOAD_LEN);
    assert!(payload.contains(&0x00), "payload must contain NUL byte");
    assert!(payload.contains(&0x1A), "payload must contain Ctrl+Z byte");
    assert!(
        payload.windows(2).any(|w| w == b"\r\n"),
        "payload must contain CRLF"
    );
    assert!(
        payload.contains(&0x80) && payload.contains(&0xFF),
        "payload must contain high bytes 0x80..=0xFF"
    );

    let mut streaming = Sha256::default();
    for chunk in payload.chunks(137) {
        streaming.update(chunk);
    }
    let streamed_digest = streaming.finalize();
    let streamed_hex: String = streamed_digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(streamed_hex, baseline_payload_sha256());

    let sbx = Sandbox::new("sha256-file");
    let file_path = sbx.cfg_dir().join("payload.bin");
    fs::write(&file_path, &payload).expect("write payload to sandbox");
    assert_eq!(
        sha256_file(&file_path).expect("hash file"),
        baseline_payload_sha256()
    );
}

#[test]
fn support_http_server_serves_routes_and_redacts_auth_headers() {
    let payload = baseline_payload();
    let server = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(payload.clone()),
    )]);

    // 1) Request /payload.bin with a fake Authorization header -> must be redacted.
    let raw_secret = "dXNlcjpzdXBlcl9zZWNyZXQ=";
    let response_ok = send_raw_http(
        server.addr(),
        &format!(
            "GET /payload.bin HTTP/1.1\r\nHost: {}\r\nAuthorization: Basic {raw_secret}\r\n\r\n",
            server.addr()
        ),
    );
    let (head_ok, body_ok) = split_http_response(&response_ok);
    assert!(head_ok.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(body_ok, payload.as_slice());

    // 2) Request /missing.bin -> must return 404 Not Found.
    let response_404 = send_raw_http(
        server.addr(),
        &format!(
            "GET /missing.bin HTTP/1.1\r\nHost: {}\r\n\r\n",
            server.addr()
        ),
    );
    let (head_404, _) = split_http_response(&response_404);
    assert!(head_404.starts_with("HTTP/1.1 404 Not Found\r\n"));

    assert_eq!(server.request_count(), 2);
    let reqs = server.requests();
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].target, "/payload.bin");
    assert_eq!(reqs[0].version, "HTTP/1.1");
    assert_eq!(
        reqs[0].host.as_deref(),
        Some(server.addr().to_string().as_str())
    );
    assert!(reqs[0].has_authorization);
    assert_eq!(reqs[0].authorization_scheme.as_deref(), Some("Basic"));
    assert!(!reqs[0].has_proxy_authorization);
    for (_, val) in &reqs[0].headers {
        assert!(
            !val.contains(raw_secret),
            "recorded HTTP header leaked raw auth token"
        );
    }
    assert_eq!(reqs[1].target, "/missing.bin");
    assert!(server.url("/payload.bin").ends_with("/payload.bin"));

    // 3) Proxy rejection helper returns 403 Forbidden and redacts Proxy-Authorization.
    let reject_proxy = HttpTestServer::start_proxy_reject(HttpResponse::forbidden_proxy());
    let proxy_resp = send_raw_http(
        reject_proxy.addr(),
        &format!(
            "GET http://download.invalid/payload.bin HTTP/1.1\r\nHost: download.invalid\r\nProxy-Authorization: Basic {raw_secret}\r\n\r\n"
        ),
    );
    let (proxy_head, _) = split_http_response(&proxy_resp);
    assert!(proxy_head.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    let preqs = reject_proxy.requests();
    assert_eq!(preqs.len(), 1);
    assert!(preqs[0].has_proxy_authorization);
    assert_eq!(
        preqs[0].proxy_authorization_scheme.as_deref(),
        Some("Basic")
    );
    for (_, val) in &preqs[0].headers {
        assert!(
            !val.contains(raw_secret),
            "recorded HTTP proxy header leaked raw auth token"
        );
    }
}

#[test]
fn support_socks5_proxy_handles_forwarding_auth_and_rejections() {
    let payload = baseline_payload();
    let origin = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(payload.clone()),
    )]);

    // 1) No-auth forwarding for domain ATYP=0x03 ("download.invalid:80")
    let forward_proxy = Socks5TestProxy::start(Socks5Config::forward_single(
        "download.invalid",
        80,
        origin.addr(),
    ));
    assert!(forward_proxy
        .socks5h_url()
        .starts_with("socks5h://127.0.0.1:"));
    assert!(forward_proxy
        .socks5_url()
        .starts_with("socks5://127.0.0.1:"));

    {
        let mut s = TcpStream::connect_timeout(&forward_proxy.addr(), Duration::from_secs(5))
            .expect("connect to SOCKS5 proxy");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

        // Greeting: version 5, 1 method: no-auth
        s.write_all(&[0x05, 0x01, METHOD_NO_AUTH]).unwrap();
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).unwrap();
        assert_eq!(resp, [0x05, METHOD_NO_AUTH]);

        // CONNECT download.invalid:80 with ATYP_DOMAIN
        let domain = b"download.invalid";
        let mut req = vec![0x05, CMD_CONNECT, 0x00, ATYP_DOMAIN, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).unwrap();

        let mut connect_reply = [0u8; 10];
        s.read_exact(&mut connect_reply).unwrap();
        assert_eq!(connect_reply[0], 0x05);
        assert_eq!(connect_reply[1], REP_SUCCEEDED);

        // Send HTTP GET over tunneled socket
        s.write_all(
            b"GET /payload.bin HTTP/1.1\r\nHost: download.invalid\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut raw_resp = Vec::new();
        s.read_to_end(&mut raw_resp).unwrap();
        let (_, body) = split_http_response(&raw_resp);
        assert_eq!(body, payload.as_slice());
    }

    let sessions = forward_proxy.sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].greeting_methods, vec![METHOD_NO_AUTH]);
    assert_eq!(sessions[0].selected_method, Some(METHOD_NO_AUTH));
    assert!(!sessions[0].auth_attempted);
    assert_eq!(sessions[0].command, Some(CMD_CONNECT));
    assert_eq!(sessions[0].atyp, Some(ATYP_DOMAIN));
    assert_eq!(sessions[0].target_host.as_deref(), Some("download.invalid"));
    assert_eq!(sessions[0].target_port, Some(80));
    assert_eq!(sessions[0].reply_code, Some(REP_SUCCEEDED));
    assert_eq!(sessions[0].forwarded_to, Some(origin.addr()));
    assert_eq!(origin.request_count(), 1);

    // 2) Username/password auth proxy (success and failure)
    let auth_proxy = Socks5TestProxy::start(Socks5Config::forward_single_with_auth(
        "download.invalid",
        80,
        origin.addr(),
        "testuser",
        "testpass",
    ));
    // Wrong credentials -> auth_succeeded == Some(false)
    {
        let mut s = TcpStream::connect(auth_proxy.addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&[0x05, 0x02, METHOD_NO_AUTH, METHOD_USER_PASS])
            .unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).unwrap();
        assert_eq!(m, [0x05, METHOD_USER_PASS]);
        s.write_all(&[0x01, 0x08]).unwrap();
        s.write_all(b"testuser").unwrap();
        s.write_all(&[0x05]).unwrap();
        s.write_all(b"wrong").unwrap();
        let mut auth_resp = [0u8; 2];
        s.read_exact(&mut auth_resp).unwrap();
        assert_eq!(auth_resp, [0x01, 0x01]);
    }
    // Valid credentials -> auth_succeeded == Some(true)
    {
        let mut s = TcpStream::connect(auth_proxy.addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&[0x05, 0x02, METHOD_NO_AUTH, METHOD_USER_PASS])
            .unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).unwrap();
        assert_eq!(m, [0x05, METHOD_USER_PASS]);
        s.write_all(&[0x01, 0x08]).unwrap();
        s.write_all(b"testuser").unwrap();
        s.write_all(&[0x08]).unwrap();
        s.write_all(b"testpass").unwrap();
        let mut auth_resp = [0u8; 2];
        s.read_exact(&mut auth_resp).unwrap();
        assert_eq!(auth_resp, [0x01, 0x00]);
        let domain = b"download.invalid";
        let mut req = vec![0x05, CMD_CONNECT, 0x00, ATYP_DOMAIN, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut connect_reply = [0u8; 10];
        s.read_exact(&mut connect_reply).unwrap();
        assert_eq!(connect_reply[1], REP_SUCCEEDED);
    }
    let auth_sessions = auth_proxy.sessions();
    assert_eq!(auth_sessions.len(), 2);
    assert!(auth_sessions[0].auth_attempted);
    assert_eq!(auth_sessions[0].auth_succeeded, Some(false));
    assert!(auth_sessions[1].auth_attempted);
    assert_eq!(auth_sessions[1].auth_succeeded, Some(true));

    // 3) RejectConnect REP=0x05
    let reject_proxy = Socks5TestProxy::start(Socks5Config::reject_connect(REP_CONNECTION_REFUSED));
    {
        let mut s = TcpStream::connect(reject_proxy.addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&[0x05, 0x01, METHOD_NO_AUTH]).unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).unwrap();
        assert_eq!(m, [0x05, METHOD_NO_AUTH]);
        let domain = b"download.invalid";
        let mut req = vec![0x05, CMD_CONNECT, 0x00, ATYP_DOMAIN, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).unwrap();
        assert_eq!(reply[1], REP_CONNECTION_REFUSED);
    }
    let reject_sessions = reject_proxy.sessions();
    assert_eq!(reject_sessions.len(), 1);
    assert_eq!(reject_sessions[0].reply_code, Some(REP_CONNECTION_REFUSED));

    // 4) DropDuringGreeting, RejectAllMethods, DropAfterConnect
    let drop_greeting_proxy = Socks5TestProxy::start(Socks5Config::drop_during_greeting());
    {
        let mut s = TcpStream::connect(drop_greeting_proxy.addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&[0x05, 0x01, METHOD_NO_AUTH]).unwrap();
        let mut buf = [0u8; 2];
        assert!(s.read_exact(&mut buf).is_err());
    }
    let drop_sessions = drop_greeting_proxy.sessions();
    assert_eq!(drop_sessions.len(), 1);
    assert_eq!(drop_sessions[0].selected_method, None);
    assert_eq!(drop_sessions[0].reply_code, None);

    let reject_methods_proxy = Socks5TestProxy::start(Socks5Config {
        auth: Socks5AuthMode::RejectAllMethods,
        behavior: Socks5Behavior::DropAfterConnect,
    });
    {
        let mut s = TcpStream::connect(reject_methods_proxy.addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&[0x05, 0x01, METHOD_NO_AUTH]).unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).unwrap();
        assert_eq!(m, [0x05, METHOD_NO_ACCEPTABLE]);
    }
    assert_eq!(
        reject_methods_proxy.sessions()[0].selected_method,
        Some(METHOD_NO_ACCEPTABLE)
    );
}

#[test]
fn support_sandbox_isolates_directories_and_sanitizes_output() {
    let sbx = Sandbox::new("sanitize check");
    assert!(sbx.root().is_dir());
    assert!(sbx.work_dir().is_dir());
    assert!(sbx.home_dir().is_dir());
    assert!(sbx.bin_dir().is_dir());
    assert!(sbx.cfg_dir().is_dir());
    assert!(sbx.hsts_file().starts_with(sbx.cfg_dir()));

    let raw = format!(
        "path={}\nAuthorization: Basic dXNlcjpwYXNz\nurl=http://alice:hunter2@download.invalid/a\n",
        sbx.root().display()
    );
    let clean = sanitize_text(&raw, Some(sbx.root()));
    assert!(clean.contains("path=<SANDBOX>"));
    assert!(clean.contains("<redacted-auth-header>"));
    assert!(clean.contains("http://<redacted>@download.invalid/a"));
    assert!(!clean.contains("hunter2"));
    assert!(!clean.contains("dXNlcjpwYXNz"));
    assert_no_sensitive_leaks("sanitized_sample", &clean);

    assert!(
        find_sensitive_leak(r"C:\Users\example\wget.ini").is_some(),
        "leak detector must reject C:\\Users\\ paths"
    );
    assert!(
        find_sensitive_leak("Authorization: Basic dXNlcjpwYXNz").is_some(),
        "leak detector must reject Basic auth headers"
    );

    let unset_err = resolve_reference_wget(None).unwrap_err();
    assert!(unset_err.contains("RWGET_REFERENCE"));
    assert!(unset_err.contains("PATH"));

    let empty_err = resolve_reference_wget(Some(std::ffi::OsString::new())).unwrap_err();
    assert!(empty_err.contains("empty"));

    let missing_path = sbx.bin_dir().join("missing-wget.exe");
    let missing_err = resolve_reference_wget(Some(missing_path.into_os_string())).unwrap_err();
    assert!(missing_err.contains("existing file"));
}

#[test]
fn frozen_compat_fixtures_are_complete_valid_and_sanitized() {
    let fixtures = load_all_fixtures();
    let loaded_ids: Vec<&str> = fixtures.iter().map(|(_, _, f)| f.id.as_str()).collect();
    assert_eq!(
        loaded_ids, REQUIRED_FIXTURE_IDS,
        "tests/fixtures/compat/ must contain exactly the 6 frozen M0b baseline fixtures"
    );

    for (filename, raw_text, fixture) in &fixtures {
        validate_fixture(filename, raw_text, fixture);
    }

    // Verify expected subcase coverage inside multi-scenario fixtures.
    let conflict = load_fixture("config_conflict");
    let conflict_names: Vec<&str> = conflict.scenarios.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        conflict_names,
        vec![
            "config_conflict_flags",
            "config_missing_file",
            "config_missing_wgetrc"
        ]
    );

    let proxy_refused = load_fixture("proxy_refused");
    let proxy_names: Vec<&str> = proxy_refused
        .scenarios
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(
        proxy_names,
        vec![
            "http_proxy_refused_403",
            "socks5_proxy_refused_rep_05",
            "socks5_proxy_closed_handshake"
        ]
    );
}

#[test]
fn rwget_matches_frozen_invalid_option_fixture() {
    let fixture = load_fixture("invalid_option");
    let expected = fixture.scenario("invalid_option");

    let sbx = Sandbox::new("rwget-invalid-option");
    let res = sbx.run_command(
        Path::new(env!("CARGO_BIN_EXE_wget")),
        &["--no-such-flag"],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_result_matches_expectation(&sbx, &res, expected, 0, None, None);
}

#[test]
fn rwget_matches_frozen_config_conflict_fixture() {
    let fixture = load_fixture("config_conflict");
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));

    // 4a: --no-config --quiet --verbose -> GenericError (1)
    {
        let expected = fixture.scenario("config_conflict_flags");
        let sbx = Sandbox::new("rwget-conflict-flags");
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--quiet",
                "--verbose",
                "http://127.0.0.1:1/unused",
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_result_matches_expectation(&sbx, &res, expected, 0, None, None);
    }

    // 4b: --config=<nonexistent> -> ParseError (2)
    {
        let expected = fixture.scenario("config_missing_file");
        let sbx = Sandbox::new("rwget-missing-config");
        let missing_cfg = sbx.cfg_dir().join("nonexistent.wgetrc");
        let cfg_arg = format!("--config={}", missing_cfg.display());
        let res = sbx.run_command(
            exe,
            &[&cfg_arg, "http://127.0.0.1:1/unused"],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_result_matches_expectation(&sbx, &res, expected, 0, None, None);
    }

    // 4c: WGETRC=<nonexistent> -> GenericError (1)
    {
        let expected = fixture.scenario("config_missing_wgetrc");
        let sbx = Sandbox::new("rwget-missing-wgetrc");
        let missing_rc = sbx.cfg_dir().join("nonexistent.wgetrc");
        let missing_rc_str = missing_rc.to_string_lossy().into_owned();
        let res = sbx.run_command(
            exe,
            &["http://127.0.0.1:1/unused"],
            &[("WGETRC", &missing_rc_str)],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_result_matches_expectation(&sbx, &res, expected, 0, None, None);
    }
}

#[test]
fn rwget_matches_frozen_success_download_fixture() {
    let fixture = load_fixture("success_download");
    let expected = fixture.scenario("success_download");
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));

    let origin = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(baseline_payload()),
    )]);
    let sbx = Sandbox::new("rwget-success-download");
    let url = origin.url("/payload.bin");

    let res = sbx.run_command(
        exe,
        &["--no-config", "--no-hsts", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    let reqs = origin.requests();
    assert_result_matches_expectation(
        &sbx,
        &res,
        expected,
        reqs.len(),
        reqs.first().map(|r| (r.method.as_str(), r.target.as_str())),
        None,
    );
}

#[test]
fn rwget_matches_frozen_not_found_404_fixture() {
    let fixture = load_fixture("not_found_404");
    let expected = fixture.scenario("not_found_404");
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));

    let origin = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(baseline_payload()),
    )]);
    let sbx = Sandbox::new("rwget-not-found-404");
    let url = origin.url("/missing.bin");

    let res = sbx.run_command(
        exe,
        &["--no-config", "--no-hsts", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    let reqs = origin.requests();
    assert_result_matches_expectation(
        &sbx,
        &res,
        expected,
        reqs.len(),
        reqs.first().map(|r| (r.method.as_str(), r.target.as_str())),
        None,
    );
}

#[test]
fn rwget_matches_frozen_proxy_refused_fixture() {
    let fixture = load_fixture("proxy_refused");
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));

    // 5a: HTTP proxy returns 403 Forbidden -> ServerError (8), 0 origin hits
    {
        let expected = fixture.scenario("http_proxy_refused_403");
        let origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(baseline_payload()),
        )]);
        let http_proxy = HttpTestServer::start_proxy_reject(HttpResponse::forbidden_proxy());
        let sbx = Sandbox::new("rwget-http-proxy-403");
        let proxy_opt = format!("http_proxy=http://{}", http_proxy.addr());

        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "-e",
                "use_proxy=on",
                "-e",
                &proxy_opt,
                "http://download.invalid/payload.bin",
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            Some(http_proxy.request_count()),
            expected.expected_proxy_requests,
            "HTTP proxy hit count mismatch"
        );
        assert_result_matches_expectation(&sbx, &res, expected, origin.request_count(), None, None);
    }

    // 5b: SOCKS5H proxy replies REP=0x05 -> NetworkError (4), 0 origin hits
    {
        let expected = fixture.scenario("socks5_proxy_refused_rep_05");
        let origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(baseline_payload()),
        )]);
        let socks_proxy =
            Socks5TestProxy::start(Socks5Config::reject_connect(REP_CONNECTION_REFUSED));
        let sbx = Sandbox::new("rwget-socks5-rep05");
        let proxy_opt = format!("http_proxy={}", socks_proxy.socks5h_url());

        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "-e",
                "use_proxy=on",
                "-e",
                &proxy_opt,
                "http://download.invalid/payload.bin",
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let sessions = socks_proxy.sessions();
        assert_eq!(
            Some(sessions.len()),
            expected.expected_proxy_requests,
            "SOCKS5 proxy session count mismatch"
        );
        assert_result_matches_expectation(
            &sbx,
            &res,
            expected,
            origin.request_count(),
            None,
            sessions.first(),
        );
    }

    // 5c: SOCKS5H proxy closes socket during greeting -> NetworkError (4), 0 origin hits
    {
        let expected = fixture.scenario("socks5_proxy_closed_handshake");
        let origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(baseline_payload()),
        )]);
        let socks_proxy = Socks5TestProxy::start(Socks5Config::drop_during_greeting());
        let sbx = Sandbox::new("rwget-socks5-drop");
        let proxy_opt = format!("http_proxy={}", socks_proxy.socks5h_url());

        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "-e",
                "use_proxy=on",
                "-e",
                &proxy_opt,
                "http://download.invalid/payload.bin",
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let sessions = socks_proxy.sessions();
        assert_eq!(
            Some(sessions.len()),
            expected.expected_proxy_requests,
            "SOCKS5 proxy session count mismatch"
        );
        assert_result_matches_expectation(
            &sbx,
            &res,
            expected,
            origin.request_count(),
            None,
            sessions.first(),
        );
    }
}

#[test]
fn rwget_matches_frozen_socks5h_remote_domain_fixture() {
    let fixture = load_fixture("socks5h_remote_domain");
    let expected = fixture.scenario("socks5h_remote_domain");
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));

    let origin = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(baseline_payload()),
    )]);
    let socks_proxy = Socks5TestProxy::start(Socks5Config::forward_single(
        "download.invalid",
        80,
        origin.addr(),
    ));
    let sbx = Sandbox::new("rwget-socks5h-remote-domain");
    let proxy_opt = format!("http_proxy={}", socks_proxy.socks5h_url());

    let res = sbx.run_command(
        exe,
        &[
            "--no-config",
            "--no-hsts",
            "-t",
            "1",
            "-e",
            "use_proxy=on",
            "-e",
            &proxy_opt,
            "http://download.invalid/payload.bin",
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    let sessions = socks_proxy.sessions();
    let reqs = origin.requests();

    assert_eq!(
        Some(sessions.len()),
        expected.expected_proxy_requests,
        "SOCKS5 proxy session count mismatch"
    );
    assert_eq!(
        reqs.first().and_then(|r| r.host.as_deref()),
        Some("download.invalid"),
        "origin Host header must preserve remote domain name"
    );
    assert_result_matches_expectation(
        &sbx,
        &res,
        expected,
        reqs.len(),
        reqs.first().map(|r| (r.method.as_str(), r.target.as_str())),
        sessions.first(),
    );
}

// ===========================================================================
// Explicit C Wget 1.20.3 reference comparison tests (`#[ignore]`)
// Run with:
//   $env:RWGET_REFERENCE = (Resolve-Path -LiteralPath '..\wget-1.20.3\dist\wget.exe').Path
//   cargo test --locked --test baseline -- --ignored --nocapture
// ===========================================================================

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn c_reference_baseline_1_success_download() {
    let ref_exe = require_reference_wget();
    let fixture = load_fixture("success_download");
    let expected = fixture.scenario("success_download");

    let origin = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(baseline_payload()),
    )]);
    let sbx = Sandbox::new("cref-success-download");
    let copied_exe = sbx.prepare_reference_binary(&ref_exe);
    let url = origin.url("/payload.bin");

    let res = sbx.run_command(
        &copied_exe,
        &["--no-config", "--no-hsts", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    eprintln!(
        "[baseline 1: success_download] exit={:?} files={:?} origin_hits={}",
        res.exit_code,
        res.work_files,
        origin.request_count()
    );

    let reqs = origin.requests();
    assert_result_matches_expectation(
        &sbx,
        &res,
        expected,
        reqs.len(),
        reqs.first().map(|r| (r.method.as_str(), r.target.as_str())),
        None,
    );
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn c_reference_baseline_2_not_found_404() {
    let ref_exe = require_reference_wget();
    let fixture = load_fixture("not_found_404");
    let expected = fixture.scenario("not_found_404");

    let origin = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(baseline_payload()),
    )]);
    let sbx = Sandbox::new("cref-not-found-404");
    let copied_exe = sbx.prepare_reference_binary(&ref_exe);
    let url = origin.url("/missing.bin");

    let res = sbx.run_command(
        &copied_exe,
        &["--no-config", "--no-hsts", "-t", "1", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    eprintln!(
        "[baseline 2: not_found_404] exit={:?} files={:?} origin_hits={}",
        res.exit_code,
        res.work_files,
        origin.request_count()
    );

    let reqs = origin.requests();
    assert_result_matches_expectation(
        &sbx,
        &res,
        expected,
        reqs.len(),
        reqs.first().map(|r| (r.method.as_str(), r.target.as_str())),
        None,
    );
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn c_reference_baseline_3_invalid_option() {
    let ref_exe = require_reference_wget();
    let fixture = load_fixture("invalid_option");
    let expected = fixture.scenario("invalid_option");

    let sbx = Sandbox::new("cref-invalid-option");
    let copied_exe = sbx.prepare_reference_binary(&ref_exe);

    let res = sbx.run_command(
        &copied_exe,
        &["--no-such-flag"],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    eprintln!(
        "[baseline 3: invalid_option] exit={:?} files={:?}",
        res.exit_code, res.work_files
    );

    assert_result_matches_expectation(&sbx, &res, expected, 0, None, None);
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn c_reference_baseline_4_config_conflict() {
    let ref_exe = require_reference_wget();
    let fixture = load_fixture("config_conflict");

    // 4a: --no-config --quiet --verbose
    {
        let expected = fixture.scenario("config_conflict_flags");
        let sbx = Sandbox::new("cref-conflict-flags");
        let copied_exe = sbx.prepare_reference_binary(&ref_exe);
        let res = sbx.run_command(
            &copied_exe,
            &[
                "--no-config",
                "--quiet",
                "--verbose",
                "http://127.0.0.1:1/unused",
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        eprintln!(
            "[baseline 4a: config_conflict_flags] exit={:?} files={:?}",
            res.exit_code, res.work_files
        );
        assert_result_matches_expectation(&sbx, &res, expected, 0, None, None);
    }

    // 4b: --config=<nonexistent>
    {
        let expected = fixture.scenario("config_missing_file");
        let sbx = Sandbox::new("cref-missing-config");
        let copied_exe = sbx.prepare_reference_binary(&ref_exe);
        let missing_cfg = sbx.cfg_dir().join("nonexistent.wgetrc");
        let cfg_arg = format!("--config={}", missing_cfg.display());
        let res = sbx.run_command(
            &copied_exe,
            &[&cfg_arg, "http://127.0.0.1:1/unused"],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        eprintln!(
            "[baseline 4b: config_missing_file] exit={:?} files={:?}",
            res.exit_code, res.work_files
        );
        assert_result_matches_expectation(&sbx, &res, expected, 0, None, None);
    }

    // 4c: WGETRC=<nonexistent>
    {
        let expected = fixture.scenario("config_missing_wgetrc");
        let sbx = Sandbox::new("cref-missing-wgetrc");
        let copied_exe = sbx.prepare_reference_binary(&ref_exe);
        let missing_rc = sbx.cfg_dir().join("nonexistent.wgetrc");
        let missing_rc_str = missing_rc.to_string_lossy().into_owned();
        let res = sbx.run_command(
            &copied_exe,
            &["http://127.0.0.1:1/unused"],
            &[("WGETRC", &missing_rc_str)],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        eprintln!(
            "[baseline 4c: config_missing_wgetrc] exit={:?} files={:?}",
            res.exit_code, res.work_files
        );
        assert_result_matches_expectation(&sbx, &res, expected, 0, None, None);
    }
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn c_reference_baseline_5_proxy_refused() {
    let ref_exe = require_reference_wget();
    let fixture = load_fixture("proxy_refused");

    // 5a: HTTP proxy returns 403 Forbidden -> ServerError (8), origin gets 0 hits
    {
        let expected = fixture.scenario("http_proxy_refused_403");
        let origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(baseline_payload()),
        )]);
        let http_proxy = HttpTestServer::start_proxy_reject(HttpResponse::forbidden_proxy());
        let sbx = Sandbox::new("cref-http-proxy-403");
        let copied_exe = sbx.prepare_reference_binary(&ref_exe);
        let proxy_opt = format!("http_proxy=http://{}", http_proxy.addr());

        let res = sbx.run_command(
            &copied_exe,
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "-e",
                "use_proxy=on",
                "-e",
                &proxy_opt,
                "http://download.invalid/payload.bin",
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        eprintln!(
            "[baseline 5a: http_proxy_refused_403] exit={:?} proxy_hits={} origin_hits={} files={:?}",
            res.exit_code,
            http_proxy.request_count(),
            origin.request_count(),
            res.work_files
        );
        assert_eq!(
            Some(http_proxy.request_count()),
            expected.expected_proxy_requests,
            "HTTP proxy hit count mismatch"
        );
        assert_result_matches_expectation(&sbx, &res, expected, origin.request_count(), None, None);
    }

    // 5b: SOCKS5 proxy replies REP=0x05 (connection refused) -> NetworkError (4), origin gets 0 hits
    {
        let expected = fixture.scenario("socks5_proxy_refused_rep_05");
        let origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(baseline_payload()),
        )]);
        let socks_proxy =
            Socks5TestProxy::start(Socks5Config::reject_connect(REP_CONNECTION_REFUSED));
        let sbx = Sandbox::new("cref-socks5-rep05");
        let copied_exe = sbx.prepare_reference_binary(&ref_exe);
        let proxy_opt = format!("http_proxy={}", socks_proxy.socks5h_url());

        let res = sbx.run_command(
            &copied_exe,
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "-e",
                "use_proxy=on",
                "-e",
                &proxy_opt,
                "http://download.invalid/payload.bin",
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let sessions = socks_proxy.sessions();
        eprintln!(
            "[baseline 5b: socks5_proxy_refused_rep_05] exit={:?} sessions={} origin_hits={} files={:?}",
            res.exit_code,
            sessions.len(),
            origin.request_count(),
            res.work_files
        );
        assert_eq!(
            Some(sessions.len()),
            expected.expected_proxy_requests,
            "SOCKS5 proxy session count mismatch"
        );
        assert_result_matches_expectation(
            &sbx,
            &res,
            expected,
            origin.request_count(),
            None,
            sessions.first(),
        );
    }

    // 5c: SOCKS5 proxy closes socket during greeting -> NetworkError (4), origin gets 0 hits
    {
        let expected = fixture.scenario("socks5_proxy_closed_handshake");
        let origin = HttpTestServer::start([(
            "/payload.bin".to_string(),
            HttpResponse::ok_binary(baseline_payload()),
        )]);
        let socks_proxy = Socks5TestProxy::start(Socks5Config::drop_during_greeting());
        let sbx = Sandbox::new("cref-socks5-drop");
        let copied_exe = sbx.prepare_reference_binary(&ref_exe);
        let proxy_opt = format!("http_proxy={}", socks_proxy.socks5h_url());

        let res = sbx.run_command(
            &copied_exe,
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "1",
                "-e",
                "use_proxy=on",
                "-e",
                &proxy_opt,
                "http://download.invalid/payload.bin",
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let sessions = socks_proxy.sessions();
        eprintln!(
            "[baseline 5c: socks5_proxy_closed_handshake] exit={:?} sessions={} origin_hits={} files={:?}",
            res.exit_code,
            sessions.len(),
            origin.request_count(),
            res.work_files
        );
        assert_eq!(
            Some(sessions.len()),
            expected.expected_proxy_requests,
            "SOCKS5 proxy session count mismatch"
        );
        assert_result_matches_expectation(
            &sbx,
            &res,
            expected,
            origin.request_count(),
            None,
            sessions.first(),
        );
    }
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn c_reference_baseline_6_socks5h_remote_domain() {
    let ref_exe = require_reference_wget();
    let fixture = load_fixture("socks5h_remote_domain");
    let expected = fixture.scenario("socks5h_remote_domain");

    let origin = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(baseline_payload()),
    )]);
    let socks_proxy = Socks5TestProxy::start(Socks5Config::forward_single(
        "download.invalid",
        80,
        origin.addr(),
    ));
    let sbx = Sandbox::new("cref-socks5h-remote-domain");
    let copied_exe = sbx.prepare_reference_binary(&ref_exe);
    let proxy_opt = format!("http_proxy={}", socks_proxy.socks5h_url());

    let res = sbx.run_command(
        &copied_exe,
        &[
            "--no-config",
            "--no-hsts",
            "-t",
            "1",
            "-e",
            "use_proxy=on",
            "-e",
            &proxy_opt,
            "http://download.invalid/payload.bin",
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    let sessions = socks_proxy.sessions();
    let reqs = origin.requests();
    eprintln!(
        "[baseline 6: socks5h_remote_domain] exit={:?} sessions={} origin_hits={} files={:?}",
        res.exit_code,
        sessions.len(),
        reqs.len(),
        res.work_files
    );

    assert_eq!(
        Some(sessions.len()),
        expected.expected_proxy_requests,
        "SOCKS5 proxy session count mismatch"
    );
    assert_eq!(
        reqs.first().and_then(|r| r.host.as_deref()),
        Some("download.invalid"),
        "origin Host header must preserve remote domain name"
    );
    assert_result_matches_expectation(
        &sbx,
        &res,
        expected,
        reqs.len(),
        reqs.first().map(|r| (r.method.as_str(), r.target.as_str())),
        sessions.first(),
    );
}

// ===========================================================================
// Shared assertion helpers
// ===========================================================================

fn assert_result_matches_expectation(
    sbx: &Sandbox,
    res: &RunResult,
    expected: &ScenarioExpectation,
    origin_requests: usize,
    first_origin_req: Option<(&str, &str)>,
    socks5_session: Option<&RecordedSocks5Session>,
) {
    assert_no_sensitive_leaks(&format!("{}/stdout", expected.name), &res.sanitized_stdout);
    assert_no_sensitive_leaks(&format!("{}/stderr", expected.name), &res.sanitized_stderr);

    assert_eq!(
        res.exit_code,
        Some(expected.exit_code),
        "scenario {:?}: exit code mismatch (stderr: {})",
        expected.name,
        res.sanitized_stderr
    );
    if expected.stdout_empty {
        assert!(
            res.stdout.is_empty(),
            "scenario {:?}: expected empty stdout, got {:?}",
            expected.name,
            res.sanitized_stdout
        );
    }
    if expected.stderr_non_empty {
        assert!(
            !res.stderr.is_empty(),
            "scenario {:?}: expected non-empty stderr",
            expected.name
        );
    }

    assert_eq!(
        res.work_files.len(),
        expected.expected_work_file_count,
        "scenario {:?}: work dir files mismatch: {:?}",
        expected.name,
        res.work_files
    );

    match &expected.expected_file {
        Some(filename) => {
            assert!(
                res.work_files.contains(filename),
                "scenario {:?}: expected downloaded file {:?} in {:?}",
                expected.name,
                filename,
                res.work_files
            );
            let path = sbx.work_dir().join(filename);
            let meta = fs::metadata(&path)
                .unwrap_or_else(|e| panic!("stat downloaded file {}: {e}", path.display()));
            assert_eq!(
                meta.len() as usize,
                expected.expected_file_len.expect("expected_file_len"),
                "scenario {:?}: downloaded byte length mismatch",
                expected.name
            );
            let actual_sha = sha256_file(&path).expect("hash downloaded file");
            assert_eq!(
                actual_sha,
                expected
                    .expected_file_sha256
                    .as_deref()
                    .expect("expected_file_sha256"),
                "scenario {:?}: downloaded file SHA-256 mismatch",
                expected.name
            );
        }
        None => {
            assert!(
                res.work_files.is_empty(),
                "scenario {:?}: expected no output files on disk, found {:?}",
                expected.name,
                res.work_files
            );
        }
    }

    assert_eq!(
        origin_requests, expected.expected_origin_requests,
        "scenario {:?}: origin HTTP request count mismatch",
        expected.name
    );
    if let Some(exp_method) = &expected.expected_origin_method {
        assert_eq!(
            first_origin_req.map(|(m, _)| m),
            Some(exp_method.as_str()),
            "scenario {:?}: origin HTTP method mismatch",
            expected.name
        );
    }
    if let Some(exp_target) = &expected.expected_origin_target {
        assert_eq!(
            first_origin_req.map(|(_, t)| t),
            Some(exp_target.as_str()),
            "scenario {:?}: origin HTTP target mismatch",
            expected.name
        );
    }

    if let Some(exp_socks) = &expected.expected_socks5 {
        let actual = socks5_session.unwrap_or_else(|| {
            panic!(
                "scenario {:?}: expected SOCKS5 session, but none recorded",
                expected.name
            )
        });
        assert_socks5_matches(&expected.name, actual, exp_socks);
    }
}

fn assert_socks5_matches(
    scenario_name: &str,
    actual: &RecordedSocks5Session,
    expected: &Socks5Expectation,
) {
    assert_eq!(
        actual.greeting_methods, expected.greeting_methods,
        "scenario {scenario_name:?}: SOCKS5 greeting methods mismatch"
    );
    assert_eq!(
        actual.selected_method, expected.selected_method,
        "scenario {scenario_name:?}: SOCKS5 selected method mismatch"
    );
    assert_eq!(
        actual.auth_attempted, expected.auth_attempted,
        "scenario {scenario_name:?}: SOCKS5 auth_attempted mismatch"
    );
    assert_eq!(
        actual.auth_succeeded, expected.auth_succeeded,
        "scenario {scenario_name:?}: SOCKS5 auth_succeeded mismatch"
    );
    assert_eq!(
        actual.command, expected.command,
        "scenario {scenario_name:?}: SOCKS5 command mismatch"
    );
    assert_eq!(
        actual.atyp, expected.atyp,
        "scenario {scenario_name:?}: SOCKS5 ATYP mismatch"
    );
    assert_eq!(
        actual.target_host, expected.target_host,
        "scenario {scenario_name:?}: SOCKS5 target_host mismatch"
    );
    assert_eq!(
        actual.target_port, expected.target_port,
        "scenario {scenario_name:?}: SOCKS5 target_port mismatch"
    );
    assert_eq!(
        actual.reply_code, expected.reply_code,
        "scenario {scenario_name:?}: SOCKS5 reply_code mismatch"
    );
}

fn send_raw_http(addr: std::net::SocketAddr, request: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .expect("connect to loopback HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    response
}

fn split_http_response(raw: &[u8]) -> (&str, &[u8]) {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response must contain CRLFCRLF");
    let head = std::str::from_utf8(&raw[..split + 4]).expect("UTF-8 HTTP response headers");
    let body = &raw[split + 4..];
    (head, body)
}
