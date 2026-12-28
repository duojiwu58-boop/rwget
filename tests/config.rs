#[allow(dead_code)]
mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rwget::config::{resolve, EnvSnapshot, Options, ResolvedCommand, RunContext};
use rwget::error::WgetExitCode;
use rwget::proxy::{route_for, ProxyEndpoint, ProxyRoute, ProxyScheme};
use rwget::transport::{TransportClient, TransportConfig, TransportRequest};
use support::http::{HttpResponse, HttpTestServer};
use support::http_proxy::{HttpProxyConfig, HttpTestProxy};
use support::sandbox::{Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};
use support::sha256::{baseline_payload, baseline_payload_sha256, sha256_hex};
use support::socks5::{Socks5Config, Socks5TestProxy, ATYP_DOMAIN, REP_SUCCEEDED};
use url::Url;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn resolve_opts(args: &[&str], env: EnvSnapshot, exe_dir: &Path, cwd: &Path) -> Options {
    let ctx = RunContext::new(os_args(args), env, exe_dir.to_path_buf(), cwd.to_path_buf());
    match resolve(&ctx).expect("expected config resolution to succeed") {
        ResolvedCommand::Download { options, .. } => *options,
        other => panic!("expected Download command, got {other:?}"),
    }
}

fn split_windows_drive_path(path: &Path) -> Option<(String, String)> {
    let s = path.to_str()?;
    let bytes = s.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some((s[..2].to_string(), s[2..].to_string()))
    } else {
        None
    }
}

// ===========================================================================
// 1. Windows configuration hierarchy & empty-value boundary tests
// ===========================================================================

#[test]
fn system_wgetrc_is_overridden_by_user_config_and_missing_system_rc_is_ignored() {
    let sbx = Sandbox::new("cfg-sysrc");
    let sys_rc = sbx.cfg_dir().join("system.wgetrc");
    let user_rc = sbx.home_dir().join(".wgetrc");

    fs::write(
        &sys_rc,
        "\u{FEFF}# System config with UTF-8 BOM\r\n\
         use_proxy = on\r\n\
         http_proxy = http://127.0.0.1:9001\r\n\
         https_proxy = socks5h://127.0.0.1:9002\r\n\
         no_proxy = sys.invalid\r\n",
    )
    .unwrap();
    fs::write(
        &user_rc,
        "# User config overrides http_proxy and appends no_proxy\n\
         HTTP-PROXY = http://127.0.0.1:9101\n\
         no-proxy = user.invalid\n",
    )
    .unwrap();

    let env = EnvSnapshot::from_pairs([
        ("SYSTEM_WGETRC", sys_rc.as_os_str()),
        ("HOME", sbx.home_dir().as_os_str()),
    ]);
    let opts = resolve_opts(
        &["http://download.invalid/file"],
        env,
        sbx.bin_dir(),
        sbx.work_dir(),
    );

    assert_eq!(opts.loaded_config_files, vec![sys_rc.clone(), user_rc]);
    assert!(opts.use_proxy);
    assert_eq!(opts.http_proxy.as_deref(), Some("http://127.0.0.1:9101"));
    assert_eq!(
        opts.https_proxy.as_deref(),
        Some("socks5h://127.0.0.1:9002")
    );
    assert_eq!(opts.no_proxy, vec!["sys.invalid", "user.invalid"]);

    // Missing SYSTEM_WGETRC must be silently ignored (matching C Wget).
    let missing_sys = sbx.cfg_dir().join("does-not-exist.wgetrc");
    let env_missing = EnvSnapshot::from_pairs([
        ("SYSTEM_WGETRC", missing_sys.as_os_str()),
        ("HOME", sbx.cfg_dir().as_os_str()),
    ]);
    let opts_missing = resolve_opts(
        &["http://download.invalid/file"],
        env_missing,
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert!(opts_missing.loaded_config_files.is_empty());

    // Syntax error inside SYSTEM_WGETRC must fail with ParseError (2).
    let bad_sys = sbx.cfg_dir().join("bad-sys.wgetrc");
    fs::write(&bad_sys, "unknown_sys_directive = 1\n").unwrap();
    let ctx_bad = RunContext::new(
        os_args(&["http://download.invalid/file"]),
        EnvSnapshot::from_pairs([("SYSTEM_WGETRC", bad_sys.as_os_str())]),
        sbx.bin_dir().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    assert_eq!(
        resolve(&ctx_bad).unwrap_err().exit_code(),
        WgetExitCode::ParseError
    );
}

#[test]
fn user_config_selects_at_most_one_winner_in_exact_windows_priority_order() {
    let sbx = Sandbox::new("cfg-hierarchy");
    let wgetrc_file = sbx.cfg_dir().join("explicit.wgetrc");
    let home_dir = sbx.root().join("home_dir");
    let profile_dir = sbx.root().join("profile_dir");
    let hdhp_dir = sbx.root().join("hdhp_dir");
    let exe_dir = sbx.root().join("exe_dir");
    for d in [&home_dir, &profile_dir, &hdhp_dir, &exe_dir] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(&wgetrc_file, "http_proxy = http://127.0.0.1:1001\n").unwrap();
    fs::write(
        home_dir.join(".wgetrc"),
        "http_proxy = http://127.0.0.1:1002\nhttps_proxy = http://127.0.0.1:2002\n",
    )
    .unwrap();
    fs::write(
        profile_dir.join(".wgetrc"),
        "http_proxy = http://127.0.0.1:1003\n",
    )
    .unwrap();
    fs::write(
        hdhp_dir.join(".wgetrc"),
        "http_proxy = http://127.0.0.1:1004\n",
    )
    .unwrap();
    fs::write(
        exe_dir.join(".wgetrc"),
        "http_proxy = http://127.0.0.1:1005\n",
    )
    .unwrap();
    fs::write(
        exe_dir.join("wget.ini"),
        "http_proxy = http://127.0.0.1:1006\n",
    )
    .unwrap();

    // 1. WGETRC wins exclusively over HOME/.wgetrc, USERPROFILE/.wgetrc, exe_dir/.wgetrc, exe_dir/wget.ini
    let o1 = resolve_opts(
        &["http://download.invalid/a"],
        EnvSnapshot::from_pairs([
            ("WGETRC", wgetrc_file.as_os_str()),
            ("HOME", home_dir.as_os_str()),
            ("USERPROFILE", profile_dir.as_os_str()),
        ]),
        &exe_dir,
        sbx.work_dir(),
    );
    assert_eq!(o1.loaded_config_files, vec![wgetrc_file.clone()]);
    assert_eq!(o1.http_proxy.as_deref(), Some("http://127.0.0.1:1001"));
    assert_eq!(
        o1.https_proxy, None,
        "lower-priority HOME/.wgetrc must NOT be merged when WGETRC won"
    );

    // 2. Empty WGETRC="" falls through to HOME/.wgetrc
    let o2 = resolve_opts(
        &["http://download.invalid/a"],
        EnvSnapshot::from_pairs([
            ("WGETRC", OsString::from("").as_os_str()),
            ("HOME", home_dir.as_os_str()),
            ("USERPROFILE", profile_dir.as_os_str()),
        ]),
        &exe_dir,
        sbx.work_dir(),
    );
    assert_eq!(o2.loaded_config_files, vec![home_dir.join(".wgetrc")]);
    assert_eq!(o2.http_proxy.as_deref(), Some("http://127.0.0.1:1002"));

    // 3. HOME set to dir WITHOUT .wgetrc does NOT fall back to USERPROFILE/.wgetrc,
    //    and falls back to <exe_dir>\wget.ini (matching C Wget).
    let empty_home = sbx.root().join("empty_home");
    fs::create_dir_all(&empty_home).unwrap();
    let o3 = resolve_opts(
        &["http://download.invalid/a"],
        EnvSnapshot::from_pairs([
            ("HOME", empty_home.as_os_str()),
            ("USERPROFILE", profile_dir.as_os_str()),
        ]),
        &exe_dir,
        sbx.work_dir(),
    );
    assert_eq!(o3.loaded_config_files, vec![exe_dir.join("wget.ini")]);
    assert_eq!(o3.http_proxy.as_deref(), Some("http://127.0.0.1:1006"));

    // 4. Empty HOME="" suppresses USERPROFILE/.wgetrc and HOMEDRIVE+HOMEPATH/.wgetrc,
    //    falling through to <exe_dir>\wget.ini (matching C Wget `init.c::home_dir`).
    let o4 = resolve_opts(
        &["http://download.invalid/a"],
        EnvSnapshot::from_pairs([
            ("HOME", OsString::from("").as_os_str()),
            ("USERPROFILE", profile_dir.as_os_str()),
        ]),
        &exe_dir,
        sbx.work_dir(),
    );
    assert_eq!(o4.loaded_config_files, vec![exe_dir.join("wget.ini")]);
    assert_eq!(o4.http_proxy.as_deref(), Some("http://127.0.0.1:1006"));

    // 5. HOME unset, USERPROFILE set -> USERPROFILE/.wgetrc wins
    let o5 = resolve_opts(
        &["http://download.invalid/a"],
        EnvSnapshot::from_pairs([("USERPROFILE", profile_dir.as_os_str())]),
        &exe_dir,
        sbx.work_dir(),
    );
    assert_eq!(o5.loaded_config_files, vec![profile_dir.join(".wgetrc")]);
    assert_eq!(o5.http_proxy.as_deref(), Some("http://127.0.0.1:1003"));

    // 6. HOME unset, USERPROFILE="" (empty), HOMEDRIVE+HOMEPATH non-empty -> hdhp/.wgetrc wins
    if let Some((drive, hpath)) = split_windows_drive_path(&hdhp_dir) {
        let o6 = resolve_opts(
            &["http://download.invalid/a"],
            EnvSnapshot::from_pairs([
                ("USERPROFILE", ""),
                ("HOMEDRIVE", drive.as_str()),
                ("HOMEPATH", hpath.as_str()),
            ]),
            &exe_dir,
            sbx.work_dir(),
        );
        assert_eq!(o6.loaded_config_files, vec![hdhp_dir.join(".wgetrc")]);
        assert_eq!(o6.http_proxy.as_deref(), Some("http://127.0.0.1:1004"));

        // 7. HOMEDRIVE set, HOMEPATH="" (empty) -> falls through to exe_dir/.wgetrc
        let o7 = resolve_opts(
            &["http://download.invalid/a"],
            EnvSnapshot::from_pairs([("HOMEDRIVE", drive.as_str()), ("HOMEPATH", "")]),
            &exe_dir,
            sbx.work_dir(),
        );
        assert_eq!(o7.loaded_config_files, vec![exe_dir.join(".wgetrc")]);
        assert_eq!(o7.http_proxy.as_deref(), Some("http://127.0.0.1:1005"));
    }

    // 8. All home env unset, exe_dir has both .wgetrc and wget.ini -> .wgetrc wins exclusively
    let o8 = resolve_opts(
        &["http://download.invalid/a"],
        EnvSnapshot::new(),
        &exe_dir,
        sbx.work_dir(),
    );
    assert_eq!(o8.loaded_config_files, vec![exe_dir.join(".wgetrc")]);
    assert_eq!(o8.http_proxy.as_deref(), Some("http://127.0.0.1:1005"));

    // 9. Remove exe_dir/.wgetrc -> exe_dir/wget.ini wins
    fs::remove_file(exe_dir.join(".wgetrc")).unwrap();
    let o9 = resolve_opts(
        &["http://download.invalid/a"],
        EnvSnapshot::new(),
        &exe_dir,
        sbx.work_dir(),
    );
    assert_eq!(o9.loaded_config_files, vec![exe_dir.join("wget.ini")]);
    assert_eq!(o9.http_proxy.as_deref(), Some("http://127.0.0.1:1006"));
}

#[test]
fn changing_cwd_never_breaks_discovering_exe_dir_wget_ini() {
    let sbx = Sandbox::new("cfg-cwd-independent");
    let exe_dir = sbx.bin_dir();
    let other_cwd = sbx.root().join("completely_different_cwd");
    fs::create_dir_all(&other_cwd).unwrap();

    // Put real wget.ini next to wget.exe and a decoy wget.ini + .wgetrc in cwd.
    fs::write(
        exe_dir.join("wget.ini"),
        "http_proxy = http://127.0.0.1:7777\n",
    )
    .unwrap();
    fs::write(
        other_cwd.join("wget.ini"),
        "http_proxy = http://127.0.0.1:9999\n",
    )
    .unwrap();
    fs::write(
        other_cwd.join(".wgetrc"),
        "http_proxy = http://127.0.0.1:8888\n",
    )
    .unwrap();

    // 1. In-process RunContext with different cwd
    let opts = resolve_opts(
        &["http://download.invalid/a"],
        EnvSnapshot::from_pairs([("HOME", sbx.home_dir().as_os_str())]),
        exe_dir,
        &other_cwd,
    );
    assert_eq!(opts.loaded_config_files, vec![exe_dir.join("wget.ini")]);
    assert_eq!(opts.http_proxy.as_deref(), Some("http://127.0.0.1:7777"));

    // 2. Real subprocess: copy compiled wget.exe into bin_dir, put invalid proxy in bin_dir/wget.ini
    //    so ParseError (2) proves the spawned exe read <exe_dir>\wget.ini despite running from work_dir!
    let copied_exe = exe_dir.join("wget.exe");
    fs::copy(Path::new(env!("CARGO_BIN_EXE_wget")), &copied_exe).unwrap();
    fs::write(
        exe_dir.join("wget.ini"),
        "http_proxy = socks4://127.0.0.1:1080\n",
    )
    .unwrap();
    fs::write(
        sbx.work_dir().join("wget.ini"),
        "http_proxy = http://127.0.0.1:8080\n",
    )
    .unwrap();

    let res = sbx.run_command(
        &copied_exe,
        &["http://download.invalid/a"],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res.exit_code,
        Some(WgetExitCode::ParseError.code() as i32),
        "copied wget.exe must load <exe_dir>\\wget.ini regardless of cwd; stderr={}",
        res.sanitized_stderr
    );
    assert!(res.sanitized_stderr.contains("socks4"));
}

#[test]
fn no_config_skips_all_files_while_preserving_env_proxies_and_execute_overrides() {
    let sbx = Sandbox::new("cfg-no-config");
    let bad_sys = sbx.cfg_dir().join("bad_sys.rc");
    let missing_wgetrc = sbx.cfg_dir().join("missing.rc");
    fs::write(&bad_sys, "invalid_directive = 1\n").unwrap();
    fs::write(sbx.home_dir().join(".wgetrc"), "invalid_user = 1\n").unwrap();
    fs::write(sbx.bin_dir().join("wget.ini"), "invalid_ini = 1\n").unwrap();

    let env = EnvSnapshot::from_pairs([
        ("SYSTEM_WGETRC", bad_sys.as_os_str()),
        ("WGETRC", missing_wgetrc.as_os_str()),
        ("HOME", sbx.home_dir().as_os_str()),
        (
            "HTTP_PROXY",
            OsString::from("http://127.0.0.1:8123").as_os_str(),
        ),
        (
            "HTTPS_PROXY",
            OsString::from("socks5h://127.0.0.1:1080").as_os_str(),
        ),
        ("NO_PROXY", OsString::from("bypass.invalid").as_os_str()),
    ]);

    let opts = resolve_opts(
        &["--no-config", "http://download.invalid/a"],
        env.clone(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert!(opts.loaded_config_files.is_empty());
    assert_eq!(
        route_for(&Url::parse("http://download.invalid/a").unwrap(), &opts).unwrap(),
        ProxyRoute::http(ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 8123))
    );
    assert_eq!(
        route_for(&Url::parse("https://download.invalid/a").unwrap(), &opts).unwrap(),
        ProxyRoute::socks5h(ProxyEndpoint::new(ProxyScheme::Socks5h, "127.0.0.1", 1080))
    );
    assert_eq!(
        route_for(&Url::parse("http://bypass.invalid/a").unwrap(), &opts).unwrap(),
        ProxyRoute::Direct
    );

    // -e still overrides env under --no-config
    let opts_override = resolve_opts(
        &[
            "--no-config",
            "-e",
            "http_proxy=socks5://127.0.0.1",
            "-e",
            "no_proxy=",
            "http://bypass.invalid/a",
        ],
        env,
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(
        route_for(
            &Url::parse("http://bypass.invalid/a").unwrap(),
            &opts_override
        )
        .unwrap(),
        ProxyRoute::socks5(ProxyEndpoint::new(ProxyScheme::Socks5, "127.0.0.1", 1080)),
        "empty -e no_proxy= clears env NO_PROXY and socks5 defaults to port 1080"
    );
}

#[test]
fn explicit_missing_wgetrc_exits_one_and_missing_or_invalid_config_exits_two() {
    let sbx = Sandbox::new("cfg-missing-errors");
    let missing_rc = sbx.cfg_dir().join("missing.wgetrc");
    let bad_rc = sbx.cfg_dir().join("syntax-err.wgetrc");
    let good_rc = sbx.cfg_dir().join("good.wgetrc");
    fs::write(&bad_rc, "use_proxy = notabool\n").unwrap();
    fs::write(&good_rc, "use_proxy = off\n").unwrap();

    // 1. Missing WGETRC -> GenericError (1)
    let ctx_missing_wgetrc = RunContext::new(
        os_args(&["http://download.invalid/a"]),
        EnvSnapshot::from_pairs([("WGETRC", missing_rc.as_os_str())]),
        sbx.bin_dir().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    assert_eq!(
        resolve(&ctx_missing_wgetrc).unwrap_err().exit_code(),
        WgetExitCode::GenericError
    );

    // 2. Existing WGETRC with syntax error -> ParseError (2)
    let ctx_bad_wgetrc = RunContext::new(
        os_args(&["http://download.invalid/a"]),
        EnvSnapshot::from_pairs([("WGETRC", bad_rc.as_os_str())]),
        sbx.bin_dir().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    assert_eq!(
        resolve(&ctx_bad_wgetrc).unwrap_err().exit_code(),
        WgetExitCode::ParseError
    );

    // 3. Missing --config=FILE -> ParseError (2)
    let missing_arg = format!("--config={}", missing_rc.display());
    let ctx_missing_cfg = RunContext::new(
        os_args(&[&missing_arg, "http://download.invalid/a"]),
        EnvSnapshot::new(),
        sbx.bin_dir().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    assert_eq!(
        resolve(&ctx_missing_cfg).unwrap_err().exit_code(),
        WgetExitCode::ParseError
    );

    // 4. Invalid syntax in --config=FILE -> ParseError (2)
    let bad_arg = format!("--config={}", bad_rc.display());
    let ctx_bad_cfg = RunContext::new(
        os_args(&[&bad_arg, "http://download.invalid/a"]),
        EnvSnapshot::new(),
        sbx.bin_dir().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    assert_eq!(
        resolve(&ctx_bad_cfg).unwrap_err().exit_code(),
        WgetExitCode::ParseError
    );

    // 5. Valid --config=FILE skips both bad SYSTEM_WGETRC and missing WGETRC (matching C Wget)
    let good_arg = format!("--config={}", good_rc.display());
    let opts_good = resolve_opts(
        &[&good_arg, "http://download.invalid/a"],
        EnvSnapshot::from_pairs([
            ("SYSTEM_WGETRC", bad_rc.as_os_str()),
            ("WGETRC", missing_rc.as_os_str()),
        ]),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(opts_good.loaded_config_files, vec![good_rc]);
    assert!(!opts_good.use_proxy);
}

#[test]
fn env_case_variants_all_proxy_exclusion_and_empty_config_override() {
    let sbx = Sandbox::new("cfg-env-cases");
    let http_url = Url::parse("http://download.invalid/a").unwrap();
    let https_url = Url::parse("https://download.invalid/a").unwrap();

    // Uppercase env vars
    let o_upper = resolve_opts(
        &["--no-config", "http://download.invalid/a"],
        EnvSnapshot::from_pairs([
            ("HTTP_PROXY", "http://127.0.0.1:7001"),
            ("HTTPS_PROXY", "socks5h://127.0.0.1"),
            ("NO_PROXY", "skip.invalid"),
        ]),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(
        route_for(&http_url, &o_upper).unwrap(),
        ProxyRoute::http(ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 7001))
    );
    assert_eq!(
        route_for(&https_url, &o_upper).unwrap(),
        ProxyRoute::socks5h(ProxyEndpoint::new(ProxyScheme::Socks5h, "127.0.0.1", 1080))
    );
    assert_eq!(
        route_for(&Url::parse("http://sub.skip.invalid/a").unwrap(), &o_upper).unwrap(),
        ProxyRoute::Direct
    );

    // Lowercase env vars
    let o_lower = resolve_opts(
        &["--no-config", "http://download.invalid/a"],
        EnvSnapshot::from_pairs([
            ("http_proxy", "http://127.0.0.1:7002"),
            ("https_proxy", "socks5://127.0.0.1"),
            ("no_proxy", ".example.invalid"),
        ]),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(
        route_for(&http_url, &o_lower).unwrap(),
        ProxyRoute::http(ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 7002))
    );
    assert_eq!(
        route_for(&https_url, &o_lower).unwrap(),
        ProxyRoute::socks5(ProxyEndpoint::new(ProxyScheme::Socks5, "127.0.0.1", 1080))
    );
    assert_eq!(
        route_for(
            &Url::parse("http://sub.example.invalid/a").unwrap(),
            &o_lower
        )
        .unwrap(),
        ProxyRoute::Direct
    );
    assert_ne!(
        route_for(
            &Url::parse("http://notexample.invalid/a").unwrap(),
            &o_lower
        )
        .unwrap(),
        ProxyRoute::Direct
    );

    // ALL_PROXY / all_proxy is ignored matching C Wget 1.20.3
    let o_all_proxy = resolve_opts(
        &["--no-config", "http://download.invalid/a"],
        EnvSnapshot::from_pairs([
            ("ALL_PROXY", "socks5h://127.0.0.1:1080"),
            ("all_proxy", "http://127.0.0.1:8080"),
        ]),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(
        route_for(&http_url, &o_all_proxy).unwrap(),
        ProxyRoute::Direct
    );
    assert_eq!(
        route_for(&https_url, &o_all_proxy).unwrap(),
        ProxyRoute::Direct
    );

    // Explicit empty `-e http_proxy=` suppresses env HTTP_PROXY -> Direct
    let o_cleared = resolve_opts(
        &[
            "--no-config",
            "-e",
            "http_proxy=",
            "http://download.invalid/a",
        ],
        EnvSnapshot::from_pairs([("HTTP_PROXY", "http://127.0.0.1:7001")]),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(
        route_for(&http_url, &o_cleared).unwrap(),
        ProxyRoute::Direct
    );
}

#[test]
fn invalid_explicit_proxy_never_silently_falls_back_to_direct() {
    let sbx = Sandbox::new("cfg-invalid-proxy");
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));
    let origin = HttpTestServer::start([(
        "/payload.bin".to_string(),
        HttpResponse::ok_binary(baseline_payload()),
    )]);
    let url = origin.url("/payload.bin");

    for bad_proxy in [
        "socks4://127.0.0.1:1080",
        "ftp://127.0.0.1:21",
        "http://:badport",
        "socks5h://127.0.0.1:99999",
    ] {
        let proxy_exec = format!("http_proxy={bad_proxy}");
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-hsts",
                "-e",
                "use_proxy=on",
                "-e",
                &proxy_exec,
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(WgetExitCode::ParseError.code() as i32),
            "invalid explicit proxy {bad_proxy:?} must fail with ParseError (2), stderr={}",
            res.sanitized_stderr
        );
        assert!(res.work_files.is_empty());
    }
    assert_eq!(
        origin.request_count(),
        0,
        "origin must receive zero requests when explicit proxy is invalid"
    );
}

// ===========================================================================
// 2. LIVE end-to-end routing proof with independent loopback proxies + origin
// ===========================================================================

async fn fetch_bytes(client: &TransportClient, url: &Url, route: ProxyRoute) -> Vec<u8> {
    let mut resp = client
        .send_once(TransportRequest::get(url.clone(), route))
        .await
        .expect("transport send_once must succeed");
    assert_eq!(resp.status().as_u16(), 200);
    let mut out = Vec::new();
    resp.stream_to_writer(&mut out)
        .await
        .expect("stream response body");
    out
}

#[tokio::test]
async fn live_end_to_end_routing_proof_across_config_sources_env_cli_and_no_proxy() {
    let payload = baseline_payload();
    let expected_sha = baseline_payload_sha256();
    let origin =
        HttpTestServer::start([("/payload.bin".to_string(), HttpResponse::ok_binary(payload))]);

    // Four independent loopback proxies, each corresponding to a distinct config source:
    // - proxy_sys: SYSTEM_WGETRC (HTTP proxy)
    // - proxy_cfg: exe_dir/wget.ini (HTTP proxy)
    // - proxy_env: HTTP_PROXY env var (HTTP proxy)
    // - proxy_cli: CLI `-e http_proxy=socks5h://...` (SOCKS5H proxy forwarding download.invalid:80)
    let proxy_sys = HttpTestProxy::start(HttpProxyConfig::forward_single(
        "download.invalid",
        80,
        origin.addr(),
    ));
    let proxy_cfg = HttpTestProxy::start(HttpProxyConfig::forward_single(
        "download.invalid",
        80,
        origin.addr(),
    ));
    let proxy_env = HttpTestProxy::start(HttpProxyConfig::forward_single(
        "download.invalid",
        80,
        origin.addr(),
    ));
    let proxy_cli = Socks5TestProxy::start(Socks5Config::forward_single(
        "download.invalid",
        80,
        origin.addr(),
    ));

    let sbx = Sandbox::new("cfg-live-routing");
    let sys_rc = sbx.cfg_dir().join("system.wgetrc");
    fs::write(
        &sys_rc,
        format!("use_proxy = on\nhttp_proxy = {}\n", proxy_sys.http_url()),
    )
    .unwrap();
    fs::write(
        sbx.bin_dir().join("wget.ini"),
        format!("http_proxy = {}\n", proxy_cfg.http_url()),
    )
    .unwrap();

    let base_env = EnvSnapshot::from_pairs([
        ("SYSTEM_WGETRC", sys_rc.as_os_str()),
        ("HOME", sbx.home_dir().as_os_str()),
        (
            "HTTP_PROXY",
            OsString::from(proxy_env.http_url()).as_os_str(),
        ),
    ]);

    let target_url = Url::parse("http://download.invalid/payload.bin").unwrap();
    let direct_origin_url = Url::parse(&origin.url("/payload.bin")).unwrap();
    let client = TransportClient::new(
        TransportConfig::new()
            .with_connect_timeout(Duration::from_secs(5))
            .with_read_timeout(Duration::from_secs(5)),
    );

    // Case A: SYSTEM_WGETRC + wget.ini + HTTP_PROXY -> wget.ini (`proxy_cfg`) MUST win exclusively!
    {
        let opts = resolve_opts(
            &[target_url.as_str()],
            base_env.clone(),
            sbx.bin_dir(),
            sbx.work_dir(),
        );
        let route = route_for(&target_url, &opts).unwrap();
        let body = fetch_bytes(&client, &target_url, route).await;
        assert_eq!(sha256_hex(&body), expected_sha);

        assert_eq!(proxy_cfg.session_count(), 1, "proxy_cfg must handle Case A");
        assert_eq!(proxy_sys.session_count(), 0, "proxy_sys must get 0 hits");
        assert_eq!(proxy_env.session_count(), 0, "proxy_env must get 0 hits");
        assert_eq!(proxy_cli.sessions().len(), 0, "proxy_cli must get 0 hits");
    }

    // Case B: `--no-config` with same files + HTTP_PROXY -> env (`proxy_env`) MUST win exclusively!
    {
        let opts = resolve_opts(
            &["--no-config", target_url.as_str()],
            base_env.clone(),
            sbx.bin_dir(),
            sbx.work_dir(),
        );
        let route = route_for(&target_url, &opts).unwrap();
        let body = fetch_bytes(&client, &target_url, route).await;
        assert_eq!(sha256_hex(&body), expected_sha);

        assert_eq!(proxy_env.session_count(), 1, "proxy_env must handle Case B");
        assert_eq!(proxy_cfg.session_count(), 1, "proxy_cfg unchanged");
        assert_eq!(proxy_sys.session_count(), 0, "proxy_sys still 0");
        assert_eq!(proxy_cli.sessions().len(), 0, "proxy_cli still 0");
    }

    // Case C: `-e http_proxy=socks5h://...` overrides config & env -> `proxy_cli` wins with ATYP=0x03!
    {
        let cli_proxy_arg = format!("http_proxy={}", proxy_cli.socks5h_url());
        let opts = resolve_opts(
            &["-e", &cli_proxy_arg, target_url.as_str()],
            base_env.clone(),
            sbx.bin_dir(),
            sbx.work_dir(),
        );
        let route = route_for(&target_url, &opts).unwrap();
        let body = fetch_bytes(&client, &target_url, route).await;
        assert_eq!(sha256_hex(&body), expected_sha);

        let socks_sessions = proxy_cli.sessions();
        assert_eq!(socks_sessions.len(), 1, "proxy_cli must handle Case C");
        assert_eq!(socks_sessions[0].atyp, Some(ATYP_DOMAIN));
        assert_eq!(
            socks_sessions[0].target_host.as_deref(),
            Some("download.invalid")
        );
        assert_eq!(socks_sessions[0].target_port, Some(80));
        assert_eq!(socks_sessions[0].reply_code, Some(REP_SUCCEEDED));
        assert_eq!(proxy_cfg.session_count(), 1, "proxy_cfg unchanged");
        assert_eq!(proxy_env.session_count(), 1, "proxy_env unchanged");
        assert_eq!(proxy_sys.session_count(), 0, "proxy_sys still 0");
    }

    // Case D: `--no-proxy` bypasses ALL proxies and hits origin directly!
    {
        let origin_before = origin.request_count();
        let opts = resolve_opts(
            &["--no-proxy", direct_origin_url.as_str()],
            base_env.clone(),
            sbx.bin_dir(),
            sbx.work_dir(),
        );
        let route = route_for(&direct_origin_url, &opts).unwrap();
        assert_eq!(route, ProxyRoute::Direct);
        let body = fetch_bytes(&client, &direct_origin_url, route).await;
        assert_eq!(sha256_hex(&body), expected_sha);

        assert_eq!(origin.request_count(), origin_before + 1);
        assert_eq!(proxy_cfg.session_count(), 1);
        assert_eq!(proxy_env.session_count(), 1);
        assert_eq!(proxy_sys.session_count(), 0);
        assert_eq!(proxy_cli.sessions().len(), 1);
    }

    // Case E: Per-hop `route_for` recomputation with `no_proxy=127.0.0.1`:
    //   Hop 1 (`http://127.0.0.1:<port>/payload.bin`) -> DIRECT (matches no_proxy)
    //   Hop 2 (`http://download.invalid/payload.bin`) -> PROXIED via `proxy_cli` (no match)
    {
        let cli_proxy_arg = format!("http_proxy={}", proxy_cli.socks5h_url());
        let opts = resolve_opts(
            &[
                "-e",
                &cli_proxy_arg,
                "-e",
                "no_proxy=127.0.0.1",
                direct_origin_url.as_str(),
            ],
            base_env.clone(),
            sbx.bin_dir(),
            sbx.work_dir(),
        );

        let origin_before = origin.request_count();
        let hop1_route = route_for(&direct_origin_url, &opts).unwrap();
        assert_eq!(hop1_route, ProxyRoute::Direct);
        let body1 = fetch_bytes(&client, &direct_origin_url, hop1_route).await;
        assert_eq!(sha256_hex(&body1), expected_sha);
        assert_eq!(origin.request_count(), origin_before + 1);
        assert_eq!(proxy_cli.sessions().len(), 1, "Hop 1 must bypass proxy_cli");

        let hop2_route = route_for(&target_url, &opts).unwrap();
        let body2 = fetch_bytes(&client, &target_url, hop2_route).await;
        assert_eq!(sha256_hex(&body2), expected_sha);
        assert_eq!(proxy_cli.sessions().len(), 2, "Hop 2 must use proxy_cli");
    }

    // Case F: SYSTEM_WGETRC alone (when user config does not exist) routes through `proxy_sys`!
    {
        let empty_bin = sbx.root().join("empty_bin");
        fs::create_dir_all(&empty_bin).unwrap();
        let opts = resolve_opts(&[target_url.as_str()], base_env, &empty_bin, sbx.work_dir());
        let route = route_for(&target_url, &opts).unwrap();
        let body = fetch_bytes(&client, &target_url, route).await;
        assert_eq!(sha256_hex(&body), expected_sha);
        assert_eq!(
            proxy_sys.session_count(),
            1,
            "proxy_sys must handle request when no user config overrides SYSTEM_WGETRC"
        );
    }
}

#[tokio::test]
async fn live_proxy_credential_precedence_cli_overrides_url_userinfo_for_http_and_socks5h() {
    let payload = baseline_payload();
    let expected_sha = baseline_payload_sha256();
    let origin =
        HttpTestServer::start([("/payload.bin".to_string(), HttpResponse::ok_binary(payload))]);
    let target_url = Url::parse("http://download.invalid/payload.bin").unwrap();
    let client = TransportClient::new(
        TransportConfig::new()
            .with_connect_timeout(Duration::from_secs(5))
            .with_read_timeout(Duration::from_secs(5)),
    );

    // 1. Authenticated HTTP proxy: URL has WRONG credentials, CLI `--proxy-user`/`--proxy-password`
    //    has RIGHT credentials -> CLI credentials MUST override URL userinfo and succeed!
    let http_auth_proxy = HttpTestProxy::start(
        HttpProxyConfig::forward_single("download.invalid", 80, origin.addr())
            .with_basic_auth("cli_http_user", "CliHttp!Pass1"),
    );
    let url_with_wrong_http_creds =
        format!("http://wrong_url_user:WrongPass@{}", http_auth_proxy.addr());
    let opts_http = resolve_opts(
        &[
            "--no-config",
            "--proxy-user=cli_http_user",
            "--proxy-password=CliHttp!Pass1",
            "-e",
            &format!("http_proxy={url_with_wrong_http_creds}"),
            target_url.as_str(),
        ],
        EnvSnapshot::new(),
        Path::new(""),
        &PathBuf::new(),
    );
    let route_http = route_for(&target_url, &opts_http).unwrap();
    let body_http = fetch_bytes(&client, &target_url, route_http).await;
    assert_eq!(sha256_hex(&body_http), expected_sha);
    let http_sessions = http_auth_proxy.sessions();
    assert_eq!(http_sessions.len(), 1);
    assert_eq!(http_sessions[0].proxy_authorization_accepted, Some(true));

    // 2. Authenticated SOCKS5H proxy: URL has WRONG credentials, `-e proxy_user`/`proxy_password`
    //    has RIGHT credentials -> complete CLI credentials MUST override URL userinfo and succeed!
    let socks_auth_proxy = Socks5TestProxy::start(Socks5Config::forward_single_with_auth(
        "download.invalid",
        80,
        origin.addr(),
        "cli_socks_user",
        "CliSocks!Pass2",
    ));
    let url_with_wrong_socks_creds = format!(
        "socks5h://wrong_url_user:WrongPass@{}",
        socks_auth_proxy.addr()
    );
    let opts_socks = resolve_opts(
        &[
            "--no-config",
            "-e",
            &format!("http_proxy={url_with_wrong_socks_creds}"),
            "-e",
            "proxy_user=cli_socks_user",
            "-e",
            "proxy_password=CliSocks!Pass2",
            target_url.as_str(),
        ],
        EnvSnapshot::new(),
        Path::new(""),
        &PathBuf::new(),
    );
    let route_socks = route_for(&target_url, &opts_socks).unwrap();
    let body_socks = fetch_bytes(&client, &target_url, route_socks).await;
    assert_eq!(sha256_hex(&body_socks), expected_sha);
    let socks_sessions = socks_auth_proxy.sessions();
    assert_eq!(socks_sessions.len(), 1);
    assert!(socks_sessions[0].auth_attempted);
    assert_eq!(socks_sessions[0].auth_succeeded, Some(true));
    assert_eq!(socks_sessions[0].atyp, Some(ATYP_DOMAIN));
}
