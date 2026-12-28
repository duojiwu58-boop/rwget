#[allow(dead_code)]
mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use rwget::cli::{parse_args, CliAction, ConfigMode};
use rwget::config::{resolve, EnvSnapshot, ResolvedCommand, RunContext, Verbosity};
use rwget::error::WgetExitCode;
use rwget::run_with_context;
use support::sandbox::{Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn resolve_download(
    args: &[&str],
    env: EnvSnapshot,
    exe_dir: &Path,
    cwd: &Path,
) -> (rwget::config::Options, Vec<OsString>) {
    let ctx = RunContext::new(os_args(args), env, exe_dir.to_path_buf(), cwd.to_path_buf());
    match resolve(&ctx).expect("expected Download resolution") {
        ResolvedCommand::Download { options, urls } => (*options, urls),
        other => panic!("expected ResolvedCommand::Download, got {other:?}"),
    }
}

#[test]
fn interleaved_execute_and_cli_flags_obey_exact_last_wins_order() {
    let sbx = Sandbox::new("cli-order");

    let (opts1, _) = resolve_download(
        &[
            "--no-config",
            "-e",
            "use_proxy=off",
            "-e",
            "use_proxy=on",
            "--no-proxy",
            "-e",
            "use_proxy=on",
            "http://example.invalid/a",
        ],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert!(opts1.use_proxy, "final -e use_proxy=on must win");

    let (opts2, _) = resolve_download(
        &[
            "--no-config",
            "-e",
            "use_proxy=on",
            "--proxy=off",
            "--proxy=on",
            "-Y",
            "off",
            "http://example.invalid/a",
        ],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert!(!opts2.use_proxy, "final -Y off must win");

    let (opts3, _) = resolve_download(
        &[
            "--no-config",
            "--no-proxy",
            "--proxy",
            "http://example.invalid/a",
        ],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert!(
        opts3.use_proxy,
        "bare --proxy must enable proxy without consuming following URL"
    );

    // Repeated proxy credentials and -e overrides: last wins.
    let (opts4, _) = resolve_download(
        &[
            "--no-config",
            "--proxy-user=first_u",
            "--proxy-password=first_p",
            "-e",
            "proxy_user=second_u",
            "-e",
            "proxy_password=second_p",
            "--proxy-user",
            "third_u",
            "--proxy-passwd=third_p",
            "http://example.invalid/a",
        ],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(opts4.proxy_user.as_deref(), Some("third_u"));
    assert_eq!(
        opts4.proxy_password.as_ref().map(|s| s.as_str()),
        Some("third_p")
    );
}

#[test]
fn prescan_config_and_no_config_apply_before_all_cli_options_regardless_of_position() {
    let sbx = Sandbox::new("cli-prescan");
    let cfg_off = sbx.cfg_dir().join("off.wgetrc");
    fs::write(
        &cfg_off,
        "use_proxy = off\nhttp_proxy = http://127.0.0.1:8080\n",
    )
    .unwrap();
    let cfg_off_arg = format!("--config={}", cfg_off.display());
    let missing_arg = format!(
        "--config={}",
        sbx.cfg_dir().join("missing.wgetrc").display()
    );

    // 1. -e appears BEFORE --config, yet --config is loaded first and CLI -e overrides it!
    let (opts, _) = resolve_download(
        &[
            "-e",
            "use_proxy=on",
            "http://example.invalid/file",
            &cfg_off_arg,
        ],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert!(opts.use_proxy, "CLI -e must override pre-scanned --config");
    assert_eq!(opts.http_proxy.as_deref(), Some("http://127.0.0.1:8080"));
    assert_eq!(opts.loaded_config_files, vec![cfg_off.clone()]);

    // 2. Repeated --config: first wins (second missing file is ignored).
    let (opts_first, _) = resolve_download(
        &[&cfg_off_arg, &missing_arg, "http://example.invalid/file"],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(opts_first.loaded_config_files, vec![cfg_off.clone()]);
    assert!(!opts_first.use_proxy);

    // 3. --no-config before --config=missing: first (--no-config) wins!
    let (opts_noconf, _) = resolve_download(
        &["--no-config", &missing_arg, "http://example.invalid/file"],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert!(opts_noconf.loaded_config_files.is_empty());
    assert!(opts_noconf.use_proxy);

    // 4. --config=missing before --no-config: first (--config=missing) fails with ParseError (2)!
    let ctx_fail = RunContext::new(
        os_args(&[&missing_arg, "--no-config", "http://example.invalid/file"]),
        EnvSnapshot::new(),
        sbx.bin_dir().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    let err = resolve(&ctx_fail).unwrap_err();
    assert_eq!(err.exit_code(), WgetExitCode::ParseError);

    // 5. Option value `--no-config` after `--proxy-user` must NOT trigger NoConfig!
    let (opts_val, _) = resolve_download(
        &[
            "--proxy-user",
            "--no-config",
            &cfg_off_arg,
            "http://example.invalid/file",
        ],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(opts_val.proxy_user.as_deref(), Some("--no-config"));
    assert_eq!(opts_val.loaded_config_files, vec![cfg_off]);
}

#[test]
fn verbosity_flags_conflicts_and_special_short_options_match_c_wget() {
    let sbx = Sandbox::new("cli-verbosity");

    // -q + -v conflict -> GenericError (1)
    for conflicting in [
        vec!["--no-config", "-q", "-v", "http://example.invalid/a"],
        vec!["--no-config", "-qv", "http://example.invalid/a"],
        vec![
            "--no-config",
            "--quiet",
            "--verbose",
            "http://example.invalid/a",
        ],
    ] {
        let ctx = RunContext::new(
            os_args(&conflicting),
            EnvSnapshot::new(),
            sbx.bin_dir().to_path_buf(),
            sbx.work_dir().to_path_buf(),
        );
        let err = resolve(&ctx).unwrap_err();
        assert_eq!(
            err.exit_code(),
            WgetExitCode::GenericError,
            "expected exit 1 for {conflicting:?}"
        );
    }

    // Config `quiet = on` + CLI `-v` -> conflict (exit 1)
    let q_cfg = sbx.cfg_dir().join("quiet.rc");
    fs::write(&q_cfg, "quiet = on\n").unwrap();
    let q_cfg_arg = format!("--config={}", q_cfg.display());
    let ctx_cfg_conflict = RunContext::new(
        os_args(&[&q_cfg_arg, "-v", "http://example.invalid/a"]),
        EnvSnapshot::new(),
        sbx.bin_dir().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    assert_eq!(
        resolve(&ctx_cfg_conflict).unwrap_err().exit_code(),
        WgetExitCode::GenericError
    );

    // Non-conflicting overrides
    let (o_nv, _) = resolve_download(
        &["--no-config", "-nv", "http://example.invalid/a"],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(o_nv.verbosity, Verbosity::NoVerbose);

    let (o_q_nv, _) = resolve_download(
        &["--no-config", "-q", "-nv", "http://example.invalid/a"],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(o_q_nv.verbosity, Verbosity::Quiet);

    let (o_v_nv, _) = resolve_download(
        &["--no-config", "-v", "-nv", "http://example.invalid/a"],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(o_v_nv.verbosity, Verbosity::NoVerbose);

    let (o_q_v_nv, _) = resolve_download(
        &["--no-config", "-q", "-v", "-nv", "http://example.invalid/a"],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(o_q_v_nv.verbosity, Verbosity::Quiet);

    let (o_noq_v, _) = resolve_download(
        &[&q_cfg_arg, "--no-quiet", "-v", "http://example.invalid/a"],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(o_noq_v.verbosity, Verbosity::Verbose);

    // -nc, -nvc, --clobber=off, --no-hsts
    let (o_nvc, _) = resolve_download(
        &[
            "--no-config",
            "-nvc",
            "--no-hsts",
            "http://example.invalid/a",
        ],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert_eq!(o_nvc.verbosity, Verbosity::NoVerbose);
    assert!(o_nvc.no_clobber);
    assert!(!o_nvc.hsts);

    let (o_clobber, _) = resolve_download(
        &[
            "--no-config",
            "-nc",
            "--clobber=on",
            "http://example.invalid/a",
        ],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    assert!(!o_clobber.no_clobber);
}

#[test]
fn unknown_flags_missing_values_and_invalid_execute_exit_parse_error_two() {
    let sbx = Sandbox::new("cli-parse-errors");
    let cases: &[&[&str]] = &[
        &["--no-such-flag"],
        &["-z"],
        &["-nz"],
        &["--no-proxy=on"],
        &["--no-config=on"],
        &["--version=1"],
        &["--proxy=maybe"],
        &["--proxy=true"],
        &["-e"],
        &["--execute"],
        &["--config"],
        &["--proxy-user"],
        &["--proxy-password"],
        &["-Y"],
        &["-n"],
        &["--no-config", "-e", ""],
        &["--no-config", "-e", "# just a comment"],
        &["--no-config", "-e", "missing_equals"],
        &["--no-config", "-e", "unknown_directive=1"],
        &["--no-config", "-e", "use_proxy=true"],
        &["--no-config", "-e", "use_proxy=y"],
    ];

    for argv in cases {
        let ctx = RunContext::new(
            os_args(argv),
            EnvSnapshot::new(),
            sbx.bin_dir().to_path_buf(),
            sbx.work_dir().to_path_buf(),
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_context(&ctx, &mut out, &mut err);
        assert_eq!(
            code,
            WgetExitCode::ParseError,
            "expected ParseError (2) for {argv:?}, stderr={}",
            String::from_utf8_lossy(&err)
        );
        assert!(out.is_empty(), "stdout must be empty for {argv:?}");
        assert!(!err.is_empty(), "stderr must be non-empty for {argv:?}");
    }
}

#[test]
fn double_dash_ends_option_parsing_cleanly() {
    let parsed = parse_args(&os_args(&[
        "--no-config",
        "--",
        "--unknown-as-url",
        "--config=not-a-config",
        "-z",
    ]))
    .unwrap();

    assert_eq!(parsed.config_mode, ConfigMode::NoConfig);
    assert!(parsed.actions.is_empty());
    assert_eq!(
        parsed.urls,
        os_args(&["--unknown-as-url", "--config=not-a-config", "-z"])
    );
}

#[test]
fn unsupported_url_schemes_and_malformed_urls_fail_before_any_file_writes() {
    let sbx = Sandbox::new("cli-bad-urls");
    let exe = Path::new(env!("CARGO_BIN_EXE_wget"));

    for bad_scheme_url in ["file:///C:/Windows/win.ini", "gopher://127.0.0.1/1"] {
        let res = sbx.run_command(
            exe,
            &["--no-config", "--no-hsts", bad_scheme_url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(WgetExitCode::ProtocolError.code() as i32),
            "unsupported scheme {bad_scheme_url} must exit ProtocolError (7), stderr={}",
            res.sanitized_stderr
        );
        assert!(res.stdout.is_empty());
        assert!(!res.stderr.is_empty());
        assert!(
            res.work_files.is_empty(),
            "no files may be created for unsupported scheme {bad_scheme_url}"
        );
    }

    for malformed_url in ["http://127.0.0.1:99999/file.bin", "http://[::1/file.bin"] {
        let res = sbx.run_command(
            exe,
            &["--no-config", "--no-hsts", malformed_url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(WgetExitCode::ParseError.code() as i32),
            "malformed URL {malformed_url} must exit ParseError (2), stderr={}",
            res.sanitized_stderr
        );
        assert!(res.stdout.is_empty());
        assert!(!res.stderr.is_empty());
        assert!(
            res.work_files.is_empty(),
            "no files may be created for malformed URL {malformed_url}"
        );
    }
}

#[test]
fn debug_and_stderr_never_leak_plaintext_passwords_from_cli_or_execute() {
    let sbx = Sandbox::new("cli-redaction");
    let cli_secret = "CliSuperSecret!881";
    let url_secret = "UrlSuperSecret!992";

    // 1. ParsedCli & Options Debug redaction
    let parsed = parse_args(&os_args(&[
        "--no-config",
        "--proxy-user=alice",
        &format!("--proxy-password={cli_secret}"),
        "-e",
        &format!("http_proxy=socks5h://bob:{url_secret}@127.0.0.1:1080"),
        "-e",
        &format!("proxy_password={cli_secret}"),
        "http://example.invalid/file",
    ]))
    .unwrap();
    let parsed_dbg = format!("{parsed:?}");
    assert!(!parsed_dbg.contains(cli_secret));
    assert!(!parsed_dbg.contains(url_secret));
    assert!(parsed_dbg.contains("<redacted>"));
    assert!(parsed
        .actions
        .iter()
        .any(|a| matches!(a, CliAction::SetProxyPassword(_))));

    let (opts, _) = resolve_download(
        &[
            "--no-config",
            "--proxy-user=alice",
            &format!("--proxy-password={cli_secret}"),
            "-e",
            &format!("http_proxy=socks5h://bob:{url_secret}@127.0.0.1:1080"),
            "http://example.invalid/file",
        ],
        EnvSnapshot::new(),
        sbx.bin_dir(),
        sbx.work_dir(),
    );
    let opts_dbg = format!("{opts:?}");
    assert!(!opts_dbg.contains(cli_secret));
    assert!(!opts_dbg.contains(url_secret));

    // 2. Stderr redaction on invalid proxy URL with embedded credentials + CLI password
    let ctx_bad_proxy = RunContext::new(
        os_args(&[
            "--no-config",
            "--proxy-user=alice",
            &format!("--proxy-password={cli_secret}"),
            "-e",
            &format!("http_proxy=socks4://bob:{url_secret}@127.0.0.1:1080"),
            "http://example.invalid/file",
        ]),
        EnvSnapshot::new(),
        sbx.bin_dir().to_path_buf(),
        sbx.work_dir().to_path_buf(),
    );
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_with_context(&ctx_bad_proxy, &mut out, &mut err);
    assert_eq!(code, WgetExitCode::ParseError);
    let stderr = String::from_utf8(err).expect("utf-8 stderr");
    assert!(
        !stderr.contains(cli_secret),
        "stderr leaked cli secret: {stderr}"
    );
    assert!(
        !stderr.contains(url_secret),
        "stderr leaked url proxy secret: {stderr}"
    );
    assert!(stderr.contains("<redacted>"));

    // 3. Stderr redaction on invalid -e syntax containing a password-like secret
    let ctx_bad_exec = RunContext::new(
        os_args(&[
            "--no-config",
            "-e",
            &format!("socks4://bob:{url_secret}@127.0.0.1:1080"),
        ]),
        EnvSnapshot::new(),
        PathBuf::new(),
        PathBuf::new(),
    );
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let code2 = run_with_context(&ctx_bad_exec, &mut out2, &mut err2);
    assert_eq!(code2, WgetExitCode::ParseError);
    let stderr2 = String::from_utf8(err2).expect("utf-8 stderr");
    assert!(
        !stderr2.contains(url_secret),
        "stderr leaked secret in bad -e: {stderr2}"
    );
}
