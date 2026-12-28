//! M7a integration tests: offline loopback FTP & FTPS engine, passive/active mode,
//! auth & redaction, Unix & DOS directory listings, globbing & security filtering,
//! safe `-c` resume, explicit/implicit FTPS with ephemeral `rcgen` CAs and TLS session
//! resumption, HTTP forward proxy + SOCKS5/5H rejection, and frozen M7a fixtures.

#[allow(dead_code)]
mod support;

use std::fs;
use std::path::Path;
use std::time::SystemTime;

use url::Url;

use rwget::config::Options;
use rwget::download::download_url;
use rwget::error::WgetExitCode;
use rwget::tls::TlsConfig;
use rwget::transport::{TransportClient, TransportConfig};

use support::fixture::{load_all_m7a_fixtures, load_m7a_fixture, validate_fixture};
use support::ftp::{
    unix_secs, utc_time, write_file_with_mtime, FtpAuthPolicy, FtpServerConfig, FtpTestCerts,
    FtpTestServer, FtpTlsMode,
};
use support::http::{HttpResponse, HttpTestServer};
use support::sandbox::{require_reference_wget, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};
use support::sha256::{
    baseline_payload, baseline_payload_sha256, sha256_file, sha256_hex, BASELINE_PAYLOAD_LEN,
};
use support::socks5::{Socks5Config, Socks5TestProxy};

fn wget_exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_wget"))
}

// ===========================================================================
// 1. Passive Mode (PASV / EPSV), Output Options, Spider & Missing File
// ===========================================================================

#[test]
fn ftp_pasv_binary_download_output_modes_spider_and_missing_file() {
    let payload = baseline_payload();
    let expected_sha = baseline_payload_sha256();
    let server = FtpTestServer::start(FtpServerConfig::new([(
        "/pub/payload.bin".to_string(),
        payload.clone(),
    )]));
    let url = server.ftp_url("/pub/payload.bin");

    // 1a. Default passive download via `wget.exe` subprocess
    let sbx = Sandbox::new("ftp-pasv-basic");
    let res = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert!(res.stdout.is_empty());
    assert_eq!(res.work_files, vec!["payload.bin"]);
    assert_eq!(
        sha256_file(&sbx.work_dir().join("payload.bin")).unwrap(),
        expected_sha
    );
    let rec = server.record();
    assert!(rec.pasv_count >= 1);
    assert_eq!(rec.port_count, 0);

    // 1b. `-O custom.bin`
    let sbx_o = Sandbox::new("ftp-output-file");
    let res_o = sbx_o.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-O", "custom.bin", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_o.exit_code,
        Some(0),
        "stderr: {}",
        res_o.sanitized_stderr
    );
    assert_eq!(res_o.work_files, vec!["custom.bin"]);
    assert_eq!(
        sha256_file(&sbx_o.work_dir().join("custom.bin")).unwrap(),
        expected_sha
    );

    // 1c. `-O -` raw binary stdout
    let sbx_stdout = Sandbox::new("ftp-output-stdout");
    let res_stdout = sbx_stdout.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-q", "-O", "-", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_stdout.exit_code, Some(0));
    assert_eq!(res_stdout.stdout, payload);
    assert!(res_stdout.work_files.is_empty());

    // 1d. `-P nested/dir`
    let sbx_p = Sandbox::new("ftp-dir-prefix");
    let res_p = sbx_p.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-P", "nested/dir", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_p.exit_code,
        Some(0),
        "stderr: {}",
        res_p.sanitized_stderr
    );
    assert_eq!(
        sha256_file(&sbx_p.work_dir().join("nested/dir/payload.bin")).unwrap(),
        expected_sha
    );

    // 1e. `-nc` skips existing file without hitting server
    let before_conns = server.record().connection_count;
    let sbx_nc = Sandbox::new("ftp-no-clobber");
    fs::write(sbx_nc.work_dir().join("payload.bin"), b"keep-existing").unwrap();
    let res_nc = sbx_nc.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-nc", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_nc.exit_code, Some(0));
    assert_eq!(
        fs::read(sbx_nc.work_dir().join("payload.bin")).unwrap(),
        b"keep-existing"
    );
    assert_eq!(server.record().connection_count, before_conns);

    // 1f. `--spider` existing (exit 0, zero files) and missing (exit 8, zero files)
    let sbx_spider = Sandbox::new("ftp-spider");
    let res_spider_ok = sbx_spider.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "--spider", &url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_spider_ok.exit_code, Some(0));
    assert!(res_spider_ok.work_files.is_empty());

    let missing_url = server.ftp_url("/pub/does-not-exist.bin");
    let res_spider_404 = sbx_spider.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "--spider", &missing_url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_spider_404.exit_code, Some(8));
    assert!(res_spider_404.work_files.is_empty());

    // 1g. `--spider` falls back to `LIST` when server does not support `SIZE`
    let no_size_server = FtpTestServer::start(
        FtpServerConfig::new([("/pub/payload.bin".to_string(), payload.clone())])
            .with_allow_size(false),
    );
    let sbx_nosize = Sandbox::new("ftp-spider-nosize");
    let res_nosize_ok = sbx_nosize.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--spider",
            &no_size_server.ftp_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_nosize_ok.exit_code, Some(0));
    assert!(res_nosize_ok.work_files.is_empty());
    let res_nosize_miss = sbx_nosize.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--spider",
            &no_size_server.ftp_url("/pub/absent.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_nosize_miss.exit_code, Some(8));

    // 1h. Multi-URL `-O combined.bin` mixing HTTP and FTP URLs
    let http_part = b"HTTP-PART-".to_vec();
    let http_origin = HttpTestServer::start([(
        "/part1".to_string(),
        HttpResponse::ok_binary(http_part.clone()),
    )]);
    let sbx_mix = Sandbox::new("ftp-http-multi-concat");
    let res_mix = sbx_mix.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-O",
            "combined.bin",
            &http_origin.url("/part1"),
            &url,
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_mix.exit_code,
        Some(0),
        "stderr: {}",
        res_mix.sanitized_stderr
    );
    let mut expected_combined = http_part;
    expected_combined.extend_from_slice(&payload);
    assert_eq!(
        fs::read(sbx_mix.work_dir().join("combined.bin")).unwrap(),
        expected_combined
    );

    // 1i. Direct 550 missing file -> exit 8, zero files written
    let sbx_550 = Sandbox::new("ftp-missing-550");
    let res_550 = sbx_550.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &missing_url],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_550.exit_code, Some(8));
    assert!(res_550.stdout.is_empty());
    assert!(res_550.work_files.is_empty());
}

#[tokio::test]
async fn ftp_library_download_and_epsv_and_invalid_pasv_never_fall_back_to_port() {
    let payload = baseline_payload();

    // Library download + PASV disabled -> falls back to EPSV (still passive, zero PORT!).
    let epsv_server = FtpTestServer::start(
        FtpServerConfig::new([("/pub/payload.bin".to_string(), payload.clone())])
            .with_allow_pasv(false),
    );
    let sbx = Sandbox::new("ftp-lib-epsv");
    let client = TransportClient::new(TransportConfig::new().with_tls(TlsConfig::new()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let outcome = download_url(
        &client,
        &Options::default(),
        Url::parse(&epsv_server.ftp_url("/pub/payload.bin")).unwrap(),
        sbx.work_dir(),
        &mut out,
        &mut err,
    )
    .await
    .expect("EPSV download must succeed");
    assert_eq!(outcome.bytes_written, BASELINE_PAYLOAD_LEN as u64);
    assert_eq!(
        sha256_file(&sbx.work_dir().join("payload.bin")).unwrap(),
        baseline_payload_sha256()
    );
    let epsv_rec = epsv_server.record();
    assert_eq!(epsv_rec.epsv_count, 1);
    assert_eq!(
        epsv_rec.port_count, 0,
        "passive mode must NEVER fall back to PORT"
    );

    // Malformed `227` PASV response -> NetworkError (4), zero PORT commands!
    let bad_pasv_server = FtpTestServer::start(
        FtpServerConfig::new([("/pub/payload.bin".to_string(), payload)])
            .with_bad_pasv_reply("227 Entering Passive Mode (127,0,0,1,0,0)."),
    );
    let sbx_bad = Sandbox::new("ftp-bad-pasv");
    let opts_t1 = Options {
        tries: 1,
        ..Options::default()
    };
    let err_res = download_url(
        &client,
        &opts_t1,
        Url::parse(&bad_pasv_server.ftp_url("/pub/payload.bin")).unwrap(),
        sbx_bad.work_dir(),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err_res.exit_code(), WgetExitCode::NetworkError);
    assert_eq!(bad_pasv_server.record().port_count, 0);
}

// ===========================================================================
// 2. Active Mode (`--no-passive-ftp`)
// ===========================================================================

#[test]
fn ftp_active_mode_uses_port_and_downloads_payload_verbatim() {
    let server = FtpTestServer::start(FtpServerConfig::new([(
        "/pub/payload.bin".to_string(),
        baseline_payload(),
    )]));
    let sbx = Sandbox::new("ftp-active-port");
    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-passive-ftp",
            &server.ftp_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert_eq!(res.work_files, vec!["payload.bin"]);
    assert_eq!(
        sha256_file(&sbx.work_dir().join("payload.bin")).unwrap(),
        baseline_payload_sha256()
    );
    let rec = server.record();
    assert_eq!(rec.port_count, 1);
    assert_eq!(rec.pasv_count, 0);
}

// ===========================================================================
// 3. Authentication & Zero Password Leakage
// ===========================================================================

#[test]
fn ftp_authentication_precedence_and_wrong_creds_exit_6_without_leaking_password() {
    let secret = "Sup3rFtpPass!2026";
    let wrong_secret = "WrongFtpSecret!999";
    let server = FtpTestServer::start(
        FtpServerConfig::new([("/secret.bin".to_string(), baseline_payload())]).with_auth(
            FtpAuthPolicy::RequireCredentials {
                user: "alice".to_string(),
                pass: secret.to_string(),
            },
        ),
    );
    let url = server.ftp_url("/secret.bin");

    // 3a. `--ftp-user` + `--ftp-password`
    let sbx_ftp = Sandbox::new("ftp-auth-ftp-flags");
    let res = sbx_ftp.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ftp-user=alice",
            &format!("--ftp-password={secret}"),
            &url,
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert!(!String::from_utf8_lossy(&res.stderr).contains(secret));
    assert!(!String::from_utf8_lossy(&res.stdout).contains(secret));
    assert_eq!(
        sha256_file(&sbx_ftp.work_dir().join("secret.bin")).unwrap(),
        baseline_payload_sha256()
    );

    // 3b. `--user` + `--password`
    let sbx_gen = Sandbox::new("ftp-auth-generic-flags");
    let res_gen = sbx_gen.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--user=alice",
            &format!("--password={secret}"),
            &url,
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_gen.exit_code, Some(0));

    // 3c. URL-embedded credentials
    let url_creds = format!("ftp://alice:{secret}@{}/secret.bin", server.addr());
    let sbx_url = Sandbox::new("ftp-auth-url");
    let res_url = sbx_url.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &url_creds],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_url.exit_code, Some(0));
    assert!(!String::from_utf8_lossy(&res_url.stderr).contains(secret));

    // 3d. Wrong password -> exit 6 (`AuthError`), ZERO retries, ZERO password leak!
    let before = server.record().connection_count;
    let sbx_bad = Sandbox::new("ftp-auth-fail");
    let res_bad = sbx_bad.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-t",
            "3",
            "--ftp-user=alice",
            &format!("--ftp-password={wrong_secret}"),
            &url,
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_bad.exit_code, Some(6));
    assert!(res_bad.work_files.is_empty());
    assert!(!String::from_utf8_lossy(&res_bad.stderr).contains(wrong_secret));
    assert!(!String::from_utf8_lossy(&res_bad.stdout).contains(wrong_secret));
    assert_eq!(
        server.record().connection_count - before,
        1,
        "AuthError (530) must NEVER retry"
    );
}

// ===========================================================================
// 4. Directory Listings (Unix & DOS), HTML Index, `--no-remove-listing`
// ===========================================================================

#[test]
fn ftp_directory_listing_unix_and_dos_html_index_and_remove_listing_flag() {
    let unix_listing = concat!(
        "total 16\r\n",
        "-rw-r--r-- 1 ftp ftp 4096 Dec 28 02:24 alpha.bin\r\n",
        "drwxr-xr-x 2 ftp ftp 4096 Dec 28 02:24 docs\r\n",
        "-rw-r--r-- 1 ftp ftp   99 Dec 28 02:24 ../evil.bin\r\n",
    );
    let dos_listing = concat!(
        "12-28-26  02:24AM                 1024 report.dat\r\n",
        "12-28-26  02:25AM       <DIR>          archive\r\n",
    );

    let server = FtpTestServer::start(
        FtpServerConfig::new([])
            .with_listing("/unixdir", unix_listing)
            .with_listing("/dosdir", dos_listing),
    );

    // 4a. Default (`remove_listing == true`): produces `index.html` ONLY, no `.listing`!
    let sbx_default = Sandbox::new("ftp-dir-default");
    let res_def = sbx_default.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &server.ftp_url("/unixdir/")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_def.exit_code,
        Some(0),
        "stderr: {}",
        res_def.sanitized_stderr
    );
    assert_eq!(res_def.work_files, vec!["index.html"]);
    let html = fs::read_to_string(sbx_default.work_dir().join("index.html")).unwrap();
    assert!(html.contains("alpha.bin"));
    assert!(html.contains("docs/"));
    assert!(
        !html.contains("evil.bin"),
        "unsafe traversal entry must be excluded"
    );

    // 4b. `--no-remove-listing` keeps `.listing` alongside `index.html` (DOS listing)
    let sbx_keep = Sandbox::new("ftp-dir-keep-listing");
    let res_keep = sbx_keep.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-remove-listing",
            &server.ftp_url("/dosdir/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_keep.exit_code,
        Some(0),
        "stderr: {}",
        res_keep.sanitized_stderr
    );
    assert_eq!(res_keep.work_files, vec![".listing", "index.html"]);
    let kept_listing = fs::read_to_string(sbx_keep.work_dir().join(".listing")).unwrap();
    assert!(kept_listing.contains("report.dat"));
    let dos_html = fs::read_to_string(sbx_keep.work_dir().join("index.html")).unwrap();
    assert!(dos_html.contains("report.dat"));
    assert!(dos_html.contains("archive/"));
}

// ===========================================================================
// 5. Globbing, `--no-glob`, `--retr-symlinks`, `--preserve-permissions`
// ===========================================================================

#[test]
fn ftp_globbing_no_glob_retr_symlinks_and_preserve_permissions() {
    let bin_a = b"ALPHA-BIN-PAYLOAD".to_vec();
    let bin_ro = b"READONLY-BIN-PAYLOAD".to_vec();
    let sym_data = b"SYMLINK-TARGET-PAYLOAD".to_vec();
    let txt_other = b"SHOULD-NOT-MATCH-GLOB".to_vec();
    let literal_star = b"LITERAL-ASTERISK-FILE".to_vec();

    let listing = concat!(
        "-rw-r--r-- 1 ftp ftp 17 Dec 28 02:24 a.bin\r\n",
        "-r--r--r-- 1 ftp ftp 20 Dec 28 02:24 ro.bin\r\n",
        "lrwxrwxrwx 1 ftp ftp 22 Dec 28 02:24 link.bin -> real.bin\r\n",
        "-rw-r--r-- 1 ftp ftp 21 Dec 28 02:24 notes.txt\r\n",
        "-rw-r--r-- 1 ftp ftp 99 Dec 28 02:24 ../escape.bin\r\n",
    );

    let server = FtpTestServer::start(
        FtpServerConfig::new([
            ("/pub/a.bin".to_string(), bin_a.clone()),
            ("/pub/ro.bin".to_string(), bin_ro.clone()),
            ("/pub/link.bin".to_string(), sym_data.clone()),
            ("/pub/notes.txt".to_string(), txt_other),
            ("/pub/*.bin".to_string(), literal_star.clone()),
        ])
        .with_listing("/pub", listing),
    );

    // 5a. Default glob (`--retr-symlinks` on + `--preserve-permissions`):
    //     downloads `a.bin`, `ro.bin` (marked read-only!), `link.bin`; ignores `notes.txt` & `../escape.bin`.
    let sbx_glob = Sandbox::new("ftp-glob-default");
    let res = sbx_glob.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--preserve-permissions",
            &server.ftp_url("/pub/*.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert_eq!(res.work_files, vec!["a.bin", "link.bin", "ro.bin"]);
    assert_eq!(fs::read(sbx_glob.work_dir().join("a.bin")).unwrap(), bin_a);
    assert_eq!(
        fs::read(sbx_glob.work_dir().join("ro.bin")).unwrap(),
        bin_ro
    );
    assert_eq!(
        fs::read(sbx_glob.work_dir().join("link.bin")).unwrap(),
        sym_data
    );
    assert!(
        !sbx_glob.root().join("escape.bin").exists(),
        "../escape.bin must NEVER be written outside work dir"
    );

    // Check `--preserve-permissions`: `ro.bin` (`-r--r--r--`, no owner write) is read-only;
    // `a.bin` (`-rw-r--r--`) remains writable.
    let ro_path = sbx_glob.work_dir().join("ro.bin");
    let ro_meta = fs::metadata(&ro_path).unwrap();
    assert!(
        ro_meta.permissions().readonly(),
        "ro.bin (0444) must be marked read-only under --preserve-permissions"
    );
    assert!(!fs::metadata(sbx_glob.work_dir().join("a.bin"))
        .unwrap()
        .permissions()
        .readonly());
    // Clear read-only before Sandbox Drop so Windows remove_dir_all succeeds cleanly.
    let mut ro_perms = ro_meta.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    ro_perms.set_readonly(false);
    fs::set_permissions(&ro_path, ro_perms).unwrap();

    // 5b. `--no-retr-symlinks` skips `link.bin` safely (no Windows symlink created).
    let sbx_nosym = Sandbox::new("ftp-glob-nosym");
    let res_nosym = sbx_nosym.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-retr-symlinks",
            &server.ftp_url("/pub/*.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_nosym.exit_code,
        Some(0),
        "stderr: {}",
        res_nosym.sanitized_stderr
    );
    assert_eq!(res_nosym.work_files, vec!["a.bin", "ro.bin"]);

    // 5c. `--no-glob` sends literal `RETR *.bin` (save with `-O literal.bin` since `*` is sanitized on Windows)
    let sbx_noglob = Sandbox::new("ftp-no-glob");
    let res_noglob = sbx_noglob.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-glob",
            "-O",
            "literal.bin",
            &server.ftp_url("/pub/*.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_noglob.exit_code,
        Some(0),
        "stderr: {}",
        res_noglob.sanitized_stderr
    );
    assert_eq!(
        fs::read(sbx_noglob.work_dir().join("literal.bin")).unwrap(),
        literal_star
    );
    assert!(server
        .record()
        .retr_targets
        .iter()
        .any(|t| t == "/pub/*.bin"));

    // 5d. Glob with `-O combined_glob.bin` concatenates matching files and leaves zero temp files
    let sbx_glob_o = Sandbox::new("ftp-glob-concat");
    let res_glob_o = sbx_glob_o.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-retr-symlinks",
            "-O",
            "combined_glob.bin",
            &server.ftp_url("/pub/*.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_glob_o.exit_code,
        Some(0),
        "stderr: {}",
        res_glob_o.sanitized_stderr
    );
    assert_eq!(res_glob_o.work_files, vec!["combined_glob.bin"]);
    let mut expected_concat = bin_a;
    expected_concat.extend_from_slice(&bin_ro);
    assert_eq!(
        fs::read(sbx_glob_o.work_dir().join("combined_glob.bin")).unwrap(),
        expected_concat
    );
}

// ===========================================================================
// 6. Resume (`-c`): Truncation + Sidecar, REST Rejected, Already Complete
// ===========================================================================

#[test]
fn ftp_resume_truncation_sidecar_rest_rejected_and_already_complete() {
    let payload = baseline_payload();
    let expected_sha = baseline_payload_sha256();
    let secret = "ResumeSecretPwd!42";

    // 6a. Truncation on run 1 -> `.rwget.part` & `.rwget.state` (zero passwords!) -> run 2 sends `REST 1536`!
    let server = FtpTestServer::start(
        FtpServerConfig::new([("/pub/payload.bin".to_string(), payload.clone())])
            .with_auth(FtpAuthPolicy::RequireCredentials {
                user: "alice".to_string(),
                pass: secret.to_string(),
            })
            .with_truncate_schedule([Some(1536), None]),
    );
    let url_with_creds = format!("ftp://alice:{secret}@{}/pub/payload.bin", server.addr());

    let sbx = Sandbox::new("ftp-resume-trunc");
    let run1 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url_with_creds],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        run1.exit_code,
        Some(4),
        "truncated transfer must exit NetworkError (4)"
    );
    assert!(!sbx.work_dir().join("payload.bin").exists());
    let part_path = sbx.work_dir().join("payload.bin.rwget.part");
    let state_path = sbx.work_dir().join("payload.bin.rwget.state");
    assert_eq!(fs::metadata(&part_path).unwrap().len(), 1536);
    let state_text = fs::read_to_string(&state_path).unwrap();
    assert!(
        !state_text.contains(secret),
        ".rwget.state must NEVER store plaintext password: {state_text}"
    );
    assert!(state_text.contains("bytes_written=1536"));

    let run2 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", &url_with_creds],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(run2.exit_code, Some(0), "stderr: {}", run2.sanitized_stderr);
    assert_eq!(run2.work_files, vec!["payload.bin"]);
    assert_eq!(
        sha256_file(&sbx.work_dir().join("payload.bin")).unwrap(),
        expected_sha
    );
    assert_eq!(server.record().rest_offsets, vec![1536]);

    // 6b. Already complete (`SIZE == N`) commits / exits 0 without sending RETR!
    let retr_before = server.record().retr_targets.len();
    let run3 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", &url_with_creds],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(run3.exit_code, Some(0), "stderr: {}", run3.sanitized_stderr);
    assert_eq!(
        server.record().retr_targets.len(),
        retr_before,
        "already-complete -c must not re-download file"
    );
    assert_eq!(
        sha256_file(&sbx.work_dir().join("payload.bin")).unwrap(),
        expected_sha
    );

    // 6c. Server rejects `REST` (502) -> cleanly falls back to byte 0 without duplicating bytes!
    let no_rest_server = FtpTestServer::start(
        FtpServerConfig::new([("/pub/payload.bin".to_string(), payload.clone())])
            .with_allow_rest(false),
    );
    let sbx_norest = Sandbox::new("ftp-resume-norest");
    fs::write(sbx_norest.work_dir().join("payload.bin"), &payload[..1000]).unwrap();
    let run_norest = sbx_norest.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-c",
            &no_rest_server.ftp_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        run_norest.exit_code,
        Some(0),
        "stderr: {}",
        run_norest.sanitized_stderr
    );
    let final_bytes = fs::read(sbx_norest.work_dir().join("payload.bin")).unwrap();
    assert_eq!(final_bytes.len(), BASELINE_PAYLOAD_LEN);
    assert_eq!(sha256_hex(&final_bytes), expected_sha);

    // 6d. Oversized local file (local bytes > remote SIZE) under `-c`:
    //     MUST exit 8 (ServerError), preserve original file untouched, and send zero REST/RETR!
    let oversized_server = FtpTestServer::start(FtpServerConfig::new([(
        "/pub/payload.bin".to_string(),
        payload.clone(),
    )]));
    let sbx_over = Sandbox::new("ftp-resume-oversized");
    let mut oversized_local = payload;
    oversized_local.extend_from_slice(&[0xEE; 256]);
    let over_path = sbx_over.work_dir().join("payload.bin");
    fs::write(&over_path, &oversized_local).unwrap();

    let run_over = sbx_over.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-c",
            &oversized_server.ftp_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        run_over.exit_code,
        Some(8),
        "oversized local file under -c must exit 8, stderr={}",
        run_over.sanitized_stderr
    );
    assert!(
        run_over.sanitized_stderr.contains("without -c"),
        "expected guidance to remove file or retry without -c: {}",
        run_over.sanitized_stderr
    );
    assert_eq!(
        fs::read(&over_path).unwrap(),
        oversized_local,
        "oversized local file must be preserved byte-identical"
    );
    let over_rec = oversized_server.record();
    assert!(
        over_rec.rest_offsets.is_empty(),
        "must not send REST past remote EOF"
    );
    assert!(
        over_rec.retr_targets.is_empty(),
        "must not send RETR when local file exceeds remote SIZE"
    );
}

// ===========================================================================
// 7. FTPS: Explicit AUTH TLS, Verification, Clear Data, Session Resumption,
//          Fallback to FTP, and Implicit FTPS
// ===========================================================================

#[test]
fn ftps_explicit_verification_resumption_clear_data_fallback_and_implicit() {
    let certs = FtpTestCerts::generate();
    let payload = baseline_payload();
    let expected_sha = baseline_payload_sha256();

    // 7a. Explicit FTPS (`AUTH TLS` + `PROT P` + TLS session resumption required by server)
    let explicit_server = FtpTestServer::start(
        FtpServerConfig::new([("/pub/payload.bin".to_string(), payload.clone())]).with_tls(
            FtpTlsMode::ExplicitTls {
                acceptor: certs.valid_loopback_acceptor.clone(),
                require_data_resumption: true,
            },
        ),
    );
    let explicit_url = explicit_server.ftps_url("/pub/payload.bin");

    // Write ephemeral Test CA PEM into sandbox cfg dir
    let sbx_ok = Sandbox::new("ftps-explicit-ok");
    let ca_file = sbx_ok.cfg_dir().join("test-ca.pem");
    fs::write(&ca_file, &certs.trusted_ca_pem).unwrap();

    let res_ok = sbx_ok.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate",
            ca_file.to_str().unwrap(),
            &explicit_url,
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_ok.exit_code,
        Some(0),
        "stderr: {}",
        res_ok.sanitized_stderr
    );
    assert_eq!(
        sha256_file(&sbx_ok.work_dir().join("payload.bin")).unwrap(),
        expected_sha
    );
    let rec_ok = explicit_server.record();
    assert_eq!(
        rec_ok.data_tls_resumed,
        vec![true],
        "expected default --ftps-resume-ssl to resume TLS session on data channel"
    );
    assert_eq!(rec_ok.data_plain_transfers, 0);

    // 7b. `--no-ftps-resume-ssl` forces fresh full TLS handshake on data channel
    //     and is rejected by the strict resumption-requiring server (exit 8).
    let sbx_strict_reject = Sandbox::new("ftps-strict-no-resume-reject");
    let ca_strict = sbx_strict_reject.cfg_dir().join("test-ca.pem");
    fs::write(&ca_strict, &certs.trusted_ca_pem).unwrap();
    let res_strict_reject = sbx_strict_reject.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-ftps-resume-ssl",
            "--ca-certificate",
            ca_strict.to_str().unwrap(),
            &explicit_url,
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_strict_reject.exit_code, Some(8));
    assert!(res_strict_reject.work_files.is_empty());

    let non_strict_server = FtpTestServer::start(
        FtpServerConfig::new([("/pub/payload.bin".to_string(), payload.clone())]).with_tls(
            FtpTlsMode::ExplicitTls {
                acceptor: certs.valid_loopback_acceptor.clone(),
                require_data_resumption: false,
            },
        ),
    );
    let sbx_noresume = Sandbox::new("ftps-no-resume-ssl");
    let ca_noresume = sbx_noresume.cfg_dir().join("test-ca.pem");
    fs::write(&ca_noresume, &certs.trusted_ca_pem).unwrap();
    let res_noresume = sbx_noresume.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-ftps-resume-ssl",
            "--ca-certificate",
            ca_noresume.to_str().unwrap(),
            &non_strict_server.ftps_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_noresume.exit_code,
        Some(0),
        "stderr: {}",
        res_noresume.sanitized_stderr
    );
    assert_eq!(
        non_strict_server.record().data_tls_resumed,
        vec![false],
        "--no-ftps-resume-ssl must perform a fresh full TLS handshake on data channel"
    );

    // 7c. `--ftps-clear-data-connection` sends `PROT C` and keeps data channel plaintext
    let sbx_clear = Sandbox::new("ftps-clear-data");
    let ca_clear = sbx_clear.cfg_dir().join("test-ca.pem");
    fs::write(&ca_clear, &certs.trusted_ca_pem).unwrap();
    let res_clear = sbx_clear.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ftps-clear-data-connection",
            "--ca-certificate",
            ca_clear.to_str().unwrap(),
            &non_strict_server.ftps_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_clear.exit_code,
        Some(0),
        "stderr: {}",
        res_clear.sanitized_stderr
    );
    let clear_rec = non_strict_server.record();
    assert!(clear_rec.commands.iter().any(|c| c == "PROT C"));
    assert_eq!(clear_rec.data_plain_transfers, 1);

    // 7d. Unknown CA and hostname mismatch MUST fail with exit 5 (`SslVerifyError`),
    //     and `--no-check-certificate` explicitly overrides.
    let untrusted_server = FtpTestServer::start(
        FtpServerConfig::new([("/pub/payload.bin".to_string(), payload.clone())]).with_tls(
            FtpTlsMode::ExplicitTls {
                acceptor: certs.untrusted_ca_acceptor.clone(),
                require_data_resumption: false,
            },
        ),
    );
    let sbx_untrusted = Sandbox::new("ftps-untrusted-ca");
    let ca_untrusted = sbx_untrusted.cfg_dir().join("test-ca.pem");
    fs::write(&ca_untrusted, &certs.trusted_ca_pem).unwrap();
    let res_untrusted = sbx_untrusted.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate",
            ca_untrusted.to_str().unwrap(),
            &untrusted_server.ftps_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_untrusted.exit_code, Some(5));
    assert!(res_untrusted.work_files.is_empty());

    let wrong_host_server = FtpTestServer::start(
        FtpServerConfig::new([("/pub/payload.bin".to_string(), payload.clone())]).with_tls(
            FtpTlsMode::ExplicitTls {
                acceptor: certs.wrong_host_acceptor.clone(),
                require_data_resumption: false,
            },
        ),
    );
    let res_wrong_host = sbx_untrusted.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ca-certificate",
            ca_untrusted.to_str().unwrap(),
            &wrong_host_server.ftps_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_wrong_host.exit_code, Some(5));
    assert!(res_wrong_host.work_files.is_empty());

    // Explicit `--no-check-certificate` succeeds against untrusted CA
    let sbx_insecure = Sandbox::new("ftps-no-check-cert");
    let res_insecure = sbx_insecure.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--no-check-certificate",
            &untrusted_server.ftps_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_insecure.exit_code,
        Some(0),
        "stderr: {}",
        res_insecure.sanitized_stderr
    );
    assert_eq!(
        sha256_file(&sbx_insecure.work_dir().join("payload.bin")).unwrap(),
        expected_sha
    );

    // 7e. Server rejects `AUTH TLS`: fails with exit 7 by default, succeeds with `--ftps-fallback-to-ftp`
    let plain_server = FtpTestServer::start(FtpServerConfig::new([(
        "/pub/payload.bin".to_string(),
        payload.clone(),
    )]));
    let sbx_fb = Sandbox::new("ftps-fallback");
    let res_no_fb = sbx_fb.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            &plain_server.ftps_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_no_fb.exit_code, Some(7));
    assert!(res_no_fb.work_files.is_empty());

    let res_with_fb = sbx_fb.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ftps-fallback-to-ftp",
            &plain_server.ftps_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_with_fb.exit_code,
        Some(0),
        "stderr: {}",
        res_with_fb.sanitized_stderr
    );
    assert!(res_with_fb.sanitized_stderr.contains("Falling back to FTP"));
    assert_eq!(
        sha256_file(&sbx_fb.work_dir().join("payload.bin")).unwrap(),
        expected_sha
    );

    // 7f. Implicit FTPS (`--ftps-implicit`): immediate TLS before `220` greeting
    let implicit_server = FtpTestServer::start(
        FtpServerConfig::new([("/pub/payload.bin".to_string(), payload)]).with_tls(
            FtpTlsMode::ImplicitTls {
                acceptor: certs.valid_loopback_acceptor.clone(),
            },
        ),
    );
    let sbx_imp = Sandbox::new("ftps-implicit");
    let ca_imp = sbx_imp.cfg_dir().join("test-ca.pem");
    fs::write(&ca_imp, &certs.trusted_ca_pem).unwrap();
    let res_imp = sbx_imp.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--ftps-implicit",
            "--ca-certificate",
            ca_imp.to_str().unwrap(),
            &implicit_server.ftps_url("/pub/payload.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_imp.exit_code,
        Some(0),
        "stderr: {}",
        res_imp.sanitized_stderr
    );
    assert_eq!(
        sha256_file(&sbx_imp.work_dir().join("payload.bin")).unwrap(),
        expected_sha
    );
    assert!(
        !implicit_server
            .record()
            .commands
            .iter()
            .any(|c| c.starts_with("AUTH")),
        "implicit FTPS must NOT send AUTH TLS"
    );
}

// ===========================================================================
// 8. Proxy Handling: SOCKS5/5H Rejection, HTTP Forward Proxy, FTPS_PROXY, no_proxy
// ===========================================================================

#[test]
fn ftp_and_ftps_reject_socks5_and_support_http_proxy_ftps_proxy_and_no_proxy() {
    let payload = baseline_payload();
    let expected_sha = baseline_payload_sha256();
    let ftp_origin = FtpTestServer::start(FtpServerConfig::new([(
        "/pub/payload.bin".to_string(),
        payload.clone(),
    )]));
    let socks_proxy = Socks5TestProxy::start(Socks5Config::forward_single(
        "127.0.0.1",
        ftp_origin.addr().port(),
        ftp_origin.addr(),
    ));

    // 8a. `ftp://` and `ftps://` with `socks5://` and `socks5h://` -> exit 8, ZERO connections!
    let proxy_secret = "SocksProxySecret!77";
    for proxy_scheme in ["socks5", "socks5h"] {
        let proxy_url = format!(
            "{proxy_scheme}://puser:{proxy_secret}@{}",
            socks_proxy.addr()
        );
        for (env_key, target_url) in [
            ("ftp_proxy", ftp_origin.ftp_url("/pub/payload.bin")),
            ("FTPS_PROXY", ftp_origin.ftps_url("/pub/payload.bin")),
        ] {
            let sbx = Sandbox::new("ftp-socks5-reject");
            let res = sbx.run_command(
                wget_exe(),
                &["--no-config", "--no-hsts", &target_url],
                &[(env_key, &proxy_url)],
                DEFAULT_SUBPROCESS_TIMEOUT,
            );
            assert_eq!(
                res.exit_code,
                Some(8),
                "expected exit 8 for {env_key}={proxy_scheme}:// on {target_url}, stderr={}",
                res.sanitized_stderr
            );
            assert!(res.work_files.is_empty());
            assert!(!String::from_utf8_lossy(&res.stderr).contains(proxy_secret));
        }
    }
    assert_eq!(
        socks_proxy.sessions().len(),
        0,
        "SOCKS5 proxy must NEVER be contacted for FTP/FTPS"
    );
    assert_eq!(
        ftp_origin.record().connection_count,
        0,
        "FTP origin must NEVER be contacted when SOCKS5 proxy is rejected"
    );

    // 8b. `ftp://` forwarded via HTTP proxy + `FTPS_PROXY` env var + `.wgetrc` `ftp_proxy` override
    let ftp_url = ftp_origin.ftp_url("/pub/payload.bin");
    let ftps_url = ftp_origin.ftps_url("/pub/payload.bin");
    let http_proxy_ftp = HttpTestServer::start([
        (ftp_url.clone(), HttpResponse::ok_binary(payload.clone())),
        (ftps_url.clone(), HttpResponse::ok_binary(payload.clone())),
    ]);
    let http_proxy_override =
        HttpTestServer::start([(ftps_url.clone(), HttpResponse::ok_binary(payload.clone()))]);

    // `ftp_proxy=http://...` forwards `GET ftp://... HTTP/1.1`
    let sbx_http = Sandbox::new("ftp-via-http-proxy");
    let res_http = sbx_http.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "--proxy-user=puser",
            "--proxy-password=ppass",
            &ftp_url,
        ],
        &[("ftp_proxy", &format!("http://{}", http_proxy_ftp.addr()))],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_http.exit_code,
        Some(0),
        "stderr: {}",
        res_http.sanitized_stderr
    );
    assert_eq!(
        sha256_file(&sbx_http.work_dir().join("payload.bin")).unwrap(),
        expected_sha
    );
    let proxy_reqs = http_proxy_ftp.requests();
    assert_eq!(proxy_reqs.len(), 1);
    assert_eq!(proxy_reqs[0].method, "GET");
    assert_eq!(proxy_reqs[0].target, ftp_url);
    assert!(proxy_reqs[0].has_proxy_authorization);
    assert_eq!(ftp_origin.record().connection_count, 0);

    // `FTPS_PROXY` env var applies to `ftps://`
    let sbx_ftps_env = Sandbox::new("ftps-env-proxy");
    let res_ftps_env = sbx_ftps_env.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &ftps_url],
        &[("FTPS_PROXY", &format!("http://{}", http_proxy_ftp.addr()))],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_ftps_env.exit_code,
        Some(0),
        "stderr: {}",
        res_ftps_env.sanitized_stderr
    );
    assert_eq!(http_proxy_ftp.request_count(), 2);

    // `.wgetrc` `ftp_proxy` overrides `FTPS_PROXY` env var!
    let sbx_cfg_override = Sandbox::new("ftps-cfg-override-proxy");
    let cfg_path = sbx_cfg_override.cfg_dir().join("ftp.wgetrc");
    fs::write(
        &cfg_path,
        format!("ftp_proxy = http://{}\n", http_proxy_override.addr()),
    )
    .unwrap();
    let res_override = sbx_cfg_override.run_command(
        wget_exe(),
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-hsts",
            &ftps_url,
        ],
        &[("FTPS_PROXY", &format!("http://{}", http_proxy_ftp.addr()))],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_override.exit_code,
        Some(0),
        "stderr: {}",
        res_override.sanitized_stderr
    );
    assert_eq!(http_proxy_override.request_count(), 1);
    assert_eq!(http_proxy_ftp.request_count(), 2);

    // `no_proxy` bypasses HTTP proxy directly to FTP origin!
    let sbx_bypass = Sandbox::new("ftp-no-proxy-bypass");
    let res_bypass = sbx_bypass.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &ftp_url],
        &[
            ("ftp_proxy", &format!("http://{}", http_proxy_ftp.addr())),
            ("no_proxy", "127.0.0.1"),
        ],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_bypass.exit_code,
        Some(0),
        "stderr: {}",
        res_bypass.sanitized_stderr
    );
    assert_eq!(
        sha256_file(&sbx_bypass.work_dir().join("payload.bin")).unwrap(),
        expected_sha
    );
    assert_eq!(ftp_origin.record().connection_count, 1);
    assert_eq!(http_proxy_ftp.request_count(), 2);

    // 8c. `#fragment` MUST be stripped from HTTP proxy request-target per RFC 9110
    let ftp_url_with_frag = format!("{ftp_url}#secret-fragment");
    let sbx_frag = Sandbox::new("ftp-http-proxy-strip-frag");
    let res_frag = sbx_frag.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", &ftp_url_with_frag],
        &[("ftp_proxy", &format!("http://{}", http_proxy_ftp.addr()))],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_frag.exit_code,
        Some(0),
        "stderr: {}",
        res_frag.sanitized_stderr
    );
    let last_req = http_proxy_ftp.requests().pop().unwrap();
    assert_eq!(
        last_req.target, ftp_url,
        "HTTP proxy request-target must strip #fragment"
    );
}

#[tokio::test]
async fn ftp_http_proxy_rejects_crlf_user_agent_injection_before_connecting() {
    let proxy = HttpTestServer::start([]);
    let sbx = Sandbox::new("ftp-proxy-ua-crlf");
    let client = TransportClient::new(TransportConfig::new().with_tls(TlsConfig::new()));
    let opts = Options {
        ftp_proxy: Some(format!("http://{}", proxy.addr())),
        user_agent: Some("evil/1.0\r\nX-Injected: yes".to_string()),
        ..Options::default()
    };

    let err = download_url(
        &client,
        &opts,
        Url::parse("ftp://127.0.0.1:2121/pub/payload.bin").unwrap(),
        sbx.work_dir(),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), WgetExitCode::ParseError);
    assert_eq!(
        proxy.request_count(),
        0,
        "CRLF User-Agent must be rejected before connecting to HTTP proxy"
    );
}

#[test]
fn ftp_http_proxy_rejects_conflicting_206_validator_and_preserves_sidecar() {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind scripted ftp http proxy");
    let proxy_addr = listener.local_addr().unwrap();
    let captured_reqs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_reqs);

    let handle = thread::spawn(move || {
        for idx in 0..3 {
            let (mut stream, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            let mut got_head = false;
            loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    buf.truncate(pos);
                    got_head = true;
                    break;
                }
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            if !got_head {
                break;
            }
            captured_clone
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).into_owned());

            let resp: &[u8] = if idx == 0 {
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\nConnection: close\r\n\r\nAAAA"
            } else {
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nContent-Length: 6\r\nETag: \"v2\"\r\nConnection: close\r\n\r\nBBBBBB"
            };
            let _ = stream.write_all(resp);
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    let sbx = Sandbox::new("ftp-http-proxy-206-validator-conflict");
    let ftp_url = "ftp://127.0.0.1:2121/pub/conflict.bin";
    let proxy_env = format!("http://{proxy_addr}");

    // Run 1: disconnects after 4 bytes with ETag "v1"
    let r1 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "1", ftp_url],
        &[("ftp_proxy", &proxy_env)],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r1.exit_code, Some(4), "stderr: {}", r1.sanitized_stderr);
    let target = sbx.work_dir().join("conflict.bin");
    let part = sbx.work_dir().join("conflict.bin.rwget.part");
    let state = sbx.work_dir().join("conflict.bin.rwget.state");
    assert!(!target.exists());
    assert_eq!(fs::read(&part).unwrap(), b"AAAA");

    // Run 2: proxy sends 206 with conflicting ETag "v2" -> MUST fail exit 8, preserve sidecar!
    let r2 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-c", "-t", "3", ftp_url],
        &[("ftp_proxy", &proxy_env)],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );

    // Shut down proxy thread cleanly if it is waiting on the 3rd trap slot.
    while !handle.is_finished() {
        let _ = std::net::TcpStream::connect_timeout(&proxy_addr, Duration::from_millis(50));
        thread::sleep(Duration::from_millis(5));
    }
    let _ = handle.join();

    assert_eq!(
        r2.exit_code,
        Some(8),
        "FTP HTTP proxy 206 validator conflict MUST exit 8, stderr: {}",
        r2.sanitized_stderr
    );
    assert!(!target.exists(), "MUST NOT commit spliced file");
    assert_eq!(fs::read(&part).unwrap(), b"AAAA");
    let state_text = fs::read_to_string(&state).unwrap();
    assert!(
        state_text.contains("etag=\"v1\""),
        "sidecar state must preserve original ETag \"v1\", got: {state_text}"
    );
    assert!(!state_text.contains("\"v2\""));
    let reqs = captured_reqs.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(
        reqs[1].contains("If-Range: \"v1\""),
        "expected If-Range header on FTP HTTP proxy resume request, got:\n{}",
        reqs[1]
    );
}

// ===========================================================================
// 9. Frozen M7a Fixtures (Regular `rwget` Checks + Ignored C-Wget Baseline)
// ===========================================================================

#[test]
fn frozen_m7a_fixtures_are_valid_and_free_of_sensitive_leaks() {
    let fixtures = load_all_m7a_fixtures();
    assert_eq!(
        fixtures.len(),
        5,
        "expected exactly 5 frozen M7a compatibility fixtures"
    );
    for (filename, raw, parsed) in &fixtures {
        validate_fixture(filename, raw, parsed);
    }
}

fn verify_m7a_fixtures_against_exe(exe: &Path) {
    let payload = baseline_payload();

    // 1. ftp_pasv_download
    {
        let fixture = load_m7a_fixture("ftp_pasv_download");
        let exp = fixture.scenario("ftp_pasv_download");
        let server = FtpTestServer::start(FtpServerConfig::new([(
            "/pub/payload.bin".to_string(),
            payload.clone(),
        )]));
        let sbx = Sandbox::new("m7a-fix-pasv");
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-hsts",
                &server.ftp_url("/pub/payload.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(exp.exit_code));
        assert_eq!(res.stdout.is_empty(), exp.stdout_empty);
        assert_eq!(!res.stderr.is_empty(), exp.stderr_non_empty);
        assert_eq!(res.work_files.len(), exp.expected_work_file_count);
        let file = exp.expected_file.as_deref().unwrap();
        assert_eq!(
            sha256_file(&sbx.work_dir().join(file)).unwrap(),
            exp.expected_file_sha256.as_deref().unwrap()
        );
        assert_eq!(
            server.record().connection_count,
            exp.expected_origin_requests
        );
    }

    // 2. ftp_socks5_rejected
    {
        let fixture = load_m7a_fixture("ftp_socks5_rejected");
        let exp = fixture.scenario("ftp_socks5h_rejected");
        let server = FtpTestServer::start(FtpServerConfig::new([(
            "/pub/payload.bin".to_string(),
            payload.clone(),
        )]));
        let socks = Socks5TestProxy::start(Socks5Config::forward_single(
            "127.0.0.1",
            server.addr().port(),
            server.addr(),
        ));
        let sbx = Sandbox::new("m7a-fix-socks5");
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-hsts",
                &server.ftp_url("/pub/payload.bin"),
            ],
            &[("ftp_proxy", &format!("socks5h://{}", socks.addr()))],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(exp.exit_code));
        assert_eq!(res.stdout.is_empty(), exp.stdout_empty);
        assert_eq!(!res.stderr.is_empty(), exp.stderr_non_empty);
        assert_eq!(res.work_files.len(), exp.expected_work_file_count);
        assert_eq!(socks.sessions().len(), exp.expected_proxy_requests.unwrap());
        assert_eq!(
            server.record().connection_count,
            exp.expected_origin_requests
        );
    }

    // 3. ftp_auth_failed
    {
        let fixture = load_m7a_fixture("ftp_auth_failed");
        let exp = fixture.scenario("ftp_auth_failed");
        let server = FtpTestServer::start(
            FtpServerConfig::new([("/pub/payload.bin".to_string(), payload.clone())]).with_auth(
                FtpAuthPolicy::RequireCredentials {
                    user: "validuser".to_string(),
                    pass: "validpass".to_string(),
                },
            ),
        );
        let sbx = Sandbox::new("m7a-fix-auth");
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-hsts",
                "--ftp-user=baduser",
                "--ftp-password=badpass",
                &server.ftp_url("/pub/payload.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(exp.exit_code));
        assert_eq!(res.stdout.is_empty(), exp.stdout_empty);
        assert_eq!(!res.stderr.is_empty(), exp.stderr_non_empty);
        assert_eq!(res.work_files.len(), exp.expected_work_file_count);
        assert_eq!(
            server.record().connection_count,
            exp.expected_origin_requests
        );
    }

    // 4. ftp_not_found
    {
        let fixture = load_m7a_fixture("ftp_not_found");
        let exp = fixture.scenario("ftp_not_found");
        let server = FtpTestServer::start(FtpServerConfig::new([]));
        let sbx = Sandbox::new("m7a-fix-404");
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-hsts",
                &server.ftp_url("/pub/missing.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(exp.exit_code));
        assert_eq!(res.stdout.is_empty(), exp.stdout_empty);
        assert_eq!(!res.stderr.is_empty(), exp.stderr_non_empty);
        assert_eq!(res.work_files.len(), exp.expected_work_file_count);
        assert_eq!(
            server.record().connection_count,
            exp.expected_origin_requests
        );
    }

    // 5. ftp_resume
    {
        let fixture = load_m7a_fixture("ftp_resume");
        let exp = fixture.scenario("ftp_resume");
        let server = FtpTestServer::start(FtpServerConfig::new([(
            "/pub/payload.bin".to_string(),
            payload.clone(),
        )]));
        let sbx = Sandbox::new("m7a-fix-resume");
        fs::write(sbx.work_dir().join("payload.bin"), &payload[..1536]).unwrap();
        let res = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-hsts",
                "-c",
                &server.ftp_url("/pub/payload.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(exp.exit_code));
        assert_eq!(res.stdout.is_empty(), exp.stdout_empty);
        assert_eq!(!res.stderr.is_empty(), exp.stderr_non_empty);
        assert_eq!(res.work_files.len(), exp.expected_work_file_count);
        let file = exp.expected_file.as_deref().unwrap();
        assert_eq!(
            sha256_file(&sbx.work_dir().join(file)).unwrap(),
            exp.expected_file_sha256.as_deref().unwrap()
        );
        assert_eq!(server.record().rest_offsets, vec![1536]);
    }
}

#[test]
fn rwget_matches_all_frozen_m7a_fixtures() {
    verify_m7a_fixtures_against_exe(wget_exe());
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn c_wget_reference_matches_all_frozen_m7a_fixtures() {
    let ref_exe = require_reference_wget();
    let bin_sbx = Sandbox::new("m7a-c-ref-bin");
    let copied_ref = bin_sbx.prepare_reference_binary(&ref_exe);
    verify_m7a_fixtures_against_exe(&copied_ref);
}

// ===========================================================================
// 10. M8a Defect 2: Standalone FTP/FTPS -N Timestamping, Glob -N & Server Mtime
// ===========================================================================

#[test]
fn ftp_standalone_timestamping_mdtm_list_fallback_glob_and_ftps() {
    let ts_2023 = utc_time(2023, 1, 1, 0, 0, 0);
    let ts_2024_jan = utc_time(2024, 1, 1, 0, 0, 0);
    let ts_2024_jun = utc_time(2024, 6, 15, 10, 20, 30);
    let ts_2024_jul = utc_time(2024, 7, 1, 8, 0, 0);
    let ts_2026 = utc_time(2026, 6, 1, 0, 0, 0);

    // 10a. Standalone `-N` with MDTM enabled:
    //      - Missing local -> RETR + sets local mtime to MDTM UTC timestamp.
    //      - Unchanged re-run -> MDTM only, 0 additional RETR.
    //      - Remote updated to newer MDTM -> RETR + updates content & mtime.
    //      - `--no-use-server-timestamps` -> preserves current local wall-clock mtime.
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/pub/data.bin".to_string(), b"ver01".to_vec())])
                .with_allow_mdtm(true)
                .with_file_mtime("/pub/data.bin", ts_2024_jun),
        );
        let url = srv.ftp_url("/pub/data.bin");
        let sbx = Sandbox::new("m8a-ftp-standalone-n-mdtm");
        let local_path = sbx.work_dir().join("data.bin");

        let r1 = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-proxy", "--no-hsts", "-N", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r1.exit_code, Some(0), "stderr: {}", r1.sanitized_stderr);
        assert_eq!(fs::read(&local_path).unwrap(), b"ver01");
        assert_eq!(
            unix_secs(fs::metadata(&local_path).unwrap().modified().unwrap()),
            unix_secs(ts_2024_jun),
            "standalone -N must apply MDTM server timestamp"
        );
        assert_eq!(srv.record().mdtm_targets, vec!["/pub/data.bin"]);
        assert_eq!(srv.record().retr_targets, vec!["/pub/data.bin"]);

        let r2 = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-proxy", "--no-hsts", "-N", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r2.exit_code, Some(0), "stderr: {}", r2.sanitized_stderr);
        assert_eq!(srv.record().mdtm_targets.len(), 2);
        assert_eq!(
            srv.record().retr_targets.len(),
            1,
            "up-to-date standalone -N must NOT send RETR"
        );

        srv.set_file("/pub/data.bin", b"ver02".to_vec());
        srv.set_file_mtime("/pub/data.bin", ts_2024_jul);
        let r3 = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-proxy", "--no-hsts", "-N", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r3.exit_code, Some(0), "stderr: {}", r3.sanitized_stderr);
        assert_eq!(fs::read(&local_path).unwrap(), b"ver02");
        assert_eq!(
            unix_secs(fs::metadata(&local_path).unwrap().modified().unwrap()),
            unix_secs(ts_2024_jul)
        );
        assert_eq!(srv.record().retr_targets.len(), 2);

        // Fresh download with `--no-use-server-timestamps` keeps current local mtime.
        let sbx_no_ts = Sandbox::new("m8a-ftp-no-use-server-ts");
        let before_now = unix_secs(SystemTime::now());
        let r4 = sbx_no_ts.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--no-use-server-timestamps",
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r4.exit_code, Some(0), "stderr: {}", r4.sanitized_stderr);
        let actual_mtime = unix_secs(
            fs::metadata(sbx_no_ts.work_dir().join("data.bin"))
                .unwrap()
                .modified()
                .unwrap(),
        );
        assert!(
            actual_mtime >= before_now - 5 && actual_mtime != unix_secs(ts_2024_jul),
            "--no-use-server-timestamps must NOT stamp server MDTM time"
        );
    }

    // 10b. Standalone `-N` with MDTM DISABLED (`LIST` fallback):
    //      - Local newer -> falls back to LIST, sends 0 RETR, preserves local content.
    //      - Local older -> falls back to LIST, sends RETR, updates content & stamps LIST mtime.
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/pub/test.bin".to_string(), b"older".to_vec())])
                .with_allow_mdtm(false)
                .with_listing("/pub", "-rw-r--r-- 1 ftp ftp 5 Jan  1  2024 test.bin\r\n"),
        );
        let url = srv.ftp_url("/pub/test.bin");

        let sbx_skip = Sandbox::new("m8a-ftp-n-list-skip");
        let local_skip = sbx_skip.work_dir().join("test.bin");
        write_file_with_mtime(&local_skip, b"newer", ts_2026);
        let r_skip = sbx_skip.run_command(
            wget_exe(),
            &["--no-config", "--no-proxy", "--no-hsts", "-N", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_skip.exit_code,
            Some(0),
            "stderr: {}",
            r_skip.sanitized_stderr
        );
        assert_eq!(fs::read(&local_skip).unwrap(), b"newer");
        assert!(
            srv.record().retr_targets.is_empty(),
            "standalone -N with MDTM disabled must fall back to LIST and skip RETR"
        );

        let sbx_upd = Sandbox::new("m8a-ftp-n-list-update");
        let local_upd = sbx_upd.work_dir().join("test.bin");
        write_file_with_mtime(&local_upd, b"stale", ts_2023);
        let r_upd = sbx_upd.run_command(
            wget_exe(),
            &["--no-config", "--no-proxy", "--no-hsts", "-N", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r_upd.exit_code,
            Some(0),
            "stderr: {}",
            r_upd.sanitized_stderr
        );
        assert_eq!(fs::read(&local_upd).unwrap(), b"older");
        assert_eq!(
            unix_secs(fs::metadata(&local_upd).unwrap().modified().unwrap()),
            unix_secs(ts_2024_jan),
            "standalone -N LIST fallback must stamp LIST timestamp onto saved file"
        );
        assert_eq!(srv.record().retr_targets, vec!["/pub/test.bin"]);
    }

    // 10c. Glob (`*.bin`) with `-N`: skips up-to-date `keep.bin`, retrieves newer `update.bin`
    //      and missing `fresh.bin`, stamping server timestamps!
    {
        let glob_listing = concat!(
            "-rw-r--r-- 1 ftp ftp 5 Jan  1  2024 keep.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Jun 15  2024 update.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Jul  1  2024 fresh.bin\r\n",
        );
        let srv = FtpTestServer::start(
            FtpServerConfig::new([
                ("/pub/keep.bin".to_string(), b"older".to_vec()),
                ("/pub/update.bin".to_string(), b"newup".to_vec()),
                ("/pub/fresh.bin".to_string(), b"brand".to_vec()),
            ])
            .with_allow_mdtm(false)
            .with_listing("/pub", glob_listing),
        );
        let sbx = Sandbox::new("m8a-ftp-glob-n");
        write_file_with_mtime(&sbx.work_dir().join("keep.bin"), b"local", ts_2026);
        write_file_with_mtime(&sbx.work_dir().join("update.bin"), b"stale", ts_2023);

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-N",
                &srv.ftp_url("/pub/*.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(sbx.work_dir().join("keep.bin")).unwrap(), b"local");
        assert_eq!(
            fs::read(sbx.work_dir().join("update.bin")).unwrap(),
            b"newup"
        );
        assert_eq!(
            fs::read(sbx.work_dir().join("fresh.bin")).unwrap(),
            b"brand"
        );
        let rec = srv.record();
        assert!(
            !rec.retr_targets.contains(&"/pub/keep.bin".to_string()),
            "glob -N must NOT RETR up-to-date keep.bin: {:?}",
            rec.retr_targets
        );
        assert!(rec.retr_targets.contains(&"/pub/update.bin".to_string()));
        assert!(rec.retr_targets.contains(&"/pub/fresh.bin".to_string()));
    }

    // 10d. Explicit FTPS standalone `-N` with MDTM enabled:
    //      Run 1 downloads & stamps MDTM time; Run 2 skips RETR over TLS control channel.
    {
        let certs = FtpTestCerts::generate();
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/pub/tls.bin".to_string(), b"ftps1".to_vec())])
                .with_tls(FtpTlsMode::ExplicitTls {
                    acceptor: certs.valid_loopback_acceptor.clone(),
                    require_data_resumption: true,
                })
                .with_allow_mdtm(true)
                .with_file_mtime("/pub/tls.bin", ts_2024_jun),
        );
        let sbx = Sandbox::new("m8a-ftps-standalone-n");
        let ca_file = sbx.cfg_dir().join("ca.pem");
        fs::write(&ca_file, &certs.trusted_ca_pem).unwrap();
        let url = srv.ftps_url("/pub/tls.bin");

        let r1 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-N",
                "--ca-certificate",
                ca_file.to_str().unwrap(),
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r1.exit_code, Some(0), "stderr: {}", r1.sanitized_stderr);
        assert_eq!(
            unix_secs(
                fs::metadata(sbx.work_dir().join("tls.bin"))
                    .unwrap()
                    .modified()
                    .unwrap()
            ),
            unix_secs(ts_2024_jun)
        );
        assert_eq!(srv.record().retr_targets.len(), 1);

        let r2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-N",
                "--ca-certificate",
                ca_file.to_str().unwrap(),
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r2.exit_code, Some(0), "stderr: {}", r2.sanitized_stderr);
        assert_eq!(srv.record().mdtm_targets.len(), 2);
        assert_eq!(
            srv.record().retr_targets.len(),
            1,
            "second FTPS standalone -N run must skip RETR"
        );
    }
}

// ===========================================================================
// 11. M8a Defect 3: FTP `--delete-after` must preserve pre-existing skipped
//     files (`-nc`, `-c` already-complete, `-N` up-to-date, glob `-nc`)
//     while deleting newly downloaded files and never writing `.listing`.
// ===========================================================================

#[test]
fn ftp_delete_after_preserves_skipped_nc_complete_c_and_glob_existing_files() {
    let payload_a = b"ALPHA-FTP-DATA".to_vec();
    let payload_b = b"BRAVO-FTP-DATA".to_vec();

    // 11a. FTP `-nc --delete-after` preserves pre-existing file with zero server connections
    {
        let srv = FtpTestServer::start(FtpServerConfig::new([(
            "/pub/file.bin".to_string(),
            payload_a.clone(),
        )]));
        let sbx = Sandbox::new("m8a-ftp-nc-del-after");
        let existing = sbx.work_dir().join("file.bin");
        fs::write(&existing, b"keep-ftp-nc").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-nc",
                "--delete-after",
                &srv.ftp_url("/pub/file.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert!(
            existing.is_file(),
            "FTP -nc --delete-after must preserve pre-existing file"
        );
        assert_eq!(fs::read(&existing).unwrap(), b"keep-ftp-nc");
        assert_eq!(srv.record().connection_count, 0);
    }

    // 11b. FTP `-c --delete-after` preserves already-complete pre-existing file (SIZE == local len)
    {
        let srv = FtpTestServer::start(FtpServerConfig::new([(
            "/pub/complete.bin".to_string(),
            payload_a.clone(),
        )]));
        let sbx = Sandbox::new("m8a-ftp-c-complete-del-after");
        let existing = sbx.work_dir().join("complete.bin");
        fs::write(&existing, &payload_a).unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-c",
                "--delete-after",
                &srv.ftp_url("/pub/complete.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert!(
            existing.is_file(),
            "FTP -c --delete-after must preserve already-complete pre-existing file"
        );
        assert_eq!(fs::read(&existing).unwrap(), payload_a);
        assert!(
            srv.record().retr_targets.is_empty(),
            "already-complete FTP -c must not issue RETR"
        );
    }

    // 11c. FTP glob `-nc --delete-after --no-remove-listing ftp://host/pub/*.bin`:
    //      `a.bin` newly downloaded -> deleted; `b.bin` pre-existing -> preserved; NO `.listing`!
    {
        let glob_listing = concat!(
            "-rw-r--r-- 1 ftp ftp 14 Jan  1  2024 a.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 14 Jan  1  2024 b.bin\r\n",
        );
        let srv = FtpTestServer::start(
            FtpServerConfig::new([
                ("/pub/a.bin".to_string(), payload_a.clone()),
                ("/pub/b.bin".to_string(), payload_b.clone()),
            ])
            .with_listing("/pub", glob_listing),
        );
        let sbx = Sandbox::new("m8a-ftp-glob-nc-del-after");
        let pre_b = sbx.work_dir().join("b.bin");
        fs::write(&pre_b, b"PREEXISTING-B-KEEP").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-nc",
                "--no-remove-listing",
                "--delete-after",
                &srv.ftp_url("/pub/*.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert!(
            !sbx.work_dir().join("a.bin").exists(),
            "FTP glob --delete-after must delete newly downloaded a.bin"
        );
        assert!(
            pre_b.is_file(),
            "FTP glob -nc --delete-after must preserve pre-existing b.bin"
        );
        assert_eq!(fs::read(&pre_b).unwrap(), b"PREEXISTING-B-KEEP");
        assert!(
            !sbx.work_dir().join(".listing").exists(),
            "FTP glob --delete-after must NOT leave .listing on disk even with --no-remove-listing"
        );
        let rec = srv.record();
        assert_eq!(rec.retr_targets, vec!["/pub/a.bin"]);
    }

    // 11d. FTP directory listing `--no-remove-listing --delete-after ftp://host/pub/`:
    //      generated `index.html` deleted AND NO `.listing` written!
    {
        let listing = "-rw-r--r-- 1 ftp ftp 14 Jan  1  2024 a.bin\r\n";
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/pub/a.bin".to_string(), payload_a.clone())])
                .with_listing("/pub", listing),
        );
        let sbx = Sandbox::new("m8a-ftp-dir-listing-del-after");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--no-remove-listing",
                "--delete-after",
                &srv.ftp_url("/pub/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert!(!sbx.work_dir().join("index.html").exists());
        assert!(
            !sbx.work_dir().join(".listing").exists(),
            "FTP directory listing --delete-after must NOT write .listing"
        );
        assert!(res.work_files.is_empty());
    }

    // 11e. FTP standalone normal `--delete-after` deletes newly downloaded file
    {
        let srv = FtpTestServer::start(FtpServerConfig::new([(
            "/pub/fresh.bin".to_string(),
            payload_a.clone(),
        )]));
        let sbx = Sandbox::new("m8a-ftp-normal-del-after");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--delete-after",
                &srv.ftp_url("/pub/fresh.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert!(!sbx.work_dir().join("fresh.bin").exists());
        assert!(res.work_files.is_empty());
    }

    // 11f. FTP standalone `-N --delete-after` preserves up-to-date local file (MDTM match)
    {
        let ts_2024 = utc_time(2024, 1, 1, 0, 0, 0);
        let ts_2026 = utc_time(2026, 6, 1, 12, 0, 0);
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/pub/up2date.bin".to_string(), payload_a.clone())])
                .with_allow_mdtm(true)
                .with_file_mtime("/pub/up2date.bin", ts_2024),
        );
        let sbx = Sandbox::new("m8a-ftp-n-del-after");
        let local = sbx.work_dir().join("up2date.bin");
        write_file_with_mtime(&local, &payload_a, ts_2026);

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-N",
                "--delete-after",
                &srv.ftp_url("/pub/up2date.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert!(
            local.is_file(),
            "FTP -N --delete-after must preserve up-to-date pre-existing file"
        );
        assert_eq!(fs::read(&local).unwrap(), payload_a);
        assert!(srv.record().retr_targets.is_empty());
    }
}

// ===========================================================================
// 12. M8b Defect 4: FTP `--start-pos` Disconnect Retry, `-c` Interaction, and HTTP Proxy
// ===========================================================================

#[test]
fn ftp_start_pos_disconnect_retry_continue_interaction_and_http_proxy() {
    // 12a. Direct FTP `--start-pos=4` disconnect retry:
    //      Attempt 1 sends `REST 4`, server drops after 2 bytes ("45") + 426 ->
    //      Attempt 2 MUST send `REST 6` (NOT `REST 2`!), receives "6789", commits exact "456789"!
    {
        let payload = b"0123456789".to_vec();
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/pub/slice.bin".to_string(), payload)])
                .with_truncate_schedule([Some(2), None]),
        );
        let sbx = Sandbox::new("ftp-startpos-retry");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "3",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "slice.bin",
                &srv.ftp_url("/pub/slice.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("slice.bin")).unwrap(),
            b"456789",
            "FTP --start-pos retry must commit exact tail slice"
        );
        let rec = srv.record();
        assert_eq!(
            rec.rest_offsets,
            vec![4, 6],
            "FTP --start-pos retry MUST send REST 6 (4+2), NOT REST 2; got: {:?}",
            rec.rest_offsets
        );
    }

    // 12b. Direct FTP `-c --start-pos=4`:
    //      Emits GNU Wget warning, disables `-c`, honors `--start-pos=4`, and NEVER creates
    //      `.rwget.part` / `.rwget.state` sidecars even when interrupted with `-t 1`!
    {
        let payload = b"0123456789".to_vec();
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/pub/combo.bin".to_string(), payload)])
                .with_truncate_schedule([None, Some(2)]),
        );
        let sbx = Sandbox::new("ftp-startpos-continue");

        let r1 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-c",
                "--start-pos=4",
                "-O",
                "combo.bin",
                &srv.ftp_url("/pub/combo.bin"),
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
            fs::read(sbx.work_dir().join("combo.bin")).unwrap(),
            b"456789"
        );

        let r2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-t",
                "1",
                "-c",
                "--start-pos=4",
                "-O",
                "interrupted.bin",
                &srv.ftp_url("/pub/combo.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r2.exit_code, Some(4), "stderr: {}", r2.sanitized_stderr);
        assert!(!sbx.work_dir().join("interrupted.bin").exists());
        assert!(!sbx.work_dir().join("interrupted.bin.rwget.part").exists());
        assert!(!sbx.work_dir().join("interrupted.bin.rwget.state").exists());
        assert_eq!(srv.record().rest_offsets, vec![4, 4]);
    }

    // 12c. FTP via HTTP forward proxy `--start-pos=4`:
    //      (i) Proxy ignores Range and returns `200 OK` "0123456789" -> saves "456789".
    //      (ii) Proxy returns `206 Content-Range: bytes 4-9/10` with ETag "v1", drops after
    //           2 bytes "45" -> Attempt 2 sends `Range: bytes=6-` + `If-Range: "v1"` -> saves "456789".
    {
        use std::io::{Read, Write};
        use std::net::{Shutdown, TcpListener};
        use std::sync::{Arc, Mutex};
        use std::thread;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock FTP HTTP proxy");
        let proxy_addr = listener.local_addr().unwrap();
        let captured_reqs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured_reqs);

        let responses: Vec<&'static [u8]> = vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nContent-Length: 6\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n45",
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 6-9/10\r\nContent-Length: 4\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n6789",
        ];

        let handle = thread::spawn(move || {
            for resp in responses {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                let mut got_head = false;
                loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        buf.truncate(pos);
                        got_head = true;
                        break;
                    }
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                if !got_head {
                    break;
                }
                captured_clone
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());

                let _ = stream.write_all(resp);
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Both);
            }
        });

        let sbx = Sandbox::new("ftp-http-proxy-startpos");
        let proxy_env = format!("http://{proxy_addr}");

        let r200 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=4",
                "-O",
                "proxy200.bin",
                "ftp://127.0.0.1:2121/pub/proxy200.bin",
            ],
            &[("ftp_proxy", &proxy_env)],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r200.exit_code, Some(0), "stderr: {}", r200.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("proxy200.bin")).unwrap(),
            b"456789",
            "FTP HTTP proxy 200 OK fallback must skip first 4 bytes"
        );

        let r206 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-t",
                "3",
                "--waitretry=0",
                "--start-pos=4",
                "-O",
                "proxy206.bin",
                "ftp://127.0.0.1:2121/pub/proxy206.bin",
            ],
            &[("ftp_proxy", &proxy_env)],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        let _ = handle.join();

        assert_eq!(r206.exit_code, Some(0), "stderr: {}", r206.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("proxy206.bin")).unwrap(),
            b"456789"
        );

        let reqs = captured_reqs.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        assert!(
            reqs[0].contains("Range: bytes=4-"),
            "proxy request 0 must send Range: bytes=4-, got:\n{}",
            reqs[0]
        );
        assert!(
            reqs[1].contains("Range: bytes=4-"),
            "proxy request 1 must send Range: bytes=4-, got:\n{}",
            reqs[1]
        );
        assert!(
            reqs[2].contains("Range: bytes=6-"),
            "proxy retry request 2 must send Range: bytes=6-, got:\n{}",
            reqs[2]
        );
        assert!(
            reqs[2].contains("If-Range: \"v1\""),
            "proxy retry request 2 must send If-Range: \"v1\", got:\n{}",
            reqs[2]
        );
    }
}

// ===========================================================================
// 13. M8d Batch 1: Direct FTP REST Resume Integrity & Over-Delivery,
//     FTP-over-HTTP-Proxy Features, Symlink LIST Fallback, Backups/Unlink,
//     and Glob Quota/Ignore-Case/Wait/Dirstruct Wiring
// ===========================================================================

#[test]
fn ftp_rest_resume_rejects_mixed_version_splicing_and_over_delivery() {
    use std::io::{BufRead, BufReader, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    let t1 = utc_time(2024, 1, 1, 0, 0, 0);
    let t2 = utc_time(2025, 6, 1, 12, 0, 0);
    let v1: Vec<u8> = vec![b'A'; 1000];
    let v2_same_size: Vec<u8> = vec![b'B'; 1000];

    // 2a. MDTM change across `-c` runs (same file size 1000, different MDTM T1 -> T2):
    //     Run 1 truncates at 400 bytes -> persists last_modified in `.rwget.state`.
    //     Run 2 sees MDTM T2 != T1 -> MUST reject with exit 8, zero REST/RETR, sidecar preserved!
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/pub/ver.bin".to_string(), v1.clone())])
                .with_allow_mdtm(true)
                .with_file_mtime("/pub/ver.bin", t1)
                .with_truncate_schedule([Some(400)]),
        );
        let sbx = Sandbox::new("m8d-ftp-mdtm-conflict");
        let url = srv.ftp_url("/pub/ver.bin");

        let r1 = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r1.exit_code, Some(4), "stderr: {}", r1.sanitized_stderr);
        let state_text = fs::read_to_string(sbx.work_dir().join("ver.bin.rwget.state")).unwrap();
        assert!(
            state_text.contains("last_modified="),
            "FTP sidecar state must record MDTM last_modified validator, got:\n{state_text}"
        );

        // Server updates file to V2 (same size, newer MDTM T2).
        srv.set_file("/pub/ver.bin", v2_same_size.clone());
        srv.set_file_mtime("/pub/ver.bin", t2);
        let retr_before = srv.record().retr_targets.len();

        let r2 = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r2.exit_code,
            Some(8),
            "MDTM change during FTP -c resume MUST fail with exit 8, stderr: {}",
            r2.sanitized_stderr
        );
        assert_eq!(
            srv.record().retr_targets.len(),
            retr_before,
            "MDTM conflict must reject before issuing RETR"
        );
        assert!(!sbx.work_dir().join("ver.bin").exists());
        assert_eq!(
            fs::read(sbx.work_dir().join("ver.bin.rwget.part"))
                .unwrap()
                .len(),
            400
        );
    }

    // 2b. SIZE shrink to exact `bytes_written` (400 == 400 when expected_total=1000)
    //     and SIZE growth (1200 != 1000): MUST reject with exit 8, NEVER commit truncated sidecar!
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/pub/sizechg.bin".to_string(), v1.clone())])
                .with_truncate_schedule([Some(400)]),
        );
        let sbx = Sandbox::new("m8d-ftp-size-conflict");
        let url = srv.ftp_url("/pub/sizechg.bin");

        let r1 = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(r1.exit_code, Some(4), "stderr: {}", r1.sanitized_stderr);

        // Shrink remote to exact 400 bytes (matches `bytes_written`, but != expected_total 1000).
        srv.set_file("/pub/sizechg.bin", vec![b'C'; 400]);
        let r2 = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r2.exit_code,
            Some(8),
            "shrunk remote matching bytes_written != expected_total must reject with exit 8, stderr: {}",
            r2.sanitized_stderr
        );
        assert!(
            !sbx.work_dir().join("sizechg.bin").exists(),
            "must NOT commit truncated sidecar as complete when expected_total differs"
        );
        assert!(sbx.work_dir().join("sizechg.bin.rwget.part").is_file());

        // Grow remote to 1200 bytes (1200 != 1000).
        srv.set_file("/pub/sizechg.bin", vec![b'D'; 1200]);
        let r3 = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r3.exit_code,
            Some(8),
            "grown remote != expected_total must reject with exit 8, stderr: {}",
            r3.sanitized_stderr
        );
        assert!(!sbx.work_dir().join("sizechg.bin").exists());
    }

    // 2c. `-N -c` with BOTH existing local V1 AND stale V1 `.rwget.part`/`.rwget.state` sidecar
    //     when remote is newer V2: MUST reset OnDiskSidecar and download V2 cleanly from byte 0!
    {
        let v2_bigger = vec![b'Z'; 1200];
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/pub/ncsidecar.bin".to_string(), v2_bigger.clone())])
                .with_allow_mdtm(true)
                .with_file_mtime("/pub/ncsidecar.bin", t2),
        );
        let sbx = Sandbox::new("m8d-ftp-nc-stale-sidecar");
        let url = srv.ftp_url("/pub/ncsidecar.bin");
        let target = sbx.work_dir().join("ncsidecar.bin");
        write_file_with_mtime(&target, &v1, t1);
        fs::write(sbx.work_dir().join("ncsidecar.bin.rwget.part"), &v1[..300]).unwrap();
        fs::write(
            sbx.work_dir().join("ncsidecar.bin.rwget.state"),
            format!(
                "version=1\nurl={url}\nbytes_written=300\nexpected_total=1000\nlast_modified={}\n",
                httpdate::fmt_http_date(t1)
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
        assert_eq!(
            fs::read(&target).unwrap(),
            v2_bigger,
            "FTP -N -c must reset stale OnDiskSidecar and download V2 cleanly from byte 0"
        );
        assert!(
            srv.record().rest_offsets.is_empty(),
            "FTP -N -c must NOT send REST for stale sidecar: {:?}",
            srv.record().rest_offsets
        );
        assert!(!sbx.work_dir().join("ncsidecar.bin.rwget.part").exists());
    }

    // 2d. Buggy FTP server that ACKs `REST 500` with `350` but sends all 1000 bytes from byte 0!
    //     Verify file `-c` (existing target & sidecar), file `--start-pos=500`, and stdout `-O - --start-pos=500`
    //     ALL reject with exit 8 and NEVER commit a corrupted oversized file!
    {
        let full_1000: Vec<u8> = (0u8..=255).cycle().take(1000).collect();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload_bg = full_1000.clone();

        // Serve 4 sessions (existing target -c, sidecar -c, --start-pos file, --start-pos stdout).
        let handle = thread::spawn(move || {
            for _ in 0..4 {
                let Ok((ctrl, _)) = listener.accept() else {
                    break;
                };
                let mut writer = ctrl.try_clone().unwrap();
                let mut reader = BufReader::new(ctrl);
                let _ = writer.write_all(b"220 buggy-rest-ftp ready\r\n");
                let mut data_listener: Option<TcpListener> = None;
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    let cmd = line.trim();
                    let upper = cmd.to_ascii_uppercase();
                    if upper.starts_with("USER ") {
                        let _ = writer.write_all(b"331 Pass\r\n");
                    } else if upper.starts_with("PASS ") {
                        let _ = writer.write_all(b"230 OK\r\n");
                    } else if upper.starts_with("SYST") {
                        let _ = writer.write_all(b"215 UNIX\r\n");
                    } else if upper.starts_with("PWD") {
                        let _ = writer.write_all(b"257 \"/\"\r\n");
                    } else if upper.starts_with("TYPE ") {
                        let _ = writer.write_all(b"200 Binary\r\n");
                    } else if upper.starts_with("SIZE ") {
                        let _ = writer.write_all(b"213 1000\r\n");
                    } else if upper.starts_with("MDTM ") {
                        let _ = writer.write_all(b"502 Unsupported\r\n");
                    } else if upper.starts_with("PASV") {
                        let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                        let p = dl.local_addr().unwrap().port();
                        data_listener = Some(dl);
                        let _ = write!(
                            writer,
                            "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                            p >> 8,
                            p & 0xFF
                        );
                    } else if upper.starts_with("REST ") {
                        // Buggy server ACKs REST 500 with 350, yet ignores it in RETR!
                        let _ = writer.write_all(b"350 Restarting at 500.\r\n");
                    } else if upper.starts_with("RETR ") {
                        let _ = writer.write_all(b"150 Opening BINARY (1000 bytes).\r\n");
                        let _ = writer.flush();
                        if let Some(dl) = data_listener.take() {
                            if let Ok((mut dstream, _)) = dl.accept() {
                                // Send ALL 1000 bytes instead of 500!
                                let _ = dstream.write_all(&payload_bg);
                                let _ = dstream.flush();
                            }
                        }
                        let _ = writer.write_all(b"226 Done.\r\n");
                    } else if upper.starts_with("QUIT") {
                        let _ = writer.write_all(b"221 Bye\r\n");
                        break;
                    } else {
                        let _ = writer.write_all(b"500 Unknown\r\n");
                    }
                    let _ = writer.flush();
                    line.clear();
                }
            }
        });

        let url = format!("ftp://{addr}/over.bin");

        // 2d-1: `-c` with pre-existing 500-byte target
        let sbx1 = Sandbox::new("m8d-ftp-overdelivery-target");
        let target1 = sbx1.work_dir().join("over.bin");
        fs::write(&target1, &full_1000[..500]).unwrap();
        let r1 = sbx1.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r1.exit_code,
            Some(8),
            "over-delivery after REST on existing target must exit 8, stderr: {}",
            r1.sanitized_stderr
        );
        assert_eq!(
            fs::read(&target1).unwrap(),
            &full_1000[..500],
            "original 500-byte target must stay untouched on over-delivery"
        );

        // 2d-2: `-c` with 500-byte sidecar (sidecar must stay exact 500 bytes, not corrupted!)
        let sbx2 = Sandbox::new("m8d-ftp-overdelivery-sidecar");
        let part2 = sbx2.work_dir().join("over.bin.rwget.part");
        let state2 = sbx2.work_dir().join("over.bin.rwget.state");
        fs::write(&part2, &full_1000[..500]).unwrap();
        fs::write(
            &state2,
            format!("version=1\nurl={url}\nbytes_written=500\nexpected_total=1000\n"),
        )
        .unwrap();
        let r2 = sbx2.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "-t", "1", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r2.exit_code,
            Some(8),
            "over-delivery after REST on sidecar must exit 8, stderr: {}",
            r2.sanitized_stderr
        );
        assert!(!sbx2.work_dir().join("over.bin").exists());
        assert_eq!(
            fs::read(&part2).unwrap(),
            &full_1000[..500],
            "sidecar .rwget.part must remain exact 500 bytes after over-delivery rejection"
        );

        // 2d-3: `--start-pos=500 -O slice.bin`
        let sbx3 = Sandbox::new("m8d-ftp-overdelivery-startpos-file");
        let r3 = sbx3.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=500",
                "-O",
                "slice.bin",
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r3.exit_code,
            Some(8),
            "over-delivery after --start-pos on file must exit 8, stderr: {}",
            r3.sanitized_stderr
        );
        assert!(!sbx3.work_dir().join("slice.bin").exists());

        // 2d-4: `--start-pos=500 -O -` stdout
        let sbx4 = Sandbox::new("m8d-ftp-overdelivery-startpos-stdout");
        let r4 = sbx4.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--start-pos=500",
                "-O",
                "-",
                &url,
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            r4.exit_code,
            Some(8),
            "over-delivery after --start-pos on stdout must exit 8, stderr: {}",
            r4.sanitized_stderr
        );

        let _ = TcpStream::connect(addr);
        let _ = handle.join();
    }
}

#[test]
fn ftp_over_http_proxy_supports_timestamping_304_server_response_no_cache_headers_and_save_headers()
{
    use std::io::{Read as _, Write as _};
    use std::net::{Shutdown, TcpListener};
    use std::sync::{Arc, Mutex};
    use std::thread;

    let t1 = utc_time(2024, 1, 1, 0, 0, 0);
    let t2 = utc_time(2025, 6, 1, 12, 0, 0);
    let lm_t1 = httpdate::fmt_http_date(t1);
    let lm_t2 = httpdate::fmt_http_date(t2);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let captured_reqs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured_reqs);

    let responses: Vec<String> = vec![
        // Req 0: `-N` with If-Modified-Since -> 304 Not Modified
        format!("HTTP/1.1 304 Not Modified\r\nLast-Modified: {lm_t1}\r\nConnection: close\r\n\r\n"),
        // Req 1: `-N --no-if-modified-since` HEAD -> matches local mtime & len (10 bytes) -> skips GET!
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nLast-Modified: {lm_t1}\r\nConnection: close\r\n\r\n"
        ),
        // Req 2: `-N -c` HEAD -> remote is newer V2 (20 bytes, T2)
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 20\r\nLast-Modified: {lm_t2}\r\nETag: \"v2\"\r\nConnection: close\r\n\r\n"
        ),
        // Req 3: `-N -c` GET (must NOT have Range!) -> 200 OK V2
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 20\r\nLast-Modified: {lm_t2}\r\nETag: \"v2\"\r\nConnection: close\r\n\r\nBBBBBBBBBBBBBBBBBBBB"
        ),
        // Req 4: `-S --no-cache --header="X-Custom: abc" --save-headers` -> 200 OK
        "HTTP/1.1 200 OK\r\nX-Proxy-Reply: yes\r\nContent-Length: 5\r\nConnection: close\r\n\r\nHELLO"
            .to_string(),
    ];

    let handle = thread::spawn(move || {
        for resp in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            captured_bg
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).into_owned());
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    let proxy_env = format!("http://{proxy_addr}");
    let url = "ftp://127.0.0.1:2121/pub/proxied.bin";

    // 7a. `-N` receives 304 Not Modified -> exit 0, local file untouched
    let sbx = Sandbox::new("m8d-ftp-http-proxy-features");
    let local = sbx.work_dir().join("proxied.bin");
    write_file_with_mtime(&local, b"AAAAAAAAAA", t1);

    let r_304 = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-N", url],
        &[("ftp_proxy", &proxy_env)],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_304.exit_code,
        Some(0),
        "304 under -N via FTP HTTP proxy must exit 0, stderr: {}",
        r_304.sanitized_stderr
    );
    assert_eq!(fs::read(&local).unwrap(), b"AAAAAAAAAA");

    // 7b. `-N --no-if-modified-since` HEAD matches -> exit 0, skips GET
    let r_head = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-N",
            "--no-if-modified-since",
            url,
        ],
        &[("ftp_proxy", &proxy_env)],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_head.exit_code,
        Some(0),
        "HEAD match under -N --no-if-modified-since must exit 0, stderr: {}",
        r_head.sanitized_stderr
    );
    assert_eq!(fs::read(&local).unwrap(), b"AAAAAAAAAA");

    // 7c. `-N -c` with newer remote V2 -> HEAD then GET without Range -> exact V2 (no splice)
    let r_nc = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-N", "-c", url],
        &[("ftp_proxy", &proxy_env)],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        r_nc.exit_code,
        Some(0),
        "FTP HTTP proxy -N -c must download V2 cleanly, stderr: {}",
        r_nc.sanitized_stderr
    );
    assert_eq!(fs::read(&local).unwrap(), b"BBBBBBBBBBBBBBBBBBBB");

    // 7d. `-S --no-cache --header="X-Custom: abc" --save-headers`
    let r_hdrs = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-S",
            "--no-cache",
            "--header=X-Custom: abc",
            "--save-headers",
            "-O",
            "saved_hdrs.bin",
            url,
        ],
        &[("ftp_proxy", &proxy_env)],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    let _ = handle.join();

    assert_eq!(
        r_hdrs.exit_code,
        Some(0),
        "stderr: {}",
        r_hdrs.sanitized_stderr
    );
    assert!(
        r_hdrs.sanitized_stderr.contains("X-Proxy-Reply: yes"),
        "-S must print HTTP proxy response headers on stderr, got:\n{}",
        r_hdrs.sanitized_stderr
    );
    let saved = fs::read_to_string(sbx.work_dir().join("saved_hdrs.bin")).unwrap();
    assert!(
        saved.starts_with("HTTP/1.1 200 OK\r\n")
            && saved.contains("X-Proxy-Reply: yes\r\n")
            && saved.ends_with("\r\n\r\nHELLO"),
        "--save-headers must prepend HTTP proxy response headers, got:\n{saved:?}"
    );

    let reqs = captured_reqs.lock().unwrap();
    assert_eq!(reqs.len(), 5, "expected 5 proxy requests, got: {reqs:?}");
    assert!(
        reqs[0].to_ascii_lowercase().contains("if-modified-since:"),
        "req 0 must send If-Modified-Since:\n{}",
        reqs[0]
    );
    assert!(
        reqs[1].starts_with("HEAD "),
        "req 1 must be HEAD:\n{}",
        reqs[1]
    );
    assert!(
        reqs[2].starts_with("HEAD "),
        "req 2 must be HEAD:\n{}",
        reqs[2]
    );
    assert!(
        reqs[3].starts_with("GET "),
        "req 3 must be GET:\n{}",
        reqs[3]
    );
    assert!(
        !reqs[3].to_ascii_lowercase().contains("\r\nrange:"),
        "req 3 after -N -c HEAD must NOT send Range:\n{}",
        reqs[3]
    );
    let req4_lower = reqs[4].to_ascii_lowercase();
    assert!(
        req4_lower.contains("cache-control: no-cache") && req4_lower.contains("pragma: no-cache"),
        "req 4 must include --no-cache headers:\n{}",
        reqs[4]
    );
    assert!(
        req4_lower.contains("x-custom: abc"),
        "req 4 must include custom --header:\n{}",
        reqs[4]
    );
}

#[test]
fn ftp_single_file_list_fallback_ignores_symlink_inode_size_and_timestamp() {
    let target_body = vec![b'T'; 50];
    let listing = "lrwxrwxrwx 1 ftp ftp 11 Jan  1  2020 link.bin -> target.bin\r\n";

    let srv = FtpTestServer::start(
        FtpServerConfig::new([("/pub/link.bin".to_string(), target_body.clone())])
            .with_allow_size(false)
            .with_allow_mdtm(false)
            .with_listing("/pub", listing),
    );

    let sbx = Sandbox::new("m8d-ftp-symlink-list-fallback");
    let local = sbx.work_dir().join("link.bin");
    // Pre-create local file matching the symlink's 11-byte inode size and newer than 2020!
    write_file_with_mtime(&local, b"12345678901", utc_time(2025, 1, 1, 0, 0, 0));

    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-N",
            &srv.ftp_url("/pub/link.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert_eq!(
        fs::read(&local).unwrap(),
        target_body,
        "single-file FTP LIST fallback must NOT adopt symlink inode size/mtime and skip target RETR"
    );
    assert_eq!(srv.record().retr_targets, vec!["/pub/link.bin"]);
}

#[test]
fn ftp_backups_and_unlink_in_glob_dir_listing_and_already_complete_sidecar() {
    // 10a. `download_ftp_glob -O combined.bin --backups=2`:
    //      rotates `combined.bin` -> `combined.bin.1` and leaks ZERO `.rwget.glob.*.1` files!
    let srv = FtpTestServer::start(
        FtpServerConfig::new([
            ("/pub/a.bin".to_string(), b"AAA".to_vec()),
            ("/pub/b.bin".to_string(), b"BBB".to_vec()),
        ])
        .with_allow_mdtm(true)
        .with_file_mtime("/pub/a.bin", utc_time(2023, 8, 15, 9, 0, 0)),
    );

    {
        let sbx = Sandbox::new("m8d-ftp-glob-o-backups");
        let combined = sbx.work_dir().join("combined.bin");
        fs::write(&combined, b"OLD-COMBINED").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--backups=2",
                "-O",
                "combined.bin",
                &srv.ftp_url("/pub/*.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(&combined).unwrap(), b"AAABBB");
        assert_eq!(
            fs::read(sbx.work_dir().join("combined.bin.1")).unwrap(),
            b"OLD-COMBINED",
            "FTP glob -O --backups=2 must rotate combined.bin -> combined.bin.1"
        );
        let work_files = sbx.list_work_files();
        assert_eq!(
            work_files,
            vec!["combined.bin", "combined.bin.1"],
            "FTP glob -O --backups must not leak temp backup files: {work_files:?}"
        );
    }

    // 10b. `download_ftp_directory_listing` (`ftp://host/pub/`) with `-O index.html --backups=2`
    {
        let sbx = Sandbox::new("m8d-ftp-dir-backups");
        let index = sbx.work_dir().join("index.html");
        fs::write(&index, b"OLD-INDEX").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--backups=2",
                "-O",
                "index.html",
                &srv.ftp_url("/pub/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("index.html.1")).unwrap(),
            b"OLD-INDEX",
            "FTP directory listing commit must honor --backups"
        );
        assert!(fs::read_to_string(&index).unwrap().contains("a.bin"));
    }

    // 10c. FTP `commit_already_complete_partial` (complete sidecar) with `--backups=2` & mtime
    {
        let sbx = Sandbox::new("m8d-ftp-already-complete-backups");
        let url = srv.ftp_url("/pub/a.bin");
        let target = sbx.work_dir().join("a.bin");
        fs::write(&target, b"OLD-A").unwrap();
        fs::write(sbx.work_dir().join("a.bin.rwget.part"), b"AAA").unwrap();
        fs::write(
            sbx.work_dir().join("a.bin.rwget.state"),
            format!("version=1\nurl={url}\nbytes_written=3\nexpected_total=3\n"),
        )
        .unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-c", "--backups=2", &url],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(&target).unwrap(), b"AAA");
        assert_eq!(
            fs::read(sbx.work_dir().join("a.bin.1")).unwrap(),
            b"OLD-A",
            "FTP already-complete sidecar commit must honor --backups"
        );
        assert_eq!(
            unix_secs(fs::metadata(&target).unwrap().modified().unwrap()),
            unix_secs(utc_time(2023, 8, 15, 9, 0, 0)),
            "FTP already-complete sidecar commit must apply server MDTM timestamp"
        );
    }
}

#[test]
fn ftp_glob_honors_quota_ignore_case_wait_and_dirstruct_listing() {
    use rwget::batch::run_batch_with_controls;
    use rwget::download::DownloadControls;
    use rwget::retry::{CancellationToken, DownloadClock, SleepFuture};
    use std::ffi::OsString;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    struct RecordingClock {
        sleeps: Arc<Mutex<Vec<Duration>>>,
    }
    impl DownloadClock for RecordingClock {
        fn now(&self) -> Duration {
            Duration::ZERO
        }
        fn sleep<'a>(
            &'a self,
            duration: Duration,
            _cancel: &'a CancellationToken,
        ) -> SleepFuture<'a> {
            self.sleeps.lock().unwrap().push(duration);
            Box::pin(async { true })
        }
    }

    let srv = FtpTestServer::start(FtpServerConfig::new([
        ("/pub/ALPHA.BIN".to_string(), vec![b'1'; 12]),
        ("/pub/beta.bin".to_string(), vec![b'2'; 12]),
        ("/pub/gamma.bin".to_string(), vec![b'3'; 12]),
    ]));

    // 11b-1: `--ignore-case` matches `ALPHA.BIN`, `beta.bin`, `gamma.bin` for `*.bin`,
    //        AND `-x --no-remove-listing` writes `.listing` inside `<host>/pub/.listing`!
    {
        let sbx = Sandbox::new("m8d-ftp-glob-icase-dirstruct");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "--ignore-case",
                "-x",
                "--no-remove-listing",
                &srv.ftp_url("/pub/*.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        let pub_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", srv.addr().port()))
            .join("pub");
        assert!(
            pub_dir.join("ALPHA.BIN").is_file(),
            "--ignore-case must match ALPHA.BIN for *.bin"
        );
        assert!(pub_dir.join("beta.bin").is_file());
        assert!(pub_dir.join("gamma.bin").is_file());
        assert!(
            pub_dir.join(".listing").is_file(),
            "-x --no-remove-listing on FTP glob must place .listing inside <host>/pub/"
        );
        assert!(
            !sbx.work_dir().join(".listing").exists(),
            "-x --no-remove-listing on FTP glob must NOT place .listing in cwd root"
        );
    }

    // 11b-2: `-Q 10` stops after first matched file exceeds 10 bytes (does NOT fetch 2nd/3rd),
    //        and `-w 2` records sleep between matched files!
    {
        let srv_q = FtpTestServer::start(FtpServerConfig::new([
            ("/pub/f1.bin".to_string(), vec![b'1'; 12]),
            ("/pub/f2.bin".to_string(), vec![b'2'; 12]),
            ("/pub/f3.bin".to_string(), vec![b'3'; 12]),
        ]));
        let sbx_q = Sandbox::new("m8d-ftp-glob-quota");
        let res_q = sbx_q.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-Q",
                "10",
                &srv_q.ftp_url("/pub/*.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res_q.exit_code,
            Some(0),
            "stderr: {}",
            res_q.sanitized_stderr
        );
        assert!(sbx_q.work_dir().join("f1.bin").is_file());
        assert!(
            !sbx_q.work_dir().join("f2.bin").exists(),
            "-Q 10 must stop glob after f1.bin (12 bytes >= 10)"
        );
        assert!(!sbx_q.work_dir().join("f3.bin").exists());
    }

    {
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let clock = Arc::new(RecordingClock {
            sleeps: Arc::clone(&sleeps),
        });
        let controls = DownloadControls::new(clock, CancellationToken::new());
        let sbx_w = Sandbox::new("m8d-ftp-glob-wait");
        let opts = Options {
            wait: Some(Duration::from_secs(2)),
            hsts: false,
            use_proxy: false,
            ..Options::default()
        };
        let client = TransportClient::new(TransportConfig::default());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = rt.block_on(run_batch_with_controls(
            &client,
            &opts,
            &[OsString::from(srv.ftp_url("/pub/*.bin"))],
            sbx_w.work_dir(),
            &controls,
            &mut out,
            &mut err,
        ));
        assert_eq!(
            code,
            WgetExitCode::Ok,
            "stderr: {}",
            String::from_utf8_lossy(&err)
        );
        // `*.bin` without `--ignore-case` matches 2 files (`beta.bin`, `gamma.bin`) -> 1 wait of 2s!
        let recorded = sleeps.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![Duration::from_secs(2)],
            "FTP glob must apply -w wait between consecutive matched files"
        );
    }
}

#[test]
fn review_ftp_timestamp_needs_size_and_time_before_skipping_or_resuming() {
    for (size, mdtm, local) in [
        (true, false, &b"xyz"[..]),
        (true, false, &b"xxxxxxxx"[..]),
        (false, true, &b"xyz"[..]),
    ] {
        let server = FtpTestServer::start(
            FtpServerConfig::new([("/sample.bin".into(), b"ABCDEFGH".to_vec())])
                .with_allow_size(size)
                .with_allow_mdtm(mdtm)
                .with_file_mtime("/sample.bin", utc_time(2015, 10, 21, 7, 28, 0))
                .with_listing("/", ""),
        );
        let sbx = Sandbox::new("review-ftp-missing-metadata");
        let path = sbx.work_dir().join("sample.bin");
        fs::write(&path, local).unwrap();
        let args = if size { "-Nc" } else { "-N" };
        let result = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "-t1",
                args,
                &server.ftp_url("/sample.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(result.exit_code, Some(0), "{}", result.sanitized_stderr);
        assert_eq!(fs::read(path).unwrap(), b"ABCDEFGH");
        assert!(server.record().rest_offsets.is_empty());
        assert_eq!(server.record().retr_targets.len(), 1);
    }
}

#[test]
fn review_ftp_150_may_describe_remaining_bytes_without_size() {
    for report_remaining in [true, false] {
        let mut config = FtpServerConfig::new([("/sample.bin".into(), b"ABCDEFGH".to_vec())])
            .with_allow_size(false);
        config.report_remaining = report_remaining;
        let server = FtpTestServer::start(config);
        for target in ["sample.bin", "-"] {
            let sbx = Sandbox::new("review-ftp-150");
            let result = sbx.run_command(
                wget_exe(),
                &[
                    "--no-config",
                    "--no-proxy",
                    "--start-pos=3",
                    "-t1",
                    "-O",
                    target,
                    &server.ftp_url("/sample.bin"),
                ],
                &[],
                DEFAULT_SUBPROCESS_TIMEOUT,
            );
            assert_eq!(result.exit_code, Some(0), "{}", result.sanitized_stderr);
            let data = if target == "-" {
                result.stdout
            } else {
                fs::read(sbx.work_dir().join(target)).unwrap()
            };
            assert_eq!(data, b"DEFGH");
        }
    }
}
