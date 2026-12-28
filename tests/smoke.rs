use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const ISOLATED_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "FTP_PROXY",
    "ftp_proxy",
    "NO_PROXY",
    "no_proxy",
    "WGETRC",
    "SYSTEM_WGETRC",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct IsolatedDir {
    path: PathBuf,
}

impl IsolatedDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rwget-smoke-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&dir).expect("create isolated temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for IsolatedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_wget(dir: &IsolatedDir, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wget"));
    cmd.current_dir(dir.path()).args(args);
    for var in ISOLATED_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("HOME", dir.path());
    cmd.env("USERPROFILE", dir.path());
    cmd.output().expect("spawn compiled wget binary")
}

#[test]
fn version_outputs_rwget_and_exits_zero() {
    let dir = IsolatedDir::new("version");
    for flag in ["--version", "-V"] {
        let output = run_wget(&dir, &[flag]);
        assert_eq!(output.status.code(), Some(0), "flag {flag} must exit 0");
        assert!(
            output.stderr.is_empty(),
            "stderr must be empty for {flag}: {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
        assert!(
            stdout.contains(&format!("rwget {}", env!("CARGO_PKG_VERSION"))),
            "stdout must identify rwget version: {stdout:?}"
        );
        assert!(stdout.contains(&format!(
            "{} {}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )));
        assert!(
            !stdout.starts_with("GNU Wget"),
            "stdout must not claim to be GNU Wget: {stdout:?}"
        );
    }
}

#[test]
fn help_outputs_usage_and_exits_zero() {
    let dir = IsolatedDir::new("help");
    for flag in ["--help", "-h"] {
        let output = run_wget(&dir, &[flag]);
        assert_eq!(output.status.code(), Some(0), "flag {flag} must exit 0");
        assert!(
            output.stderr.is_empty(),
            "stderr must be empty for {flag}: {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
        assert!(
            stdout.contains("Usage: wget"),
            "stdout must contain usage line: {stdout:?}"
        );
        assert!(stdout.contains("--version"));
        assert!(stdout.contains("--help"));
    }
}

#[test]
fn unknown_option_writes_stderr_and_exits_two() {
    let dir = IsolatedDir::new("unknown-flag");
    let output = run_wget(&dir, &["--no-such-flag"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "unknown option must exit with WGET_EXIT_PARSE_ERROR (2)"
    );
    assert!(
        output.stdout.is_empty(),
        "stdout must be empty on unknown option: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr must be UTF-8");
    assert!(
        stderr.contains("--no-such-flag"),
        "stderr should name the unknown option: {stderr:?}"
    );
}

#[test]
fn missing_url_matches_c_reference_exit_code_one() {
    let dir = IsolatedDir::new("missing-url");
    let output = run_wget(&dir, &[]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "missing URL must exit with WGET_EXIT_GENERIC_ERROR (1), matching C wget --no-config"
    );
    assert!(
        output.stdout.is_empty(),
        "stdout must be empty on missing URL: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr must be UTF-8");
    assert!(
        stderr.contains("missing URL"),
        "stderr should report missing URL: {stderr:?}"
    );
}

#[test]
fn loopback_http_download_smoke_test_succeeds_and_unsupported_scheme_exits_seven() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback smoke listener");
    let addr = listener.local_addr().expect("local addr");
    let body = b"hello-rwget-smoke\r\n\x00\x1a\xff";

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept smoke connection");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let mut req_buf = [0u8; 2048];
        let _ = stream.read(&mut req_buf);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
    });

    let dir = IsolatedDir::new("smoke-download");
    let url = format!("http://{addr}/hello.bin");
    let output = run_wget(&dir, &["--no-config", "--no-hsts", &url]);
    server.join().expect("join smoke server");

    assert_eq!(
        output.status.code(),
        Some(0),
        "smoke download failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
    assert_eq!(
        fs::read(dir.path().join("hello.bin")).expect("read downloaded smoke file"),
        body
    );

    // Unsupported scheme fails cleanly with ProtocolError (7) without writing files.
    let dir_gopher = IsolatedDir::new("smoke-gopher");
    let gopher_out = run_wget(
        &dir_gopher,
        &["--no-config", "--no-hsts", "gopher://127.0.0.1/1"],
    );
    assert_eq!(gopher_out.status.code(), Some(7));
    assert!(gopher_out.stdout.is_empty());
    assert!(fs::read_dir(dir_gopher.path()).unwrap().next().is_none());
}
