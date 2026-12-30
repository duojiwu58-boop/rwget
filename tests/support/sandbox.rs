//! Isolated temporary subprocess sandbox with strict environment hygiene,
//! subprocess deadlines, reference-binary copying, and output sanitization.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Default subprocess execution deadline so stuck children never hang tests.
pub const DEFAULT_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(15);

/// Proxy, config, askpass, and user-directory environment variables cleared for every child
/// process.
pub const ISOLATED_ENV_VARS: &[&str] = &[
    "WGET_ASKPASS",
    "SSH_ASKPASS",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "FTP_PROXY",
    "ftp_proxy",
    "FTPS_PROXY",
    "ftps_proxy",
    "NO_PROXY",
    "no_proxy",
    "WGETRC",
    "SYSTEM_WGETRC",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
];

static SANDBOX_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Result of running a subprocess inside [`Sandbox`].
#[derive(Debug, Clone)]
pub struct RunResult {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub sanitized_stdout: String,
    pub sanitized_stderr: String,
    pub work_files: Vec<String>,
}

/// Isolated temporary workspace (`work/`, `home/`, `bin/`, `cfg/`) cleaned up on drop.
pub struct Sandbox {
    root: PathBuf,
    work_dir: PathBuf,
    home_dir: PathBuf,
    bin_dir: PathBuf,
    cfg_dir: PathBuf,
}

impl Sandbox {
    /// Creates a unique isolated sandbox directory tree under the system temporary directory.
    pub fn new(label: &str) -> Self {
        let seq = SANDBOX_COUNTER.fetch_add(1, Ordering::Relaxed);
        let safe_label: String = label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let root = std::env::temp_dir().join(format!(
            "rwget-sbx-{}-{}-{}",
            safe_label,
            std::process::id(),
            seq
        ));
        let work_dir = root.join("work");
        let home_dir = root.join("home");
        let bin_dir = root.join("bin");
        let cfg_dir = root.join("cfg");

        for dir in [&work_dir, &home_dir, &bin_dir, &cfg_dir] {
            fs::create_dir_all(dir)
                .unwrap_or_else(|e| panic!("create sandbox dir {}: {e}", dir.display()));
        }

        Self {
            root,
            work_dir,
            home_dir,
            bin_dir,
            cfg_dir,
        }
    }

    /// Root directory of this sandbox.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Working directory (`current_dir`) assigned to child processes.
    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    /// Isolated `HOME` / `USERPROFILE` directory assigned to child processes.
    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    /// Isolated `bin/` directory used to hold copied reference binaries.
    pub fn bin_dir(&self) -> &Path {
        &self.bin_dir
    }

    /// Isolated `cfg/` directory used for test config files and HSTS isolation.
    pub fn cfg_dir(&self) -> &Path {
        &self.cfg_dir
    }

    /// Isolated HSTS file path inside `cfg/` for tests that exercise HSTS without `--no-hsts`.
    pub fn hsts_file(&self) -> PathBuf {
        self.cfg_dir.join("wget-hsts")
    }

    /// Copies the external C reference `wget.exe` into `bin/wget.exe` inside this sandbox
    /// so it never reads any `wget.ini` adjacent to the reference directory or writes there.
    pub fn prepare_reference_binary(&self, reference_exe: &Path) -> PathBuf {
        let dest = self.bin_dir.join("wget.exe");
        fs::copy(reference_exe, &dest).unwrap_or_else(|e| {
            panic!(
                "copy reference binary {} to {}: {e}",
                reference_exe.display(),
                dest.display()
            )
        });
        dest
    }

    /// Lists file/directory names directly inside `work_dir()` in sorted order.
    pub fn list_work_files(&self) -> Vec<String> {
        let mut names = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.work_dir) {
            for entry in entries.flatten() {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        names.sort();
        names
    }

    /// Runs an executable inside this sandbox with a clean environment and strict deadline.
    pub fn run_command(
        &self,
        exe: &Path,
        args: &[&str],
        extra_env: &[(&str, &str)],
        timeout: Duration,
    ) -> RunResult {
        let mut cmd = Command::new(exe);
        cmd.current_dir(&self.work_dir)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        for var in ISOLATED_ENV_VARS {
            cmd.env_remove(var);
        }
        cmd.env("HOME", &self.home_dir);
        cmd.env("USERPROFILE", &self.home_dir);
        for (key, value) in extra_env {
            cmd.env(key, value);
        }

        let mut child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {} failed: {e}", exe.display()));

        let mut stdout_pipe = child.stdout.take().expect("piped stdout");
        let mut stderr_pipe = child.stderr.take().expect("piped stderr");

        let stdout_thread = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout_pipe.read_to_end(&mut buf);
            buf
        });
        let stderr_thread = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut buf);
            buf
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let partial_out = stdout_thread.join().unwrap_or_default();
                        let partial_err = stderr_thread.join().unwrap_or_default();
                        panic!(
                            "subprocess {} timed out after {:?}\nstdout: {}\nstderr: {}",
                            exe.display(),
                            timeout,
                            sanitize_text(&String::from_utf8_lossy(&partial_out), Some(&self.root)),
                            sanitize_text(&String::from_utf8_lossy(&partial_err), Some(&self.root)),
                        );
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("wait on {} failed: {e}", exe.display()),
            }
        };

        let stdout = stdout_thread.join().expect("join stdout reader");
        let stderr = stderr_thread.join().expect("join stderr reader");
        let sanitized_stdout = sanitize_text(&String::from_utf8_lossy(&stdout), Some(&self.root));
        let sanitized_stderr = sanitize_text(&String::from_utf8_lossy(&stderr), Some(&self.root));
        let work_files = self.list_work_files();

        RunResult {
            exit_code: status.code(),
            stdout,
            stderr,
            sanitized_stdout,
            sanitized_stderr,
            work_files,
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Resolves the mandatory `RWGET_REFERENCE` binary path for explicit C baseline tests.
///
/// Panics with an actionable message if `RWGET_REFERENCE` is unset or does not point
/// to an existing file, and never falls back to `wget` in `PATH`.
pub fn require_reference_wget() -> PathBuf {
    resolve_reference_wget(std::env::var_os("RWGET_REFERENCE"))
        .unwrap_or_else(|msg| panic!("{msg}"))
}

/// Validates a candidate `RWGET_REFERENCE` value without falling back to `PATH`.
pub fn resolve_reference_wget(raw: Option<std::ffi::OsString>) -> Result<PathBuf, String> {
    let raw = raw.ok_or_else(|| {
        "RWGET_REFERENCE is not set. Set $env:RWGET_REFERENCE to the C Wget 1.20.3 reference \
         executable (for example: (Resolve-Path -LiteralPath '..\\wget-1.20.3\\dist\\wget.exe').Path) \
         before running --ignored baseline tests. Refusing to fall back to PATH."
            .to_string()
    })?;
    if raw.is_empty() {
        return Err(
            "RWGET_REFERENCE is empty. Set it to the full path of the C Wget 1.20.3 reference binary. \
             Refusing to fall back to PATH."
                .to_string(),
        );
    }
    let path = PathBuf::from(raw);
    if !path.is_file() {
        return Err(format!(
            "RWGET_REFERENCE does not point to an existing file: {}. Refusing to fall back to PATH.",
            path.display()
        ));
    }
    Ok(path)
}

/// Sanitizes captured output text by stripping sandbox/host paths, host usernames/computer names,
/// and inline credential headers or URLs.
pub fn sanitize_text(input: &str, sandbox_root: Option<&Path>) -> String {
    let mut text = input.to_string();

    if let Some(root) = sandbox_root {
        let root_str = root.to_string_lossy();
        text = replace_case_insensitive(&text, &root_str, "<SANDBOX>");
        let forward = root_str.replace('\\', "/");
        text = replace_case_insensitive(&text, &forward, "<SANDBOX>");
    }

    for env_key in ["USERPROFILE", "HOME"] {
        if let Ok(val) = std::env::var(env_key) {
            if val.len() >= 4 {
                text = replace_case_insensitive(&text, &val, "<USER_HOME>");
                text = replace_case_insensitive(&text, &val.replace('\\', "/"), "<USER_HOME>");
            }
        }
    }

    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    text = replace_case_insensitive(&text, manifest_dir, "<WORKSPACE>");
    text = replace_case_insensitive(&text, &manifest_dir.replace('\\', "/"), "<WORKSPACE>");

    if let Ok(ref_bin) = std::env::var("RWGET_REFERENCE") {
        if ref_bin.len() >= 4 {
            text = replace_case_insensitive(&text, &ref_bin, "<REFERENCE_WGET>");
        }
    }

    if let Ok(computer) = std::env::var("COMPUTERNAME") {
        if computer.len() >= 3 {
            text = replace_case_insensitive(&text, &computer, "<HOST>");
        }
    }

    if let Ok(user) = std::env::var("USERNAME") {
        if user.len() >= 3 {
            text = replace_case_insensitive(&text, &user, "<USER>");
        }
    }

    let mut sanitized_lines = Vec::new();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("authorization:") || lower.contains("proxy-authorization:") {
            sanitized_lines.push("<redacted-auth-header>".to_string());
        } else {
            sanitized_lines.push(redact_url_userinfo(line));
        }
    }
    sanitized_lines.join("\n")
}

/// Returns a description of the first sensitive leak found in `text`, if any.
pub fn find_sensitive_leak(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();

    for forbidden in [
        "c:\\users\\",
        "c:/users/",
        "h:\\projects\\",
        "h:/projects/",
        "authorization: basic ",
        "proxy-authorization: basic ",
        "authorization: digest ",
        "proxy-authorization: digest ",
    ] {
        if lower.contains(forbidden) {
            return Some(format!(
                "contains forbidden host path or credential pattern {forbidden:?}"
            ));
        }
    }

    let manifest_lower = env!("CARGO_MANIFEST_DIR").to_ascii_lowercase();
    if lower.contains(&manifest_lower) {
        return Some("leaks workspace path".to_string());
    }

    if let Ok(user) = std::env::var("USERNAME") {
        let user_lower = user.to_ascii_lowercase();
        if user_lower.len() >= 3 && lower.contains(&user_lower) {
            return Some("leaks host OS username".to_string());
        }
    }

    if let Ok(profile) = std::env::var("USERPROFILE") {
        let profile_lower = profile.to_ascii_lowercase();
        if profile_lower.len() >= 4 && lower.contains(&profile_lower) {
            return Some("leaks host USERPROFILE path".to_string());
        }
    }

    None
}

/// Asserts that text (such as a frozen fixture file or sanitized output) does not contain
/// host-specific user paths, workspace drive paths, host username, or plaintext credential leaks.
pub fn assert_no_sensitive_leaks(label: &str, text: &str) {
    if let Some(reason) = find_sensitive_leak(text) {
        panic!("{label} {reason}");
    }
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let hay_lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    if !hay_lower.contains(&needle_lower) {
        return haystack.to_string();
    }

    let mut result = String::with_capacity(haystack.len());
    let mut start = 0usize;
    while let Some(rel_idx) = hay_lower[start..].find(&needle_lower) {
        let match_start = start + rel_idx;
        let match_end = match_start + needle.len();
        if haystack.is_char_boundary(match_start) && haystack.is_char_boundary(match_end) {
            result.push_str(&haystack[start..match_start]);
            result.push_str(replacement);
            start = match_end;
        } else {
            break;
        }
    }
    result.push_str(&haystack[start..]);
    result
}

fn redact_url_userinfo(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(scheme_sep) = rest.find("://") {
        let after_scheme = scheme_sep + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let authority_end = tail
            .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
            .unwrap_or(tail.len());
        let authority = &tail[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("<redacted>@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &tail[authority_end..];
    }
    out.push_str(rest);
    out
}
