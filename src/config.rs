//! Windows-aware configuration file discovery, environment snapshot, and option resolution.
//!
//! Matches C Wget 1.20.3 (`src/init.c` and `src/main.c`) precedence and exit codes:
//! - Precedence: `defaults (with env no_proxy)` -> `SYSTEM_WGETRC` (if present) ->
//!   at most one user config (`WGETRC` > `<home_dir>\.wgetrc` > `<exe_dir>\wget.ini`) ->
//!   CLI flags and `-e`/`--execute` commands in exact appearance order.
//! - `--config=FILE` loads ONLY `FILE` (skipping `SYSTEM_WGETRC` and default user configs);
//!   missing/unreadable/invalid `--config` exits with [`WgetExitCode::ParseError`] (2).
//! - `--no-config` skips all configuration files while preserving environment proxy
//!   variables and CLI/`-e` overrides.
//! - Explicit non-empty `WGETRC` pointing to a missing/unreadable file exits with
//!   [`WgetExitCode::GenericError`] (1); syntax errors inside it exit with `2`.
//! - `home_dir` follows C Wget Windows empty-value boundaries: `HOME` (empty string
//!   suppresses fallback to `USERPROFILE`/`HOMEDRIVE`+`HOMEPATH`/`exe_dir`), `USERPROFILE`
//!   (empty falls through), `HOMEDRIVE` + `HOMEPATH` (both must be non-empty), `exe_dir`.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use http::HeaderValue;

use crate::checksum::{self, ExpectedSha256, Sha256Digest};
use crate::cli::{
    format_redacted_cli_args, is_sensitive_directive_name, normalize_directive_name, parse_args,
    parse_cert_file_type, parse_check_certificate, parse_comma_list_opt, parse_compression_mode,
    parse_count, parse_directory_list_opt, parse_http_method, parse_http_version,
    parse_prefer_family, parse_progress_style, parse_regex_type, parse_report_speed,
    parse_restrict_file_names, parse_retry_on_http_error, parse_secure_protocol, parse_user_header,
    parse_warc_header, parse_wget_bool, parse_wget_bytes, parse_wget_number, parse_wget_number_inf,
    parse_wget_rate, parse_wget_reclevel, parse_wget_time, redact_directive_for_debug,
    redact_header_text, redact_url_userinfo_text, validate_encoding_name, validate_header_value,
    CertFileType, CliAction, CompressionMode, ConfigMode, HttpVersionPolicy, InputFile,
    OutputDocument, PreferFamily, ProgressStyle, RegexType, RestrictFileNames, SecretString,
    SecureProtocol, UserHeader, MAX_JOBS, MAX_SEGMENTS,
};
use crate::error::{RwgetError, WgetExitCode};

pub use crate::cli::SecretString as ConfigSecretString;

/// Default maximum HTTP redirects followed per URL (matches C Wget `opt.max_redirect = 20`).
pub const DEFAULT_MAX_REDIRECT: usize = 20;

/// Default maximum recursion depth for `-r` / `--recursive` (matches C Wget `opt.reclevel = 5`).
pub const DEFAULT_RECLEVEL: u32 = 5;

/// Compiles a URL filter regular expression (`--accept-regex` / `--reject-regex`)
/// honoring `--ignore-case`, returning [`WgetExitCode::ParseError`] (2) on invalid patterns.
pub fn compile_url_regex(
    option_label: &str,
    pattern: &str,
    ignore_case: bool,
) -> Result<regex::Regex, RwgetError> {
    regex::RegexBuilder::new(pattern)
        .case_insensitive(ignore_case)
        .build()
        .map_err(|err| {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: {option_label}: Invalid regular expression '{pattern}': {err}"),
            )
        })
}

/// Default retry limit parsed for `-t` / `--tries` (matches C Wget `opt.ntry = 20`).
pub const DEFAULT_TRIES: usize = 20;

/// Default read inactivity timeout (matches C Wget `opt.read_timeout = 900` seconds).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(900);

/// Default maximum linear backoff wait between retries (matches C Wget `opt.waitretry = 10` seconds).
pub const DEFAULT_WAITRETRY: Duration = Duration::from_secs(10);

/// Case-insensitive (Windows-semantics) snapshot of environment variables.
///
/// When a raw snapshot contains mixed-case duplicates (for example both `http_proxy`
/// and `HTTP_PROXY` constructed via [`EnvSnapshot::from_pairs`]), lookup prefers:
/// 1. Exact key match (e.g., `"http_proxy"` over `"HTTP_PROXY"`),
/// 2. ASCII-uppercase key match,
/// 3. First remaining ASCII case-insensitive match.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EnvSnapshot {
    entries: Vec<(OsString, OsString)>,
}

impl EnvSnapshot {
    /// Creates an empty environment snapshot.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Captures the current process environment (`std::env::vars_os()`).
    pub fn from_current_process() -> Self {
        Self {
            entries: std::env::vars_os().collect(),
        }
    }

    /// Builds a snapshot from raw `(key, value)` pairs preserving exact key casing.
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<OsString>,
        V: Into<OsString>,
    {
        Self {
            entries: pairs
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }

    /// Inserts or replaces an environment variable using Windows case-insensitive semantics.
    pub fn set(&mut self, key: impl Into<OsString>, value: impl Into<OsString>) {
        let key_os = key.into();
        if let Some(key_str) = key_os.to_str() {
            self.remove(key_str);
        } else {
            self.entries.retain(|(k, _)| k != &key_os);
        }
        self.entries.push((key_os, value.into()));
    }

    /// Removes all entries matching `key` ASCII case-insensitively.
    pub fn remove(&mut self, key: &str) {
        self.entries.retain(|(k, _)| {
            k.to_str()
                .is_none_or(|existing| !existing.eq_ignore_ascii_case(key))
        });
    }

    /// Looks up `key` with deterministic exact-then-case-insensitive precedence.
    pub fn get_os(&self, key: &str) -> Option<&OsStr> {
        let target = OsStr::new(key);
        if let Some((_, val)) = self.entries.iter().find(|(k, _)| k == target) {
            return Some(val.as_os_str());
        }

        let upper = key.to_ascii_uppercase();
        let upper_os = OsStr::new(&upper);
        if let Some((_, val)) = self.entries.iter().find(|(k, _)| k == upper_os) {
            return Some(val.as_os_str());
        }

        self.entries
            .iter()
            .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case(key)))
            .map(|(_, v)| v.as_os_str())
    }

    /// Looks up `key` as UTF-8, returning [`WgetExitCode::ParseError`] if the value is non-UTF-8.
    pub fn get_str(&self, key: &str) -> Result<Option<&str>, RwgetError> {
        let Some(raw) = self.get_os(key) else {
            return Ok(None);
        };
        raw.to_str().map(Some).ok_or_else(|| {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: environment variable '{key}' contains non-UTF-8 data"),
            )
        })
    }
}

impl fmt::Debug for EnvSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (k, v) in &self.entries {
            let key_lossy = k.to_string_lossy();
            let lower = key_lossy.to_ascii_lowercase();
            let display_val = if lower.contains("pass")
                || lower.contains("auth")
                || lower.contains("token")
                || lower.contains("secret")
            {
                "<redacted>".to_string()
            } else if lower.contains("proxy") {
                redact_url_userinfo_text(&v.to_string_lossy())
            } else {
                v.to_string_lossy().into_owned()
            };
            map.entry(&key_lossy.into_owned(), &display_val);
        }
        map.finish()
    }
}

/// Complete immutable execution snapshot passed into [`resolve`] and `run_with_context`.
#[derive(Debug, Clone)]
pub struct RunContext {
    /// Command-line arguments excluding `argv[0]`.
    pub args: Vec<OsString>,
    /// Environment variable snapshot.
    pub env: EnvSnapshot,
    /// Directory containing the executable (`wget.exe`), equivalent to C Wget `ws_mypath()`.
    pub exe_dir: PathBuf,
    /// Working directory used to resolve relative CLI/env paths.
    pub cwd: PathBuf,
    /// Optional injected standard input bytes used for `-i -` / `--ask-password` in deterministic tests.
    pub stdin: Option<Vec<u8>>,
    /// Whether `-b` / `--background` is allowed to spawn a detached child process
    /// (true for `from_current_process()`, false by default in `RunContext::new()`).
    pub allow_background: bool,
}

impl RunContext {
    /// Constructs a new execution context from explicit components.
    pub fn new(args: Vec<OsString>, env: EnvSnapshot, exe_dir: PathBuf, cwd: PathBuf) -> Self {
        Self {
            args,
            env,
            exe_dir,
            cwd,
            stdin: None,
            allow_background: false,
        }
    }

    /// Attaches an explicit standard-input payload (for `-i -` / `--ask-password` testing without live process stdin).
    pub fn with_stdin(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(data.into());
        self
    }

    /// Explicitly allows or suppresses `-b` / `--background` child spawning.
    pub fn with_allow_background(mut self, allow: bool) -> Self {
        self.allow_background = allow;
        self
    }

    /// Captures the live process arguments, environment, executable directory, and working directory.
    pub fn from_current_process() -> Self {
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        let env = EnvSnapshot::from_current_process();
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| cwd.clone());
        Self {
            args,
            env,
            exe_dir,
            cwd,
            stdin: None,
            allow_background: true,
        }
    }
}

/// Resolved verbosity mode after combining defaults, config files, and CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verbosity {
    /// Default verbose output (`-v` / `--verbose`, or neither `-q` nor `-nv`).
    Verbose,
    /// Reduced output without progress bar (`-nv` / `--no-verbose`).
    NoVerbose,
    /// Silent output (`-q` / `--quiet`).
    Quiet,
}

/// Immutable resolved runtime configuration produced by [`resolve`].
#[derive(Clone, PartialEq, Eq)]
pub struct Options {
    /// Whether proxy routing is enabled (`use_proxy`, default `true`).
    pub use_proxy: bool,
    /// Explicitly configured HTTP proxy (`None` = unset -> fall back to `env_http_proxy`;
    /// `Some("")` = explicitly cleared -> direct without falling back to env).
    pub http_proxy: Option<String>,
    /// Explicitly configured HTTPS proxy (`None` = unset -> fall back to `env_https_proxy`;
    /// `Some("")` = explicitly cleared -> direct without falling back to env).
    pub https_proxy: Option<String>,
    /// Explicitly configured FTP/FTPS proxy (`None` = unset -> fall back to `env_ftp_proxy` /
    /// `env_ftps_proxy`; `Some("")` = explicitly cleared -> direct without falling back to env).
    pub ftp_proxy: Option<String>,
    /// Environment `http_proxy` / `HTTP_PROXY` snapshot value.
    pub env_http_proxy: Option<String>,
    /// Environment `https_proxy` / `HTTPS_PROXY` snapshot value.
    pub env_https_proxy: Option<String>,
    /// Environment `ftp_proxy` / `FTP_PROXY` snapshot value.
    pub env_ftp_proxy: Option<String>,
    /// Environment `ftps_proxy` / `FTPS_PROXY` snapshot value.
    pub env_ftps_proxy: Option<String>,
    /// Effective `no_proxy` host/domain exclusion list.
    ///
    /// Initialized from env `no_proxy`/`NO_PROXY`, extended by non-empty `no_proxy`
    /// directives, and cleared by empty `no_proxy =` directives (matching C Wget).
    pub no_proxy: Vec<String>,
    /// Explicitly configured proxy username (`--proxy-user` / `proxy_user`).
    pub proxy_user: Option<String>,
    /// Explicitly configured proxy password (`--proxy-password` / `proxy_password`).
    pub proxy_password: Option<SecretString>,
    /// Final verbosity mode.
    pub verbosity: Verbosity,
    /// Whether HSTS is enabled (default `true`; full HSTS behavior scheduled for M5).
    pub hsts: bool,
    /// Whether `--no-clobber` / `-nc` is enabled.
    pub no_clobber: bool,
    /// Explicit output document target (`-O FILE` / `-O -` / `output_document`).
    pub output_document: Option<OutputDocument>,
    /// Directory prefix for auto-named downloads (`-P PREFIX` / `dir_prefix`).
    pub directory_prefix: Option<PathBuf>,
    /// Whether `--spider` mode is enabled (check remote existence without writing files).
    pub spider: bool,
    /// Maximum number of HTTP redirects followed per URL (`--max-redirect`, default `20`).
    pub max_redirect: usize,
    /// Maximum number of independent files downloaded at once (`--jobs`, default `1`).
    pub jobs: usize,
    /// Maximum number of ranges of one file fetched at once (`--segments`, default `1`).
    pub segments: usize,
    /// HTTP version policy (`--http-version`, default `1.1`).
    pub http_version: HttpVersionPolicy,
    /// Digests from `--sha256`, one per URL of the batch in order.
    pub sha256: Vec<Sha256Digest>,
    /// Digest bound to the single URL these options are used for ([`Options::for_url`]).
    pub expected_sha256: Option<ExpectedSha256>,
    /// Ordered custom HTTP headers from `--header` / `.wgetrc` `header`.
    pub user_headers: Vec<UserHeader>,
    /// Custom `User-Agent` header (`None` = default `rwget/<version>`, `Some("")` = omit).
    pub user_agent: Option<String>,
    /// Optional `Referer` header URL (`--referer` / `referer`).
    pub referer: Option<String>,
    /// Configured retry limit (`-t` / `--tries`, `0` = infinite, default `20`).
    pub tries: usize,
    /// Whether `-c` / `--continue` resume mode is enabled (default `false`).
    pub continue_download: bool,
    /// Optional DNS lookup timeout (`--dns-timeout` / `-T`, default `None`).
    pub dns_timeout: Option<Duration>,
    /// Optional TCP/TLS connect timeout (`--connect-timeout` / `-T`, default `None`).
    pub connect_timeout: Option<Duration>,
    /// Optional per-read inactivity timeout (`--read-timeout` / `-T`, default `Some(900s)`).
    pub read_timeout: Option<Duration>,
    /// Linear retry backoff cap (`--waitretry`, default `10s`; `Duration::ZERO` disables).
    pub waitretry: Duration,
    /// Whether active connection refusals are retried (`--retry-connrefused`, default `false`).
    pub retry_connrefused: bool,
    /// Additional HTTP status codes retried (`--retry-on-http-error`, default empty).
    pub retry_on_http_error: Vec<u16>,
    /// Maximum download rate in bytes/sec (`--limit-rate`, `None` = unlimited).
    pub limit_rate: Option<u64>,
    /// Whether HTTP cookies are enabled (`--cookies` / `--no-cookies`, default `true`).
    pub cookies: bool,
    /// Optional Netscape cookies input file (`--load-cookies=FILE`).
    pub load_cookies: Option<PathBuf>,
    /// Optional Netscape cookies output file (`--save-cookies=FILE`).
    pub save_cookies: Option<PathBuf>,
    /// Whether session (non-permanent) cookies are saved (`--keep-session-cookies`, default `false`).
    pub keep_session_cookies: bool,
    /// Optional explicit HSTS database path (`--hsts-file=FILE`).
    pub hsts_file: Option<PathBuf>,
    /// Whether IDNA/IRI internationalization is enabled (`--iri` / `--no-iri`, default `true`).
    pub iri: bool,
    /// Optional `--local-encoding=ENC` name.
    pub local_encoding: Option<String>,
    /// Optional `--remote-encoding=ENC` name.
    pub remote_encoding: Option<String>,
    /// Generic origin auth username (`--user=USER`, lower precedence than `--http-user`).
    pub user: Option<String>,
    /// Generic origin auth password (`--password=PASS`, lower precedence than `--http-password`).
    pub password: Option<SecretString>,
    /// HTTP/HTTPS origin auth username (`--http-user=USER`).
    pub http_user: Option<String>,
    /// HTTP/HTTPS origin auth password (`--http-password=PASS`).
    pub http_password: Option<SecretString>,
    /// Preemptively send HTTP Basic auth without waiting for `401` (`--auth-no-challenge`).
    pub auth_no_challenge: bool,
    /// Raw form/body string sent via HTTP POST (`--post-data=STRING`).
    pub post_data: Option<String>,
    /// File path whose raw bytes are sent via HTTP POST (`--post-file=FILE`).
    pub post_file: Option<PathBuf>,
    /// Content compression mode (`--compression=auto|gzip|none`, default `None`).
    pub compression: CompressionMode,
    /// Custom PEM CA certificate bundle (`--ca-certificate=FILE`).
    pub ca_certificate: Option<PathBuf>,
    /// Whether TLS certificate verification is enforced (`--check-certificate`, default `true`).
    pub check_certificate: bool,
    /// Optional batch URL input file (`-i FILE` / `--input-file=FILE`).
    pub input_file: Option<InputFile>,
    /// FTP/FTPS login username (`--ftp-user=USER`, `.wgetrc`: `ftp_user` / `login`).
    pub ftp_user: Option<String>,
    /// FTP/FTPS login password (`--ftp-password=PASS`, `.wgetrc`: `ftp_password` / `ftp_passwd`).
    pub ftp_password: Option<SecretString>,
    /// Whether temporary FTP `.listing` files are removed after parsing (default `true`).
    pub remove_listing: bool,
    /// Whether FTP filename globbing (`*`, `?`, `[...]`) is enabled (default `true`).
    pub glob: bool,
    /// Whether passive FTP (`PASV`/`EPSV`) is used instead of active (`PORT`/`EPRT`) (default `true`).
    pub passive_ftp: bool,
    /// Whether file permissions from FTP listings are preserved locally (default `false`).
    pub preserve_permissions: bool,
    /// Whether FTP symlinks are retrieved as regular files instead of skipped (default `true`).
    pub retr_symlinks: bool,
    /// Whether `ftps://` uses implicit TLS on port 990 before greeting (default `false`).
    pub ftps_implicit: bool,
    /// Whether FTPS attempts TLS session resumption on the data channel (default `true`).
    pub ftps_resume_ssl: bool,
    /// Whether FTPS leaves the data channel unencrypted via `PROT C` (default `false`).
    pub ftps_clear_data_connection: bool,
    /// Whether `ftps://` falls back to plaintext FTP if `AUTH TLS` is rejected (default `false`).
    pub ftps_fallback_to_ftp: bool,
    /// Whether recursive retrieval (`-r` / `--recursive` / `-m`) is enabled (default `false`).
    pub recursive: bool,
    /// Maximum recursion depth (`Some(n)` for `-l N`, `None` for `0`/`inf`/`-m`, default `Some(5)`).
    pub reclevel: Option<u32>,
    /// Whether page requisites (`-p` / `--page-requisites`) are fetched (default `false`).
    pub page_requisites: bool,
    /// Whether downloaded files are deleted after harvesting links (`--delete-after`, default `false`).
    pub delete_after: bool,
    /// Whether downloaded HTML/CSS links are converted for local offline viewing (`-k`, default `false`).
    pub convert_links: bool,
    /// Whether only the basename portion of downloaded links is rewritten (`--convert-file-only`, default `false`).
    pub convert_file_only: bool,
    /// Whether converted files are backed up to `<file>.orig` first (`-K`, default `false`).
    pub backup_converted: bool,
    /// Whether strict SGML `--` comment toggling is used during HTML parsing (`--strict-comments`, default `false`).
    pub strict_comments: bool,
    /// Whether `robots.txt` and `<meta name="robots">` exclusion rules are honored (default `true`).
    pub robots: bool,
    /// Whether hierarchical directory structure is created (`-x`/`-r`/`-m`/`-p` without `-nd`, default `false`).
    pub dirstruct: bool,
    /// Whether a host directory is prepended under `dirstruct` (`-nH` disables, default `true`).
    pub add_hostdir: bool,
    /// Whether a protocol directory (`http`, `https`, `ftp`, `ftps`) is prepended (`--protocol-directories`, default `false`).
    pub protocol_directories: bool,
    /// Number of leading remote URL directory components stripped (`--cut-dirs`, default `0`).
    pub cut_dirs: usize,
    /// Filename accept patterns/suffixes (`-A` / `--accept`).
    pub accept: Vec<String>,
    /// Filename reject patterns/suffixes (`-R` / `--reject`).
    pub reject: Vec<String>,
    /// URL accept regular expression (`--accept-regex`).
    pub accept_regex: Option<String>,
    /// URL reject regular expression (`--reject-regex`).
    pub reject_regex: Option<String>,
    /// Regular expression dialect (`--regex-type`, default `Posix`).
    pub regex_type: RegexType,
    /// Accepted domain suffixes (`-D` / `--domains`).
    pub domains: Vec<String>,
    /// Excluded domain suffixes (`--exclude-domains`).
    pub exclude_domains: Vec<String>,
    /// Whether `ftp://`/`ftps://` links in HTML documents are followed (`--follow-ftp`, default `false`).
    pub follow_ftp: bool,
    /// Whitelist of HTML tag names to harvest links from (`--follow-tags`).
    pub follow_tags: Vec<String>,
    /// Blacklist of HTML tag names ignored during link extraction (`--ignore-tags`).
    pub ignore_tags: Vec<String>,
    /// Whether recursive retrieval may span across different hosts (`-H` / `--span-hosts`, default `false`).
    pub span_hosts: bool,
    /// Whether only relative links are followed (`-L` / `--relative`, default `false`).
    pub relative_only: bool,
    /// Included remote directory prefixes/patterns (`-I` / `--include-directories`).
    pub include_directories: Vec<String>,
    /// Excluded remote directory prefixes/patterns (`-X` / `--exclude-directories`).
    pub exclude_directories: Vec<String>,
    /// Prevent ascending to parent directories (`-np` / `--no-parent`, default `false`).
    pub no_parent: bool,
    /// Case-insensitive matching for `-A`/`-R`/`-I`/`-X`/regexes/`-np` (`--ignore-case`, default `false`).
    pub ignore_case: bool,
    /// Follow only `https://` links during recursion (`--https-only`, default `false`).
    pub https_only: bool,
    /// Append `.html` / `.css` extension based on response `Content-Type` (`-E` / `--adjust-extension`, default `false`).
    pub adjust_extension: bool,
    /// Treat `-i FILE` input as HTML when extracting URLs (`-F` / `--force-html`, default `false`).
    pub force_html: bool,
    /// Base URL used to resolve relative links in `-i FILE` / `-F` (`-B` / `--base`).
    pub base: Option<String>,
    /// Path to tab-separated log file recording rejected child URLs (`--rejected-log=FILE`).
    pub rejected_log: Option<PathBuf>,
    /// Timestamping flag (`-N` / `--timestamping` / `-m`, default `false`).
    pub timestamping: bool,
    // --- M7c Group A: WARC/1.0 Archiving ---
    /// Base filename for WARC output (`--warc-file=FILENAME`).
    pub warc_file: Option<PathBuf>,
    /// Extra user headers written to `warcinfo` (`--warc-header=STRING`).
    pub warc_headers: Vec<String>,
    /// Maximum volume size before WARC rotation (`--warc-max-size`, `0` disables).
    pub warc_max_size: u64,
    /// Write CDX index file (`--warc-cdx`, default `false`).
    pub warc_cdx: bool,
    /// CDX file loaded for revisit deduplication (`--warc-dedup=FILENAME`).
    pub warc_cdx_dedup: Option<PathBuf>,
    /// Compress each WARC record as an independent GZIP member (`--warc-compression`, default `true`).
    pub warc_compression: bool,
    /// Compute SHA-1 base32 block/payload digests (`--warc-digests`, default `true`).
    pub warc_digests: bool,
    /// Include `wget.log` resource record in WARC (`--warc-keep-log`, default `true`).
    pub warc_keep_log: bool,
    /// Directory for temporary WARC files (`--warc-tempdir=DIR`).
    pub warc_tempdir: Option<PathBuf>,
    /// Redacted command-line argument string recorded in WARC metadata (never contains secrets).
    pub redacted_cli_args: String,
    // --- M7c Group B: Timestamping, Filenames, Backups & HTTP Scripting ---
    /// Use `If-Modified-Since` header for `-N` instead of `HEAD` (`--if-modified-since`, default `true`).
    pub if_modified_since: bool,
    /// Apply HTTP `Last-Modified` server timestamp to saved files (`--use-server-timestamps`, default `true`).
    pub use_server_timestamps: bool,
    /// Derive local filename from final post-redirect URL (`--trust-server-names`, default `false`).
    pub trust_server_names: bool,
    /// Honor HTTP `Content-Disposition` filename (`--content-disposition`, default `false`).
    pub content_disposition: bool,
    /// Save response body even on HTTP 4xx/5xx error responses (`--content-on-error`, default `false`).
    pub content_on_error: bool,
    /// Prepend HTTP status line and response headers to output (`--save-headers`, default `false`).
    pub save_headers: bool,
    /// Override default index filename `"index.html"` (`--default-page=NAME`).
    pub default_page: Option<String>,
    /// Filename character/case restrictions (`--restrict-file-names=MODES`).
    pub restrict_file_names: RestrictFileNames,
    /// Number of rotating backups (`X.1`..`X.N`) before overwriting (`--backups=N`, default `0`).
    pub backups: usize,
    /// Unlink existing destination before replacing (`--unlink`, default `false`).
    pub unlink: bool,
    /// Allow proxy/server caching (`--cache` / `--no-cache`, default `true`).
    pub cache: bool,
    /// Enable HTTP persistent connections (`--http-keep-alive` / `--no-http-keep-alive`, default `true`).
    pub http_keep_alive: bool,
    /// Ignore `Content-Length` truncation/overflow checks (`--ignore-length`, default `false`).
    pub ignore_length: bool,
    /// Custom uppercase HTTP method (`--method=HTTPMethod`).
    pub method: Option<String>,
    /// Custom request body string for `--method` (`--body-data=STRING`, redacted in Debug).
    pub body_data: Option<SecretString>,
    /// Custom request body file for `--method` (`--body-file=FILE`).
    pub body_file: Option<PathBuf>,
    /// Byte offset to start downloading from (`--start-pos=OFFSET`, default `0`).
    pub start_pos: u64,
    /// Print HTTP response headers / FTP server replies to log (`-S` / `--server-response`, default `false`).
    pub server_response: bool,
    // --- M7c Group C: Logging, Progress, Pacing, Quota, Networking & Auth Helpers ---
    /// Log file destination (`-o FILE` / `-a FILE`).
    pub logfile: Option<PathBuf>,
    /// Append to `logfile` when `true` (`-a`), truncate when `false` (`-o`).
    pub append_output: bool,
    /// Emit redacted debug trace diagnostics (`-d` / `--debug`, default `false`).
    pub debug: bool,
    /// Detach into background process (`-b` / `--background`, default `false`).
    pub background: bool,
    /// Progress indicator style (`--progress=TYPE`).
    pub progress: ProgressStyle,
    /// Force progress display even under `-q` / `-nv` (`--show-progress`, default `false`).
    pub show_progress: bool,
    /// Report transfer speeds in bits/sec (`--report-speed=bits`, default `false`).
    pub report_speed_bits: bool,
    /// Delay between consecutive URL retrievals (`-w` / `--wait`).
    pub wait: Option<Duration>,
    /// Multiply `--wait` by a random factor in `[0.5, 1.5]` (`--random-wait`, default `false`).
    pub random_wait: bool,
    /// Cumulative download byte quota across batch/mirror (`-Q` / `--quota`, `None` = unlimited).
    pub quota: Option<u64>,
    /// Local IP or hostname to bind outgoing sockets to (`--bind-address=ADDRESS`).
    pub bind_address: Option<String>,
    /// Cache DNS lookups in memory (`--dns-cache` / `--no-dns-cache`, default `true`).
    pub dns_cache: bool,
    /// Restrict connections to IPv4 only (`-4` / `--inet4-only`, default `false`).
    pub inet4_only: bool,
    /// Restrict connections to IPv6 only (`-6` / `--inet6-only`, default `false`).
    pub inet6_only: bool,
    /// Preferred IP family order (`--prefer-family=IPv4|IPv6|none`).
    pub prefer_family: PreferFamily,
    /// Read `~/.netrc` (or `_netrc`) for fallback credentials (`--netrc` / `--no-netrc`, default `true`).
    pub netrc: bool,
    /// Prompt/read password from stdin (`--ask-password`, default `false`).
    pub ask_password: bool,
    /// External askpass command (`--use-askpass[=CMD]` or `WGET_ASKPASS`/`SSH_ASKPASS`).
    pub use_askpass: Option<OsString>,
    // --- M7c Group D: Advanced TLS ---
    /// Client certificate file for mTLS (`--certificate=FILE`).
    pub certificate: Option<PathBuf>,
    /// Client certificate file format (`--certificate-type=PEM|DER`, default `Pem`).
    pub certificate_type: CertFileType,
    /// Client private key file for mTLS (`--private-key=FILE`).
    pub private_key: Option<PathBuf>,
    /// Client private key file format (`--private-key-type=PEM|DER`, default `Pem`).
    pub private_key_type: CertFileType,
    /// Directory of trusted CA certificates (`--ca-directory=DIR`).
    pub ca_directory: Option<PathBuf>,
    /// Certificate Revocation List file (`--crl-file=FILE`).
    pub crl_file: Option<PathBuf>,
    /// Public key pin specification (`--pinnedpubkey=SPEC`).
    pub pinnedpubkey: Option<String>,
    /// TLS protocol version selection (`--secure-protocol=PR`).
    pub secure_protocol: SecureProtocol,
    /// Legacy entropy seed file (`--random-file=FILE`, validated for readability).
    pub random_file: Option<PathBuf>,
    /// Colon-separated cipher suite list (`--ciphers=STR`).
    pub ciphers: Option<String>,
    /// Resolved home directory (if any).
    pub home_dir: Option<PathBuf>,
    /// Ordered list of configuration files loaded during resolution.
    pub loaded_config_files: Vec<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            use_proxy: true,
            http_proxy: None,
            https_proxy: None,
            ftp_proxy: None,
            env_http_proxy: None,
            env_https_proxy: None,
            env_ftp_proxy: None,
            env_ftps_proxy: None,
            no_proxy: Vec::new(),
            proxy_user: None,
            proxy_password: None,
            verbosity: Verbosity::Verbose,
            hsts: true,
            no_clobber: false,
            output_document: None,
            directory_prefix: None,
            spider: false,
            max_redirect: DEFAULT_MAX_REDIRECT,
            jobs: 1,
            segments: 1,
            http_version: HttpVersionPolicy::default(),
            sha256: Vec::new(),
            expected_sha256: None,
            user_headers: Vec::new(),
            user_agent: None,
            referer: None,
            tries: DEFAULT_TRIES,
            continue_download: false,
            dns_timeout: None,
            connect_timeout: None,
            read_timeout: Some(DEFAULT_READ_TIMEOUT),
            waitretry: DEFAULT_WAITRETRY,
            retry_connrefused: false,
            retry_on_http_error: Vec::new(),
            limit_rate: None,
            cookies: true,
            load_cookies: None,
            save_cookies: None,
            keep_session_cookies: false,
            hsts_file: None,
            iri: true,
            local_encoding: None,
            remote_encoding: None,
            user: None,
            password: None,
            http_user: None,
            http_password: None,
            auth_no_challenge: false,
            post_data: None,
            post_file: None,
            compression: CompressionMode::None,
            ca_certificate: None,
            check_certificate: true,
            input_file: None,
            ftp_user: None,
            ftp_password: None,
            remove_listing: true,
            glob: true,
            passive_ftp: true,
            preserve_permissions: false,
            retr_symlinks: true,
            ftps_implicit: false,
            ftps_resume_ssl: true,
            ftps_clear_data_connection: false,
            ftps_fallback_to_ftp: false,
            recursive: false,
            reclevel: Some(DEFAULT_RECLEVEL),
            page_requisites: false,
            delete_after: false,
            convert_links: false,
            convert_file_only: false,
            backup_converted: false,
            strict_comments: false,
            robots: true,
            dirstruct: false,
            add_hostdir: true,
            protocol_directories: false,
            cut_dirs: 0,
            accept: Vec::new(),
            reject: Vec::new(),
            accept_regex: None,
            reject_regex: None,
            regex_type: RegexType::Posix,
            domains: Vec::new(),
            exclude_domains: Vec::new(),
            follow_ftp: false,
            follow_tags: Vec::new(),
            ignore_tags: Vec::new(),
            span_hosts: false,
            relative_only: false,
            include_directories: Vec::new(),
            exclude_directories: Vec::new(),
            no_parent: false,
            ignore_case: false,
            https_only: false,
            adjust_extension: false,
            force_html: false,
            base: None,
            rejected_log: None,
            timestamping: false,
            warc_file: None,
            warc_headers: Vec::new(),
            warc_max_size: 0,
            warc_cdx: false,
            warc_cdx_dedup: None,
            warc_compression: true,
            warc_digests: true,
            warc_keep_log: true,
            warc_tempdir: None,
            redacted_cli_args: String::new(),
            if_modified_since: true,
            use_server_timestamps: true,
            trust_server_names: false,
            content_disposition: false,
            content_on_error: false,
            save_headers: false,
            default_page: None,
            restrict_file_names: RestrictFileNames::default(),
            backups: 0,
            unlink: false,
            cache: true,
            http_keep_alive: true,
            ignore_length: false,
            method: None,
            body_data: None,
            body_file: None,
            start_pos: 0,
            server_response: false,
            logfile: None,
            append_output: false,
            debug: false,
            background: false,
            progress: ProgressStyle::default(),
            show_progress: false,
            report_speed_bits: false,
            wait: None,
            random_wait: false,
            quota: None,
            bind_address: None,
            dns_cache: true,
            inet4_only: false,
            inet6_only: false,
            prefer_family: PreferFamily::None,
            netrc: true,
            ask_password: false,
            use_askpass: None,
            certificate: None,
            certificate_type: CertFileType::Pem,
            private_key: None,
            private_key_type: CertFileType::Pem,
            ca_directory: None,
            crl_file: None,
            pinnedpubkey: None,
            secure_protocol: SecureProtocol::Auto,
            random_file: None,
            ciphers: None,
            home_dir: None,
            loaded_config_files: Vec::new(),
        }
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let http_proxy = self.http_proxy.as_deref().map(redact_url_userinfo_text);
        let https_proxy = self.https_proxy.as_deref().map(redact_url_userinfo_text);
        let ftp_proxy = self.ftp_proxy.as_deref().map(redact_url_userinfo_text);
        let env_http_proxy = self.env_http_proxy.as_deref().map(redact_url_userinfo_text);
        let env_https_proxy = self
            .env_https_proxy
            .as_deref()
            .map(redact_url_userinfo_text);
        let env_ftp_proxy = self.env_ftp_proxy.as_deref().map(redact_url_userinfo_text);
        let env_ftps_proxy = self.env_ftps_proxy.as_deref().map(redact_url_userinfo_text);
        let proxy_password = self.proxy_password.as_ref().map(|_| "<redacted>");
        let password = self.password.as_ref().map(|_| "<redacted>");
        let http_password = self.http_password.as_ref().map(|_| "<redacted>");
        let ftp_password = self.ftp_password.as_ref().map(|_| "<redacted>");
        let post_data = self
            .post_data
            .as_ref()
            .map(|s| format!("<{} bytes>", s.len()));
        let body_data = self.body_data.as_ref().map(|_| "<redacted>");
        let referer = self.referer.as_deref().map(redact_url_userinfo_text);
        let base = self.base.as_deref().map(redact_url_userinfo_text);

        f.debug_struct("Options")
            .field("use_proxy", &self.use_proxy)
            .field("http_proxy", &http_proxy)
            .field("https_proxy", &https_proxy)
            .field("ftp_proxy", &ftp_proxy)
            .field("env_http_proxy", &env_http_proxy)
            .field("env_https_proxy", &env_https_proxy)
            .field("env_ftp_proxy", &env_ftp_proxy)
            .field("env_ftps_proxy", &env_ftps_proxy)
            .field("no_proxy", &self.no_proxy)
            .field("proxy_user", &self.proxy_user)
            .field("proxy_password", &proxy_password)
            .field("verbosity", &self.verbosity)
            .field("hsts", &self.hsts)
            .field("no_clobber", &self.no_clobber)
            .field("output_document", &self.output_document)
            .field("directory_prefix", &self.directory_prefix)
            .field("spider", &self.spider)
            .field("max_redirect", &self.max_redirect)
            .field("jobs", &self.jobs)
            .field("segments", &self.segments)
            .field("http_version", &self.http_version)
            .field("sha256", &self.sha256)
            .field("expected_sha256", &self.expected_sha256)
            .field("user_headers", &self.user_headers)
            .field("user_agent", &self.user_agent)
            .field("referer", &referer)
            .field("tries", &self.tries)
            .field("continue_download", &self.continue_download)
            .field("dns_timeout", &self.dns_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("waitretry", &self.waitretry)
            .field("retry_connrefused", &self.retry_connrefused)
            .field("retry_on_http_error", &self.retry_on_http_error)
            .field("limit_rate", &self.limit_rate)
            .field("cookies", &self.cookies)
            .field("load_cookies", &self.load_cookies)
            .field("save_cookies", &self.save_cookies)
            .field("keep_session_cookies", &self.keep_session_cookies)
            .field("hsts_file", &self.hsts_file)
            .field("iri", &self.iri)
            .field("local_encoding", &self.local_encoding)
            .field("remote_encoding", &self.remote_encoding)
            .field("user", &self.user)
            .field("password", &password)
            .field("http_user", &self.http_user)
            .field("http_password", &http_password)
            .field("auth_no_challenge", &self.auth_no_challenge)
            .field("post_data", &post_data)
            .field("post_file", &self.post_file)
            .field("compression", &self.compression)
            .field("ca_certificate", &self.ca_certificate)
            .field("check_certificate", &self.check_certificate)
            .field("input_file", &self.input_file)
            .field("ftp_user", &self.ftp_user)
            .field("ftp_password", &ftp_password)
            .field("remove_listing", &self.remove_listing)
            .field("glob", &self.glob)
            .field("passive_ftp", &self.passive_ftp)
            .field("preserve_permissions", &self.preserve_permissions)
            .field("retr_symlinks", &self.retr_symlinks)
            .field("ftps_implicit", &self.ftps_implicit)
            .field("ftps_resume_ssl", &self.ftps_resume_ssl)
            .field(
                "ftps_clear_data_connection",
                &self.ftps_clear_data_connection,
            )
            .field("ftps_fallback_to_ftp", &self.ftps_fallback_to_ftp)
            .field("recursive", &self.recursive)
            .field("reclevel", &self.reclevel)
            .field("page_requisites", &self.page_requisites)
            .field("delete_after", &self.delete_after)
            .field("convert_links", &self.convert_links)
            .field("convert_file_only", &self.convert_file_only)
            .field("backup_converted", &self.backup_converted)
            .field("strict_comments", &self.strict_comments)
            .field("robots", &self.robots)
            .field("dirstruct", &self.dirstruct)
            .field("add_hostdir", &self.add_hostdir)
            .field("protocol_directories", &self.protocol_directories)
            .field("cut_dirs", &self.cut_dirs)
            .field("accept", &self.accept)
            .field("reject", &self.reject)
            .field("accept_regex", &self.accept_regex)
            .field("reject_regex", &self.reject_regex)
            .field("regex_type", &self.regex_type)
            .field("domains", &self.domains)
            .field("exclude_domains", &self.exclude_domains)
            .field("follow_ftp", &self.follow_ftp)
            .field("follow_tags", &self.follow_tags)
            .field("ignore_tags", &self.ignore_tags)
            .field("span_hosts", &self.span_hosts)
            .field("relative_only", &self.relative_only)
            .field("include_directories", &self.include_directories)
            .field("exclude_directories", &self.exclude_directories)
            .field("no_parent", &self.no_parent)
            .field("ignore_case", &self.ignore_case)
            .field("https_only", &self.https_only)
            .field("adjust_extension", &self.adjust_extension)
            .field("force_html", &self.force_html)
            .field("base", &base)
            .field("rejected_log", &self.rejected_log)
            .field("timestamping", &self.timestamping)
            .field("warc_file", &self.warc_file)
            .field("warc_max_size", &self.warc_max_size)
            .field("warc_cdx", &self.warc_cdx)
            .field("warc_cdx_dedup", &self.warc_cdx_dedup)
            .field("warc_compression", &self.warc_compression)
            .field("warc_digests", &self.warc_digests)
            .field("warc_keep_log", &self.warc_keep_log)
            .field("warc_tempdir", &self.warc_tempdir)
            .field("if_modified_since", &self.if_modified_since)
            .field("use_server_timestamps", &self.use_server_timestamps)
            .field("trust_server_names", &self.trust_server_names)
            .field("content_disposition", &self.content_disposition)
            .field("content_on_error", &self.content_on_error)
            .field("save_headers", &self.save_headers)
            .field("default_page", &self.default_page)
            .field("restrict_file_names", &self.restrict_file_names)
            .field("backups", &self.backups)
            .field("unlink", &self.unlink)
            .field("cache", &self.cache)
            .field("http_keep_alive", &self.http_keep_alive)
            .field("ignore_length", &self.ignore_length)
            .field("method", &self.method)
            .field("body_data", &body_data)
            .field("body_file", &self.body_file)
            .field("start_pos", &self.start_pos)
            .field("server_response", &self.server_response)
            .field("logfile", &self.logfile)
            .field("append_output", &self.append_output)
            .field("debug", &self.debug)
            .field("background", &self.background)
            .field("progress", &self.progress)
            .field("show_progress", &self.show_progress)
            .field("report_speed_bits", &self.report_speed_bits)
            .field("wait", &self.wait)
            .field("random_wait", &self.random_wait)
            .field("quota", &self.quota)
            .field("bind_address", &self.bind_address)
            .field("dns_cache", &self.dns_cache)
            .field("inet4_only", &self.inet4_only)
            .field("inet6_only", &self.inet6_only)
            .field("prefer_family", &self.prefer_family)
            .field("netrc", &self.netrc)
            .field("ask_password", &self.ask_password)
            .field("use_askpass", &self.use_askpass)
            .field("certificate", &self.certificate)
            .field("certificate_type", &self.certificate_type)
            .field("private_key", &self.private_key)
            .field("private_key_type", &self.private_key_type)
            .field("ca_directory", &self.ca_directory)
            .field("crl_file", &self.crl_file)
            .field("pinnedpubkey", &self.pinnedpubkey)
            .field("secure_protocol", &self.secure_protocol)
            .field("random_file", &self.random_file)
            .field("ciphers", &self.ciphers)
            .field("home_dir", &self.home_dir)
            .field("loaded_config_files", &self.loaded_config_files)
            .finish()
    }
}

/// High-level command resolved from CLI arguments, config files, and environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedCommand {
    /// Print version output and exit 0.
    Version,
    /// Print help output and exit 0.
    Help,
    /// Run download logic with immutable options and positional URLs.
    Download {
        options: Box<Options>,
        urls: Vec<OsString>,
    },
}

/// A parsed configuration directive from `.wgetrc`, `wget.ini`, or `-e`/`--execute`.
#[derive(Clone, PartialEq, Eq)]
pub enum ConfigOverride {
    UseProxy(bool),
    HttpProxy(String),
    HttpsProxy(String),
    FtpProxy(String),
    /// `Some(items)` appends to `no_proxy`; `None` (empty value) clears `no_proxy`.
    NoProxy(Option<Vec<String>>),
    ProxyUser(String),
    ProxyPassword(SecretString),
    Quiet(bool),
    Verbose(bool),
    Hsts(bool),
    NoClobber(bool),
    OutputDocument(Option<OutputDocument>),
    DirPrefix(Option<PathBuf>),
    Spider(bool),
    MaxRedirect(usize),
    Jobs(usize),
    Segments(usize),
    HttpVersion(HttpVersionPolicy),
    Header(Option<UserHeader>),
    UserAgent(String),
    Referer(Option<String>),
    Tries(usize),
    Continue(bool),
    Timeout(Option<Duration>),
    DnsTimeout(Option<Duration>),
    ConnectTimeout(Option<Duration>),
    ReadTimeout(Option<Duration>),
    WaitRetry(Duration),
    RetryConnRefused(bool),
    RetryOnHttpError(Vec<u16>),
    LimitRate(Option<u64>),
    Cookies(bool),
    LoadCookies(Option<PathBuf>),
    SaveCookies(Option<PathBuf>),
    KeepSessionCookies(bool),
    HstsFile(Option<PathBuf>),
    Iri(bool),
    LocalEncoding(Option<String>),
    RemoteEncoding(Option<String>),
    User(Option<String>),
    Password(Option<SecretString>),
    HttpUser(Option<String>),
    HttpPassword(Option<SecretString>),
    AuthNoChallenge(bool),
    PostData(Option<String>),
    PostFile(Option<PathBuf>),
    Compression(CompressionMode),
    CaCertificate(Option<PathBuf>),
    CheckCertificate(bool),
    InputFile(Option<InputFile>),
    FtpUser(Option<String>),
    FtpPassword(Option<SecretString>),
    RemoveListing(bool),
    Glob(bool),
    PassiveFtp(bool),
    PreservePermissions(bool),
    RetrSymlinks(bool),
    FtpsImplicit(bool),
    FtpsResumeSsl(bool),
    FtpsClearDataConnection(bool),
    FtpsFallbackToFtp(bool),
    Recursive(bool),
    RecLevel(Option<u32>),
    Mirror(bool),
    PageRequisites(bool),
    DeleteAfter(bool),
    ConvertLinks(bool),
    ConvertFileOnly(bool),
    BackupConverted(bool),
    StrictComments(bool),
    Robots(bool),
    DirStruct(bool),
    AddHostdir(bool),
    ProtocolDirectories(bool),
    CutDirs(usize),
    Accept(Option<Vec<String>>),
    Reject(Option<Vec<String>>),
    AcceptRegex(Option<String>),
    RejectRegex(Option<String>),
    RegexType(RegexType),
    Domains(Option<Vec<String>>),
    ExcludeDomains(Option<Vec<String>>),
    FollowFtp(bool),
    FollowTags(Option<Vec<String>>),
    IgnoreTags(Option<Vec<String>>),
    SpanHosts(bool),
    RelativeOnly(bool),
    IncludeDirectories(Option<Vec<String>>),
    ExcludeDirectories(Option<Vec<String>>),
    NoParent(bool),
    IgnoreCase(bool),
    HttpsOnly(bool),
    AdjustExtension(bool),
    ForceHtml(bool),
    Base(Option<String>),
    RejectedLog(Option<PathBuf>),
    Timestamping(bool),
    // M7c Group A
    WarcFile(Option<PathBuf>),
    WarcHeader(Option<String>),
    WarcMaxSize(u64),
    WarcCdx(bool),
    WarcCdxDedup(Option<PathBuf>),
    WarcCompression(bool),
    WarcDigests(bool),
    WarcKeepLog(bool),
    WarcTempdir(Option<PathBuf>),
    // M7c Group B
    IfModifiedSince(bool),
    UseServerTimestamps(bool),
    TrustServerNames(bool),
    ContentDisposition(bool),
    ContentOnError(bool),
    SaveHeaders(bool),
    DefaultPage(Option<String>),
    RestrictFileNames(RestrictFileNames),
    Backups(usize),
    Unlink(bool),
    Cache(bool),
    HttpKeepAlive(bool),
    IgnoreLength(bool),
    Method(Option<String>),
    BodyData(Option<SecretString>),
    BodyFile(Option<PathBuf>),
    StartPos(u64),
    ServerResponse(bool),
    // M7c Group C
    Logfile(Option<PathBuf>),
    AppendOutput(Option<PathBuf>),
    Debug(bool),
    Background(bool),
    Progress(ProgressStyle),
    ShowProgress(bool),
    ReportSpeedBits(bool),
    Wait(Option<Duration>),
    RandomWait(bool),
    Quota(Option<u64>),
    BindAddress(Option<String>),
    DnsCache(bool),
    Inet4Only(bool),
    Inet6Only(bool),
    PreferFamily(PreferFamily),
    Netrc(bool),
    AskPassword(bool),
    UseAskpass(Option<OsString>),
    // M7c Group D
    Certificate(Option<PathBuf>),
    CertificateType(CertFileType),
    PrivateKey(Option<PathBuf>),
    PrivateKeyType(CertFileType),
    CaDirectory(Option<PathBuf>),
    CrlFile(Option<PathBuf>),
    PinnedPubKey(Option<String>),
    SecureProtocol(SecureProtocol),
    RandomFile(Option<PathBuf>),
    Ciphers(Option<String>),
    NoConfig(bool),
    ChooseConfig(String),
}

impl fmt::Debug for ConfigOverride {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UseProxy(v) => f.debug_tuple("UseProxy").field(v).finish(),
            Self::HttpProxy(v) => f
                .debug_tuple("HttpProxy")
                .field(&redact_url_userinfo_text(v))
                .finish(),
            Self::HttpsProxy(v) => f
                .debug_tuple("HttpsProxy")
                .field(&redact_url_userinfo_text(v))
                .finish(),
            Self::FtpProxy(v) => f
                .debug_tuple("FtpProxy")
                .field(&redact_url_userinfo_text(v))
                .finish(),
            Self::NoProxy(v) => f.debug_tuple("NoProxy").field(v).finish(),
            Self::ProxyUser(v) => f.debug_tuple("ProxyUser").field(v).finish(),
            Self::ProxyPassword(_) => f.debug_tuple("ProxyPassword").field(&"<redacted>").finish(),
            Self::Quiet(v) => f.debug_tuple("Quiet").field(v).finish(),
            Self::Verbose(v) => f.debug_tuple("Verbose").field(v).finish(),
            Self::Hsts(v) => f.debug_tuple("Hsts").field(v).finish(),
            Self::NoClobber(v) => f.debug_tuple("NoClobber").field(v).finish(),
            Self::OutputDocument(v) => f.debug_tuple("OutputDocument").field(v).finish(),
            Self::DirPrefix(v) => f.debug_tuple("DirPrefix").field(v).finish(),
            Self::Spider(v) => f.debug_tuple("Spider").field(v).finish(),
            Self::MaxRedirect(v) => f.debug_tuple("MaxRedirect").field(v).finish(),
            Self::Jobs(v) => f.debug_tuple("Jobs").field(v).finish(),
            Self::Segments(v) => f.debug_tuple("Segments").field(v).finish(),
            Self::HttpVersion(v) => f.debug_tuple("HttpVersion").field(v).finish(),
            Self::Header(v) => f.debug_tuple("Header").field(v).finish(),
            Self::UserAgent(v) => f.debug_tuple("UserAgent").field(v).finish(),
            Self::Referer(v) => f
                .debug_tuple("Referer")
                .field(&v.as_deref().map(redact_url_userinfo_text))
                .finish(),
            Self::Tries(v) => f.debug_tuple("Tries").field(v).finish(),
            Self::Continue(v) => f.debug_tuple("Continue").field(v).finish(),
            Self::Timeout(v) => f.debug_tuple("Timeout").field(v).finish(),
            Self::DnsTimeout(v) => f.debug_tuple("DnsTimeout").field(v).finish(),
            Self::ConnectTimeout(v) => f.debug_tuple("ConnectTimeout").field(v).finish(),
            Self::ReadTimeout(v) => f.debug_tuple("ReadTimeout").field(v).finish(),
            Self::WaitRetry(v) => f.debug_tuple("WaitRetry").field(v).finish(),
            Self::RetryConnRefused(v) => f.debug_tuple("RetryConnRefused").field(v).finish(),
            Self::RetryOnHttpError(v) => f.debug_tuple("RetryOnHttpError").field(v).finish(),
            Self::LimitRate(v) => f.debug_tuple("LimitRate").field(v).finish(),
            Self::Cookies(v) => f.debug_tuple("Cookies").field(v).finish(),
            Self::LoadCookies(v) => f.debug_tuple("LoadCookies").field(v).finish(),
            Self::SaveCookies(v) => f.debug_tuple("SaveCookies").field(v).finish(),
            Self::KeepSessionCookies(v) => f.debug_tuple("KeepSessionCookies").field(v).finish(),
            Self::HstsFile(v) => f.debug_tuple("HstsFile").field(v).finish(),
            Self::Iri(v) => f.debug_tuple("Iri").field(v).finish(),
            Self::LocalEncoding(v) => f.debug_tuple("LocalEncoding").field(v).finish(),
            Self::RemoteEncoding(v) => f.debug_tuple("RemoteEncoding").field(v).finish(),
            Self::User(v) => f.debug_tuple("User").field(v).finish(),
            Self::Password(_) => f.debug_tuple("Password").field(&"<redacted>").finish(),
            Self::HttpUser(v) => f.debug_tuple("HttpUser").field(v).finish(),
            Self::HttpPassword(_) => f.debug_tuple("HttpPassword").field(&"<redacted>").finish(),
            Self::AuthNoChallenge(v) => f.debug_tuple("AuthNoChallenge").field(v).finish(),
            Self::PostData(v) => f
                .debug_tuple("PostData")
                .field(&v.as_ref().map(|s| format!("<{} bytes>", s.len())))
                .finish(),
            Self::PostFile(v) => f.debug_tuple("PostFile").field(v).finish(),
            Self::Compression(v) => f.debug_tuple("Compression").field(v).finish(),
            Self::CaCertificate(v) => f.debug_tuple("CaCertificate").field(v).finish(),
            Self::CheckCertificate(v) => f.debug_tuple("CheckCertificate").field(v).finish(),
            Self::InputFile(v) => f.debug_tuple("InputFile").field(v).finish(),
            Self::FtpUser(v) => f.debug_tuple("FtpUser").field(v).finish(),
            Self::FtpPassword(_) => f.debug_tuple("FtpPassword").field(&"<redacted>").finish(),
            Self::RemoveListing(v) => f.debug_tuple("RemoveListing").field(v).finish(),
            Self::Glob(v) => f.debug_tuple("Glob").field(v).finish(),
            Self::PassiveFtp(v) => f.debug_tuple("PassiveFtp").field(v).finish(),
            Self::PreservePermissions(v) => f.debug_tuple("PreservePermissions").field(v).finish(),
            Self::RetrSymlinks(v) => f.debug_tuple("RetrSymlinks").field(v).finish(),
            Self::FtpsImplicit(v) => f.debug_tuple("FtpsImplicit").field(v).finish(),
            Self::FtpsResumeSsl(v) => f.debug_tuple("FtpsResumeSsl").field(v).finish(),
            Self::FtpsClearDataConnection(v) => {
                f.debug_tuple("FtpsClearDataConnection").field(v).finish()
            }
            Self::FtpsFallbackToFtp(v) => f.debug_tuple("FtpsFallbackToFtp").field(v).finish(),
            Self::Recursive(v) => f.debug_tuple("Recursive").field(v).finish(),
            Self::RecLevel(v) => f.debug_tuple("RecLevel").field(v).finish(),
            Self::Mirror(v) => f.debug_tuple("Mirror").field(v).finish(),
            Self::PageRequisites(v) => f.debug_tuple("PageRequisites").field(v).finish(),
            Self::DeleteAfter(v) => f.debug_tuple("DeleteAfter").field(v).finish(),
            Self::ConvertLinks(v) => f.debug_tuple("ConvertLinks").field(v).finish(),
            Self::ConvertFileOnly(v) => f.debug_tuple("ConvertFileOnly").field(v).finish(),
            Self::BackupConverted(v) => f.debug_tuple("BackupConverted").field(v).finish(),
            Self::StrictComments(v) => f.debug_tuple("StrictComments").field(v).finish(),
            Self::Robots(v) => f.debug_tuple("Robots").field(v).finish(),
            Self::DirStruct(v) => f.debug_tuple("DirStruct").field(v).finish(),
            Self::AddHostdir(v) => f.debug_tuple("AddHostdir").field(v).finish(),
            Self::ProtocolDirectories(v) => f.debug_tuple("ProtocolDirectories").field(v).finish(),
            Self::CutDirs(v) => f.debug_tuple("CutDirs").field(v).finish(),
            Self::Accept(v) => f.debug_tuple("Accept").field(v).finish(),
            Self::Reject(v) => f.debug_tuple("Reject").field(v).finish(),
            Self::AcceptRegex(v) => f.debug_tuple("AcceptRegex").field(v).finish(),
            Self::RejectRegex(v) => f.debug_tuple("RejectRegex").field(v).finish(),
            Self::RegexType(v) => f.debug_tuple("RegexType").field(v).finish(),
            Self::Domains(v) => f.debug_tuple("Domains").field(v).finish(),
            Self::ExcludeDomains(v) => f.debug_tuple("ExcludeDomains").field(v).finish(),
            Self::FollowFtp(v) => f.debug_tuple("FollowFtp").field(v).finish(),
            Self::FollowTags(v) => f.debug_tuple("FollowTags").field(v).finish(),
            Self::IgnoreTags(v) => f.debug_tuple("IgnoreTags").field(v).finish(),
            Self::SpanHosts(v) => f.debug_tuple("SpanHosts").field(v).finish(),
            Self::RelativeOnly(v) => f.debug_tuple("RelativeOnly").field(v).finish(),
            Self::IncludeDirectories(v) => f.debug_tuple("IncludeDirectories").field(v).finish(),
            Self::ExcludeDirectories(v) => f.debug_tuple("ExcludeDirectories").field(v).finish(),
            Self::NoParent(v) => f.debug_tuple("NoParent").field(v).finish(),
            Self::IgnoreCase(v) => f.debug_tuple("IgnoreCase").field(v).finish(),
            Self::HttpsOnly(v) => f.debug_tuple("HttpsOnly").field(v).finish(),
            Self::AdjustExtension(v) => f.debug_tuple("AdjustExtension").field(v).finish(),
            Self::ForceHtml(v) => f.debug_tuple("ForceHtml").field(v).finish(),
            Self::Base(v) => f
                .debug_tuple("Base")
                .field(&v.as_deref().map(redact_url_userinfo_text))
                .finish(),
            Self::RejectedLog(v) => f.debug_tuple("RejectedLog").field(v).finish(),
            Self::Timestamping(v) => f.debug_tuple("Timestamping").field(v).finish(),
            Self::WarcFile(v) => f.debug_tuple("WarcFile").field(v).finish(),
            Self::WarcHeader(v) => f
                .debug_tuple("WarcHeader")
                .field(&v.as_deref().map(redact_header_text))
                .finish(),
            Self::WarcMaxSize(v) => f.debug_tuple("WarcMaxSize").field(v).finish(),
            Self::WarcCdx(v) => f.debug_tuple("WarcCdx").field(v).finish(),
            Self::WarcCdxDedup(v) => f.debug_tuple("WarcCdxDedup").field(v).finish(),
            Self::WarcCompression(v) => f.debug_tuple("WarcCompression").field(v).finish(),
            Self::WarcDigests(v) => f.debug_tuple("WarcDigests").field(v).finish(),
            Self::WarcKeepLog(v) => f.debug_tuple("WarcKeepLog").field(v).finish(),
            Self::WarcTempdir(v) => f.debug_tuple("WarcTempdir").field(v).finish(),
            Self::IfModifiedSince(v) => f.debug_tuple("IfModifiedSince").field(v).finish(),
            Self::UseServerTimestamps(v) => f.debug_tuple("UseServerTimestamps").field(v).finish(),
            Self::TrustServerNames(v) => f.debug_tuple("TrustServerNames").field(v).finish(),
            Self::ContentDisposition(v) => f.debug_tuple("ContentDisposition").field(v).finish(),
            Self::ContentOnError(v) => f.debug_tuple("ContentOnError").field(v).finish(),
            Self::SaveHeaders(v) => f.debug_tuple("SaveHeaders").field(v).finish(),
            Self::DefaultPage(v) => f.debug_tuple("DefaultPage").field(v).finish(),
            Self::RestrictFileNames(v) => f.debug_tuple("RestrictFileNames").field(v).finish(),
            Self::Backups(v) => f.debug_tuple("Backups").field(v).finish(),
            Self::Unlink(v) => f.debug_tuple("Unlink").field(v).finish(),
            Self::Cache(v) => f.debug_tuple("Cache").field(v).finish(),
            Self::HttpKeepAlive(v) => f.debug_tuple("HttpKeepAlive").field(v).finish(),
            Self::IgnoreLength(v) => f.debug_tuple("IgnoreLength").field(v).finish(),
            Self::Method(v) => f.debug_tuple("Method").field(v).finish(),
            Self::BodyData(_) => f.debug_tuple("BodyData").field(&"<redacted>").finish(),
            Self::BodyFile(v) => f.debug_tuple("BodyFile").field(v).finish(),
            Self::StartPos(v) => f.debug_tuple("StartPos").field(v).finish(),
            Self::ServerResponse(v) => f.debug_tuple("ServerResponse").field(v).finish(),
            Self::Logfile(v) => f.debug_tuple("Logfile").field(v).finish(),
            Self::AppendOutput(v) => f.debug_tuple("AppendOutput").field(v).finish(),
            Self::Debug(v) => f.debug_tuple("Debug").field(v).finish(),
            Self::Background(v) => f.debug_tuple("Background").field(v).finish(),
            Self::Progress(v) => f.debug_tuple("Progress").field(v).finish(),
            Self::ShowProgress(v) => f.debug_tuple("ShowProgress").field(v).finish(),
            Self::ReportSpeedBits(v) => f.debug_tuple("ReportSpeedBits").field(v).finish(),
            Self::Wait(v) => f.debug_tuple("Wait").field(v).finish(),
            Self::RandomWait(v) => f.debug_tuple("RandomWait").field(v).finish(),
            Self::Quota(v) => f.debug_tuple("Quota").field(v).finish(),
            Self::BindAddress(v) => f.debug_tuple("BindAddress").field(v).finish(),
            Self::DnsCache(v) => f.debug_tuple("DnsCache").field(v).finish(),
            Self::Inet4Only(v) => f.debug_tuple("Inet4Only").field(v).finish(),
            Self::Inet6Only(v) => f.debug_tuple("Inet6Only").field(v).finish(),
            Self::PreferFamily(v) => f.debug_tuple("PreferFamily").field(v).finish(),
            Self::Netrc(v) => f.debug_tuple("Netrc").field(v).finish(),
            Self::AskPassword(v) => f.debug_tuple("AskPassword").field(v).finish(),
            Self::UseAskpass(v) => f.debug_tuple("UseAskpass").field(v).finish(),
            Self::Certificate(v) => f.debug_tuple("Certificate").field(v).finish(),
            Self::CertificateType(v) => f.debug_tuple("CertificateType").field(v).finish(),
            Self::PrivateKey(v) => f.debug_tuple("PrivateKey").field(v).finish(),
            Self::PrivateKeyType(v) => f.debug_tuple("PrivateKeyType").field(v).finish(),
            Self::CaDirectory(v) => f.debug_tuple("CaDirectory").field(v).finish(),
            Self::CrlFile(v) => f.debug_tuple("CrlFile").field(v).finish(),
            Self::PinnedPubKey(v) => f.debug_tuple("PinnedPubKey").field(v).finish(),
            Self::SecureProtocol(v) => f.debug_tuple("SecureProtocol").field(v).finish(),
            Self::RandomFile(v) => f.debug_tuple("RandomFile").field(v).finish(),
            Self::Ciphers(v) => f.debug_tuple("Ciphers").field(v).finish(),
            Self::NoConfig(v) => f.debug_tuple("NoConfig").field(v).finish(),
            Self::ChooseConfig(v) => f.debug_tuple("ChooseConfig").field(v).finish(),
        }
    }
}

/// Resolves the Windows user home directory matching C Wget 1.20.3 `src/init.c::home_dir`.
///
/// Exact precedence and empty-value boundaries:
/// 1. `HOME`: if set and non-empty, returns `Some(HOME)`. If explicitly set to `""` (empty),
///    returns `None` WITHOUT falling back to `USERPROFILE`, `HOMEDRIVE`+`HOMEPATH`, or `exe_dir`
///    (matching C Wget `if (!home)` where empty `HOME=""` suppresses `USERPROFILE/.wgetrc`,
///    while avoiding probing drive-root `/.wgetrc`).
/// 2. `USERPROFILE`: if set and non-empty, returns `Some(USERPROFILE)`; empty falls through.
/// 3. `HOMEDRIVE` + `HOMEPATH`: if BOTH are set and non-empty, returns their concatenation;
///    otherwise falls through.
/// 4. `exe_dir`: directory containing `wget.exe` (`ws_mypath()`), if non-empty.
pub fn resolve_home_dir(env: &EnvSnapshot, exe_dir: &Path) -> Option<PathBuf> {
    if let Some(home) = env.get_os("HOME") {
        if home.is_empty() {
            return None;
        }
        return Some(PathBuf::from(home));
    }

    if let Some(profile) = env.get_os("USERPROFILE") {
        if !profile.is_empty() {
            return Some(PathBuf::from(profile));
        }
    }

    if let (Some(drive), Some(path)) = (env.get_os("HOMEDRIVE"), env.get_os("HOMEPATH")) {
        if !drive.is_empty() && !path.is_empty() {
            let mut combined = OsString::with_capacity(drive.len() + path.len());
            combined.push(drive);
            combined.push(path);
            return Some(PathBuf::from(combined));
        }
    }

    if !exe_dir.as_os_str().is_empty() {
        Some(exe_dir.to_path_buf())
    } else {
        None
    }
}

impl Options {
    /// The `--header` value that is sent for `name`: the last one given, unless it was removed.
    pub(crate) fn user_header(&self, name: &str) -> Option<&HeaderValue> {
        let last = self
            .user_headers
            .iter()
            .rfind(|header| header.name() == name)?;
        match last {
            UserHeader::Set { value, .. } => Some(value),
            UserHeader::Remove { .. } => None,
        }
    }

    /// Whether requests carry a body. Even `--method=GET` may have one.
    pub(crate) fn has_request_body(&self) -> bool {
        self.post_data.is_some()
            || self.post_file.is_some()
            || self.body_data.is_some()
            || self.body_file.is_some()
    }

    /// Names the first option that only HTTP/1.1 can honor.
    fn http1_only_option(&self) -> Option<&'static str> {
        let hop_by_hop = [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
        ]
        .iter()
        .any(|name| self.user_header(name).is_some())
            || self
                .user_header("te")
                .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"trailers"));
        [
            (hop_by_hop, "a connection-specific header"),
            (!self.http_keep_alive, "--no-http-keep-alive"),
            (self.warc_file.is_some(), "--warc-file"),
        ]
        .into_iter()
        .find_map(|(applies, name)| applies.then_some(name))
    }

    fn check_http_version(&self) -> Result<(), RwgetError> {
        if !self.http_version.is_required() {
            return Ok(());
        }
        let (version, conflict) = match self.http_version {
            HttpVersionPolicy::Http3 => {
                let method = self.method.as_deref().unwrap_or("GET");
                let quic_conflict = if self.has_request_body() {
                    Some("a request body")
                } else if !matches!(method, "GET" | "HEAD") {
                    Some("a method other than GET and HEAD")
                } else if self.secure_protocol == SecureProtocol::Tls12 {
                    Some("--secure-protocol=TLSv1_2")
                } else {
                    None
                };
                (3, quic_conflict)
            }
            _ => (2, None),
        };
        match conflict.or_else(|| self.http1_only_option()) {
            Some(name) => Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: --http-version={version} cannot be combined with {name}."),
            )),
            None => Ok(()),
        }
    }

    /// Returns the version policy with `auto` limited to HTTP/1.1 where other options need it.
    pub(crate) fn effective_http_version(&self) -> HttpVersionPolicy {
        match self.http_version {
            HttpVersionPolicy::Auto if self.http1_only_option().is_some() => {
                HttpVersionPolicy::Http1
            }
            policy => policy,
        }
    }

    /// Returns the options for the URL at `index` of a batch, with its `--sha256` digest bound.
    pub(crate) fn for_url(&self, index: usize) -> Cow<'_, Self> {
        match self.sha256.get(index) {
            None => Cow::Borrowed(self),
            Some(&digest) => Cow::Owned(Self {
                expected_sha256: Some(ExpectedSha256 {
                    url_number: index + 1,
                    digest,
                }),
                ..self.clone()
            }),
        }
    }
}

/// Splits a comma-separated `no_proxy` value into trimmed, non-empty host/pattern items.
pub fn parse_no_proxy_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Parses a single `.wgetrc` / `wget.ini` / `-e` line into an optional [`ConfigOverride`].
///
/// Returns `Ok(None)` for blank lines and `#` comment lines.
pub fn parse_config_line(line: &str) -> Result<Option<ConfigOverride>, ConfigLineError> {
    let trimmed = line.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }

    let name_end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or(trimmed.len());
    if name_end == 0 {
        return Err(ConfigLineError::SyntaxError);
    }

    let raw_name = &trimmed[..name_end];
    let after_name = trimmed[name_end..].trim_start_matches(|c: char| c.is_ascii_whitespace());
    let Some(after_eq) = after_name.strip_prefix('=') else {
        return Err(ConfigLineError::SyntaxError);
    };
    let val = after_eq.trim_start_matches(|c: char| c.is_ascii_whitespace());

    let normalized = normalize_directive_name(raw_name);
    let parsed = match normalized.as_str() {
        "useproxy" => ConfigOverride::UseProxy(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "httpproxy" => ConfigOverride::HttpProxy(val.to_string()),
        "httpsproxy" => ConfigOverride::HttpsProxy(val.to_string()),
        "ftpproxy" => ConfigOverride::FtpProxy(val.to_string()),
        "noproxy" => {
            if val.is_empty() {
                ConfigOverride::NoProxy(None)
            } else {
                ConfigOverride::NoProxy(Some(parse_no_proxy_list(val)))
            }
        }
        "proxyuser" => ConfigOverride::ProxyUser(val.to_string()),
        "proxypassword" | "proxypasswd" => {
            ConfigOverride::ProxyPassword(SecretString::new(val.to_string()))
        }
        "quiet" => ConfigOverride::Quiet(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "verbose" => ConfigOverride::Verbose(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "hsts" => ConfigOverride::Hsts(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "noclobber" => ConfigOverride::NoClobber(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "outputdocument" => {
            if val.is_empty() {
                ConfigOverride::OutputDocument(None)
            } else {
                ConfigOverride::OutputDocument(Some(OutputDocument::from_os_string(
                    OsString::from(val),
                )))
            }
        }
        "dirprefix" => {
            if val.is_empty() {
                ConfigOverride::DirPrefix(None)
            } else {
                ConfigOverride::DirPrefix(Some(PathBuf::from(val)))
            }
        }
        "spider" => ConfigOverride::Spider(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "jobs" => ConfigOverride::Jobs(
            parse_count(raw_name, val, MAX_JOBS).map_err(ConfigLineError::InvalidValue)?,
        ),
        "segments" => ConfigOverride::Segments(
            parse_count(raw_name, val, MAX_SEGMENTS).map_err(ConfigLineError::InvalidValue)?,
        ),
        "httpversion" => ConfigOverride::HttpVersion(
            parse_http_version(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "maxredirect" => ConfigOverride::MaxRedirect(
            parse_wget_number(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "header" => ConfigOverride::Header(
            parse_user_header(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "useragent" => {
            validate_header_value(raw_name, val).map_err(ConfigLineError::InvalidValue)?;
            ConfigOverride::UserAgent(val.to_string())
        }
        "referer" => {
            if val.is_empty() {
                ConfigOverride::Referer(None)
            } else {
                validate_header_value(raw_name, val).map_err(ConfigLineError::InvalidValue)?;
                ConfigOverride::Referer(Some(val.to_string()))
            }
        }
        "tries" | "numtries" => ConfigOverride::Tries(
            parse_wget_number_inf(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "continue" | "alwaysrest" => ConfigOverride::Continue(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "timeout" => ConfigOverride::Timeout(
            parse_wget_time(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "dnstimeout" => ConfigOverride::DnsTimeout(
            parse_wget_time(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "connecttimeout" => ConfigOverride::ConnectTimeout(
            parse_wget_time(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "readtimeout" => ConfigOverride::ReadTimeout(
            parse_wget_time(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "waitretry" => ConfigOverride::WaitRetry(
            parse_wget_time(raw_name, val)
                .map_err(ConfigLineError::InvalidValue)?
                .unwrap_or(Duration::ZERO),
        ),
        "retryconnrefused" => ConfigOverride::RetryConnRefused(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "retryonhttperror" => {
            if val.is_empty() {
                ConfigOverride::RetryOnHttpError(Vec::new())
            } else {
                ConfigOverride::RetryOnHttpError(
                    parse_retry_on_http_error(raw_name, val)
                        .map_err(ConfigLineError::InvalidValue)?,
                )
            }
        }
        "limitrate" => ConfigOverride::LimitRate(
            parse_wget_rate(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "cookies" => ConfigOverride::Cookies(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "loadcookies" => {
            if val.is_empty() {
                ConfigOverride::LoadCookies(None)
            } else {
                ConfigOverride::LoadCookies(Some(PathBuf::from(val)))
            }
        }
        "savecookies" => {
            if val.is_empty() {
                ConfigOverride::SaveCookies(None)
            } else {
                ConfigOverride::SaveCookies(Some(PathBuf::from(val)))
            }
        }
        "keepsessioncookies" => ConfigOverride::KeepSessionCookies(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "hstsfile" => {
            if val.is_empty() {
                ConfigOverride::HstsFile(None)
            } else {
                ConfigOverride::HstsFile(Some(PathBuf::from(val)))
            }
        }
        "iri" => ConfigOverride::Iri(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "localencoding" => {
            if val.is_empty() {
                ConfigOverride::LocalEncoding(None)
            } else {
                validate_encoding_name(raw_name, val).map_err(ConfigLineError::InvalidValue)?;
                ConfigOverride::LocalEncoding(Some(val.to_string()))
            }
        }
        "remoteencoding" => {
            if val.is_empty() {
                ConfigOverride::RemoteEncoding(None)
            } else {
                validate_encoding_name(raw_name, val).map_err(ConfigLineError::InvalidValue)?;
                ConfigOverride::RemoteEncoding(Some(val.to_string()))
            }
        }
        "user" => {
            if val.is_empty() {
                ConfigOverride::User(None)
            } else {
                ConfigOverride::User(Some(val.to_string()))
            }
        }
        "password" | "passwd" => {
            if val.is_empty() {
                ConfigOverride::Password(None)
            } else {
                ConfigOverride::Password(Some(SecretString::new(val.to_string())))
            }
        }
        "httpuser" => {
            if val.is_empty() {
                ConfigOverride::HttpUser(None)
            } else {
                ConfigOverride::HttpUser(Some(val.to_string()))
            }
        }
        "httppassword" | "httppasswd" => {
            if val.is_empty() {
                ConfigOverride::HttpPassword(None)
            } else {
                ConfigOverride::HttpPassword(Some(SecretString::new(val.to_string())))
            }
        }
        "authnochallenge" => ConfigOverride::AuthNoChallenge(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "postdata" => ConfigOverride::PostData(Some(val.to_string())),
        "postfile" => {
            if val.is_empty() {
                ConfigOverride::PostFile(None)
            } else {
                ConfigOverride::PostFile(Some(PathBuf::from(val)))
            }
        }
        "compression" => ConfigOverride::Compression(
            parse_compression_mode(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "cacertificate" => {
            if val.is_empty() {
                ConfigOverride::CaCertificate(None)
            } else {
                ConfigOverride::CaCertificate(Some(PathBuf::from(val)))
            }
        }
        "checkcertificate" => ConfigOverride::CheckCertificate(
            parse_check_certificate(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "input" | "inputfile" => {
            if val.is_empty() {
                ConfigOverride::InputFile(None)
            } else {
                ConfigOverride::InputFile(Some(InputFile::from_os_string(OsString::from(val))))
            }
        }
        "ftpuser" | "login" => {
            if val.is_empty() {
                ConfigOverride::FtpUser(None)
            } else {
                ConfigOverride::FtpUser(Some(val.to_string()))
            }
        }
        "ftppassword" | "ftppasswd" => {
            if val.is_empty() {
                ConfigOverride::FtpPassword(None)
            } else {
                ConfigOverride::FtpPassword(Some(SecretString::new(val.to_string())))
            }
        }
        "removelisting" => ConfigOverride::RemoveListing(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "glob" => ConfigOverride::Glob(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "passiveftp" => ConfigOverride::PassiveFtp(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "preservepermissions" => ConfigOverride::PreservePermissions(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "retrsymlinks" => ConfigOverride::RetrSymlinks(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "ftpsimplicit" => ConfigOverride::FtpsImplicit(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "ftpsresumessl" => ConfigOverride::FtpsResumeSsl(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "ftpscleardataconnection" => ConfigOverride::FtpsClearDataConnection(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "ftpsfallbacktoftp" => ConfigOverride::FtpsFallbackToFtp(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "recursive" => ConfigOverride::Recursive(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "reclevel" => ConfigOverride::RecLevel(
            parse_wget_reclevel(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "mirror" => ConfigOverride::Mirror(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "pagerequisites" => ConfigOverride::PageRequisites(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "deleteafter" => ConfigOverride::DeleteAfter(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "convertlinks" => ConfigOverride::ConvertLinks(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "convertfileonly" => ConfigOverride::ConvertFileOnly(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "backupconverted" => ConfigOverride::BackupConverted(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "strictcomments" => ConfigOverride::StrictComments(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "robots" => ConfigOverride::Robots(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "dirstruct" => ConfigOverride::DirStruct(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "addhostdir" => ConfigOverride::AddHostdir(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "protocoldirectories" => ConfigOverride::ProtocolDirectories(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "cutdirs" => ConfigOverride::CutDirs(
            parse_wget_number(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "accept" => ConfigOverride::Accept(parse_comma_list_opt(val)),
        "reject" => ConfigOverride::Reject(parse_comma_list_opt(val)),
        "acceptregex" => ConfigOverride::AcceptRegex(if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }),
        "rejectregex" => ConfigOverride::RejectRegex(if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }),
        "regextype" => ConfigOverride::RegexType(
            parse_regex_type(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "domains" => ConfigOverride::Domains(parse_comma_list_opt(val)),
        "excludedomains" => ConfigOverride::ExcludeDomains(parse_comma_list_opt(val)),
        "followftp" => ConfigOverride::FollowFtp(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "followtags" => ConfigOverride::FollowTags(parse_comma_list_opt(val)),
        "ignoretags" => ConfigOverride::IgnoreTags(parse_comma_list_opt(val)),
        "spanhosts" => ConfigOverride::SpanHosts(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "relativeonly" => ConfigOverride::RelativeOnly(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "includedirectories" => ConfigOverride::IncludeDirectories(parse_directory_list_opt(val)),
        "excludedirectories" => ConfigOverride::ExcludeDirectories(parse_directory_list_opt(val)),
        "noparent" => ConfigOverride::NoParent(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "ignorecase" => ConfigOverride::IgnoreCase(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "httpsonly" => ConfigOverride::HttpsOnly(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "adjustextension" | "htmlextension" => ConfigOverride::AdjustExtension(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "forcehtml" => ConfigOverride::ForceHtml(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "base" => ConfigOverride::Base(if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }),
        "rejectedlog" => ConfigOverride::RejectedLog(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "timestamping" => ConfigOverride::Timestamping(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        // --- M7c Group A: WARC ---
        "warcfile" => ConfigOverride::WarcFile(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "warcheader" => ConfigOverride::WarcHeader(
            parse_warc_header(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "warcmaxsize" => ConfigOverride::WarcMaxSize(
            parse_wget_rate(raw_name, val)
                .map_err(ConfigLineError::InvalidValue)?
                .unwrap_or(0),
        ),
        "warccdx" => ConfigOverride::WarcCdx(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "warccdxdedup" | "warcdedup" => ConfigOverride::WarcCdxDedup(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "warccompression" => ConfigOverride::WarcCompression(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "warcdigests" => ConfigOverride::WarcDigests(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "warckeeplog" => ConfigOverride::WarcKeepLog(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "warctempdir" => ConfigOverride::WarcTempdir(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        // --- M7c Group B: Timestamping, Filenames, Backups & HTTP Scripting ---
        "ifmodifiedsince" => ConfigOverride::IfModifiedSince(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "useservertimestamps" => ConfigOverride::UseServerTimestamps(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "trustservernames" => ConfigOverride::TrustServerNames(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "contentdisposition" => ConfigOverride::ContentDisposition(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "contentonerror" => ConfigOverride::ContentOnError(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "saveheaders" => ConfigOverride::SaveHeaders(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "defaultpage" => ConfigOverride::DefaultPage(if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }),
        "restrictfilenames" => ConfigOverride::RestrictFileNames(
            parse_restrict_file_names(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "backups" => ConfigOverride::Backups(
            parse_wget_number(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "unlink" => ConfigOverride::Unlink(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "cache" => ConfigOverride::Cache(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "httpkeepalive" => ConfigOverride::HttpKeepAlive(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "ignorelength" => ConfigOverride::IgnoreLength(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "method" => ConfigOverride::Method(
            parse_http_method(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "bodydata" => ConfigOverride::BodyData(if val.is_empty() {
            None
        } else {
            Some(SecretString::new(val.to_string()))
        }),
        "bodyfile" => ConfigOverride::BodyFile(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "startpos" => ConfigOverride::StartPos(
            parse_wget_bytes(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "serverresponse" => ConfigOverride::ServerResponse(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        // --- M7c Group C: Logging, Progress, Pacing, Quota, Networking & Auth Helpers ---
        "logfile" | "outputfile" => ConfigOverride::Logfile(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "appendoutput" => ConfigOverride::AppendOutput(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "debug" => ConfigOverride::Debug(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "background" => ConfigOverride::Background(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "progress" => ConfigOverride::Progress(
            parse_progress_style(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "showprogress" => ConfigOverride::ShowProgress(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "reportspeed" => ConfigOverride::ReportSpeedBits(
            parse_report_speed(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "wait" => ConfigOverride::Wait(
            parse_wget_time(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "randomwait" => ConfigOverride::RandomWait(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "quota" => ConfigOverride::Quota(
            parse_wget_rate(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "bindaddress" => ConfigOverride::BindAddress(if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }),
        "dnscache" => ConfigOverride::DnsCache(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "inet4only" => ConfigOverride::Inet4Only(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "inet6only" => ConfigOverride::Inet6Only(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "preferfamily" => ConfigOverride::PreferFamily(
            parse_prefer_family(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "netrc" => ConfigOverride::Netrc(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "askpassword" => ConfigOverride::AskPassword(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "useaskpass" => ConfigOverride::UseAskpass(Some(OsString::from(val))),
        // --- M7c Group D: Advanced TLS ---
        "certificate" => ConfigOverride::Certificate(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "certificatetype" => ConfigOverride::CertificateType(
            parse_cert_file_type(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "privatekey" => ConfigOverride::PrivateKey(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "privatekeytype" => ConfigOverride::PrivateKeyType(
            parse_cert_file_type(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "cadirectory" => ConfigOverride::CaDirectory(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "crlfile" => ConfigOverride::CrlFile(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "pinnedpubkey" => ConfigOverride::PinnedPubKey(if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }),
        "secureprotocol" => ConfigOverride::SecureProtocol(
            parse_secure_protocol(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "randomfile" => ConfigOverride::RandomFile(if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }),
        "ciphers" => ConfigOverride::Ciphers(if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }),
        "noconfig" => ConfigOverride::NoConfig(
            parse_wget_bool(raw_name, val).map_err(ConfigLineError::InvalidValue)?,
        ),
        "chooseconfig" => ConfigOverride::ChooseConfig(val.to_string()),
        _ => {
            return Err(ConfigLineError::UnknownCommand(raw_name.to_string()));
        }
    };

    Ok(Some(parsed))
}

/// Structured error produced while parsing a single config directive line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigLineError {
    SyntaxError,
    UnknownCommand(String),
    InvalidValue(RwgetError),
}

struct BuilderState {
    use_proxy: bool,
    http_proxy: Option<String>,
    https_proxy: Option<String>,
    ftp_proxy: Option<String>,
    env_http_proxy: Option<String>,
    env_https_proxy: Option<String>,
    env_ftp_proxy: Option<String>,
    env_ftps_proxy: Option<String>,
    no_proxy: Vec<String>,
    proxy_user: Option<String>,
    proxy_password: Option<SecretString>,
    quiet: bool,
    /// Three-state matching C Wget `opt.verbose` (`None` == `-1`, uninitialized).
    verbose: Option<bool>,
    hsts: bool,
    no_clobber: bool,
    output_document: Option<OutputDocument>,
    directory_prefix: Option<PathBuf>,
    spider: bool,
    max_redirect: usize,
    jobs: usize,
    segments: usize,
    http_version: HttpVersionPolicy,
    sha256: Vec<Sha256Digest>,
    user_headers: Vec<UserHeader>,
    user_agent: Option<String>,
    referer: Option<String>,
    tries: usize,
    continue_download: bool,
    dns_timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    waitretry: Duration,
    retry_connrefused: bool,
    retry_on_http_error: Vec<u16>,
    limit_rate: Option<u64>,
    cookies: bool,
    load_cookies: Option<PathBuf>,
    save_cookies: Option<PathBuf>,
    keep_session_cookies: bool,
    hsts_file: Option<PathBuf>,
    iri: bool,
    local_encoding: Option<String>,
    remote_encoding: Option<String>,
    user: Option<String>,
    password: Option<SecretString>,
    http_user: Option<String>,
    http_password: Option<SecretString>,
    auth_no_challenge: bool,
    post_data: Option<String>,
    post_file: Option<PathBuf>,
    compression: CompressionMode,
    ca_certificate: Option<PathBuf>,
    check_certificate: bool,
    input_file: Option<InputFile>,
    ftp_user: Option<String>,
    ftp_password: Option<SecretString>,
    remove_listing: bool,
    glob: bool,
    passive_ftp: bool,
    preserve_permissions: bool,
    retr_symlinks: bool,
    ftps_implicit: bool,
    ftps_resume_ssl: bool,
    ftps_clear_data_connection: bool,
    ftps_fallback_to_ftp: bool,
    recursive: bool,
    reclevel: Option<u32>,
    page_requisites: bool,
    delete_after: bool,
    convert_links: bool,
    convert_file_only: bool,
    backup_converted: bool,
    strict_comments: bool,
    robots: bool,
    dirstruct: bool,
    no_dirstruct: bool,
    add_hostdir: bool,
    protocol_directories: bool,
    cut_dirs: usize,
    accept: Vec<String>,
    reject: Vec<String>,
    accept_regex: Option<String>,
    reject_regex: Option<String>,
    regex_type: RegexType,
    domains: Vec<String>,
    exclude_domains: Vec<String>,
    follow_ftp: bool,
    follow_tags: Vec<String>,
    ignore_tags: Vec<String>,
    span_hosts: bool,
    relative_only: bool,
    include_directories: Vec<String>,
    exclude_directories: Vec<String>,
    no_parent: bool,
    ignore_case: bool,
    https_only: bool,
    adjust_extension: bool,
    force_html: bool,
    base: Option<String>,
    rejected_log: Option<PathBuf>,
    timestamping: bool,
    warc_file: Option<PathBuf>,
    warc_headers: Vec<String>,
    warc_max_size: u64,
    warc_cdx: bool,
    warc_cdx_dedup: Option<PathBuf>,
    warc_compression: bool,
    warc_digests: bool,
    warc_keep_log: bool,
    warc_tempdir: Option<PathBuf>,
    if_modified_since: bool,
    use_server_timestamps: bool,
    trust_server_names: bool,
    content_disposition: bool,
    content_on_error: bool,
    save_headers: bool,
    default_page: Option<String>,
    restrict_file_names: RestrictFileNames,
    backups: usize,
    unlink: bool,
    cache: bool,
    http_keep_alive: bool,
    ignore_length: bool,
    method: Option<String>,
    body_data: Option<SecretString>,
    body_file: Option<PathBuf>,
    start_pos: u64,
    server_response: bool,
    logfile: Option<PathBuf>,
    append_output: bool,
    debug: bool,
    background: bool,
    progress: ProgressStyle,
    show_progress: bool,
    report_speed_bits: bool,
    wait: Option<Duration>,
    random_wait: bool,
    quota: Option<u64>,
    bind_address: Option<String>,
    dns_cache: bool,
    inet4_only: bool,
    inet6_only: bool,
    prefer_family: PreferFamily,
    netrc: bool,
    ask_password: bool,
    use_askpass: Option<OsString>,
    certificate: Option<PathBuf>,
    certificate_type: CertFileType,
    private_key: Option<PathBuf>,
    private_key_type: CertFileType,
    ca_directory: Option<PathBuf>,
    crl_file: Option<PathBuf>,
    pinnedpubkey: Option<String>,
    secure_protocol: SecureProtocol,
    random_file: Option<PathBuf>,
    ciphers: Option<String>,
    home_dir: Option<PathBuf>,
    loaded_config_files: Vec<PathBuf>,
}

impl BuilderState {
    fn from_defaults(env: &EnvSnapshot, exe_dir: &Path) -> Result<Self, RwgetError> {
        let env_http_proxy = env.get_str("http_proxy")?.map(ToOwned::to_owned);
        let env_https_proxy = env.get_str("https_proxy")?.map(ToOwned::to_owned);
        let env_ftp_proxy = env.get_str("ftp_proxy")?.map(ToOwned::to_owned);
        let env_ftps_proxy = env.get_str("ftps_proxy")?.map(ToOwned::to_owned);
        let no_proxy = match env.get_str("no_proxy")? {
            Some(raw) if !raw.is_empty() => parse_no_proxy_list(raw),
            _ => Vec::new(),
        };
        let home_dir = resolve_home_dir(env, exe_dir);

        Ok(Self {
            use_proxy: true,
            http_proxy: None,
            https_proxy: None,
            ftp_proxy: None,
            env_http_proxy,
            env_https_proxy,
            env_ftp_proxy,
            env_ftps_proxy,
            no_proxy,
            proxy_user: None,
            proxy_password: None,
            quiet: false,
            verbose: None,
            hsts: true,
            no_clobber: false,
            output_document: None,
            directory_prefix: None,
            spider: false,
            max_redirect: DEFAULT_MAX_REDIRECT,
            jobs: 1,
            segments: 1,
            http_version: HttpVersionPolicy::default(),
            sha256: Vec::new(),
            user_headers: Vec::new(),
            user_agent: None,
            referer: None,
            tries: DEFAULT_TRIES,
            continue_download: false,
            dns_timeout: None,
            connect_timeout: None,
            read_timeout: Some(DEFAULT_READ_TIMEOUT),
            waitretry: DEFAULT_WAITRETRY,
            retry_connrefused: false,
            retry_on_http_error: Vec::new(),
            limit_rate: None,
            cookies: true,
            load_cookies: None,
            save_cookies: None,
            keep_session_cookies: false,
            hsts_file: None,
            iri: true,
            local_encoding: None,
            remote_encoding: None,
            user: None,
            password: None,
            http_user: None,
            http_password: None,
            auth_no_challenge: false,
            post_data: None,
            post_file: None,
            compression: CompressionMode::None,
            ca_certificate: None,
            check_certificate: true,
            input_file: None,
            ftp_user: None,
            ftp_password: None,
            remove_listing: true,
            glob: true,
            passive_ftp: true,
            preserve_permissions: false,
            retr_symlinks: true,
            ftps_implicit: false,
            ftps_resume_ssl: true,
            ftps_clear_data_connection: false,
            ftps_fallback_to_ftp: false,
            recursive: false,
            reclevel: Some(DEFAULT_RECLEVEL),
            page_requisites: false,
            delete_after: false,
            convert_links: false,
            convert_file_only: false,
            backup_converted: false,
            strict_comments: false,
            robots: true,
            dirstruct: false,
            no_dirstruct: false,
            add_hostdir: true,
            protocol_directories: false,
            cut_dirs: 0,
            accept: Vec::new(),
            reject: Vec::new(),
            accept_regex: None,
            reject_regex: None,
            regex_type: RegexType::Posix,
            domains: Vec::new(),
            exclude_domains: Vec::new(),
            follow_ftp: false,
            follow_tags: Vec::new(),
            ignore_tags: Vec::new(),
            span_hosts: false,
            relative_only: false,
            include_directories: Vec::new(),
            exclude_directories: Vec::new(),
            no_parent: false,
            ignore_case: false,
            https_only: false,
            adjust_extension: false,
            force_html: false,
            base: None,
            rejected_log: None,
            timestamping: false,
            warc_file: None,
            warc_headers: Vec::new(),
            warc_max_size: 0,
            warc_cdx: false,
            warc_cdx_dedup: None,
            warc_compression: true,
            warc_digests: true,
            warc_keep_log: true,
            warc_tempdir: None,
            if_modified_since: true,
            use_server_timestamps: true,
            trust_server_names: false,
            content_disposition: false,
            content_on_error: false,
            save_headers: false,
            default_page: None,
            restrict_file_names: RestrictFileNames::default(),
            backups: 0,
            unlink: false,
            cache: true,
            http_keep_alive: true,
            ignore_length: false,
            method: None,
            body_data: None,
            body_file: None,
            start_pos: 0,
            server_response: false,
            logfile: None,
            append_output: false,
            debug: false,
            background: false,
            progress: ProgressStyle::default(),
            show_progress: false,
            report_speed_bits: false,
            wait: None,
            random_wait: false,
            quota: None,
            bind_address: None,
            dns_cache: true,
            inet4_only: false,
            inet6_only: false,
            prefer_family: PreferFamily::None,
            netrc: true,
            ask_password: false,
            use_askpass: None,
            certificate: None,
            certificate_type: CertFileType::Pem,
            private_key: None,
            private_key_type: CertFileType::Pem,
            ca_directory: None,
            crl_file: None,
            pinnedpubkey: None,
            secure_protocol: SecureProtocol::Auto,
            random_file: None,
            ciphers: None,
            home_dir,
            loaded_config_files: Vec::new(),
        })
    }

    fn apply_override(&mut self, item: ConfigOverride) {
        match item {
            ConfigOverride::UseProxy(v) => self.use_proxy = v,
            ConfigOverride::HttpProxy(v) => self.http_proxy = Some(v),
            ConfigOverride::HttpsProxy(v) => self.https_proxy = Some(v),
            ConfigOverride::FtpProxy(v) => self.ftp_proxy = Some(v),
            ConfigOverride::NoProxy(Some(items)) => self.no_proxy.extend(items),
            ConfigOverride::NoProxy(None) => self.no_proxy.clear(),
            ConfigOverride::ProxyUser(v) => self.proxy_user = Some(v),
            ConfigOverride::ProxyPassword(v) => self.proxy_password = Some(v),
            ConfigOverride::Quiet(v) => self.quiet = v,
            ConfigOverride::Verbose(v) => self.verbose = Some(v),
            ConfigOverride::Hsts(v) => self.hsts = v,
            ConfigOverride::NoClobber(v) => self.no_clobber = v,
            ConfigOverride::OutputDocument(v) => self.output_document = v,
            ConfigOverride::DirPrefix(v) => self.directory_prefix = v,
            ConfigOverride::Spider(v) => self.spider = v,
            ConfigOverride::MaxRedirect(v) => self.max_redirect = v,
            ConfigOverride::Jobs(v) => self.jobs = v,
            ConfigOverride::Segments(v) => self.segments = v,
            ConfigOverride::HttpVersion(v) => self.http_version = v,
            ConfigOverride::Header(Some(h)) => self.user_headers.push(h),
            ConfigOverride::Header(None) => self.user_headers.clear(),
            ConfigOverride::UserAgent(v) => self.user_agent = Some(v),
            ConfigOverride::Referer(v) => self.referer = v,
            ConfigOverride::Tries(v) => self.tries = v,
            ConfigOverride::Continue(v) => self.continue_download = v,
            ConfigOverride::Timeout(v) => {
                self.dns_timeout = v;
                self.connect_timeout = v;
                self.read_timeout = v;
            }
            ConfigOverride::DnsTimeout(v) => self.dns_timeout = v,
            ConfigOverride::ConnectTimeout(v) => self.connect_timeout = v,
            ConfigOverride::ReadTimeout(v) => self.read_timeout = v,
            ConfigOverride::WaitRetry(v) => self.waitretry = v,
            ConfigOverride::RetryConnRefused(v) => self.retry_connrefused = v,
            ConfigOverride::RetryOnHttpError(v) => self.retry_on_http_error = v,
            ConfigOverride::LimitRate(v) => self.limit_rate = v,
            ConfigOverride::Cookies(v) => self.cookies = v,
            ConfigOverride::LoadCookies(v) => self.load_cookies = v,
            ConfigOverride::SaveCookies(v) => self.save_cookies = v,
            ConfigOverride::KeepSessionCookies(v) => self.keep_session_cookies = v,
            ConfigOverride::HstsFile(v) => self.hsts_file = v,
            ConfigOverride::Iri(v) => self.iri = v,
            ConfigOverride::LocalEncoding(v) => self.local_encoding = v,
            ConfigOverride::RemoteEncoding(v) => self.remote_encoding = v,
            ConfigOverride::User(v) => self.user = v,
            ConfigOverride::Password(v) => self.password = v,
            ConfigOverride::HttpUser(v) => self.http_user = v,
            ConfigOverride::HttpPassword(v) => self.http_password = v,
            ConfigOverride::AuthNoChallenge(v) => self.auth_no_challenge = v,
            ConfigOverride::PostData(v) => self.post_data = v,
            ConfigOverride::PostFile(v) => self.post_file = v,
            ConfigOverride::Compression(v) => self.compression = v,
            ConfigOverride::CaCertificate(v) => self.ca_certificate = v,
            ConfigOverride::CheckCertificate(v) => self.check_certificate = v,
            ConfigOverride::InputFile(v) => self.input_file = v,
            ConfigOverride::FtpUser(v) => self.ftp_user = v,
            ConfigOverride::FtpPassword(v) => self.ftp_password = v,
            ConfigOverride::RemoveListing(v) => self.remove_listing = v,
            ConfigOverride::Glob(v) => self.glob = v,
            ConfigOverride::PassiveFtp(v) => self.passive_ftp = v,
            ConfigOverride::PreservePermissions(v) => self.preserve_permissions = v,
            ConfigOverride::RetrSymlinks(v) => self.retr_symlinks = v,
            ConfigOverride::FtpsImplicit(v) => self.ftps_implicit = v,
            ConfigOverride::FtpsResumeSsl(v) => self.ftps_resume_ssl = v,
            ConfigOverride::FtpsClearDataConnection(v) => self.ftps_clear_data_connection = v,
            ConfigOverride::FtpsFallbackToFtp(v) => self.ftps_fallback_to_ftp = v,
            ConfigOverride::Recursive(v) => self.set_recursive(v),
            ConfigOverride::RecLevel(v) => self.reclevel = v,
            ConfigOverride::Mirror(v) => self.set_mirror(v),
            ConfigOverride::PageRequisites(v) => self.page_requisites = v,
            ConfigOverride::DeleteAfter(v) => self.delete_after = v,
            ConfigOverride::ConvertLinks(v) => self.convert_links = v,
            ConfigOverride::ConvertFileOnly(v) => self.convert_file_only = v,
            ConfigOverride::BackupConverted(v) => self.backup_converted = v,
            ConfigOverride::StrictComments(v) => self.strict_comments = v,
            ConfigOverride::Robots(v) => self.robots = v,
            ConfigOverride::DirStruct(v) => self.set_dirstruct(v),
            ConfigOverride::AddHostdir(v) => self.add_hostdir = v,
            ConfigOverride::ProtocolDirectories(v) => self.protocol_directories = v,
            ConfigOverride::CutDirs(v) => self.cut_dirs = v,
            ConfigOverride::Accept(v) => apply_vec_opt(&mut self.accept, v),
            ConfigOverride::Reject(v) => apply_vec_opt(&mut self.reject, v),
            ConfigOverride::AcceptRegex(v) => self.accept_regex = v,
            ConfigOverride::RejectRegex(v) => self.reject_regex = v,
            ConfigOverride::RegexType(v) => self.regex_type = v,
            ConfigOverride::Domains(v) => apply_vec_opt(&mut self.domains, v),
            ConfigOverride::ExcludeDomains(v) => apply_vec_opt(&mut self.exclude_domains, v),
            ConfigOverride::FollowFtp(v) => self.follow_ftp = v,
            ConfigOverride::FollowTags(v) => apply_vec_opt(&mut self.follow_tags, v),
            ConfigOverride::IgnoreTags(v) => apply_vec_opt(&mut self.ignore_tags, v),
            ConfigOverride::SpanHosts(v) => self.span_hosts = v,
            ConfigOverride::RelativeOnly(v) => self.relative_only = v,
            ConfigOverride::IncludeDirectories(v) => {
                apply_vec_opt(&mut self.include_directories, v)
            }
            ConfigOverride::ExcludeDirectories(v) => {
                apply_vec_opt(&mut self.exclude_directories, v)
            }
            ConfigOverride::NoParent(v) => self.no_parent = v,
            ConfigOverride::IgnoreCase(v) => self.ignore_case = v,
            ConfigOverride::HttpsOnly(v) => self.https_only = v,
            ConfigOverride::AdjustExtension(v) => self.adjust_extension = v,
            ConfigOverride::ForceHtml(v) => self.force_html = v,
            ConfigOverride::Base(v) => self.base = v,
            ConfigOverride::RejectedLog(v) => self.rejected_log = v,
            ConfigOverride::Timestamping(v) => self.timestamping = v,
            ConfigOverride::WarcFile(v) => self.warc_file = v,
            ConfigOverride::WarcHeader(Some(h)) => self.warc_headers.push(h),
            ConfigOverride::WarcHeader(None) => self.warc_headers.clear(),
            ConfigOverride::WarcMaxSize(v) => self.warc_max_size = v,
            ConfigOverride::WarcCdx(v) => self.warc_cdx = v,
            ConfigOverride::WarcCdxDedup(v) => self.warc_cdx_dedup = v,
            ConfigOverride::WarcCompression(v) => self.warc_compression = v,
            ConfigOverride::WarcDigests(v) => self.warc_digests = v,
            ConfigOverride::WarcKeepLog(v) => self.warc_keep_log = v,
            ConfigOverride::WarcTempdir(v) => self.warc_tempdir = v,
            ConfigOverride::IfModifiedSince(v) => self.if_modified_since = v,
            ConfigOverride::UseServerTimestamps(v) => self.use_server_timestamps = v,
            ConfigOverride::TrustServerNames(v) => self.trust_server_names = v,
            ConfigOverride::ContentDisposition(v) => self.content_disposition = v,
            ConfigOverride::ContentOnError(v) => self.content_on_error = v,
            ConfigOverride::SaveHeaders(v) => self.save_headers = v,
            ConfigOverride::DefaultPage(v) => self.default_page = v,
            ConfigOverride::RestrictFileNames(v) => self.restrict_file_names = v,
            ConfigOverride::Backups(v) => self.backups = v,
            ConfigOverride::Unlink(v) => self.unlink = v,
            ConfigOverride::Cache(v) => self.cache = v,
            ConfigOverride::HttpKeepAlive(v) => self.http_keep_alive = v,
            ConfigOverride::IgnoreLength(v) => self.ignore_length = v,
            ConfigOverride::Method(v) => self.method = v,
            ConfigOverride::BodyData(v) => self.body_data = v,
            ConfigOverride::BodyFile(v) => self.body_file = v,
            ConfigOverride::StartPos(v) => self.start_pos = v,
            ConfigOverride::ServerResponse(v) => self.server_response = v,
            ConfigOverride::Logfile(v) => {
                self.logfile = v;
                self.append_output = false;
            }
            ConfigOverride::AppendOutput(v) => {
                self.logfile = v;
                self.append_output = true;
            }
            ConfigOverride::Debug(v) => self.debug = v,
            ConfigOverride::Background(v) => self.background = v,
            ConfigOverride::Progress(v) => self.progress = v,
            ConfigOverride::ShowProgress(v) => self.show_progress = v,
            ConfigOverride::ReportSpeedBits(v) => self.report_speed_bits = v,
            ConfigOverride::Wait(v) => self.wait = v,
            ConfigOverride::RandomWait(v) => self.random_wait = v,
            ConfigOverride::Quota(v) => self.quota = v,
            ConfigOverride::BindAddress(v) => self.bind_address = v,
            ConfigOverride::DnsCache(v) => self.dns_cache = v,
            ConfigOverride::Inet4Only(v) => self.inet4_only = v,
            ConfigOverride::Inet6Only(v) => self.inet6_only = v,
            ConfigOverride::PreferFamily(v) => self.prefer_family = v,
            ConfigOverride::Netrc(v) => self.netrc = v,
            ConfigOverride::AskPassword(v) => self.ask_password = v,
            ConfigOverride::UseAskpass(v) => self.use_askpass = v,
            ConfigOverride::Certificate(v) => self.certificate = v,
            ConfigOverride::CertificateType(v) => self.certificate_type = v,
            ConfigOverride::PrivateKey(v) => self.private_key = v,
            ConfigOverride::PrivateKeyType(v) => self.private_key_type = v,
            ConfigOverride::CaDirectory(v) => self.ca_directory = v,
            ConfigOverride::CrlFile(v) => self.crl_file = v,
            ConfigOverride::PinnedPubKey(v) => self.pinnedpubkey = v,
            ConfigOverride::SecureProtocol(v) => self.secure_protocol = v,
            ConfigOverride::RandomFile(v) => self.random_file = v,
            ConfigOverride::Ciphers(v) => self.ciphers = v,
            ConfigOverride::NoConfig(_) | ConfigOverride::ChooseConfig(_) => {}
        }
    }

    fn set_recursive(&mut self, flag: bool) {
        self.recursive = flag;
        if flag && !self.no_dirstruct {
            self.dirstruct = true;
        }
    }

    fn set_mirror(&mut self, flag: bool) {
        if flag {
            self.recursive = true;
            if !self.no_dirstruct {
                self.dirstruct = true;
            }
            self.reclevel = None;
            self.remove_listing = false;
            self.timestamping = true;
        }
    }

    fn set_dirstruct(&mut self, flag: bool) {
        self.dirstruct = flag;
        self.no_dirstruct = !flag;
    }

    fn finish(
        self,
        url_count: usize,
        env: &EnvSnapshot,
        redacted_cli_args: String,
    ) -> Result<Options, RwgetError> {
        // Match C Wget `src/main.c:1629-1645`:
        // if (opt.verbose == -1) opt.verbose = !opt.quiet;
        // if (opt.verbose && opt.quiet) -> exit(WGET_EXIT_GENERIC_ERROR);
        let resolved_verbose = self.verbose.unwrap_or(!self.quiet);
        if self.quiet && resolved_verbose {
            return Err(RwgetError::new(
                WgetExitCode::GenericError,
                "Can't be verbose and quiet at the same time.",
            ));
        }

        // Match C Wget: -N (--timestamping) conflicts with -nc (--no-clobber).
        if self.timestamping && self.no_clobber {
            return Err(RwgetError::new(
                WgetExitCode::GenericError,
                "Cannot specify both -N and -nc.",
            ));
        }

        // Match C Wget `src/main.c:1828`: --post-data and --post-file are mutually exclusive.
        if self.post_data.is_some() && self.post_file.is_some() {
            return Err(RwgetError::new(
                WgetExitCode::GenericError,
                "You cannot specify both --post-data and --post-file.",
            ));
        }

        // Match C Wget: --method / --body-data / --body-file conflict checks.
        if self.body_data.is_some() && self.body_file.is_some() {
            return Err(RwgetError::new(
                WgetExitCode::GenericError,
                "You cannot specify both --body-data and --body-file.",
            ));
        }
        if (self.method.is_some() || self.body_data.is_some() || self.body_file.is_some())
            && (self.post_data.is_some() || self.post_file.is_some())
        {
            return Err(RwgetError::new(
                WgetExitCode::GenericError,
                "You cannot specify --method/--body-data/--body-file together with --post-data or --post-file.",
            ));
        }
        if (self.body_data.is_some() || self.body_file.is_some()) && self.method.is_none() {
            return Err(RwgetError::new(
                WgetExitCode::GenericError,
                "You must specify a method through --method=HTTPMethod to use with --body-data or --body-file.",
            ));
        }

        // Match C Wget: -4 (--inet4-only) and -6 (--inet6-only) are mutually exclusive.
        if self.inet4_only && self.inet6_only {
            return Err(RwgetError::new(
                WgetExitCode::GenericError,
                "Cannot specify both --inet4-only and --inet6-only.",
            ));
        }

        // Match C Wget: --ask-password conflicts with explicit passwords and --use-askpass.
        if self.ask_password
            && (self.password.is_some()
                || self.http_password.is_some()
                || self.ftp_password.is_some())
        {
            return Err(RwgetError::new(
                WgetExitCode::GenericError,
                "Cannot specify --ask-password together with --password, --http-password, or --ftp-password.",
            ));
        }
        if self.ask_password && self.use_askpass.is_some() {
            return Err(RwgetError::new(
                WgetExitCode::GenericError,
                "Cannot specify both --ask-password and --use-askpass.",
            ));
        }

        // Resolve `--use-askpass[=COMMAND]` using `WGET_ASKPASS` then `SSH_ASKPASS` if omitted.
        let resolved_use_askpass = match self.use_askpass {
            None => None,
            Some(cmd) if !cmd.is_empty() => Some(cmd),
            Some(_) => {
                let from_env = env
                    .get_os("WGET_ASKPASS")
                    .filter(|v| !v.is_empty())
                    .or_else(|| env.get_os("SSH_ASKPASS").filter(|v| !v.is_empty()));
                match from_env {
                    Some(cmd) => Some(cmd.to_os_string()),
                    None => {
                        return Err(RwgetError::new(
                            WgetExitCode::ParseError,
                            "rwget: --use-askpass requires a command or WGET_ASKPASS / SSH_ASKPASS environment variable.",
                        ));
                    }
                }
            }
        };

        // Match C Wget `src/main.c:1663`: -k/--convert-file-only cannot be combined with -O
        // when downloading multiple URLs or when -r/-p is active.
        if (self.convert_links || self.convert_file_only)
            && self.output_document.is_some()
            && (url_count > 1 || self.recursive || self.page_requisites)
        {
            return Err(RwgetError::new(
                WgetExitCode::GenericError,
                "Cannot specify both -k or --convert-file-only and -O if multiple URLs are given, or in combination with -p or -r.",
            ));
        }

        // Eagerly validate regex patterns so invalid expressions exit with ParseError (2)
        // before any file or network I/O.
        if let Some(pat) = self.accept_regex.as_deref() {
            let _ = compile_url_regex("--accept-regex", pat, self.ignore_case)?;
        }
        if let Some(pat) = self.reject_regex.as_deref() {
            let _ = compile_url_regex("--reject-regex", pat, self.ignore_case)?;
        }

        // Match C Wget `src/main.c:1619-1627`: `-p` without `-r` sets reclevel=0 and enables
        // directory structure unless `-nd` was explicitly requested.
        let mut dirstruct = self.dirstruct;
        let mut reclevel = self.reclevel;
        if self.page_requisites && !self.recursive {
            reclevel = Some(0);
            if !self.no_dirstruct {
                dirstruct = true;
            }
        }

        let verbosity = if self.quiet {
            Verbosity::Quiet
        } else if !resolved_verbose {
            Verbosity::NoVerbose
        } else {
            Verbosity::Verbose
        };

        Ok(Options {
            use_proxy: self.use_proxy,
            http_proxy: self.http_proxy,
            https_proxy: self.https_proxy,
            ftp_proxy: self.ftp_proxy,
            env_http_proxy: self.env_http_proxy,
            env_https_proxy: self.env_https_proxy,
            env_ftp_proxy: self.env_ftp_proxy,
            env_ftps_proxy: self.env_ftps_proxy,
            no_proxy: self.no_proxy,
            proxy_user: self.proxy_user,
            proxy_password: self.proxy_password,
            verbosity,
            hsts: self.hsts,
            no_clobber: self.no_clobber,
            output_document: self.output_document,
            directory_prefix: self.directory_prefix,
            spider: self.spider,
            max_redirect: self.max_redirect,
            jobs: self.jobs,
            segments: self.segments,
            http_version: self.http_version,
            sha256: self.sha256,
            expected_sha256: None,
            user_headers: self.user_headers,
            user_agent: self.user_agent,
            referer: self.referer,
            tries: self.tries,
            continue_download: self.continue_download,
            dns_timeout: self.dns_timeout,
            connect_timeout: self.connect_timeout,
            read_timeout: self.read_timeout,
            waitretry: self.waitretry,
            retry_connrefused: self.retry_connrefused,
            retry_on_http_error: self.retry_on_http_error,
            limit_rate: self.limit_rate,
            cookies: self.cookies,
            load_cookies: self.load_cookies,
            save_cookies: self.save_cookies,
            keep_session_cookies: self.keep_session_cookies,
            hsts_file: self.hsts_file,
            iri: self.iri,
            local_encoding: self.local_encoding,
            remote_encoding: self.remote_encoding,
            user: self.user,
            password: self.password,
            http_user: self.http_user,
            http_password: self.http_password,
            auth_no_challenge: self.auth_no_challenge,
            post_data: self.post_data,
            post_file: self.post_file,
            compression: self.compression,
            ca_certificate: self.ca_certificate,
            check_certificate: self.check_certificate,
            input_file: self.input_file,
            ftp_user: self.ftp_user,
            ftp_password: self.ftp_password,
            remove_listing: self.remove_listing,
            glob: self.glob,
            passive_ftp: self.passive_ftp,
            preserve_permissions: self.preserve_permissions,
            retr_symlinks: self.retr_symlinks,
            ftps_implicit: self.ftps_implicit,
            ftps_resume_ssl: self.ftps_resume_ssl,
            ftps_clear_data_connection: self.ftps_clear_data_connection,
            ftps_fallback_to_ftp: self.ftps_fallback_to_ftp,
            recursive: self.recursive,
            reclevel,
            page_requisites: self.page_requisites,
            delete_after: self.delete_after,
            convert_links: self.convert_links,
            convert_file_only: self.convert_file_only,
            backup_converted: self.backup_converted,
            strict_comments: self.strict_comments,
            robots: self.robots,
            dirstruct,
            add_hostdir: self.add_hostdir,
            protocol_directories: self.protocol_directories,
            cut_dirs: self.cut_dirs,
            accept: self.accept,
            reject: self.reject,
            accept_regex: self.accept_regex,
            reject_regex: self.reject_regex,
            regex_type: self.regex_type,
            domains: self.domains,
            exclude_domains: self.exclude_domains,
            follow_ftp: self.follow_ftp,
            follow_tags: self.follow_tags,
            ignore_tags: self.ignore_tags,
            span_hosts: self.span_hosts,
            relative_only: self.relative_only,
            include_directories: self.include_directories,
            exclude_directories: self.exclude_directories,
            no_parent: self.no_parent,
            ignore_case: self.ignore_case,
            https_only: self.https_only,
            adjust_extension: self.adjust_extension,
            force_html: self.force_html,
            base: self.base,
            rejected_log: self.rejected_log,
            timestamping: self.timestamping,
            warc_file: self.warc_file,
            warc_headers: self.warc_headers,
            warc_max_size: self.warc_max_size,
            warc_cdx: self.warc_cdx,
            warc_cdx_dedup: self.warc_cdx_dedup,
            warc_compression: self.warc_compression,
            warc_digests: self.warc_digests,
            warc_keep_log: self.warc_keep_log,
            warc_tempdir: self.warc_tempdir,
            redacted_cli_args,
            if_modified_since: self.if_modified_since,
            use_server_timestamps: self.use_server_timestamps,
            trust_server_names: self.trust_server_names,
            content_disposition: self.content_disposition,
            content_on_error: self.content_on_error,
            save_headers: self.save_headers,
            default_page: self.default_page,
            restrict_file_names: self.restrict_file_names,
            backups: self.backups,
            unlink: self.unlink,
            cache: self.cache,
            http_keep_alive: self.http_keep_alive,
            ignore_length: self.ignore_length,
            method: self.method,
            body_data: self.body_data,
            body_file: self.body_file,
            start_pos: self.start_pos,
            server_response: self.server_response,
            logfile: self.logfile,
            append_output: self.append_output,
            debug: self.debug,
            background: self.background,
            progress: self.progress,
            show_progress: self.show_progress,
            report_speed_bits: self.report_speed_bits,
            wait: self.wait,
            random_wait: self.random_wait,
            quota: self.quota,
            bind_address: self.bind_address,
            dns_cache: self.dns_cache,
            inet4_only: self.inet4_only,
            inet6_only: self.inet6_only,
            prefer_family: self.prefer_family,
            netrc: self.netrc,
            ask_password: self.ask_password,
            use_askpass: resolved_use_askpass,
            certificate: self.certificate,
            certificate_type: self.certificate_type,
            private_key: self.private_key,
            private_key_type: self.private_key_type,
            ca_directory: self.ca_directory,
            crl_file: self.crl_file,
            pinnedpubkey: self.pinnedpubkey,
            secure_protocol: self.secure_protocol,
            random_file: self.random_file,
            ciphers: self.ciphers,
            home_dir: self.home_dir,
            loaded_config_files: self.loaded_config_files,
        })
    }
}

fn apply_vec_opt(dst: &mut Vec<String>, src: Option<Vec<String>>) {
    match src {
        Some(items) => dst.extend(items),
        None => dst.clear(),
    }
}

/// Resolves CLI arguments, environment snapshot, and Windows configuration files into
/// an immutable [`ResolvedCommand`].
pub fn resolve(ctx: &RunContext) -> Result<ResolvedCommand, RwgetError> {
    let parsed = parse_args(&ctx.args)?;
    let mut state = BuilderState::from_defaults(&ctx.env, &ctx.exe_dir)?;

    // Step 1: Load configuration files according to the pre-scanned config mode.
    match &parsed.config_mode {
        ConfigMode::NoConfig => {}
        ConfigMode::ExplicitFile(raw_path) => {
            let path = resolve_against_cwd(&ctx.cwd, raw_path);
            load_config_file(&path, WgetExitCode::ParseError, &mut state)?;
        }
        ConfigMode::Default => {
            // 1a. Optional SYSTEM_WGETRC (silently skipped if unset, empty, or nonexistent).
            if let Some(sys_raw) = ctx.env.get_os("SYSTEM_WGETRC") {
                if !sys_raw.is_empty() {
                    let sys_path = resolve_against_cwd(&ctx.cwd, Path::new(sys_raw));
                    if sys_path.is_file() {
                        load_config_file(&sys_path, WgetExitCode::ParseError, &mut state)?;
                    }
                }
            }

            // 1b. Select at most ONE user configuration file in strict Windows priority order:
            //     1. WGETRC env var (if set & non-empty; missing/unreadable -> GenericError 1)
            //     2. <home_dir>\.wgetrc (if exists)
            //     3. <exe_dir>\wget.ini (if exists, independent of cwd)
            if let Some(wgetrc_raw) = ctx.env.get_os("WGETRC").filter(|v| !v.is_empty()) {
                let path = resolve_against_cwd(&ctx.cwd, Path::new(wgetrc_raw));
                load_config_file(&path, WgetExitCode::GenericError, &mut state)?;
            } else if let Some(user_rc) = state
                .home_dir
                .as_ref()
                .map(|dir| dir.join(".wgetrc"))
                .filter(|p| p.is_file())
            {
                load_config_file(&user_rc, WgetExitCode::ParseError, &mut state)?;
            } else if !ctx.exe_dir.as_os_str().is_empty() {
                let ini_path = ctx.exe_dir.join("wget.ini");
                if ini_path.is_file() {
                    load_config_file(&ini_path, WgetExitCode::ParseError, &mut state)?;
                }
            }
        }
    }

    // Step 2: Apply CLI actions and `-e` commands strictly in appearance order.
    for action in parsed.actions {
        match action {
            CliAction::Version => return Ok(ResolvedCommand::Version),
            CliAction::Help => return Ok(ResolvedCommand::Help),
            CliAction::Execute(raw_cmd) => {
                let cmd_str = raw_cmd.to_str().ok_or_else(|| {
                    RwgetError::new(
                        WgetExitCode::ParseError,
                        "rwget: Invalid --execute command (contains non-UTF-8 data)",
                    )
                })?;
                match parse_config_line(cmd_str) {
                    Ok(Some(override_item)) => state.apply_override(override_item),
                    Ok(None) | Err(ConfigLineError::SyntaxError) => {
                        return Err(RwgetError::new(
                            WgetExitCode::ParseError,
                            format!(
                                "rwget: Invalid --execute command '{}'",
                                redact_directive_for_debug(cmd_str)
                            ),
                        ));
                    }
                    Err(ConfigLineError::UnknownCommand(name)) => {
                        return Err(RwgetError::new(
                            WgetExitCode::ParseError,
                            format!("rwget: Unknown command '{name}' in --execute"),
                        ));
                    }
                    Err(ConfigLineError::InvalidValue(err)) => return Err(err),
                }
            }
            CliAction::SetUseProxy(v) => state.use_proxy = v,
            CliAction::SetProxyUser(v) => state.proxy_user = Some(v),
            CliAction::SetProxyPassword(v) => state.proxy_password = Some(v),
            CliAction::SetQuiet(v) => state.quiet = v,
            CliAction::SetVerbose(v) => state.verbose = Some(v),
            CliAction::SetHsts(v) => state.hsts = v,
            CliAction::SetNoClobber(v) => state.no_clobber = v,
            CliAction::SetOutputDocument(doc) => state.output_document = Some(doc),
            CliAction::SetDirectoryPrefix(prefix) => {
                state.directory_prefix = if prefix.as_os_str().is_empty() {
                    None
                } else {
                    Some(prefix)
                };
            }
            CliAction::SetSpider(v) => state.spider = v,
            CliAction::SetMaxRedirect(n) => state.max_redirect = n,
            CliAction::SetJobs(n) => state.jobs = n,
            CliAction::SetSegments(n) => state.segments = n,
            CliAction::SetHttpVersion(v) => state.http_version = v,
            CliAction::AddSha256(digest) => state.sha256.push(digest),
            CliAction::AddHeader(Some(h)) => state.user_headers.push(h),
            CliAction::AddHeader(None) => state.user_headers.clear(),
            CliAction::SetUserAgent(ua) => state.user_agent = Some(ua),
            CliAction::SetReferer(r) => {
                state.referer = if r.is_empty() { None } else { Some(r) };
            }
            CliAction::SetTries(t) => state.tries = t,
            CliAction::SetContinue(v) => state.continue_download = v,
            CliAction::SetTimeout(v) => {
                state.dns_timeout = v;
                state.connect_timeout = v;
                state.read_timeout = v;
            }
            CliAction::SetDnsTimeout(v) => state.dns_timeout = v,
            CliAction::SetConnectTimeout(v) => state.connect_timeout = v,
            CliAction::SetReadTimeout(v) => state.read_timeout = v,
            CliAction::SetWaitRetry(v) => state.waitretry = v,
            CliAction::SetRetryConnRefused(v) => state.retry_connrefused = v,
            CliAction::SetRetryOnHttpError(v) => state.retry_on_http_error = v,
            CliAction::SetLimitRate(v) => state.limit_rate = v,
            CliAction::SetCookies(v) => state.cookies = v,
            CliAction::SetLoadCookies(p) => {
                state.load_cookies = if p.as_os_str().is_empty() {
                    None
                } else {
                    Some(p)
                };
            }
            CliAction::SetSaveCookies(p) => {
                state.save_cookies = if p.as_os_str().is_empty() {
                    None
                } else {
                    Some(p)
                };
            }
            CliAction::SetKeepSessionCookies(v) => state.keep_session_cookies = v,
            CliAction::SetHstsFile(p) => {
                state.hsts_file = if p.as_os_str().is_empty() {
                    None
                } else {
                    Some(p)
                };
            }
            CliAction::SetIri(v) => state.iri = v,
            CliAction::SetLocalEncoding(enc) => state.local_encoding = Some(enc),
            CliAction::SetRemoteEncoding(enc) => state.remote_encoding = Some(enc),
            CliAction::SetUser(u) => state.user = Some(u),
            CliAction::SetPassword(p) => state.password = Some(p),
            CliAction::SetHttpUser(u) => state.http_user = Some(u),
            CliAction::SetHttpPassword(p) => state.http_password = Some(p),
            CliAction::SetAuthNoChallenge(v) => state.auth_no_challenge = v,
            CliAction::SetPostData(data) => state.post_data = Some(data),
            CliAction::SetPostFile(p) => {
                state.post_file = if p.as_os_str().is_empty() {
                    None
                } else {
                    Some(p)
                };
            }
            CliAction::SetCompression(mode) => state.compression = mode,
            CliAction::SetCaCertificate(p) => {
                state.ca_certificate = if p.as_os_str().is_empty() {
                    None
                } else {
                    Some(p)
                };
            }
            CliAction::SetCheckCertificate(v) => state.check_certificate = v,
            CliAction::SetInputFile(inp) => state.input_file = Some(inp),
            CliAction::SetFtpUser(u) => state.ftp_user = Some(u),
            CliAction::SetFtpPassword(p) => state.ftp_password = Some(p),
            CliAction::SetRemoveListing(v) => state.remove_listing = v,
            CliAction::SetGlob(v) => state.glob = v,
            CliAction::SetPassiveFtp(v) => state.passive_ftp = v,
            CliAction::SetPreservePermissions(v) => state.preserve_permissions = v,
            CliAction::SetRetrSymlinks(v) => state.retr_symlinks = v,
            CliAction::SetFtpsImplicit(v) => state.ftps_implicit = v,
            CliAction::SetFtpsResumeSsl(v) => state.ftps_resume_ssl = v,
            CliAction::SetFtpsClearDataConnection(v) => state.ftps_clear_data_connection = v,
            CliAction::SetFtpsFallbackToFtp(v) => state.ftps_fallback_to_ftp = v,
            CliAction::SetRecursive(v) => state.set_recursive(v),
            CliAction::SetRecLevel(v) => state.reclevel = v,
            CliAction::SetMirror(v) => state.set_mirror(v),
            CliAction::SetPageRequisites(v) => state.page_requisites = v,
            CliAction::SetDeleteAfter(v) => state.delete_after = v,
            CliAction::SetConvertLinks(v) => state.convert_links = v,
            CliAction::SetConvertFileOnly(v) => state.convert_file_only = v,
            CliAction::SetBackupConverted(v) => state.backup_converted = v,
            CliAction::SetStrictComments(v) => state.strict_comments = v,
            CliAction::SetDirStruct(v) => state.set_dirstruct(v),
            CliAction::SetAddHostdir(v) => state.add_hostdir = v,
            CliAction::SetProtocolDirectories(v) => state.protocol_directories = v,
            CliAction::SetCutDirs(v) => state.cut_dirs = v,
            CliAction::SetAccept(v) => apply_vec_opt(&mut state.accept, v),
            CliAction::SetReject(v) => apply_vec_opt(&mut state.reject, v),
            CliAction::SetAcceptRegex(v) => state.accept_regex = v,
            CliAction::SetRejectRegex(v) => state.reject_regex = v,
            CliAction::SetRegexType(v) => state.regex_type = v,
            CliAction::SetDomains(v) => apply_vec_opt(&mut state.domains, v),
            CliAction::SetExcludeDomains(v) => apply_vec_opt(&mut state.exclude_domains, v),
            CliAction::SetFollowFtp(v) => state.follow_ftp = v,
            CliAction::SetFollowTags(v) => apply_vec_opt(&mut state.follow_tags, v),
            CliAction::SetIgnoreTags(v) => apply_vec_opt(&mut state.ignore_tags, v),
            CliAction::SetSpanHosts(v) => state.span_hosts = v,
            CliAction::SetRelativeOnly(v) => state.relative_only = v,
            CliAction::SetIncludeDirectories(v) => apply_vec_opt(&mut state.include_directories, v),
            CliAction::SetExcludeDirectories(v) => apply_vec_opt(&mut state.exclude_directories, v),
            CliAction::SetNoParent(v) => state.no_parent = v,
            CliAction::SetIgnoreCase(v) => state.ignore_case = v,
            CliAction::SetHttpsOnly(v) => state.https_only = v,
            CliAction::SetAdjustExtension(v) => state.adjust_extension = v,
            CliAction::SetForceHtml(v) => state.force_html = v,
            CliAction::SetBase(v) => state.base = v,
            CliAction::SetRejectedLog(v) => state.rejected_log = v,
            CliAction::SetWarcFile(v) => state.warc_file = v,
            CliAction::AddWarcHeader(Some(h)) => state.warc_headers.push(h),
            CliAction::AddWarcHeader(None) => state.warc_headers.clear(),
            CliAction::SetWarcMaxSize(v) => state.warc_max_size = v,
            CliAction::SetWarcCdx(v) => state.warc_cdx = v,
            CliAction::SetWarcCdxDedup(v) => state.warc_cdx_dedup = v,
            CliAction::SetWarcCompression(v) => state.warc_compression = v,
            CliAction::SetWarcDigests(v) => state.warc_digests = v,
            CliAction::SetWarcKeepLog(v) => state.warc_keep_log = v,
            CliAction::SetWarcTempdir(v) => state.warc_tempdir = v,
            CliAction::SetTimestamping(v) => state.timestamping = v,
            CliAction::SetIfModifiedSince(v) => state.if_modified_since = v,
            CliAction::SetUseServerTimestamps(v) => state.use_server_timestamps = v,
            CliAction::SetTrustServerNames(v) => state.trust_server_names = v,
            CliAction::SetContentDisposition(v) => state.content_disposition = v,
            CliAction::SetContentOnError(v) => state.content_on_error = v,
            CliAction::SetSaveHeaders(v) => state.save_headers = v,
            CliAction::SetDefaultPage(v) => state.default_page = v,
            CliAction::SetRestrictFileNames(v) => state.restrict_file_names = v,
            CliAction::SetBackups(v) => state.backups = v,
            CliAction::SetUnlink(v) => state.unlink = v,
            CliAction::SetCache(v) => state.cache = v,
            CliAction::SetHttpKeepAlive(v) => state.http_keep_alive = v,
            CliAction::SetIgnoreLength(v) => state.ignore_length = v,
            CliAction::SetMethod(v) => state.method = v,
            CliAction::SetBodyData(v) => state.body_data = Some(v),
            CliAction::SetBodyFile(v) => state.body_file = v,
            CliAction::SetStartPos(v) => state.start_pos = v,
            CliAction::SetServerResponse(v) => state.server_response = v,
            CliAction::SetOutputFile(v) => {
                state.logfile = v;
                state.append_output = false;
            }
            CliAction::SetAppendOutput(v) => {
                state.logfile = v;
                state.append_output = true;
            }
            CliAction::SetDebug(v) => state.debug = v,
            CliAction::SetBackground(v) => state.background = v,
            CliAction::SetProgress(v) => state.progress = v,
            CliAction::SetShowProgress(v) => state.show_progress = v,
            CliAction::SetReportSpeedBits(v) => state.report_speed_bits = v,
            CliAction::SetWait(v) => state.wait = v,
            CliAction::SetRandomWait(v) => state.random_wait = v,
            CliAction::SetQuota(v) => state.quota = v,
            CliAction::SetBindAddress(v) => state.bind_address = v,
            CliAction::SetDnsCache(v) => state.dns_cache = v,
            CliAction::SetInet4Only(v) => state.inet4_only = v,
            CliAction::SetInet6Only(v) => state.inet6_only = v,
            CliAction::SetPreferFamily(v) => state.prefer_family = v,
            CliAction::SetNetrc(v) => state.netrc = v,
            CliAction::SetAskPassword(v) => state.ask_password = v,
            CliAction::SetUseAskpass(v) => state.use_askpass = v,
            CliAction::SetCertificate(v) => state.certificate = v,
            CliAction::SetCertificateType(v) => state.certificate_type = v,
            CliAction::SetPrivateKey(v) => state.private_key = v,
            CliAction::SetPrivateKeyType(v) => state.private_key_type = v,
            CliAction::SetCaDirectory(v) => state.ca_directory = v,
            CliAction::SetCrlFile(v) => state.crl_file = v,
            CliAction::SetPinnedPubKey(v) => state.pinnedpubkey = v,
            CliAction::SetSecureProtocol(v) => state.secure_protocol = v,
            CliAction::SetRandomFile(v) => state.random_file = v,
            CliAction::SetCiphers(v) => state.ciphers = v,
        }
    }

    // Step 3: Post-parse dependency / conflict checks.
    let redacted_cli_args = format_redacted_cli_args(&ctx.args);
    let options = state.finish(parsed.urls.len(), &ctx.env, redacted_cli_args)?;
    if !options.sha256.is_empty() {
        checksum::check_options(&options)?;
    }
    options.check_http_version()?;
    Ok(ResolvedCommand::Download {
        options: Box::new(options),
        urls: parsed.urls,
    })
}

fn resolve_against_cwd(cwd: &Path, candidate: &Path) -> PathBuf {
    if candidate.is_absolute() || cwd.as_os_str().is_empty() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    }
}

fn load_config_file(
    path: &Path,
    missing_or_io_exit: WgetExitCode,
    state: &mut BuilderState,
) -> Result<(), RwgetError> {
    let meta = fs::metadata(path).map_err(|err| {
        RwgetError::new(
            missing_or_io_exit,
            format!("rwget: Cannot read '{}': {err}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(RwgetError::new(
            missing_or_io_exit,
            format!(
                "rwget: Config path '{}' is not a regular file",
                path.display()
            ),
        ));
    }

    let raw_bytes = fs::read(path).map_err(|err| {
        RwgetError::new(
            missing_or_io_exit,
            format!("rwget: Cannot read '{}': {err}", path.display()),
        )
    })?;
    let content = String::from_utf8(raw_bytes).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!(
                "rwget: Syntax error in '{}': file is not valid UTF-8",
                path.display()
            ),
        )
    })?;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = if idx == 0 {
            raw_line.strip_prefix('\u{FEFF}').unwrap_or(raw_line)
        } else {
            raw_line
        };

        match parse_config_line(line) {
            Ok(Some(override_item)) => state.apply_override(override_item),
            Ok(None) => {}
            Err(ConfigLineError::SyntaxError) => {
                return Err(RwgetError::new(
                    WgetExitCode::ParseError,
                    format!(
                        "rwget: Syntax error in '{}' at line {line_no}",
                        path.display()
                    ),
                ));
            }
            Err(ConfigLineError::UnknownCommand(name)) => {
                let safe_name = if is_sensitive_directive_name(&normalize_directive_name(&name)) {
                    "<redacted>".to_string()
                } else {
                    name
                };
                return Err(RwgetError::new(
                    WgetExitCode::ParseError,
                    format!(
                        "rwget: Unknown command '{safe_name}' in '{}' at line {line_no}",
                        path.display()
                    ),
                ));
            }
            Err(ConfigLineError::InvalidValue(err)) => {
                return Err(RwgetError::new(
                    WgetExitCode::ParseError,
                    format!(
                        "{} (in '{}' at line {line_no})",
                        err.message(),
                        path.display()
                    ),
                ));
            }
        }
    }

    state.loaded_config_files.push(path.to_path_buf());
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use super::{
        parse_config_line, parse_no_proxy_list, resolve, resolve_home_dir, ConfigLineError,
        ConfigOverride, EnvSnapshot, Options, RunContext,
    };
    use crate::cli::SecretString;
    use crate::error::WgetExitCode;

    #[test]
    fn env_snapshot_handles_windows_case_insensitivity_and_deterministic_precedence() {
        let upper_only = EnvSnapshot::from_pairs([("HTTP_PROXY", "http://127.0.0.1:8001")]);
        assert_eq!(
            upper_only.get_str("http_proxy").unwrap(),
            Some("http://127.0.0.1:8001")
        );

        let lower_only = EnvSnapshot::from_pairs([("http_proxy", "http://127.0.0.1:8002")]);
        assert_eq!(
            lower_only.get_str("http_proxy").unwrap(),
            Some("http://127.0.0.1:8002")
        );

        // When both casings are present in a raw snapshot, exact key ("http_proxy") wins.
        let both = EnvSnapshot::from_pairs([
            ("HTTP_PROXY", "http://127.0.0.1:8001"),
            ("http_proxy", "http://127.0.0.1:8002"),
        ]);
        assert_eq!(
            both.get_str("http_proxy").unwrap(),
            Some("http://127.0.0.1:8002")
        );
        assert_eq!(
            both.get_str("HTTP_PROXY").unwrap(),
            Some("http://127.0.0.1:8001")
        );

        // Mutating via set/remove replaces case-insensitively.
        let mut mutable = EnvSnapshot::from_pairs([("HTTP_PROXY", "http://127.0.0.1:8001")]);
        mutable.set("http_proxy", "http://127.0.0.1:8003");
        assert_eq!(
            mutable.get_str("HTTP_PROXY").unwrap(),
            Some("http://127.0.0.1:8003")
        );
        mutable.remove("Http_Proxy");
        assert_eq!(mutable.get_str("http_proxy").unwrap(), None);
    }

    #[test]
    fn resolve_home_dir_matches_c_windows_empty_value_boundaries() {
        let exe = Path::new(r"C:\Tools\wget");

        // 1. HOME non-empty wins over USERPROFILE & HOMEDRIVE+HOMEPATH
        let e1 = EnvSnapshot::from_pairs([
            ("HOME", r"C:\HomeA"),
            ("USERPROFILE", r"C:\ProfileB"),
            ("HOMEDRIVE", "C:"),
            ("HOMEPATH", r"\Users\C"),
        ]);
        assert_eq!(resolve_home_dir(&e1, exe), Some(PathBuf::from(r"C:\HomeA")));

        // 2. HOME="" suppresses fallback to USERPROFILE / HOMEDRIVE+HOMEPATH / exe_dir
        let e2 = EnvSnapshot::from_pairs([
            ("HOME", ""),
            ("USERPROFILE", r"C:\ProfileB"),
            ("HOMEDRIVE", "C:"),
            ("HOMEPATH", r"\Users\C"),
        ]);
        assert_eq!(resolve_home_dir(&e2, exe), None);

        // 3. HOME unset, USERPROFILE="" falls through to HOMEDRIVE+HOMEPATH
        let e3 = EnvSnapshot::from_pairs([
            ("USERPROFILE", ""),
            ("HOMEDRIVE", "D:"),
            ("HOMEPATH", r"\Users\C"),
        ]);
        assert_eq!(
            resolve_home_dir(&e3, exe),
            Some(PathBuf::from(r"D:\Users\C"))
        );

        // 4. HOMEPATH="" falls through to exe_dir
        let e4 = EnvSnapshot::from_pairs([("HOMEDRIVE", "D:"), ("HOMEPATH", "")]);
        assert_eq!(resolve_home_dir(&e4, exe), Some(exe.to_path_buf()));

        // 5. All unset falls back to exe_dir
        let e5 = EnvSnapshot::new();
        assert_eq!(resolve_home_dir(&e5, exe), Some(exe.to_path_buf()));
    }

    #[test]
    fn parse_config_line_handles_dehyphen_comments_and_empty_values() {
        assert_eq!(parse_config_line("   # comment = 1").unwrap(), None);
        assert_eq!(parse_config_line("   \t \r\n").unwrap(), None);
        assert_eq!(
            parse_config_line("USE-PROXY = off").unwrap(),
            Some(ConfigOverride::UseProxy(false))
        );
        assert_eq!(
            parse_config_line("useproxy = ON").unwrap(),
            Some(ConfigOverride::UseProxy(true))
        );
        assert_eq!(
            parse_config_line("http_proxy = ").unwrap(),
            Some(ConfigOverride::HttpProxy(String::new()))
        );
        assert_eq!(
            parse_config_line("no-proxy = localhost, 127.0.0.1, .example.com ").unwrap(),
            Some(ConfigOverride::NoProxy(Some(vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                ".example.com".to_string(),
            ])))
        );
        assert_eq!(
            parse_config_line("no_proxy =").unwrap(),
            Some(ConfigOverride::NoProxy(None))
        );
        assert_eq!(
            parse_config_line("proxy_passwd = s3cr3t#1").unwrap(),
            Some(ConfigOverride::ProxyPassword(SecretString::new("s3cr3t#1")))
        );
        assert_eq!(
            parse_config_line("missing_equals_sign").unwrap_err(),
            ConfigLineError::SyntaxError
        );
        assert_eq!(
            parse_config_line("totally_unknown = 1").unwrap_err(),
            ConfigLineError::UnknownCommand("totally_unknown".to_string())
        );
    }

    #[test]
    fn options_and_overrides_debug_redact_secrets() {
        let secret = "VerySecretProxyPwd!77";
        let opts = Options {
            http_proxy: Some(format!("http://alice:{secret}@127.0.0.1:8080")),
            https_proxy: Some(format!("socks5h://bob:{secret}@127.0.0.1:1080")),
            env_http_proxy: Some(format!("http://carol:{secret}@127.0.0.1:8081")),
            proxy_user: Some("dave".to_string()),
            proxy_password: Some(SecretString::new(secret)),
            ..Options::default()
        };

        let debug_opts = format!("{opts:?}");
        assert!(
            !debug_opts.contains(secret),
            "Options Debug leaked secret: {debug_opts}"
        );
        assert!(debug_opts.contains("<redacted>"));

        let ov1 = ConfigOverride::ProxyPassword(SecretString::new(secret));
        let ov2 = ConfigOverride::HttpProxy(format!("http://alice:{secret}@127.0.0.1:8080"));
        for rendered in [format!("{ov1:?}"), format!("{ov2:?}")] {
            assert!(!rendered.contains(secret), "Override leaked: {rendered}");
            assert!(rendered.contains("<redacted>"));
        }

        assert_eq!(
            parse_no_proxy_list(" a.com , , b.com, "),
            vec!["a.com", "b.com"]
        );
    }

    #[test]
    fn parses_m3_wgetrc_directives_and_redacts_header_and_referer_secrets() {
        use crate::cli::{parse_user_header, OutputDocument, UserHeader};

        assert_eq!(
            parse_config_line("output_document = -").unwrap(),
            Some(ConfigOverride::OutputDocument(Some(OutputDocument::Stdout)))
        );
        assert_eq!(
            parse_config_line("output_document = out.bin").unwrap(),
            Some(ConfigOverride::OutputDocument(Some(OutputDocument::File(
                PathBuf::from("out.bin")
            ))))
        );
        assert_eq!(
            parse_config_line("output_document =").unwrap(),
            Some(ConfigOverride::OutputDocument(None))
        );
        assert_eq!(
            parse_config_line("dir_prefix = downloads").unwrap(),
            Some(ConfigOverride::DirPrefix(Some(PathBuf::from("downloads"))))
        );
        assert_eq!(
            parse_config_line("spider = on").unwrap(),
            Some(ConfigOverride::Spider(true))
        );
        assert_eq!(
            parse_config_line("max_redirect = 7").unwrap(),
            Some(ConfigOverride::MaxRedirect(7))
        );
        assert_eq!(
            parse_config_line("tries = inf").unwrap(),
            Some(ConfigOverride::Tries(0))
        );
        assert_eq!(
            parse_config_line("user_agent = MyAgent/2.0").unwrap(),
            Some(ConfigOverride::UserAgent("MyAgent/2.0".to_string()))
        );
        assert_eq!(
            parse_config_line("user_agent =").unwrap(),
            Some(ConfigOverride::UserAgent(String::new()))
        );
        assert_eq!(
            parse_config_line("referer = https://ref.invalid/p").unwrap(),
            Some(ConfigOverride::Referer(Some(
                "https://ref.invalid/p".to_string()
            )))
        );
        assert_eq!(
            parse_config_line("header =").unwrap(),
            Some(ConfigOverride::Header(None))
        );
        assert!(matches!(
            parse_config_line("header = X-Test: ok").unwrap(),
            Some(ConfigOverride::Header(Some(UserHeader::Set { .. })))
        ));
        assert!(matches!(
            parse_config_line("max_redirect = -3").unwrap_err(),
            ConfigLineError::InvalidValue(_)
        ));

        let secret = "TopSecretAuthToken888";
        let opts = Options {
            user_headers: vec![parse_user_header(
                "header",
                &format!("Authorization: Bearer {secret}"),
            )
            .unwrap()
            .unwrap()],
            referer: Some(format!("https://bob:{secret}@ref.invalid/page")),
            ..Options::default()
        };
        let rendered = format!("{opts:?}");
        assert!(
            !rendered.contains(secret),
            "Options Debug leaked secret: {rendered}"
        );
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn header_conflicts_consider_only_the_headers_that_are_sent() {
        let file = std::env::temp_dir().join(format!("rwget-headers-{}", std::process::id()));
        let resolves = |header: &str, args: &[&str]| {
            std::fs::write(&file, format!("header = {header}\n")).unwrap();
            let mut all = vec![format!("--config={}", file.display())];
            all.extend(args.iter().map(ToString::to_string));
            all.push("https://127.0.0.1/".to_string());
            let args = all.into_iter().map(OsString::from).collect();
            let ctx = RunContext::new(args, EnvSnapshot::new(), PathBuf::new(), PathBuf::new());
            match resolve(&ctx) {
                Ok(_) => true,
                Err(err) => {
                    assert_eq!(err.exit_code(), WgetExitCode::ParseError);
                    false
                }
            }
        };
        let sum = format!("--sha256={}", "0".repeat(64));
        for (header, option, undo) in [
            (
                "Connection: close",
                "--http-version=2",
                "--header=Connection:",
            ),
            ("Connection: close", "--http-version=3", "--header="),
            ("TE: gzip", "--http-version=2", "--header=te: Trailers"),
            ("Range: bytes=0-1", sum.as_str(), "--header=range:"),
        ] {
            assert!(!resolves(header, &[option]), "{header}");
            assert!(resolves(header, &[option, undo]), "{header} {undo}");
            let again = format!("--header={header}");
            assert!(!resolves(header, &[option, undo, &again]), "{header}");
        }
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn parses_m4_wgetrc_directives_and_defaults() {
        use std::time::Duration;

        let defaults = Options::default();
        assert_eq!(defaults.tries, 20);
        assert!(!defaults.continue_download);
        assert_eq!(defaults.dns_timeout, None);
        assert_eq!(defaults.connect_timeout, None);
        assert_eq!(defaults.read_timeout, Some(Duration::from_secs(900)));
        assert_eq!(defaults.waitretry, Duration::from_secs(10));
        assert!(!defaults.retry_connrefused);
        assert!(defaults.retry_on_http_error.is_empty());
        assert_eq!(defaults.limit_rate, None);

        assert_eq!(
            parse_config_line("continue = on").unwrap(),
            Some(ConfigOverride::Continue(true))
        );
        assert_eq!(
            parse_config_line("always_rest = off").unwrap(),
            Some(ConfigOverride::Continue(false))
        );
        assert_eq!(
            parse_config_line("timeout = 0.25").unwrap(),
            Some(ConfigOverride::Timeout(Some(Duration::from_millis(250))))
        );
        assert_eq!(
            parse_config_line("dns_timeout = 2").unwrap(),
            Some(ConfigOverride::DnsTimeout(Some(Duration::from_secs(2))))
        );
        assert_eq!(
            parse_config_line("connect_timeout = 3.5").unwrap(),
            Some(ConfigOverride::ConnectTimeout(Some(Duration::from_millis(
                3500
            ))))
        );
        assert_eq!(
            parse_config_line("read_timeout = 0").unwrap(),
            Some(ConfigOverride::ReadTimeout(None))
        );
        assert_eq!(
            parse_config_line("waitretry = 4").unwrap(),
            Some(ConfigOverride::WaitRetry(Duration::from_secs(4)))
        );
        assert_eq!(
            parse_config_line("waitretry = 0").unwrap(),
            Some(ConfigOverride::WaitRetry(Duration::ZERO))
        );
        assert_eq!(
            parse_config_line("retry_connrefused = yes").unwrap(),
            Some(ConfigOverride::RetryConnRefused(true))
        );
        assert_eq!(
            parse_config_line("retry_on_http_error = 429,503").unwrap(),
            Some(ConfigOverride::RetryOnHttpError(vec![429, 503]))
        );
        assert_eq!(
            parse_config_line("retry_on_http_error =").unwrap(),
            Some(ConfigOverride::RetryOnHttpError(Vec::new()))
        );
        assert_eq!(
            parse_config_line("limit_rate = 16k").unwrap(),
            Some(ConfigOverride::LimitRate(Some(16_384)))
        );
        assert_eq!(
            parse_config_line("limit_rate = 0").unwrap(),
            Some(ConfigOverride::LimitRate(None))
        );
        assert_eq!(
            parse_config_line("numtries = inf").unwrap(),
            Some(ConfigOverride::Tries(0))
        );
        assert!(matches!(
            parse_config_line("retry_on_http_error = 999").unwrap_err(),
            ConfigLineError::InvalidValue(_)
        ));
        assert!(matches!(
            parse_config_line("limit_rate = -10k").unwrap_err(),
            ConfigLineError::InvalidValue(_)
        ));
        assert!(matches!(
            parse_config_line("timeout = -2").unwrap_err(),
            ConfigLineError::InvalidValue(_)
        ));
    }

    #[test]
    fn parses_m7a_ftp_and_ftps_directives_and_redacts_secrets() {
        let secret = "FtpCfgSecret!88";
        assert_eq!(
            parse_config_line("ftp_user = alice").unwrap(),
            Some(ConfigOverride::FtpUser(Some("alice".to_string())))
        );
        assert_eq!(
            parse_config_line("login = legacy_user").unwrap(),
            Some(ConfigOverride::FtpUser(Some("legacy_user".to_string())))
        );
        let pass_ov = parse_config_line(&format!("ftp_password = {secret}"))
            .unwrap()
            .unwrap();
        assert_eq!(
            pass_ov,
            ConfigOverride::FtpPassword(Some(SecretString::new(secret)))
        );
        assert!(!format!("{pass_ov:?}").contains(secret));
        assert_eq!(
            parse_config_line(&format!("ftp_passwd = {secret}")).unwrap(),
            Some(ConfigOverride::FtpPassword(Some(SecretString::new(secret))))
        );
        let proxy_ov = parse_config_line(&format!("ftp_proxy = http://u:{secret}@127.0.0.1:8080"))
            .unwrap()
            .unwrap();
        assert!(!format!("{proxy_ov:?}").contains(secret));
        assert_eq!(
            parse_config_line("remove_listing = off").unwrap(),
            Some(ConfigOverride::RemoveListing(false))
        );
        assert_eq!(
            parse_config_line("glob = off").unwrap(),
            Some(ConfigOverride::Glob(false))
        );
        assert_eq!(
            parse_config_line("passive_ftp = off").unwrap(),
            Some(ConfigOverride::PassiveFtp(false))
        );
        assert_eq!(
            parse_config_line("preserve_permissions = on").unwrap(),
            Some(ConfigOverride::PreservePermissions(true))
        );
        assert_eq!(
            parse_config_line("retr_symlinks = off").unwrap(),
            Some(ConfigOverride::RetrSymlinks(false))
        );
        assert_eq!(
            parse_config_line("ftps_implicit = on").unwrap(),
            Some(ConfigOverride::FtpsImplicit(true))
        );
        assert_eq!(
            parse_config_line("ftps_resume_ssl = off").unwrap(),
            Some(ConfigOverride::FtpsResumeSsl(false))
        );
        assert_eq!(
            parse_config_line("ftps_clear_data_connection = on").unwrap(),
            Some(ConfigOverride::FtpsClearDataConnection(true))
        );
        assert_eq!(
            parse_config_line("ftps_fallback_to_ftp = on").unwrap(),
            Some(ConfigOverride::FtpsFallbackToFtp(true))
        );

        let opts = Options {
            ftp_proxy: Some(format!("http://u:{secret}@127.0.0.1:8080")),
            env_ftp_proxy: Some(format!("http://u:{secret}@127.0.0.1:8081")),
            env_ftps_proxy: Some(format!("http://u:{secret}@127.0.0.1:8082")),
            ftp_password: Some(SecretString::new(secret)),
            ..Options::default()
        };
        let rendered = format!("{opts:?}");
        assert!(
            !rendered.contains(secret),
            "Options Debug leaked FTP secret: {rendered}"
        );
    }

    #[test]
    fn parses_m7b_directives_interactions_and_eager_regex_validation() {
        use std::ffi::OsString;

        use super::{resolve, ResolvedCommand, RunContext};
        use crate::cli::RegexType;
        use crate::error::WgetExitCode;

        assert_eq!(
            parse_config_line("robots = off").unwrap(),
            Some(ConfigOverride::Robots(false))
        );
        assert_eq!(
            parse_config_line("reclevel = inf").unwrap(),
            Some(ConfigOverride::RecLevel(None))
        );
        assert_eq!(
            parse_config_line("reclevel = 0").unwrap(),
            Some(ConfigOverride::RecLevel(None))
        );
        assert_eq!(
            parse_config_line("regex_type = posix").unwrap(),
            Some(ConfigOverride::RegexType(RegexType::Posix))
        );
        assert_eq!(
            parse_config_line("html_extension = on").unwrap(),
            Some(ConfigOverride::AdjustExtension(true))
        );
        assert_eq!(
            parse_config_line("cut_dirs = 3").unwrap(),
            Some(ConfigOverride::CutDirs(3))
        );

        let resolve_opts = |raw_args: &[&str]| -> Result<Options, crate::error::RwgetError> {
            let mut full: Vec<OsString> = vec![OsString::from("--no-config")];
            full.extend(raw_args.iter().map(OsString::from));
            full.push(OsString::from("http://127.0.0.1/"));
            let ctx = RunContext::new(full, EnvSnapshot::new(), PathBuf::new(), PathBuf::new());
            match resolve(&ctx)? {
                ResolvedCommand::Download { options, .. } => Ok(*options),
                _ => panic!("expected Download command"),
            }
        };

        // `-nd -r` preserves no_dirstruct; `-nd -x` re-enables dirstruct.
        let o_nd_r = resolve_opts(&["-nd", "-r"]).unwrap();
        assert!(o_nd_r.recursive);
        assert!(!o_nd_r.dirstruct);
        assert_eq!(o_nd_r.reclevel, Some(5));

        let o_nd_x = resolve_opts(&["-nd", "-x"]).unwrap();
        assert!(o_nd_x.dirstruct);

        // `-m` enables recursive, dirstruct, unlimited reclevel, timestamping, keeps listings.
        let o_m = resolve_opts(&["-m"]).unwrap();
        assert!(o_m.recursive);
        assert!(o_m.dirstruct);
        assert_eq!(o_m.reclevel, None);
        assert!(!o_m.remove_listing);
        assert!(o_m.timestamping);

        // `-p` without `-r` sets reclevel=0 and enables dirstruct unless `-nd` was passed.
        let o_p = resolve_opts(&["-p"]).unwrap();
        assert!(!o_p.recursive);
        assert!(o_p.page_requisites);
        assert_eq!(o_p.reclevel, Some(0));
        assert!(o_p.dirstruct);

        let o_nd_p = resolve_opts(&["-nd", "-p"]).unwrap();
        assert!(!o_nd_p.dirstruct);

        // Eager invalid regex fails with ParseError (2).
        let bad_acc = resolve_opts(&["--accept-regex=(unclosed"]).unwrap_err();
        assert_eq!(bad_acc.exit_code(), WgetExitCode::ParseError);
        let bad_rej = resolve_opts(&["--reject-regex=[bad"]).unwrap_err();
        assert_eq!(bad_rej.exit_code(), WgetExitCode::ParseError);

        // `-k` + `-O` + `-r` conflicts with GenericError (1).
        let conflict = resolve_opts(&["-r", "-k", "-O", "out.html"]).unwrap_err();
        assert_eq!(conflict.exit_code(), WgetExitCode::GenericError);
    }
}
