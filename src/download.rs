//! Core HTTP/HTTPS streaming download engine with safe resume (`Range`/`If-Range`,
//! `206`/`200`/`416` validation, sidecar `.rwget.part`/`.rwget.state`), retry & linear
//! backoff, per-chunk read inactivity timeout, bandwidth rate limiting, cancellation,
//! redirects, per-hop proxy rerouting, and cross-origin credential stripping.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use flate2::write::{DeflateDecoder, GzDecoder, ZlibDecoder};
use http::header::{
    HeaderMap, HeaderValue, ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CACHE_CONTROL, CONNECTION,
    CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, COOKIE,
    HOST, IF_MODIFIED_SINCE, IF_RANGE, LAST_MODIFIED, LOCATION, PRAGMA, PROXY_AUTHORIZATION, RANGE,
    REFERER, USER_AGENT,
};
use http::{Method, StatusCode};
use ring::rand::{SecureRandom, SystemRandom};
use url::Url;

use crate::auth::{self, AuthSchemeUsed, OriginCredentials};
use crate::checksum;
use crate::cli::{
    is_sensitive_header_name, CompressionMode, DotProgressStyle, OutputDocument, ProgressStyle,
    UserHeader,
};
use crate::config::{Options, Verbosity};
use crate::cookies::CookieJar;
use crate::error::{ErrorDetail, ExitStatusTracker, RwgetError, WgetExitCode};
use crate::output::{
    adjust_filename_for_content_type, display_path_relative, parse_content_disposition,
    plan_output, sanitize_filename_with_options, verify_child_path_inside_dir, EarlierProgress,
    OutputPlan, PartFile, StagedFile,
};
use crate::proxy;
use crate::resume::{
    inspect_resume_source, parse_strict_content_length, remove_sidecar_files,
    sanitize_url_for_state, save_resume_state_atomic, sidecar_part_path, sidecar_state_path,
    validate_partial_response, ContentRange, ResourceValidator, ResumeCheckpoint, ResumeOrigin,
    ResumeState,
};
use crate::retry::{
    cancelled_error, system_time_to_unix_secs, CancellationToken, DownloadClock, RateBudget,
    RateLimiter, RetryPolicy, SystemClock, SystemWallClock, WallClock,
};
use crate::segments::{self, ProbeResult, SegmentMode, SegmentedDownload};
use crate::transport::{TransportClient, TransportRequest, TransportResponse};
use crate::url_policy::{resolve_hsts_file_path, HstsStore};
use crate::warc::{
    format_http_response_head, format_warc_http_response_head, WarcTempFile, WarcTruncatedReason,
    WarcWriter,
};
use crate::VERSION;

/// Maximum bytes drained from a redirect response body to permit keep-alive reuse
/// without buffering large error/redirect bodies.
const MAX_REDIRECT_DRAIN_BYTES: usize = 16 * 1024;

/// Upper bound on redirect body drain wait so a stalled redirect body cannot hang forever.
const MAX_REDIRECT_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Injectable runtime clock, wall clock, and cancellation controls for download operations.
#[derive(Clone)]
pub struct DownloadControls {
    /// Monotonic clock used for retry backoff and `--limit-rate` throttling.
    pub clock: Arc<dyn DownloadClock>,
    /// UTC wall clock used for cookie and HSTS expiration checks.
    pub wall_clock: Arc<dyn WallClock>,
    /// Cancellation token checked before every attempt and throughout network I/O & sleeps.
    pub cancel: CancellationToken,
    /// `--limit-rate` budget shared by overlapping transfers; `None` limits each on its own.
    rate_budget: Option<Arc<RateBudget>>,
}

impl DownloadControls {
    /// Creates production runtime controls backed by [`SystemClock`], [`SystemWallClock`],
    /// and a fresh [`CancellationToken`].
    pub fn system() -> Self {
        Self {
            clock: Arc::new(SystemClock::new()),
            wall_clock: Arc::new(SystemWallClock::new()),
            cancel: CancellationToken::new(),
            rate_budget: None,
        }
    }

    /// Creates runtime controls with an explicit [`DownloadClock`] and [`CancellationToken`],
    /// defaulting `wall_clock` to [`SystemWallClock`].
    pub fn new(clock: Arc<dyn DownloadClock>, cancel: CancellationToken) -> Self {
        Self {
            clock,
            wall_clock: Arc::new(SystemWallClock::new()),
            cancel,
            rate_budget: None,
        }
    }

    /// Returns controls whose transfers share one `--limit-rate` budget.
    pub(crate) fn sharing_rate(&self, options: &Options) -> Self {
        Self {
            rate_budget: RateBudget::new(options.limit_rate),
            ..self.clone()
        }
    }

    /// Like [`Self::sharing_rate`], but joins a budget that is already shared.
    pub(crate) fn with_shared_rate(&self, options: &Options) -> Self {
        match self.rate_budget {
            Some(_) => self.clone(),
            None => self.sharing_rate(options),
        }
    }

    pub(crate) fn rate_limiter(&self, options: &Options) -> RateLimiter {
        match &self.rate_budget {
            Some(budget) => RateLimiter::sharing(Arc::clone(budget)),
            None => RateLimiter::new(options.limit_rate, self.clock.now()),
        }
    }

    /// Replaces the UTC wall clock used for deterministic cookie and HSTS expiry testing.
    pub fn with_wall_clock(mut self, wall_clock: Arc<dyn WallClock>) -> Self {
        self.wall_clock = wall_clock;
        self
    }
}

/// Log writer routing diagnostic output either to `-o`/`-a` logfile or caller `stderr`,
/// and optionally teeing a copy into an in-memory buffer for WARC `wget.log`.
pub(crate) struct LogWriter<'a, E: Write> {
    sink: LogSink<'a, E>,
    warc_log_buf: Option<Vec<u8>>,
}

enum LogSink<'a, E: Write> {
    Stderr(&'a mut E),
    File(File),
}

impl<'a, E: Write> LogWriter<'a, E> {
    /// Opens `-o FILE` (truncate) or `-a FILE` (append) if configured, failing with
    /// [`WgetExitCode::FileIoError`] (3) if the file cannot be opened.
    pub(crate) fn open(
        options: &Options,
        cwd: &Path,
        stderr: &'a mut E,
    ) -> Result<Self, RwgetError> {
        let effective_cwd = if cwd.as_os_str().is_empty() {
            Path::new(".")
        } else {
            cwd
        };
        let sink = match &options.logfile {
            Some(raw_log) => {
                let path = resolve_path_against_cwd(effective_cwd, raw_log);
                let mut oo = OpenOptions::new();
                oo.create(true).write(true);
                if options.append_output {
                    oo.append(true);
                } else {
                    oo.truncate(true);
                }
                let file = oo.open(&path).map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: Cannot open log file '{}': {err}", path.display()),
                    )
                })?;
                LogSink::File(file)
            }
            None => LogSink::Stderr(stderr),
        };

        let warc_log_buf = if options.warc_file.is_some() && options.warc_keep_log {
            Some(Vec::new())
        } else {
            None
        };

        Ok(Self { sink, warc_log_buf })
    }

    /// Flushes the primary log sink and returns captured WARC log bytes (if enabled).
    pub(crate) fn finish(mut self) -> Option<Vec<u8>> {
        let _ = self.flush();
        self.warc_log_buf
    }
}

impl<E: Write> Write for LogWriter<'_, E> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(ref mut warc_buf) = self.warc_log_buf {
            warc_buf.extend_from_slice(buf);
        }
        match &mut self.sink {
            LogSink::Stderr(e) => e.write(buf),
            LogSink::File(f) => f.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.sink {
            LogSink::Stderr(e) => e.flush(),
            LogSink::File(f) => f.flush(),
        }
    }
}

/// Computes the effective inter-request wait duration honoring `--wait` and `--random-wait`
/// (`[0.5, 1.5] * wait` using `ring::rand::SystemRandom`).
pub(crate) fn compute_wait_duration(base: Duration, random_wait: bool) -> Duration {
    if !random_wait || base.is_zero() {
        return base;
    }
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 4];
    if rng.fill(&mut bytes).is_err() {
        return base;
    }
    let u = u32::from_le_bytes(bytes);
    let factor = 0.5 + (f64::from(u) / f64::from(u32::MAX));
    Duration::try_from_secs_f64((base.as_secs_f64() * factor).max(0.0)).unwrap_or(base)
}

/// Formats transfer speed honoring `--report-speed=bits` vs default bytes/sec.
pub(crate) fn format_transfer_speed(bytes: u64, elapsed: Duration, bits: bool) -> String {
    let secs = elapsed.as_secs_f64().max(0.001);
    if bits {
        let bps = (bytes as f64) * 8.0 / secs;
        if bps >= 1_000_000_000.0 {
            format!("{:.2}Gb/s", bps / 1_000_000_000.0)
        } else if bps >= 1_000_000.0 {
            format!("{:.2}Mb/s", bps / 1_000_000.0)
        } else if bps >= 1_000.0 {
            format!("{:.2}Kb/s", bps / 1_000.0)
        } else {
            format!("{:.0}b/s", bps)
        }
    } else {
        let byps = (bytes as f64) / secs;
        if byps >= 1_073_741_824.0 {
            format!("{:.2}GB/s", byps / 1_073_741_824.0)
        } else if byps >= 1_048_576.0 {
            format!("{:.2}MB/s", byps / 1_048_576.0)
        } else if byps >= 1_024.0 {
            format!("{:.2}KB/s", byps / 1_024.0)
        } else {
            format!("{:.0}B/s", byps)
        }
    }
}

/// Emits a concise bar or dot progress summary to `stderr` when verbose or `--show-progress`.
pub(crate) fn emit_progress_summary<E: Write>(
    options: &Options,
    display_name: &str,
    bytes: u64,
    total_len: Option<u64>,
    elapsed: Duration,
    stderr: &mut E,
) {
    if options.verbosity != Verbosity::Verbose && !options.show_progress {
        return;
    }
    let speed = format_transfer_speed(bytes, elapsed, options.report_speed_bits);
    let secs = elapsed.as_secs_f64();
    let pct = match total_len {
        Some(t) if t > 0 => ((bytes.saturating_mul(100)) / t).min(100),
        _ => 100,
    };

    match options.progress {
        ProgressStyle::Dot(style) => {
            let dot_bytes: u64 = match style {
                DotProgressStyle::Default => 1024,
                DotProgressStyle::Binary => 8192,
                DotProgressStyle::Mega => 65_536,
                DotProgressStyle::Giga => 1_048_576,
            };
            let dot_count = if bytes == 0 {
                0usize
            } else {
                (bytes.div_ceil(dot_bytes) as usize).clamp(1, 50)
            };
            let dots: String = std::iter::repeat_n('.', dot_count).collect();
            let _ = writeln!(stderr, "     0K {dots} {pct:>3}% {speed}={secs:.2}s");
        }
        ProgressStyle::Bar { .. } => {
            let size_label = if bytes >= 1_048_576 {
                format!("{:.2}M", (bytes as f64) / 1_048_576.0)
            } else if bytes >= 1024 {
                format!("{:.2}K", (bytes as f64) / 1024.0)
            } else {
                format!("{bytes}")
            };
            let _ = writeln!(
                stderr,
                "{display_name} {pct:>3}%[====================>] {size_label:>7}  {speed}    in {secs:.2}s"
            );
        }
    }
}

/// Value shared by overlapping downloads on one thread. Guards are confined to synchronous
/// code and never held across an `.await`.
#[derive(Debug, Default)]
pub struct Shared<T>(Arc<Mutex<T>>);

impl<T> Shared<T> {
    fn new(value: T) -> Self {
        Self(Arc::new(Mutex::new(value)))
    }

    fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().expect("lock shared session value")
    }
}

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

/// Session state shared across URLs within a single `rwget` run
/// (in-memory cookie jar, HSTS known-hosts cache, WARC writer, and quota byte counter).
#[derive(Debug, Default)]
pub struct SessionState {
    /// Active cookie jar (`None` when `--no-cookies` is set).
    pub cookies: Option<Shared<CookieJar>>,
    /// Active HSTS policy store (`None` when `--no-hsts` is set).
    pub hsts: Option<Shared<HstsStore>>,
    /// Resolved backing file path for HSTS persistence (written ONLY when dirty).
    pub hsts_path: Option<PathBuf>,
    /// Active WARC/1.0 archive writer (`None` when `--warc-file` is not set).
    pub warc: Option<WarcWriter>,
    /// Cumulative downloaded bytes across the session (for `-Q` / `--quota`).
    pub total_downloaded_bytes: u64,
}

impl SessionState {
    /// Creates a session obeying cookies, HSTS, and WARC options, failing early if
    /// `--warc-tempdir` is invalid or `--warc-dedup` cannot be loaded.
    pub fn try_from_options<E: Write>(
        options: &Options,
        cwd: &Path,
        now: SystemTime,
        stderr: &mut E,
    ) -> Result<Self, RwgetError> {
        let mut base = Self::from_options(options, cwd, now, stderr);
        base.warc = WarcWriter::init(options, cwd, now)?;
        Ok(base)
    }

    /// Creates an empty session obeying `options.cookies` and `options.hsts`, loading
    /// `--load-cookies` and the HSTS database file if configured.
    pub fn from_options<E: Write>(
        options: &Options,
        cwd: &Path,
        now: SystemTime,
        stderr: &mut E,
    ) -> Self {
        let effective_cwd = if cwd.as_os_str().is_empty() {
            Path::new(".")
        } else {
            cwd
        };

        let cookies = if options.cookies {
            let mut jar = CookieJar::new();
            if let Some(raw_load) = &options.load_cookies {
                let load_path = resolve_path_against_cwd(effective_cwd, raw_load);
                if let Err(err) = jar.load_from_file(&load_path, now) {
                    // Match C Wget `cookies.c::cookie_jar_load`: missing/unreadable
                    // `--load-cookies` warns non-quietly and continues with an empty jar.
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(stderr, "{err}");
                    }
                }
            }
            Some(Shared::new(jar))
        } else {
            None
        };

        let (hsts, hsts_path) = if options.hsts {
            let path = resolve_hsts_file_path(options, effective_cwd);
            let store = match &path {
                Some(p) => HstsStore::load_from_file(p),
                None => HstsStore::new(),
            };
            (Some(Shared::new(store)), path)
        } else {
            (None, None)
        };

        Self {
            cookies,
            hsts,
            hsts_path,
            warc: None,
            total_downloaded_bytes: 0,
        }
    }

    /// Returns a handle for one overlapping download: cookies and HSTS stay shared, while
    /// WARC output and byte accounting remain with `self`.
    pub(crate) fn for_task(&self) -> Self {
        Self {
            cookies: self.cookies.clone(),
            hsts: self.hsts.clone(),
            hsts_path: None,
            warc: None,
            total_downloaded_bytes: 0,
        }
    }

    /// Returns the `Cookie` header the jar holds for `url`.
    pub(crate) fn cookie_header_for(&self, url: &Url, now: SystemTime) -> Option<HeaderValue> {
        let cookies = self.cookies.as_ref()?.lock().cookie_header_for(url, now)?;
        HeaderValue::from_str(&cookies).ok()
    }

    /// Stores the `Set-Cookie` headers of a response from `url`.
    pub(crate) fn store_cookies(&self, url: &Url, headers: &HeaderMap, now: SystemTime) {
        if let Some(jar) = &self.cookies {
            jar.lock().store_from_headers(url, headers, now);
        }
    }

    /// Returns `true` if `-Q` / `--quota` has been reached or exceeded.
    pub fn quota_exceeded(&self, options: &Options) -> bool {
        options
            .quota
            .is_some_and(|limit| self.total_downloaded_bytes >= limit)
    }

    /// Persists `--save-cookies` (when cookies enabled) and dirty HSTS updates atomically.
    pub fn persist(
        &self,
        options: &Options,
        cwd: &Path,
        now: SystemTime,
    ) -> Result<(), RwgetError> {
        let effective_cwd = if cwd.as_os_str().is_empty() {
            Path::new(".")
        } else {
            cwd
        };

        let mut first_err: Option<RwgetError> = None;

        if options.cookies {
            if let (Some(jar), Some(raw_save)) = (&self.cookies, &options.save_cookies) {
                let save_path = resolve_path_against_cwd(effective_cwd, raw_save);
                if let Err(err) =
                    jar.lock()
                        .save_to_file_atomic(&save_path, options.keep_session_cookies, now)
                {
                    first_err = Some(err);
                }
            }
        }

        if options.hsts {
            if let (Some(store), Some(hsts_path)) = (&self.hsts, &self.hsts_path) {
                let store = store.lock();
                if store.is_dirty() {
                    if let Err(err) = store.save_to_file_atomic(hsts_path, now) {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Persists cookies + HSTS and finalizes/closes the WARC archive (if active).
    pub fn finish(
        mut self,
        options: &Options,
        cwd: &Path,
        now: SystemTime,
        session_log: Option<&[u8]>,
    ) -> Result<(), RwgetError> {
        let mut first_err = self.persist(options, cwd, now).err();
        if let Some(warc) = self.warc.take() {
            if let Err(err) = warc.close(now, session_log) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

fn resolve_path_against_cwd(cwd: &Path, candidate: &Path) -> PathBuf {
    if candidate.is_absolute() || cwd.as_os_str().is_empty() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    }
}

impl Default for DownloadControls {
    fn default() -> Self {
        Self::system()
    }
}

impl fmt::Debug for DownloadControls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadControls")
            .field("cancel", &self.cancel)
            .finish()
    }
}

/// Structured outcome of a completed (or `-nc`-skipped) single-URL download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadOutcome {
    /// Initial URL requested before any redirects.
    pub initial_url: Url,
    /// Final URL after following any redirects.
    pub final_url: Url,
    /// Number of HTTP redirects followed (`0` if direct).
    pub redirects_followed: usize,
    /// Final HTTP status code (`None` when skipped locally by `-nc`).
    pub status: Option<StatusCode>,
    /// Total file bytes written / confirmed (`0` for `--spider` or `-nc` skip).
    pub bytes_written: u64,
    /// Final saved file path on disk (`None` for `--spider` or `-O -`).
    pub saved_path: Option<PathBuf>,
    /// `true` when the pre-existing local file was left untouched without creating/overwriting it
    /// (e.g., `-nc` pre-flight or post-header skip, `-N` HTTP 304 / HEAD match / FTP timestamp
    /// skip, or `-c` already-complete existing target). Callers performing `--delete-after` or
    /// `-A`/`-R` cleanup must NEVER delete `saved_path` when `skipped_existing` is `true`.
    pub skipped_existing: bool,
    /// Normalized lowercase MIME media type from HTTP `Content-Type` (parameters stripped),
    /// e.g. `Some("text/html")` or `Some("text/css")`.
    pub content_type: Option<String>,
}

/// Bounded in-memory fetch result used for recursive `--spider` link harvesting and
/// in-memory `robots.txt` retrieval without writing files into the working directory.
#[derive(Debug, Clone)]
pub(crate) struct MemoryFetchOutcome {
    pub final_url: Url,
    pub body: Vec<u8>,
}

/// Maximum response body buffered in memory for recursive `--spider` or `robots.txt` (32 MiB).
const MAX_MEMORY_FETCH_BYTES: usize = 32 * 1024 * 1024;

struct LimitedVecWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl LimitedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
        }
    }
}

impl Write for LimitedVecWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "in-memory response exceeded maximum buffer limit",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Fetches an HTTP/HTTPS URL directly into a bounded in-memory buffer using the full
/// `download_url_with_session` pipeline (proxy routing, HSTS, cookies, auth, redirects,
/// retries, compression, and timeouts) without creating any local files or directories.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_url_bytes_with_session<E: Write>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    cwd: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    stderr: &mut E,
) -> Result<MemoryFetchOutcome, RwgetError> {
    let mut mem_opts = options.clone();
    mem_opts.spider = false;
    mem_opts.output_document = Some(OutputDocument::Stdout);
    mem_opts.post_data = None;
    mem_opts.post_file = None;
    mem_opts.method = None;
    mem_opts.body_data = None;
    mem_opts.body_file = None;
    mem_opts.start_pos = 0;
    mem_opts.save_headers = false;
    mem_opts.content_on_error = false;
    mem_opts.timestamping = false;
    mem_opts.backups = 0;
    mem_opts.content_disposition = false;
    mem_opts.continue_download = false;
    mem_opts.no_clobber = false;
    mem_opts.adjust_extension = false;

    let mut sink = LimitedVecWriter::new(MAX_MEMORY_FETCH_BYTES);
    let outcome = download_url_with_session(
        client,
        &mem_opts,
        initial_url,
        cwd,
        controls,
        session,
        &mut sink,
        stderr,
    )
    .await?;

    Ok(MemoryFetchOutcome {
        final_url: outcome.final_url,
        body: sink.buf,
    })
}

/// Sequentially downloads all target `urls` using production runtime controls and aggregates
/// exit status via [`ExitStatusTracker`] (lowest non-zero known code precedence).
pub async fn download_all<O, E>(
    client: &TransportClient,
    options: &Options,
    urls: &[Url],
    cwd: &Path,
    stdout: &mut O,
    stderr: &mut E,
) -> WgetExitCode
where
    O: Write,
    E: Write,
{
    let controls = DownloadControls::system();
    download_all_with_controls(client, options, urls, cwd, &controls, stdout, stderr).await
}

/// Emits a non-quiet stderr warning once when a non-UTF-8 `--local-encoding` or
/// `--remote-encoding` is configured (since `rwget` operates natively in UTF-8).
pub(crate) fn warn_unsupported_non_utf8_encodings<E: Write>(options: &Options, stderr: &mut E) {
    if options.verbosity == Verbosity::Quiet {
        return;
    }
    let is_utf8 = |enc: &str| enc.eq_ignore_ascii_case("utf-8") || enc.eq_ignore_ascii_case("utf8");
    if let Some(enc) = options.local_encoding.as_deref() {
        if !is_utf8(enc) {
            let _ = writeln!(
                stderr,
                "rwget: Warning: --local-encoding='{enc}' is not supported; using UTF-8."
            );
        }
    }
    if let Some(enc) = options.remote_encoding.as_deref() {
        if !is_utf8(enc) {
            let _ = writeln!(
                stderr,
                "rwget: Warning: --remote-encoding='{enc}' is not supported; using UTF-8."
            );
        }
    }
}

/// Disables `-c` / `--continue` with a GNU Wget-compatible warning when combined with
/// `--start-pos > 0` (matching GNU Wget 1.20.3 `src/main.c:1766-1772`).
pub(crate) fn sanitize_start_pos_continue<'a, E: Write>(
    options: &'a Options,
    stderr: &mut E,
) -> std::borrow::Cow<'a, Options> {
    if options.start_pos > 0 && options.continue_download {
        if options.verbosity != Verbosity::Quiet {
            let _ = writeln!(
                stderr,
                "Specifying both --start-pos and --continue is not recommended; --continue will be disabled."
            );
        }
        let mut adjusted = options.clone();
        adjusted.continue_download = false;
        std::borrow::Cow::Owned(adjusted)
    } else {
        std::borrow::Cow::Borrowed(options)
    }
}

/// Sequentially downloads all target `urls` with explicit [`DownloadControls`] (clock and
/// cancellation token) for deterministic testing and controlled shutdown.
pub async fn download_all_with_controls<O, E>(
    client: &TransportClient,
    options: &Options,
    urls: &[Url],
    cwd: &Path,
    controls: &DownloadControls,
    stdout: &mut O,
    stderr: &mut E,
) -> WgetExitCode
where
    O: Write,
    E: Write,
{
    let mut log = match LogWriter::open(options, cwd, stderr) {
        Ok(l) => l,
        Err(err) => {
            log_error(options.verbosity, stderr, &err);
            return err.exit_code();
        }
    };
    let effective_options = sanitize_start_pos_continue(options, &mut log);
    let options = effective_options.as_ref();
    warn_unsupported_non_utf8_encodings(options, &mut log);
    let mut tracker = ExitStatusTracker::new();
    let mut session =
        match SessionState::try_from_options(options, cwd, controls.wall_clock.now(), &mut log) {
            Ok(s) => s,
            Err(err) => {
                log_error(options.verbosity, &mut log, &err);
                return err.exit_code();
            }
        };

    for (idx, url) in urls.iter().enumerate() {
        if controls.cancel.is_cancelled() {
            let err = cancelled_error();
            log_error(options.verbosity, &mut log, &err);
            tracker.inform(err.exit_code());
            break;
        }
        if session.quota_exceeded(options) {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(
                    log,
                    "Download quota of {} bytes EXCEEDED!",
                    options.quota.unwrap_or(0)
                );
            }
            break;
        }
        if idx > 0 {
            if let Some(base_wait) = options.wait {
                let dur = compute_wait_duration(base_wait, options.random_wait);
                if !controls.clock.sleep(dur, &controls.cancel).await {
                    let err = cancelled_error();
                    log_error(options.verbosity, &mut log, &err);
                    tracker.inform(err.exit_code());
                    break;
                }
            }
        }
        match download_url_with_session(
            client,
            options,
            url.clone(),
            cwd,
            controls,
            &mut session,
            stdout,
            &mut log,
        )
        .await
        {
            Ok(outcome) => {
                session.total_downloaded_bytes = session
                    .total_downloaded_bytes
                    .saturating_add(outcome.bytes_written);
                tracker.inform(WgetExitCode::Ok);
            }
            Err(err) => {
                let is_cancelled = err.detail() == ErrorDetail::Cancelled;
                tracker.inform(err.exit_code());
                if is_cancelled {
                    break;
                }
            }
        }
    }

    let warc_log_bytes = log.finish();
    if let Err(err) = session.finish(
        options,
        cwd,
        controls.wall_clock.now(),
        warc_log_bytes.as_deref(),
    ) {
        log_error(options.verbosity, stderr, &err);
        tracker.inform(err.exit_code());
    }

    tracker.finish()
}

/// Executes a single-URL HTTP/HTTPS download using production runtime controls.
pub async fn download_url<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    cwd: &Path,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    let controls = DownloadControls::system();
    download_url_with_controls(client, options, initial_url, cwd, &controls, stdout, stderr).await
}

/// Executes a single-URL HTTP/HTTPS download (or `--spider` probe) with an isolated
/// single-URL [`SessionState`] (loading/saving `--load-cookies`/`--save-cookies` and HSTS).
pub async fn download_url_with_controls<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    cwd: &Path,
    controls: &DownloadControls,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    let mut log = match LogWriter::open(options, cwd, stderr) {
        Ok(l) => l,
        Err(err) => {
            log_error(options.verbosity, stderr, &err);
            return Err(err);
        }
    };
    warn_unsupported_non_utf8_encodings(options, &mut log);
    let mut session =
        match SessionState::try_from_options(options, cwd, controls.wall_clock.now(), &mut log) {
            Ok(s) => s,
            Err(err) => {
                log_error(options.verbosity, &mut log, &err);
                return Err(err);
            }
        };
    let outcome = download_url_with_session(
        client,
        options,
        initial_url,
        cwd,
        controls,
        &mut session,
        stdout,
        &mut log,
    )
    .await;

    let warc_log_bytes = log.finish();
    let persist_res = session.finish(
        options,
        cwd,
        controls.wall_clock.now(),
        warc_log_bytes.as_deref(),
    );
    match (outcome, persist_res) {
        (Ok(ok), Ok(())) => Ok(ok),
        (Ok(_), Err(err)) => {
            log_error(options.verbosity, stderr, &err);
            Err(err)
        }
        (Err(err), Ok(())) => Err(err),
        (Err(err), Err(persist_err)) => {
            log_error(options.verbosity, stderr, &persist_err);
            Err(higher_priority_error(err, persist_err))
        }
    }
}

/// Executes a single-URL HTTP(S) or FTP(S) download (or `--spider` probe) using a caller-owned
/// shared [`SessionState`] (for sequential multi-URL batches sharing cookies and HSTS).
#[allow(clippy::too_many_arguments)]
pub async fn download_url_with_session<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    cwd: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    // FTP can verify an existing target before applying its permissions and removing sidecars.
    if matches!(initial_url.scheme(), "ftp" | "ftps") {
        return Box::pin(crate::ftp::download_ftp_url(
            client,
            options,
            initial_url,
            cwd,
            controls,
            session,
            stdout,
            stderr,
        ))
        .await;
    }

    let outcome = Box::pin(download_url_before_final_check(
        client,
        options,
        initial_url,
        cwd,
        controls,
        session,
        stdout,
        stderr,
    ))
    .await?;
    verify_download_outcome(outcome, options, controls, stderr).await
}

pub(crate) async fn verify_download_outcome(
    outcome: DownloadOutcome,
    options: &Options,
    controls: &DownloadControls,
    stderr: &mut impl Write,
) -> Result<DownloadOutcome, RwgetError> {
    // New files were verified before they were committed. Every other success either kept a
    // local file or saved none, and must not pass `--sha256` unchecked.
    let Some(expected) = options.expected_sha256 else {
        return Ok(outcome);
    };
    let checked = match &outcome.saved_path {
        Some(path) if outcome.skipped_existing => {
            checksum::verify_saved_file(path, expected, &controls.cancel).await
        }
        Some(_) => Ok(()),
        None => Err(checksum::nothing_to_verify(expected)),
    };
    match checked {
        Ok(()) => Ok(outcome),
        Err(err) => {
            log_error(options.verbosity, stderr, &err);
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn download_url_before_final_check<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    cwd: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    if controls.cancel.is_cancelled() {
        let err = cancelled_error();
        log_error(options.verbosity, stderr, &err);
        return Err(err);
    }

    let effective_cwd = if cwd.as_os_str().is_empty() {
        Path::new(".")
    } else {
        cwd
    };

    let effective_options = sanitize_start_pos_continue(options, stderr);
    let options = effective_options.as_ref();

    // Load `--post-data` / `--post-file` BEFORE touching output files or network so a
    // missing/unreadable `--post-file` exits cleanly with `FileIoError` (3).
    let (mut active_method, mut active_body) =
        match prepare_initial_method_and_body(options, effective_cwd) {
            Ok(pair) => pair,
            Err(err) => {
                log_error(options.verbosity, stderr, &err);
                return Err(err);
            }
        };

    // Validate target scheme and output plan before sending any network traffic.
    // `--method=HEAD` never downloads a body or writes output files (RFC 9110 §9.3.2 & C Wget).
    let output_plan = if active_method == Method::HEAD {
        OutputPlan::Discard
    } else {
        match plan_output(options, &initial_url, effective_cwd) {
            Ok(plan) => plan,
            Err(err) => {
                log_error(options.verbosity, stderr, &err);
                return Err(err);
            }
        }
    };

    if let OutputPlan::SkipExisting { path, display_name } = output_plan {
        if options.verbosity == Verbosity::Verbose {
            let _ = writeln!(
                stderr,
                "File '{display_name}' already there; not retrieving."
            );
        }
        return Ok(DownloadOutcome {
            initial_url: initial_url.clone(),
            final_url: initial_url,
            redirects_followed: 0,
            status: None,
            bytes_written: 0,
            saved_path: Some(path),
            skipped_existing: true,
            content_type: None,
        });
    }

    let policy = RetryPolicy::from_options(options);
    let mut partial = init_partial_state(&output_plan, &initial_url);
    // -E learns the final name from the response. On restart only consider
    // sidecars bound to this URL, never an unrelated existing .html/.css file.
    if options.adjust_extension
        && options.output_document.is_none()
        && matches!(output_plan, OutputPlan::ResumeFile { .. })
        && !matches!(partial.backing, ActiveFileBacking::OnDiskSidecar { .. })
    {
        for mime in ["text/html", "text/css"] {
            let adjusted =
                maybe_adjust_output_plan(options, &output_plan, Some(mime), effective_cwd)?;
            if adjusted == output_plan {
                continue;
            }
            let candidate = init_partial_state(&adjusted, &initial_url);
            if matches!(candidate.backing, ActiveFileBacking::OnDiskSidecar { .. }) {
                partial = candidate;
                partial.resolved_plan = Some(adjusted);
                break;
            }
        }
    }
    let mut earlier_progress = match &partial.backing {
        ActiveFileBacking::OnDiskSidecar {
            part_path,
            state_path,
        } if options.expected_sha256.is_some() => Some(EarlierProgress::new(
            part_path,
            state_path,
            partial.resume_state(&initial_url),
        )),
        _ => None,
    };
    let mut active_headers = build_initial_headers(options);
    let mut current_url = initial_url.clone();
    let mut total_redirects_followed: usize = 0;
    let mut use_head = options.spider;
    let mut stdout_bytes_emitted = false;
    let mut attempt: usize = 0;
    let mut origin_creds = auth::resolve_origin_credentials(options, &initial_url);
    let mut allow_origin_auth = true;
    let mut segment_mode = SegmentMode::for_download(options, &active_method, &output_plan);

    if options.spider && options.verbosity == Verbosity::Verbose {
        let _ = writeln!(stderr, "Spider mode enabled. Check if remote file exists.");
    }

    let result = loop {
        if controls.cancel.is_cancelled() {
            break Err(cancelled_error());
        }

        attempt = attempt.saturating_add(1);

        let attempt_res = Box::pin(execute_single_attempt(
            client,
            options,
            &initial_url,
            &mut current_url,
            &mut active_headers,
            &mut active_method,
            &mut active_body,
            &mut origin_creds,
            &mut allow_origin_auth,
            &mut total_redirects_followed,
            &mut use_head,
            &mut segment_mode,
            &output_plan,
            &mut partial,
            &mut stdout_bytes_emitted,
            effective_cwd,
            attempt,
            controls,
            session,
            stdout,
            stderr,
        ))
        .await;

        match attempt_res {
            Ok(outcome) => break Ok(outcome),
            Err(err) => {
                if let (Some(earlier), ActiveFileBacking::OnDiskSidecar { .. }) =
                    (&mut earlier_progress, &partial.backing)
                {
                    earlier.note_length(partial.bytes_written);
                }
                if segment_mode == SegmentMode::Finished
                    || !policy.should_retry(&err, attempt, stdout_bytes_emitted)
                {
                    break Err(err);
                }

                let backoff = policy.backoff_for_failed_attempt(attempt);
                if options.debug && options.verbosity != Verbosity::Quiet {
                    let _ = writeln!(
                        stderr,
                        "DEBUG: retry decision attempt={attempt} retry=true backoff={}ms",
                        backoff.as_millis()
                    );
                }
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(
                        stderr,
                        "{err}\nRetrying (attempt {attempt} failed, waiting {:.2}s)...",
                        backoff.as_secs_f64()
                    );
                }

                if !controls.clock.sleep(backoff, &controls.cancel).await {
                    break Err(cancelled_error());
                }
            }
        }
    };

    match result {
        Ok(outcome) => Ok(outcome),
        Err(err) => {
            // Preserve partial progress ONLY when `-c` (`OutputPlan::ResumeFile`) is enabled.
            // Without `-c`, dropping `partial` deletes any `.rwget.tmp.*` file so no partial
            // download ever masquerades as a complete target file.
            let kept = if err.detail() == ErrorDetail::ChecksumMismatch {
                // Nothing this command received may survive, not even from earlier attempts.
                drop(partial);
                earlier_progress.map_or(Ok(()), |earlier| earlier.restore())
            } else {
                finalize_failed_partial(&output_plan, &initial_url, partial)
            };
            if let Err(persist_err) = kept {
                log_error(options.verbosity, stderr, &persist_err);
                return Err(persist_err);
            }
            log_error(options.verbosity, stderr, &err);
            Err(err)
        }
    }
}

fn prepare_initial_method_and_body(
    options: &Options,
    effective_cwd: &Path,
) -> Result<(Method, Option<Bytes>), RwgetError> {
    if let Some(ref custom_method) = options.method {
        let method = Method::from_bytes(custom_method.as_bytes()).map_err(|_| {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: --method: Invalid HTTP method '{custom_method}'."),
            )
        })?;
        let body = if let Some(ref data) = options.body_data {
            Some(Bytes::from(data.as_str().as_bytes().to_vec()))
        } else if let Some(ref raw_file) = options.body_file {
            let path = resolve_path_against_cwd(effective_cwd, raw_file);
            let bytes = fs::read(&path).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: Cannot read --body-file '{}': {err}", path.display()),
                )
            })?;
            Some(Bytes::from(bytes))
        } else {
            None
        };
        return Ok((method, body));
    }

    if let Some(data) = &options.post_data {
        return Ok((Method::POST, Some(Bytes::from(data.as_bytes().to_vec()))));
    }
    if let Some(raw_file) = &options.post_file {
        let path = resolve_path_against_cwd(effective_cwd, raw_file);
        let bytes = fs::read(&path).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: Cannot read --post-file '{}': {err}", path.display()),
            )
        })?;
        return Ok((Method::POST, Some(Bytes::from(bytes))));
    }
    Ok((Method::GET, None))
}

/// Backing storage currently holding partial bytes during an active transfer or retry cycle.
enum ActiveFileBacking {
    /// No partial file currently held.
    None,
    /// Verified `<target>.rwget.part` + `<target>.rwget.state` already persisted on disk.
    OnDiskSidecar {
        part_path: PathBuf,
        state_path: PathBuf,
    },
    /// Pre-existing `<target>` on disk (validator-less); kept read-only until `206` succeeds.
    OnDiskExistingTarget { target_path: PathBuf },
    /// Exclusive sibling `.rwget.tmp.*` file holding verified flushed bytes.
    InMemoryStaged(StagedFile),
}

struct PartialTransferState {
    backing: ActiveFileBacking,
    /// Remote byte offset where local output byte 0 begins (`options.start_pos` for
    /// `--start-pos`, `0` otherwise).
    remote_base_offset: u64,
    /// Local payload bytes written into `backing` (excluding skipped prefix bytes and
    /// `--save-headers` prefix).
    bytes_written: u64,
    /// Full remote resource total length (NOT slice length).
    expected_total: Option<u64>,
    validator: ResourceValidator,
    /// Actual output plan for a staged transfer or a recovered adjusted filename (preserves
    /// `--trust-server-names` / `--content-disposition` / `-E` across retries).
    resolved_plan: Option<OutputPlan>,
}

impl PartialTransferState {
    fn fresh() -> Self {
        Self {
            backing: ActiveFileBacking::None,
            remote_base_offset: 0,
            bytes_written: 0,
            expected_total: None,
            validator: ResourceValidator::default(),
            resolved_plan: None,
        }
    }

    fn resume_state(&self, initial_url: &Url) -> ResumeState {
        ResumeState {
            url: sanitize_url_for_state(initial_url),
            bytes_written: self.bytes_written,
            expected_total: self.expected_total,
            validator: self.validator.clone(),
        }
    }

    /// Returns the next remote byte offset to request (`remote_base_offset + bytes_written`).
    fn remote_offset(&self) -> u64 {
        self.remote_base_offset.saturating_add(self.bytes_written)
    }
}

fn init_partial_state(output_plan: &OutputPlan, initial_url: &Url) -> PartialTransferState {
    match output_plan {
        OutputPlan::ResumeFile { target_path, .. } => {
            match inspect_resume_source(target_path, initial_url) {
                ResumeOrigin::Sidecar {
                    part_path,
                    state_path,
                    bytes_written,
                    validator,
                    expected_total,
                } => PartialTransferState {
                    backing: ActiveFileBacking::OnDiskSidecar {
                        part_path,
                        state_path,
                    },
                    remote_base_offset: 0,
                    bytes_written,
                    expected_total,
                    validator,
                    resolved_plan: None,
                },
                ResumeOrigin::ExistingTarget {
                    target_path,
                    bytes_written,
                } => PartialTransferState {
                    backing: ActiveFileBacking::OnDiskExistingTarget { target_path },
                    remote_base_offset: 0,
                    bytes_written,
                    expected_total: None,
                    validator: ResourceValidator::default(),
                    resolved_plan: None,
                },
                ResumeOrigin::Fresh => PartialTransferState::fresh(),
            }
        }
        _ => PartialTransferState::fresh(),
    }
}

fn finalize_failed_partial(
    output_plan: &OutputPlan,
    initial_url: &Url,
    partial: PartialTransferState,
) -> Result<(), RwgetError> {
    let PartialTransferState {
        backing,
        bytes_written,
        expected_total,
        validator,
        resolved_plan,
        ..
    } = partial;
    let effective_plan = resolved_plan.as_ref().unwrap_or(output_plan);
    if let OutputPlan::ResumeFile {
        target_path,
        target_dir,
        create_dir,
        ..
    } = effective_plan
    {
        if let ActiveFileBacking::InMemoryStaged(staged) = backing {
            if bytes_written > 0 {
                if *create_dir {
                    fs::create_dir_all(target_dir).map_err(|err| {
                        RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!(
                                "rwget: Cannot create directory '{}': {err}",
                                target_dir.display()
                            ),
                        )
                    })?;
                }
                let part_path = sidecar_part_path(target_path);
                let state_path = sidecar_state_path(target_path);
                let state = ResumeState {
                    url: sanitize_url_for_state(initial_url),
                    bytes_written,
                    expected_total,
                    validator,
                };
                staged.persist_resume(&part_path, &state_path, &state)?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_attempt<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: &Url,
    current_url: &mut Url,
    active_headers: &mut HeaderMap,
    active_method: &mut Method,
    active_body: &mut Option<Bytes>,
    origin_creds: &mut Option<OriginCredentials>,
    allow_origin_auth: &mut bool,
    total_redirects_followed: &mut usize,
    use_head: &mut bool,
    segment_mode: &mut SegmentMode,
    output_plan: &OutputPlan,
    partial: &mut PartialTransferState,
    stdout_bytes_emitted: &mut bool,
    effective_cwd: &Path,
    attempt: usize,
    controls: &DownloadControls,
    session: &mut SessionState,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    let mut hop_redirects: usize = 0;
    let mut hop_auth_header: Option<(AuthSchemeUsed, HeaderValue)> = None;
    let mut auth_challenged_on_hop = false;
    let user_touched_content_type = options
        .user_headers
        .iter()
        .any(|h| h.name() == CONTENT_TYPE);
    let user_touched_accept_encoding = options
        .user_headers
        .iter()
        .any(|h| h.name() == ACCEPT_ENCODING);
    let user_touched_cookie = options.user_headers.iter().any(|h| h.name() == COOKIE);
    let user_touched_ims = options
        .user_headers
        .iter()
        .any(|h| h.name() == IF_MODIFIED_SINCE);

    // Inspect existing local file for `-N` / `--timestamping`.
    let mut local_timestamp_info: Option<(PathBuf, SystemTime, u64)> = if options.timestamping
        && !options.spider
        && *active_method != Method::HEAD
        && options.output_document.is_none()
    {
        existing_target_metadata(output_plan)
    } else {
        None
    };
    let mut timestamp_head_probe = local_timestamp_info.is_some()
        && (!options.if_modified_since || options.continue_download)
        && !options.spider
        && *active_method != Method::HEAD
        && !matches!(partial.backing, ActiveFileBacking::InMemoryStaged(_));
    let policy = RetryPolicy::from_options(options);

    loop {
        if controls.cancel.is_cancelled() {
            return Err(cancelled_error());
        }

        // Apply HSTS upgrade BEFORE computing proxy route so upgraded `https://` uses `https_proxy`.
        if let Some(hsts) = session.hsts.as_ref() {
            if hsts
                .lock()
                .upgrade_url(current_url, controls.wall_clock.now())
                && options.verbosity == Verbosity::Verbose
            {
                let _ = writeln!(stderr, "URL transformed to HTTPS due to an HSTS policy");
            }
        }

        // Recompute proxy route freshly on EVERY hop (initial request + every redirect target).
        let route = proxy::route_for(current_url, options)?;

        let safe_url = sanitize_url_for_log(current_url);
        if options.verbosity == Verbosity::Verbose {
            if attempt > 1 {
                let _ = writeln!(stderr, "--  {safe_url}  (try:{attempt:2})");
            } else {
                let _ = writeln!(stderr, "--  {safe_url}");
            }
        }

        let mut req_headers = active_headers.clone();
        let can_resume_file = matches!(
            output_plan,
            OutputPlan::OverwriteFile { .. }
                | OutputPlan::UniqueFile { .. }
                | OutputPlan::ResumeFile { .. }
        );
        let is_head_probe = *use_head || timestamp_head_probe;
        let method = if is_head_probe {
            Method::HEAD
        } else {
            active_method.clone()
        };
        let can_resume_in_process =
            can_resume_file && (!options.save_headers || options.start_pos == 0);
        let sent_resume_range = !is_head_probe
            && method == Method::GET
            && can_resume_in_process
            && partial.bytes_written > 0;
        let sent_start_pos_initial =
            !is_head_probe && !sent_resume_range && method == Method::GET && options.start_pos > 0;
        let requested_range_offset: Option<u64> = if sent_resume_range {
            Some(partial.remote_offset())
        } else if sent_start_pos_initial {
            Some(options.start_pos)
        } else {
            None
        };
        let sent_range = requested_range_offset.is_some();

        if let Some(req_offset) = requested_range_offset {
            if let Ok(val) = HeaderValue::from_str(&format!("bytes={req_offset}-")) {
                req_headers.insert(RANGE, val);
            }
            if sent_resume_range {
                if let Some(if_range) = partial.validator.if_range_value() {
                    if let Ok(val) = HeaderValue::from_str(if_range) {
                        req_headers.insert(IF_RANGE, val);
                    }
                }
            }
        }

        let sent_segment_probe = *segment_mode == SegmentMode::Probe
            && !is_head_probe
            && !sent_range
            && method == Method::GET;
        if sent_segment_probe {
            segments::add_probe_headers(&mut req_headers);
        }

        // Attach `If-Modified-Since` for `-N` when `if_modified_since == true` and file exists locally.
        if !is_head_probe
            && !sent_range
            && method == Method::GET
            && options.timestamping
            && options.if_modified_since
            && !user_touched_ims
            && !req_headers.contains_key(IF_MODIFIED_SINCE)
        {
            if let Some((_, local_mtime, _)) = &local_timestamp_info {
                let formatted = httpdate::fmt_http_date(*local_mtime);
                if let Ok(val) = HeaderValue::from_str(&formatted) {
                    req_headers.insert(IF_MODIFIED_SINCE, val);
                }
            }
        }

        // Attach default `Content-Type` for POST unless overridden/removed by user `--header`.
        if method == Method::POST && active_body.is_some() && !user_touched_content_type {
            req_headers
                .entry(CONTENT_TYPE)
                .or_insert_with(|| HeaderValue::from_static("application/x-www-form-urlencoded"));
        }

        // Attach `Accept-Encoding` when `--compression` is active (skip on ranged hops
        // or when user explicitly specified/removed `Accept-Encoding` via `--header`).
        if !sent_range && !user_touched_accept_encoding {
            match options.compression {
                CompressionMode::None => {}
                CompressionMode::Gzip => {
                    req_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
                }
                CompressionMode::Auto => {
                    req_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate"));
                }
            }
        }

        // Attach matching cookies from session jar (honoring `--no-cookies` and user `--header`).
        if options.cookies && !user_touched_cookie && !req_headers.contains_key(COOKIE) {
            if let Some(cookies) = session.cookie_header_for(current_url, controls.wall_clock.now())
            {
                req_headers.insert(COOKIE, cookies);
            }
        }

        // Attach origin `Authorization` header (challenge response OR `--auth-no-challenge`),
        // strictly isolated from proxy credentials and stripped on cross-origin redirects.
        let user_set_auth = req_headers.contains_key(AUTHORIZATION);
        let mut sent_preemptive_basic = false;
        if let Some((_, auth_val)) = &hop_auth_header {
            req_headers.insert(AUTHORIZATION, auth_val.clone());
        } else if *allow_origin_auth && options.auth_no_challenge && !user_set_auth {
            if let Some(creds) = origin_creds.as_ref() {
                if let Some(basic_val) = auth::encode_basic_header(creds) {
                    req_headers.insert(AUTHORIZATION, basic_val);
                    sent_preemptive_basic = true;
                }
            }
        }

        let wire_url = auth::strip_url_userinfo(current_url);
        let req_body_opt = if method != Method::HEAD {
            active_body.clone()
        } else {
            None
        };

        // Emit redacted debug trace when `-d` / `--debug` is active.
        if options.debug && options.verbosity != Verbosity::Quiet {
            let _ = writeln!(
                stderr,
                "DEBUG: route={route} method={method} url={safe_url}"
            );
            for (hname, hval) in &req_headers {
                let n = hname.as_str();
                if is_sensitive_header_name(n) {
                    let _ = writeln!(stderr, "DEBUG: req-header {n}: <redacted>");
                } else {
                    let _ = writeln!(
                        stderr,
                        "DEBUG: req-header {n}: {}",
                        hval.to_str().unwrap_or("<non-utf8>")
                    );
                }
            }
        }

        // Defer writing `WARC-Type: request` until AFTER response headers arrive so failed
        // DNS/TCP/TLS/proxy/header-timeout connections never leave orphaned request records.
        let warc_req_meta = if session.warc.is_some() {
            Some((
                req_headers.clone(),
                req_body_opt.clone(),
                controls.wall_clock.now(),
            ))
        } else {
            None
        };

        let mut request = TransportRequest::new(method.clone(), wire_url.clone(), route)
            .with_headers(req_headers);
        if let Some(body) = req_body_opt {
            request = request.with_body(body);
        }

        let transfer_start = controls.clock.now();
        let mut response =
            send_once_with_timeout(client, request, options.read_timeout, &controls.cancel).await?;

        let status = response.status();
        let now = controls.wall_clock.now();
        let has_body = !response_has_no_body(&method, status);

        // Prepare WARC response temp file FIRST, then write `WARC-Type: request` so even a
        // temp-file I/O error cannot orphan a `WARC-Type: request` record.
        let mut warc_resp_capture: Option<WarcRespCapture> =
            if let (Some(warc), Some((warc_req_headers, warc_req_body, req_now))) =
                (session.warc.as_mut(), warc_req_meta)
            {
                let mut tmp = warc.create_temp_file()?;
                let resp_head =
                    format_warc_http_response_head(response.version(), status, response.headers());
                tmp.write_all(&resp_head).map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: Failed writing WARC response headers: {err}"),
                    )
                })?;
                let req_uuid = warc.write_http_request(
                    &wire_url,
                    &method,
                    &warc_req_headers,
                    warc_req_body.as_deref(),
                    req_now,
                )?;
                Some(WarcRespCapture::new(
                    req_uuid,
                    tmp,
                    resp_head.len() as u64,
                    has_body,
                    response.headers(),
                    options.ignore_length,
                ))
            } else {
                None
            };

        // Store `Set-Cookie` headers on ALL HTTP responses (including 3xx & 401, matching Wget).
        if options.cookies {
            session.store_cookies(current_url, response.headers(), now);
        }

        // Observe HSTS headers on valid verified HTTPS responses only.
        if options.hsts {
            if let Some(hsts) = session.hsts.as_ref() {
                hsts.lock().observe_response(
                    current_url,
                    response.headers(),
                    options.check_certificate,
                    now,
                );
            }
        }

        if options.debug && options.verbosity != Verbosity::Quiet {
            let _ = writeln!(stderr, "DEBUG: response status={}", status.as_u16());
        }

        if options.verbosity == Verbosity::Verbose {
            let reason = status.canonical_reason().unwrap_or("");
            if reason.is_empty() {
                let _ = writeln!(
                    stderr,
                    "HTTP request sent, awaiting response... {}",
                    status.as_u16()
                );
            } else {
                let _ = writeln!(
                    stderr,
                    "HTTP request sent, awaiting response... {} {}",
                    status.as_u16(),
                    reason
                );
            }
        }

        // Print server response status & headers when `-S` / `--server-response` is enabled.
        if options.server_response && options.verbosity != Verbosity::Quiet {
            log_http_server_response(&response, stderr);
        }

        // Handle `401 Unauthorized`: attempt ONE challenge-response retry per hop (Basic/Digest),
        // preserving HTTP method & body, never looping endlessly or leaking credentials.
        if status == StatusCode::UNAUTHORIZED {
            let no_body = response_has_no_body(&method, status);
            if !auth_challenged_on_hop && *allow_origin_auth {
                if let Some(creds) = origin_creds.as_ref() {
                    let req_uri = auth::request_uri_for_digest(current_url);
                    if let Some((scheme, auth_val)) = auth::build_authorization_for_challenge(
                        response.headers(),
                        creds,
                        &method,
                        &req_uri,
                        None,
                    ) {
                        // Do not repeat identical Basic credentials if we already sent Basic preemptively.
                        if !(sent_preemptive_basic && scheme == AuthSchemeUsed::Basic) {
                            let ct = extract_content_type(response.headers());
                            let capture_res = drain_or_capture_body(
                                &mut response,
                                &method,
                                status,
                                warc_resp_capture.as_mut().map(|c| &mut c.temp),
                                options,
                                &controls.cancel,
                            )
                            .await;
                            let flush_res = flush_warc_on_result(
                                session.warc.as_mut(),
                                warc_resp_capture.take(),
                                &wire_url,
                                status,
                                ct.as_deref(),
                                None,
                                now,
                                capture_res.as_ref().err(),
                            );
                            drop(response);
                            if let Some(err) =
                                combine_optional_errors(capture_res.err(), flush_res.err())
                            {
                                return Err(err);
                            }
                            auth_challenged_on_hop = true;
                            hop_auth_header = Some((scheme, auth_val));
                            continue;
                        }
                    }
                }
            }
            let reason = status.canonical_reason().unwrap_or("Unauthorized");
            let http_err = RwgetError::with_detail(
                WgetExitCode::AuthError,
                ErrorDetail::HttpStatus(status.as_u16()),
                format!("{safe_url}: ERROR 401: {reason}."),
            );
            let content_type = extract_content_type(response.headers());
            let body_res: Result<(), RwgetError> = if options.content_on_error
                && !matches!(output_plan, OutputPlan::Discard)
                && !no_body
            {
                let mut err_partial = PartialTransferState::fresh();
                Box::pin(save_response_body_for_plan(
                    options,
                    initial_url,
                    current_url,
                    *total_redirects_followed,
                    &method,
                    status,
                    content_type.clone(),
                    output_plan,
                    &mut err_partial,
                    0,
                    &mut response,
                    effective_cwd,
                    &safe_url,
                    transfer_start,
                    controls,
                    warc_resp_capture.as_mut().map(|c| &mut c.temp),
                    stdout_bytes_emitted,
                    stdout,
                    stderr,
                ))
                .await
                .map(|_| ())
            } else {
                drain_or_capture_body(
                    &mut response,
                    &method,
                    status,
                    warc_resp_capture.as_mut().map(|c| &mut c.temp),
                    options,
                    &controls.cancel,
                )
                .await
            };
            let flush_res = flush_warc_on_result(
                session.warc.as_mut(),
                warc_resp_capture.take(),
                &wire_url,
                status,
                content_type.as_deref(),
                None,
                now,
                body_res.as_ref().err(),
            );
            let final_err = match combine_optional_errors(body_res.err(), flush_res.err()) {
                Some(io_or_net_err) => higher_priority_error(http_err, io_or_net_err),
                None => http_err,
            };
            return Err(final_err);
        }

        // In `--spider` or `-N --no-if-modified-since` HEAD probe mode, if server rejects `HEAD`
        // with 405/501, fall back cleanly to `GET`. Never fall back when the user explicitly
        // requested `--method=HEAD` (retrying `HEAD` a second time would duplicate the request).
        if is_head_probe
            && *active_method != Method::HEAD
            && matches!(
                status,
                StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
            )
        {
            let ct = extract_content_type(response.headers());
            flush_warc_http_response(
                session.warc.as_mut(),
                warc_resp_capture.take(),
                &wire_url,
                status,
                ct.as_deref(),
                None,
                None,
                now,
            )?;
            if timestamp_head_probe {
                timestamp_head_probe = false;
                // Under `-N -c`, if HEAD is rejected (405/501) and local partial state lacks
                // a validator, suppress unvalidated `Range` so fallback GET uses
                // `If-Modified-Since` and can never splice V1 + V2.
                if options.continue_download
                    && matches!(
                        partial.backing,
                        ActiveFileBacking::OnDiskExistingTarget { .. }
                            | ActiveFileBacking::OnDiskSidecar { .. }
                    )
                    && !partial.validator.has_validator()
                {
                    *partial = PartialTransferState::fresh();
                }
            } else {
                *use_head = false;
            }
            drop(response);
            continue;
        }

        // Handle HTTP redirects (301, 302, 303, 307, 308, plus 300 when Location is present).
        if is_redirect_status(status, response.headers()) {
            let raw_location = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let ct = extract_content_type(response.headers());

            let redirect_decision: Result<Url, RwgetError> =
                match resolve_redirect_target(current_url, status, response.headers()) {
                    Ok(next_url) => {
                        if !matches!(next_url.scheme(), "http" | "https") {
                            Err(RwgetError::new(
                                WgetExitCode::ProtocolError,
                                format!(
                                    "rwget: unsupported redirect scheme '{}' in '{}'",
                                    next_url.scheme(),
                                    sanitize_url_for_log(&next_url)
                                ),
                            ))
                        } else if hop_redirects.saturating_add(1) > options.max_redirect
                            || total_redirects_followed.saturating_add(1) > options.max_redirect
                        {
                            Err(RwgetError::new(
                                WgetExitCode::ServerError,
                                format!("rwget: {} redirections exceeded.", options.max_redirect),
                            ))
                        } else {
                            Ok(next_url)
                        }
                    }
                    Err(e) => Err(e),
                };

            if let Ok(ref next_url) = redirect_decision {
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(
                        stderr,
                        "Location: {} [following]",
                        sanitize_url_for_log(next_url)
                    );
                }
                if options.debug && options.verbosity != Verbosity::Quiet {
                    let _ = writeln!(
                        stderr,
                        "DEBUG: redirect to {}",
                        sanitize_url_for_log(next_url)
                    );
                }
            }

            // Stream-capture full redirect body when WARC is enabled (including on early redirect
            // errors so no `WARC-Type: request` is orphaned), or perform fast bounded keep-alive
            // drain when WARC is disabled and we are following the redirect.
            let capture_res = if warc_resp_capture.is_some() || redirect_decision.is_ok() {
                drain_or_capture_body(
                    &mut response,
                    &method,
                    status,
                    warc_resp_capture.as_mut().map(|c| &mut c.temp),
                    options,
                    &controls.cancel,
                )
                .await
            } else {
                Ok(())
            };
            let flush_res = flush_warc_on_result(
                session.warc.as_mut(),
                warc_resp_capture.take(),
                &wire_url,
                status,
                ct.as_deref(),
                raw_location.as_deref(),
                now,
                capture_res.as_ref().err(),
            );
            drop(response);

            let body_err = combine_optional_errors(capture_res.err(), flush_res.err());
            let next_url = match (redirect_decision, body_err) {
                (Ok(next_url), None) => next_url,
                (Ok(_), Some(err)) => return Err(err),
                (Err(redir_err), None) => return Err(redir_err),
                (Err(redir_err), Some(err)) => return Err(higher_priority_error(redir_err, err)),
            };

            hop_redirects += 1;
            *total_redirects_followed += 1;

            // Cross-origin redirect: strip Authorization/Cookie/Host and NEVER carry Origin A's
            // credentials to Origin B!
            if next_url.origin() != current_url.origin() {
                strip_cross_origin_headers(active_headers);
                *allow_origin_auth = false;
                *origin_creds = None;
            }
            hop_auth_header = None;
            auth_challenged_on_hop = false;

            // Redirect method rules:
            // - 301, 302 convert POST -> GET and drop body & Content-Type/Content-Length.
            // - 303 converts any non-GET/HEAD -> GET and drops body.
            // - 307, 308 preserve HTTP method and request body.
            let should_convert_to_get = (*active_method == Method::POST
                && matches!(
                    status,
                    StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER
                ))
                || (status == StatusCode::SEE_OTHER
                    && *active_method != Method::GET
                    && *active_method != Method::HEAD);
            if should_convert_to_get {
                *active_method = Method::GET;
                *active_body = None;
                active_headers.remove(CONTENT_TYPE);
                active_headers.remove(CONTENT_LENGTH);
            }

            *current_url = next_url;
            continue;
        }

        // Handle `304 Not Modified` for `-N` (`If-Modified-Since`).
        if status == StatusCode::NOT_MODIFIED && options.timestamping {
            let ct = extract_content_type(response.headers());
            flush_warc_http_response(
                session.warc.as_mut(),
                warc_resp_capture.take(),
                &wire_url,
                status,
                ct.as_deref(),
                None,
                None,
                now,
            )?;
            drop(response);

            let saved_path = local_timestamp_info.as_ref().map(|(p, _, _)| p.clone());
            if options.verbosity == Verbosity::Verbose {
                let label = saved_path
                    .as_deref()
                    .map(|p| display_path_relative(p, effective_cwd))
                    .unwrap_or_else(|| safe_url.clone());
                let _ = writeln!(
                    stderr,
                    "Server file no newer than local file '{label}' -- not retrieving."
                );
            }
            return Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: current_url.clone(),
                redirects_followed: *total_redirects_followed,
                status: Some(status),
                bytes_written: 0,
                saved_path,
                skipped_existing: true,
                content_type: ct,
            });
        }

        // Handle `HEAD` timestamping probe (`-N --no-if-modified-since` and `-N -c`).
        if timestamp_head_probe && status.is_success() {
            let ct = extract_content_type(response.headers());
            let remote_mtime = parse_last_modified(response.headers());
            let remote_len = if options.ignore_length {
                None
            } else {
                parse_strict_content_length(response.headers())
                    .ok()
                    .flatten()
            };
            let sidecar_validator_confirmed = partial.validator.has_validator()
                && partial.validator.matches_response(response.headers());
            flush_warc_http_response(
                session.warc.as_mut(),
                warc_resp_capture.take(),
                &wire_url,
                status,
                ct.as_deref(),
                None,
                None,
                now,
            )?;
            drop(response);

            if let Some((local_path, local_mtime, local_len)) = &local_timestamp_info {
                let local_secs = system_time_to_unix_secs(*local_mtime);
                let not_newer = remote_mtime
                    .map(system_time_to_unix_secs)
                    .is_some_and(|rs| rs <= local_secs);
                let size_matches = options.ignore_length || remote_len == Some(*local_len);
                if not_newer && size_matches {
                    if options.verbosity == Verbosity::Verbose {
                        let label = display_path_relative(local_path, effective_cwd);
                        let _ = writeln!(
                            stderr,
                            "The sizes and timestamps match for '{label}'; not retrieving."
                        );
                    }
                    return Ok(DownloadOutcome {
                        initial_url: initial_url.clone(),
                        final_url: current_url.clone(),
                        redirects_followed: *total_redirects_followed,
                        status: Some(status),
                        bytes_written: 0,
                        saved_path: Some(local_path.clone()),
                        skipped_existing: true,
                        content_type: ct,
                    });
                }
            }

            // Server file is newer or size differs: under `-N -c`, clear pre-existing target
            // backing and any stale/unconfirmed sidecar so GET downloads V2 cleanly from byte 0
            // instead of splicing V1 + V2.
            if options.continue_download {
                match &partial.backing {
                    ActiveFileBacking::OnDiskExistingTarget { .. } => {
                        *partial = PartialTransferState::fresh();
                    }
                    ActiveFileBacking::OnDiskSidecar { .. } => {
                        let size_conflict = partial
                            .expected_total
                            .is_some_and(|exp| remote_len.is_some_and(|rl| rl != exp));
                        if size_conflict || !sidecar_validator_confirmed {
                            *partial = PartialTransferState::fresh();
                        }
                    }
                    ActiveFileBacking::None | ActiveFileBacking::InMemoryStaged(_) => {}
                }
            }

            // HEAD already ruled out a timestamp skip. A conditional GET using
            // the old local mtime could still return 304 for a short local file.
            local_timestamp_info = None;
            timestamp_head_probe = false;
            hop_auth_header = None;
            auth_challenged_on_hop = false;
            continue;
        }

        if sent_segment_probe
            && matches!(
                status,
                StatusCode::PARTIAL_CONTENT | StatusCode::RANGE_NOT_SATISFIABLE
            )
        {
            let probe = segments::inspect_probe(&mut response, options, controls).await?;
            let probe_headers = response.headers().clone();
            // Frees the request slot before the segments wait for theirs.
            drop(response);
            match probe {
                ProbeResult::SingleStream(reason) => {
                    if options.verbosity == Verbosity::Verbose {
                        let _ = writeln!(stderr, "Using a single connection: {reason}.");
                    }
                    *segment_mode = SegmentMode::Off;
                    hop_auth_header = None;
                    auth_challenged_on_hop = false;
                    continue;
                }
                ProbeResult::Segments { total, validator } => {
                    *segment_mode = SegmentMode::Finished;
                    let credentials = origin_creds.as_ref().filter(|_| *allow_origin_auth);
                    let repeatable = match &hop_auth_header {
                        Some((AuthSchemeUsed::Basic, value)) => Some(value.clone()),
                        // A Digest answer is only valid once, so each segment gets its own.
                        Some(_) => None,
                        None => credentials
                            .filter(|_| sent_preemptive_basic)
                            .and_then(auth::encode_basic_header),
                    };
                    let download = SegmentedDownload {
                        client,
                        options,
                        controls,
                        session,
                        initial_url,
                        url: current_url,
                        headers: active_headers,
                        authorization: repeatable,
                        credentials,
                        redirects_followed: *total_redirects_followed,
                        output_plan,
                        cwd: effective_cwd,
                        transfer_start,
                    };
                    return Box::pin(download.run(&probe_headers, total, &validator, stderr)).await;
                }
            }
        }

        // Handle `416 Range Not Satisfiable` when we issued a `Range` request.
        if status == StatusCode::RANGE_NOT_SATISFIABLE && sent_range {
            let ct = extract_content_type(response.headers());
            if sent_start_pos_initial {
                let http_err = RwgetError::with_detail(
                    WgetExitCode::ServerError,
                    ErrorDetail::HttpStatus(416),
                    format!("{safe_url}: ERROR 416: Range Not Satisfiable for --start-pos."),
                );
                let capture_res = drain_or_capture_body(
                    &mut response,
                    &method,
                    status,
                    warc_resp_capture.as_mut().map(|c| &mut c.temp),
                    options,
                    &controls.cancel,
                )
                .await;
                let flush_res = flush_warc_on_result(
                    session.warc.as_mut(),
                    warc_resp_capture.take(),
                    &wire_url,
                    status,
                    ct.as_deref(),
                    None,
                    now,
                    capture_res.as_ref().err(),
                );
                let final_err = match combine_optional_errors(capture_res.err(), flush_res.err()) {
                    Some(io_or_net_err) => higher_priority_error(http_err, io_or_net_err),
                    None => http_err,
                };
                return Err(final_err);
            }
            if warc_resp_capture.is_some() {
                let capture_res = drain_or_capture_body(
                    &mut response,
                    &method,
                    status,
                    warc_resp_capture.as_mut().map(|c| &mut c.temp),
                    options,
                    &controls.cancel,
                )
                .await;
                let flush_res = flush_warc_on_result(
                    session.warc.as_mut(),
                    warc_resp_capture.take(),
                    &wire_url,
                    status,
                    ct.as_deref(),
                    None,
                    now,
                    capture_res.as_ref().err(),
                );
                if let Some(err) = combine_optional_errors(capture_res.err(), flush_res.err()) {
                    return Err(err);
                }
            }
            return Box::pin(handle_range_not_satisfiable(
                client,
                options,
                initial_url,
                current_url,
                active_headers,
                *total_redirects_followed,
                output_plan,
                partial,
                response,
                effective_cwd,
                &safe_url,
                controls,
                stderr,
            ))
            .await;
        }

        // Handle `206 Partial Content` for ranged downloads (`-c` resume, in-process retry,
        // or `--start-pos`).
        if status == StatusCode::PARTIAL_CONTENT && sent_range {
            let content_type = extract_content_type(response.headers());
            let req_offset = requested_range_offset.unwrap_or(0);
            let res = if matches!(output_plan, OutputPlan::Discard) {
                match validate_partial_response(
                    req_offset,
                    partial.expected_total,
                    response.headers(),
                ) {
                    Ok(_) => {
                        Box::pin(save_response_body_for_plan(
                            options,
                            initial_url,
                            current_url,
                            *total_redirects_followed,
                            &method,
                            status,
                            content_type.clone(),
                            output_plan,
                            partial,
                            0,
                            &mut response,
                            effective_cwd,
                            &safe_url,
                            transfer_start,
                            controls,
                            warc_resp_capture.as_mut().map(|c| &mut c.temp),
                            stdout_bytes_emitted,
                            stdout,
                            stderr,
                        ))
                        .await
                    }
                    Err(err) => Err(err),
                }
            } else if matches!(output_plan, OutputPlan::Stdout)
                || (options.save_headers && sent_start_pos_initial)
            {
                Box::pin(handle_single_shot_partial_response(
                    options,
                    initial_url,
                    current_url,
                    *total_redirects_followed,
                    content_type.clone(),
                    output_plan,
                    req_offset,
                    &mut response,
                    effective_cwd,
                    &safe_url,
                    transfer_start,
                    controls,
                    warc_resp_capture.as_mut().map(|c| &mut c.temp),
                    stdout_bytes_emitted,
                    stdout,
                    stderr,
                ))
                .await
            } else {
                Box::pin(handle_partial_content_response(
                    options,
                    initial_url,
                    current_url,
                    *total_redirects_followed,
                    output_plan,
                    partial,
                    &mut response,
                    effective_cwd,
                    &safe_url,
                    transfer_start,
                    controls,
                    warc_resp_capture.as_mut().map(|c| &mut c.temp),
                    stderr,
                ))
                .await
            };
            let flush_res = flush_warc_on_result(
                session.warc.as_mut(),
                warc_resp_capture.take(),
                &wire_url,
                status,
                content_type.as_deref(),
                None,
                now,
                res.as_ref().err(),
            );
            return match (res, flush_res) {
                (Ok(outcome), Ok(())) => Ok(outcome),
                (Ok(_), Err(ferr)) => Err(ferr),
                (Err(err), Ok(())) => Err(err),
                (Err(err), Err(ferr)) => Err(higher_priority_error(err, ferr)),
            };
        }

        // Reject unsolicited `206 Partial Content` on file plans when no `Range` was sent.
        if status == StatusCode::PARTIAL_CONTENT && can_resume_file {
            let http_err = RwgetError::new(
                WgetExitCode::ServerError,
                format!("{safe_url}: ERROR 206: Unexpected Partial Content without Range request."),
            );
            if warc_resp_capture.is_some() {
                let ct = extract_content_type(response.headers());
                let capture_res = drain_or_capture_body(
                    &mut response,
                    &method,
                    status,
                    warc_resp_capture.as_mut().map(|c| &mut c.temp),
                    options,
                    &controls.cancel,
                )
                .await;
                let flush_res = flush_warc_on_result(
                    session.warc.as_mut(),
                    warc_resp_capture.take(),
                    &wire_url,
                    status,
                    ct.as_deref(),
                    None,
                    now,
                    capture_res.as_ref().err(),
                );
                if let Some(err) = combine_optional_errors(capture_res.err(), flush_res.err()) {
                    return Err(higher_priority_error(http_err, err));
                }
            }
            return Err(http_err);
        }

        // Handle `2xx` full response (`200 OK`, `201`, `202`, `204`, etc.).
        if status.is_success() {
            let content_type = extract_content_type(response.headers());
            if response_has_no_body(&method, status) {
                flush_warc_http_response(
                    session.warc.as_mut(),
                    warc_resp_capture.take(),
                    &wire_url,
                    status,
                    content_type.as_deref(),
                    None,
                    None,
                    now,
                )?;
                drop(response);

                match options.verbosity {
                    Verbosity::Verbose => {
                        if options.spider || method == Method::HEAD {
                            let _ = writeln!(stderr, "Remote file exists.");
                        } else {
                            let _ = writeln!(
                                stderr,
                                "HTTP {} {} (no response body).",
                                status.as_u16(),
                                status.canonical_reason().unwrap_or("No Content")
                            );
                        }
                    }
                    Verbosity::NoVerbose => {
                        let _ = writeln!(
                            stderr,
                            "{safe_url} -> {} {}",
                            status.as_u16(),
                            status.canonical_reason().unwrap_or("OK")
                        );
                    }
                    Verbosity::Quiet => {}
                }

                return Ok(DownloadOutcome {
                    initial_url: initial_url.clone(),
                    final_url: current_url.clone(),
                    redirects_followed: *total_redirects_followed,
                    status: Some(status),
                    bytes_written: 0,
                    saved_path: None,
                    skipped_existing: false,
                    content_type,
                });
            }

            let skip_prefix_bytes =
                if status == StatusCode::OK && sent_range && options.start_pos > 0 {
                    options.start_pos
                } else {
                    0
                };
            let res = Box::pin(save_response_body_for_plan(
                options,
                initial_url,
                current_url,
                *total_redirects_followed,
                &method,
                status,
                content_type.clone(),
                output_plan,
                partial,
                skip_prefix_bytes,
                &mut response,
                effective_cwd,
                &safe_url,
                transfer_start,
                controls,
                warc_resp_capture.as_mut().map(|c| &mut c.temp),
                stdout_bytes_emitted,
                stdout,
                stderr,
            ))
            .await;
            let flush_res = flush_warc_on_result(
                session.warc.as_mut(),
                warc_resp_capture.take(),
                &wire_url,
                status,
                content_type.as_deref(),
                None,
                now,
                res.as_ref().err(),
            );
            return match (res, flush_res) {
                (Ok(outcome), Ok(())) => Ok(outcome),
                (Ok(_), Err(ferr)) => Err(ferr),
                (Err(err), Ok(())) => Err(err),
                (Err(err), Err(ferr)) => Err(higher_priority_error(err, ferr)),
            };
        }

        // Non-2xx, non-redirect status codes: optionally save body under `--content-on-error`,
        // ALWAYS returning an error exit code (`ServerError` 8, or higher-priority I/O / network error).
        let reason = status.canonical_reason().unwrap_or("Error");
        let http_err = RwgetError::with_detail(
            WgetExitCode::ServerError,
            ErrorDetail::HttpStatus(status.as_u16()),
            format!("{safe_url}: ERROR {}: {reason}.", status.as_u16()),
        );
        let will_retry = policy.should_retry(&http_err, attempt, *stdout_bytes_emitted);
        let content_type = extract_content_type(response.headers());
        let no_body = response_has_no_body(&method, status);

        let body_res: Result<(), RwgetError> = if options.content_on_error
            && !matches!(output_plan, OutputPlan::Discard)
            && !will_retry
            && !no_body
        {
            let mut err_partial = PartialTransferState::fresh();
            Box::pin(save_response_body_for_plan(
                options,
                initial_url,
                current_url,
                *total_redirects_followed,
                &method,
                status,
                content_type.clone(),
                output_plan,
                &mut err_partial,
                0,
                &mut response,
                effective_cwd,
                &safe_url,
                transfer_start,
                controls,
                warc_resp_capture.as_mut().map(|c| &mut c.temp),
                stdout_bytes_emitted,
                stdout,
                stderr,
            ))
            .await
            .map(|_| ())
        } else {
            drain_or_capture_body(
                &mut response,
                &method,
                status,
                warc_resp_capture.as_mut().map(|c| &mut c.temp),
                options,
                &controls.cancel,
            )
            .await
        };
        let flush_res = flush_warc_on_result(
            session.warc.as_mut(),
            warc_resp_capture.take(),
            &wire_url,
            status,
            content_type.as_deref(),
            None,
            now,
            body_res.as_ref().err(),
        );
        let final_err = match combine_optional_errors(body_res.err(), flush_res.err()) {
            Some(io_or_net_err) => higher_priority_error(http_err, io_or_net_err),
            None => http_err,
        };
        return Err(final_err);
    }
}

fn existing_target_metadata(plan: &OutputPlan) -> Option<(PathBuf, SystemTime, u64)> {
    let target_path = match plan {
        OutputPlan::OverwriteFile { target_path, .. }
        | OutputPlan::ResumeFile { target_path, .. } => target_path.clone(),
        OutputPlan::UniqueFile {
            target_dir,
            base_name,
            ..
        } => target_dir.join(base_name),
        _ => return None,
    };
    let meta = fs::metadata(&target_path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime = meta.modified().ok()?;
    Some((target_path, mtime, meta.len()))
}

pub(crate) fn parse_last_modified(headers: &HeaderMap) -> Option<SystemTime> {
    let raw = headers.get(LAST_MODIFIED)?.to_str().ok()?;
    httpdate::parse_http_date(raw.trim()).ok()
}

fn log_http_server_response<E: Write>(response: &TransportResponse, stderr: &mut E) {
    let head = format_http_response_head(response.version(), response.status(), response.headers());
    log_response_head(&head, stderr);
}

/// Keep the original header casing (including raw FTP proxy responses) while
/// keeping redirect userinfo out of stderr and the archived session log.
pub(crate) fn log_response_head<E: Write>(head: &[u8], stderr: &mut E) {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n").filter(|line| !line.is_empty()) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("location") {
                let location = crate::warc::sanitize_redirect_location(value);
                let _ = writeln!(stderr, "  {name}: {location}");
                continue;
            }
        }
        let _ = writeln!(stderr, "  {line}");
    }
}

/// Selects the higher-priority error between `primary` and `secondary`:
/// cancellation always wins, otherwise Wget's lowest non-zero exit code precedence applies
/// (`FileIoError` 3 < `NetworkError` 4 < `SslVerifyError` 5 < `AuthError` 6 < `ProtocolError` 7 < `ServerError` 8).
pub(crate) fn higher_priority_error(primary: RwgetError, secondary: RwgetError) -> RwgetError {
    if primary.detail() == ErrorDetail::Cancelled {
        return primary;
    }
    if secondary.detail() == ErrorDetail::Cancelled {
        return secondary;
    }
    let p_code = primary.exit_code().code();
    let s_code = secondary.exit_code().code();
    if s_code != 0 && (p_code == 0 || s_code < p_code) {
        secondary
    } else {
        primary
    }
}

pub(crate) fn combine_optional_errors(
    a: Option<RwgetError>,
    b: Option<RwgetError>,
) -> Option<RwgetError> {
    match (a, b) {
        (Some(ea), Some(eb)) => Some(higher_priority_error(ea, eb)),
        (Some(e), None) | (None, Some(e)) => Some(e),
        (None, None) => None,
    }
}

pub(crate) fn warc_truncated_reason(err: &RwgetError) -> WarcTruncatedReason {
    match err.detail() {
        ErrorDetail::Timeout => WarcTruncatedReason::Time,
        ErrorDetail::TransientNetwork => WarcTruncatedReason::Disconnect,
        _ if err.exit_code() == WgetExitCode::NetworkError => WarcTruncatedReason::Disconnect,
        _ => WarcTruncatedReason::Unspecified,
    }
}

/// Active per-hop WARC HTTP response capture state linking a `WARC-Type: request` UUID
/// with its response temp buffer, payload offset, and whether the HTTP response may carry a body.
pub(crate) struct WarcRespCapture {
    req_uuid: String,
    pub(crate) temp: WarcTempFile,
    payload_offset: u64,
    has_body: bool,
    unchecked_length: Option<u64>,
}

impl WarcRespCapture {
    pub(crate) fn new(
        req_uuid: String,
        temp: WarcTempFile,
        payload_offset: u64,
        has_body: bool,
        headers: &HeaderMap,
        ignore_length: bool,
    ) -> Self {
        // Keep the wire length for the archive even when the download layer
        // accepts early EOF. Transfer-Encoding takes precedence over length.
        let unchecked_length = if has_body
            && ignore_length
            && !headers.contains_key(http::header::TRANSFER_ENCODING)
        {
            parse_strict_content_length(headers).ok().flatten()
        } else {
            None
        };
        Self {
            req_uuid,
            temp,
            payload_offset,
            has_body,
            unchecked_length,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn flush_warc_http_response(
    warc: Option<&mut WarcWriter>,
    capture: Option<WarcRespCapture>,
    target_url: &Url,
    status: StatusCode,
    mime_type: Option<&str>,
    redirect_location: Option<&str>,
    truncated: Option<WarcTruncatedReason>,
    now: SystemTime,
) -> Result<(), RwgetError> {
    if let (Some(w), Some(mut cap)) = (warc, capture) {
        // --ignore-length relaxes download success criteria, but a short
        // capture must still be marked incomplete and excluded from dedup.
        let mut truncated = truncated;
        if truncated.is_none() {
            if let Some(length) = cap.unchecked_length {
                let captured = cap.temp.len()?.saturating_sub(cap.payload_offset);
                if captured < length {
                    truncated = Some(WarcTruncatedReason::Disconnect);
                }
            }
        }
        w.write_http_response(
            target_url,
            &cap.req_uuid,
            status,
            mime_type,
            redirect_location,
            &mut cap.temp,
            cap.payload_offset,
            cap.has_body,
            truncated,
            now,
        )?;
    }
    Ok(())
}

/// Flushes any captured WARC HTTP response, tagging `WARC-Truncated` whenever `body_err`
/// indicates the body capture was incomplete or errored.
#[allow(clippy::too_many_arguments)]
pub(crate) fn flush_warc_on_result(
    warc: Option<&mut WarcWriter>,
    capture: Option<WarcRespCapture>,
    target_url: &Url,
    status: StatusCode,
    mime_type: Option<&str>,
    redirect_location: Option<&str>,
    now: SystemTime,
    body_err: Option<&RwgetError>,
) -> Result<(), RwgetError> {
    let truncated = body_err
        .filter(|err| {
            // The response itself was captured completely in both cases.
            !matches!(
                err.detail(),
                ErrorDetail::RangeContinuation | ErrorDetail::ChecksumMismatch
            )
        })
        .map(warc_truncated_reason);
    flush_warc_http_response(
        warc,
        capture,
        target_url,
        status,
        mime_type,
        redirect_location,
        truncated,
        now,
    )
}

/// Returns `true` when an HTTP response is forbidden from carrying a message body
/// per RFC 9110 §6.4.1 / §9.3.2 (`HEAD`, `204 No Content`, `304 Not Modified`, `1xx`).
pub(crate) fn response_has_no_body(method: &Method, status: StatusCode) -> bool {
    *method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status.is_informational()
}

#[allow(clippy::too_many_arguments)]
async fn save_response_body_for_plan<O: Write, E: Write>(
    options: &Options,
    initial_url: &Url,
    current_url: &Url,
    redirects_followed: usize,
    method: &Method,
    status: StatusCode,
    content_type: Option<String>,
    output_plan: &OutputPlan,
    partial: &mut PartialTransferState,
    skip_prefix_bytes: u64,
    response: &mut TransportResponse,
    effective_cwd: &Path,
    safe_url: &str,
    transfer_start: Duration,
    controls: &DownloadControls,
    warc_resp_sink: Option<&mut WarcTempFile>,
    stdout_bytes_emitted: &mut bool,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError> {
    let no_body = response_has_no_body(method, status);
    match output_plan {
        OutputPlan::Discard => {
            if warc_resp_sink.is_some() && !no_body {
                drain_or_capture_body(
                    response,
                    method,
                    status,
                    warc_resp_sink,
                    options,
                    &controls.cancel,
                )
                .await?;
            }
            match options.verbosity {
                Verbosity::Verbose => {
                    let _ = writeln!(stderr, "Remote file exists.");
                }
                Verbosity::NoVerbose => {
                    let _ = writeln!(
                        stderr,
                        "{safe_url} -> {} {}",
                        status.as_u16(),
                        status.canonical_reason().unwrap_or("OK")
                    );
                }
                Verbosity::Quiet => {}
            }
            Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: current_url.clone(),
                redirects_followed,
                status: Some(status),
                bytes_written: 0,
                saved_path: None,
                skipped_existing: false,
                content_type,
            })
        }
        OutputPlan::Stdout => {
            if options.verbosity == Verbosity::Verbose {
                let _ = writeln!(stderr, "Saving to: 'STDOUT'");
            }
            let expected_wire_len = if options.ignore_length || no_body {
                None
            } else {
                parse_strict_content_length(response.headers())?
            };
            let decoder_kind =
                select_response_decoder(options.compression, method, status, response.headers());
            let mut rate_limiter = controls.rate_limiter(options);
            let mut wire_bytes: u64 = 0;
            let mut body_bytes_written: u64 = 0;

            let mut header_bytes_written: u64 = 0;
            if options.save_headers && !no_body {
                let head =
                    format_http_response_head(response.version(), status, response.headers());
                stdout.write_all(&head).map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: failed writing saved headers to stdout: {err}"),
                    )
                })?;
                *stdout_bytes_emitted = true;
                header_bytes_written = head.len() as u64;
            }

            if !no_body {
                stream_response_with_decoder(
                    response,
                    stdout,
                    decoder_kind,
                    true,
                    expected_wire_len,
                    options.ignore_length,
                    skip_prefix_bytes,
                    options.read_timeout,
                    &mut rate_limiter,
                    controls,
                    &mut wire_bytes,
                    &mut body_bytes_written,
                    Some(stdout_bytes_emitted),
                    warc_resp_sink,
                )
                .await?;
            }

            if let Some(exp) = expected_wire_len {
                if wire_bytes < exp {
                    return Err(RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        ErrorDetail::TransientNetwork,
                        format!("rwget: premature EOF on stdout stream at byte {wire_bytes}/{exp}"),
                    ));
                }
            }

            let total_output_bytes = header_bytes_written.saturating_add(body_bytes_written);
            let expected_output_len =
                expected_wire_len.map(|w| w.saturating_sub(skip_prefix_bytes));
            let elapsed = controls.clock.now().saturating_sub(transfer_start);
            emit_progress_summary(
                options,
                "STDOUT",
                total_output_bytes,
                expected_output_len,
                elapsed,
                stderr,
            );

            match options.verbosity {
                Verbosity::Verbose => {
                    let _ = writeln!(stderr, "written to stdout [{total_output_bytes} bytes]");
                }
                Verbosity::NoVerbose => {
                    let _ = writeln!(stderr, "{safe_url} -> stdout [{total_output_bytes}]");
                }
                Verbosity::Quiet => {}
            }
            Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: current_url.clone(),
                redirects_followed,
                status: Some(status),
                bytes_written: total_output_bytes,
                saved_path: None,
                skipped_existing: false,
                content_type,
            })
        }
        OutputPlan::OverwriteFile { .. }
        | OutputPlan::UniqueFile { .. }
        | OutputPlan::ResumeFile { .. } => {
            handle_full_file_response(
                options,
                initial_url,
                current_url,
                redirects_followed,
                method,
                status,
                content_type,
                output_plan,
                partial,
                skip_prefix_bytes,
                response,
                effective_cwd,
                safe_url,
                transfer_start,
                controls,
                warc_resp_sink,
                stderr,
            )
            .await
        }
        OutputPlan::SkipExisting { .. } => {
            unreachable!("SkipExisting handled prior to request loop")
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_full_file_response<E: Write>(
    options: &Options,
    initial_url: &Url,
    current_url: &Url,
    redirects_followed: usize,
    method: &Method,
    status: StatusCode,
    content_type: Option<String>,
    output_plan: &OutputPlan,
    partial: &mut PartialTransferState,
    skip_prefix_bytes: u64,
    response: &mut TransportResponse,
    effective_cwd: &Path,
    safe_url: &str,
    transfer_start: Duration,
    controls: &DownloadControls,
    warc_resp_sink: Option<&mut WarcTempFile>,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError> {
    let no_body = response_has_no_body(method, status);
    if no_body {
        return Ok(DownloadOutcome {
            initial_url: initial_url.clone(),
            final_url: current_url.clone(),
            redirects_followed,
            status: Some(status),
            bytes_written: 0,
            saved_path: None,
            skipped_existing: false,
            content_type,
        });
    }
    let expected_wire_len = if options.ignore_length {
        None
    } else {
        parse_strict_content_length(response.headers())?
    };
    let fresh_validator = ResourceValidator::from_headers(response.headers());
    let server_mtime = if options.use_server_timestamps {
        parse_last_modified(response.headers())
    } else {
        None
    };
    let decoder_kind =
        select_response_decoder(options.compression, method, status, response.headers());
    let is_decompressing = decoder_kind != ActiveDecoder::None;

    let effective_plan = resolve_final_output_plan(
        options,
        output_plan,
        initial_url,
        current_url,
        response.headers(),
        content_type.as_deref(),
        effective_cwd,
    )?;
    if let OutputPlan::SkipExisting { path, display_name } = effective_plan {
        if warc_resp_sink.is_some() && !no_body {
            drain_or_capture_body(
                response,
                method,
                status,
                warc_resp_sink,
                options,
                &controls.cancel,
            )
            .await?;
        }
        if options.verbosity == Verbosity::Verbose {
            let _ = writeln!(
                stderr,
                "File '{display_name}' already there; not retrieving."
            );
        }
        return Ok(DownloadOutcome {
            initial_url: initial_url.clone(),
            final_url: current_url.clone(),
            redirects_followed,
            status: Some(status),
            bytes_written: 0,
            saved_path: Some(path),
            skipped_existing: true,
            content_type,
        });
    }

    let (target_dir, create_dir, display_label) = match &effective_plan {
        OutputPlan::OverwriteFile {
            target_dir,
            display_name,
            create_dir,
            ..
        } => (
            target_dir.as_path(),
            *create_dir,
            Some(display_name.as_str()),
        ),
        OutputPlan::ResumeFile {
            target_dir,
            display_name,
            create_dir,
            ..
        } => (
            target_dir.as_path(),
            *create_dir,
            Some(display_name.as_str()),
        ),
        OutputPlan::UniqueFile {
            target_dir,
            create_dir,
            ..
        } => (target_dir.as_path(), *create_dir, None),
        _ => unreachable!("non-file plan passed to handle_full_file_response"),
    };

    if let Some(label) = display_label {
        if options.verbosity == Verbosity::Verbose {
            let _ = writeln!(stderr, "Saving to: '{label}'");
        }
    }

    // ALWAYS write a 200 OK body from byte 0 (skipping `skip_prefix_bytes` if `--start-pos`
    // fell back to 200 OK) into a BRAND-NEW sibling temp file; NEVER append a 200 response
    // onto previously downloaded partial bytes!
    let mut staged = StagedFile::open(target_dir, create_dir)?;
    let mut header_bytes_written: u64 = 0;
    if options.save_headers {
        let head = format_http_response_head(response.version(), status, response.headers());
        staged.write_all(&head).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: failed writing saved headers: {err}"),
            )
        })?;
        header_bytes_written = head.len() as u64;
    }
    if let OutputPlan::ResumeFile { target_path, .. } = &effective_plan {
        // Same conditions under which a failed transfer keeps its partial data.
        if status == StatusCode::OK
            && !is_decompressing
            && !options.save_headers
            && skip_prefix_bytes == 0
        {
            let checkpoint = ResumeCheckpoint::new(
                target_path,
                initial_url,
                0,
                expected_wire_len,
                fresh_validator.clone(),
            );
            staged
                .enable_checkpoint(checkpoint.keeping_existing(options.expected_sha256.is_some()));
        }
    }

    let mut rate_limiter = controls.rate_limiter(options);
    let mut wire_bytes_received: u64 = 0;
    let mut body_bytes_written: u64 = 0;

    let stream_res = stream_response_with_decoder(
        response,
        &mut staged,
        decoder_kind,
        false,
        expected_wire_len,
        options.ignore_length,
        skip_prefix_bytes,
        options.read_timeout,
        &mut rate_limiter,
        controls,
        &mut wire_bytes_received,
        &mut body_bytes_written,
        None,
        warc_resp_sink,
    )
    .await;

    let stream_res = stream_res.and_then(|()| {
        if let Some(exp) = expected_wire_len.filter(|&exp| wire_bytes_received < exp) {
            return Err(RwgetError::with_detail(
                WgetExitCode::NetworkError,
                ErrorDetail::TransientNetwork,
                format!("rwget: connection closed prematurely at byte {wire_bytes_received}/{exp}"),
            ));
        }
        Ok(())
    });
    let stream_res = match stream_res {
        Ok(()) => {
            staged
                .verify_sha256(options.expected_sha256, &controls.cancel)
                .await
        }
        failed => failed,
    };
    match stream_res {
        Ok(()) => {
            let total_output_bytes = header_bytes_written.saturating_add(body_bytes_written);
            let expected_output_len =
                expected_wire_len.map(|w| w.saturating_sub(skip_prefix_bytes));
            let saved_path =
                commit_staged_for_plan(staged, &effective_plan, options, server_mtime)?;
            let final_display = display_path_relative(&saved_path, effective_cwd);
            let elapsed = controls.clock.now().saturating_sub(transfer_start);
            emit_progress_summary(
                options,
                &final_display,
                total_output_bytes,
                expected_output_len,
                elapsed,
                stderr,
            );
            log_saved(
                options.verbosity,
                stderr,
                safe_url,
                &final_display,
                total_output_bytes,
            );

            // Reset partial state now that the complete file is committed.
            *partial = PartialTransferState::fresh();

            Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: current_url.clone(),
                redirects_followed,
                status: Some(status),
                bytes_written: total_output_bytes,
                saved_path: Some(saved_path),
                skipped_existing: false,
                content_type,
            })
        }
        // Dropping the staged file here keeps rejected content out of `-c` progress.
        Err(err) if err.detail() == ErrorDetail::ChecksumMismatch => Err(err),
        Err(err) => {
            if !is_decompressing && !options.save_headers && body_bytes_written > 0 {
                let _ = staged.flush();
                let incoming = PartialTransferState {
                    backing: ActiveFileBacking::InMemoryStaged(staged),
                    remote_base_offset: skip_prefix_bytes,
                    bytes_written: body_bytes_written,
                    expected_total: expected_wire_len,
                    validator: fresh_validator,
                    resolved_plan: Some(effective_plan),
                };
                // A retry can ignore Range more than once before the final failure
                // save. Do not drop a longer staged prefix from an earlier attempt.
                let keep_previous = matches!(output_plan, OutputPlan::ResumeFile { .. })
                    && matches!(partial.backing, ActiveFileBacking::InMemoryStaged(_))
                    && partial.resolved_plan == incoming.resolved_plan
                    && partial
                        .resume_state(initial_url)
                        .prefer_over(&incoming.resume_state(initial_url));
                if !keep_previous {
                    *partial = incoming;
                }
            } else if skip_prefix_bytes > 0 {
                *partial = PartialTransferState::fresh();
            }
            Err(err)
        }
    }
}

/// Handles a single-shot non-resumable `206 Partial Content` response (`-O -` stdout or
/// `--start-pos --save-headers`), strictly validating `Content-Range` + `Content-Length`
/// and full tail reach (`end + 1 == total`), never decompressing `206` slices, and never
/// preserving partial state across retries so headers/stdout are never duplicated.
#[allow(clippy::too_many_arguments)]
async fn handle_single_shot_partial_response<O: Write, E: Write>(
    options: &Options,
    initial_url: &Url,
    current_url: &Url,
    redirects_followed: usize,
    content_type: Option<String>,
    output_plan: &OutputPlan,
    expected_remote_offset: u64,
    response: &mut TransportResponse,
    effective_cwd: &Path,
    safe_url: &str,
    transfer_start: Duration,
    controls: &DownloadControls,
    warc_resp_sink: Option<&mut WarcTempFile>,
    stdout_bytes_emitted: &mut bool,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError> {
    let status = StatusCode::PARTIAL_CONTENT;
    let validated = validate_partial_response(expected_remote_offset, None, response.headers())?;
    if validated.end.saturating_add(1) != validated.total {
        return Err(RwgetError::new(
            WgetExitCode::ServerError,
            format!(
                "{safe_url}: ERROR 206: Content-Range {}-{} does not reach end of resource (total {}); refusing truncated single-shot slice.",
                validated.start, validated.end, validated.total
            ),
        ));
    }

    let mut rate_limiter = controls.rate_limiter(options);
    let mut received_this_resp: u64 = 0;

    match output_plan {
        OutputPlan::Stdout => {
            if options.verbosity == Verbosity::Verbose {
                let _ = writeln!(stderr, "Saving to: 'STDOUT'");
            }
            let mut header_bytes_written: u64 = 0;
            if options.save_headers {
                let head =
                    format_http_response_head(response.version(), status, response.headers());
                stdout.write_all(&head).map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: failed writing saved headers to stdout: {err}"),
                    )
                })?;
                *stdout_bytes_emitted = true;
                header_bytes_written = head.len() as u64;
            }

            stream_response_to_sink(
                response,
                stdout,
                true,
                Some(validated.expected_chunk_len),
                options.read_timeout,
                &mut rate_limiter,
                controls,
                &mut received_this_resp,
                Some(stdout_bytes_emitted),
                warc_resp_sink,
            )
            .await?;

            if received_this_resp < validated.expected_chunk_len {
                return Err(RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::TransientNetwork,
                    format!(
                        "rwget: premature EOF on HTTP 206 stdout stream at byte {received_this_resp}/{}",
                        validated.expected_chunk_len
                    ),
                ));
            }

            let total_output_bytes = header_bytes_written.saturating_add(received_this_resp);
            let elapsed = controls.clock.now().saturating_sub(transfer_start);
            emit_progress_summary(
                options,
                "STDOUT",
                total_output_bytes,
                Some(validated.expected_chunk_len),
                elapsed,
                stderr,
            );
            match options.verbosity {
                Verbosity::Verbose => {
                    let _ = writeln!(stderr, "written to stdout [{total_output_bytes} bytes]");
                }
                Verbosity::NoVerbose => {
                    let _ = writeln!(stderr, "{safe_url} -> stdout [{total_output_bytes}]");
                }
                Verbosity::Quiet => {}
            }
            Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: current_url.clone(),
                redirects_followed,
                status: Some(status),
                bytes_written: total_output_bytes,
                saved_path: None,
                skipped_existing: false,
                content_type,
            })
        }
        OutputPlan::OverwriteFile { .. }
        | OutputPlan::UniqueFile { .. }
        | OutputPlan::ResumeFile { .. } => {
            let server_mtime = if options.use_server_timestamps {
                parse_last_modified(response.headers())
            } else {
                None
            };
            let effective_plan = resolve_final_output_plan(
                options,
                output_plan,
                initial_url,
                current_url,
                response.headers(),
                content_type.as_deref(),
                effective_cwd,
            )?;
            if let OutputPlan::SkipExisting { path, display_name } = effective_plan {
                if warc_resp_sink.is_some() {
                    drain_or_capture_body(
                        response,
                        &Method::GET,
                        status,
                        warc_resp_sink,
                        options,
                        &controls.cancel,
                    )
                    .await?;
                }
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(
                        stderr,
                        "File '{display_name}' already there; not retrieving."
                    );
                }
                return Ok(DownloadOutcome {
                    initial_url: initial_url.clone(),
                    final_url: current_url.clone(),
                    redirects_followed,
                    status: Some(status),
                    bytes_written: 0,
                    saved_path: Some(path),
                    skipped_existing: true,
                    content_type,
                });
            }

            let (target_dir, create_dir, display_label) = match &effective_plan {
                OutputPlan::OverwriteFile {
                    target_dir,
                    display_name,
                    create_dir,
                    ..
                }
                | OutputPlan::ResumeFile {
                    target_dir,
                    display_name,
                    create_dir,
                    ..
                } => (
                    target_dir.as_path(),
                    *create_dir,
                    Some(display_name.as_str()),
                ),
                OutputPlan::UniqueFile {
                    target_dir,
                    create_dir,
                    ..
                } => (target_dir.as_path(), *create_dir, None),
                _ => unreachable!("non-file plan in handle_single_shot_partial_response"),
            };

            if let Some(label) = display_label {
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(stderr, "Saving to: '{label}'");
                }
            }

            let mut staged = StagedFile::open(target_dir, create_dir)?;
            let mut header_bytes_written: u64 = 0;
            if options.save_headers {
                let head =
                    format_http_response_head(response.version(), status, response.headers());
                staged.write_all(&head).map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: failed writing saved headers: {err}"),
                    )
                })?;
                header_bytes_written = head.len() as u64;
            }

            stream_response_to_sink(
                response,
                &mut staged,
                false,
                Some(validated.expected_chunk_len),
                options.read_timeout,
                &mut rate_limiter,
                controls,
                &mut received_this_resp,
                None,
                warc_resp_sink,
            )
            .await?;

            if received_this_resp < validated.expected_chunk_len {
                return Err(RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::TransientNetwork,
                    format!(
                        "rwget: connection closed prematurely on HTTP 206 at byte {received_this_resp}/{}",
                        validated.expected_chunk_len
                    ),
                ));
            }

            let total_output_bytes = header_bytes_written.saturating_add(received_this_resp);
            let saved_path =
                commit_staged_for_plan(staged, &effective_plan, options, server_mtime)?;
            let final_display = display_path_relative(&saved_path, effective_cwd);
            let elapsed = controls.clock.now().saturating_sub(transfer_start);
            emit_progress_summary(
                options,
                &final_display,
                total_output_bytes,
                Some(validated.expected_chunk_len),
                elapsed,
                stderr,
            );
            log_saved(
                options.verbosity,
                stderr,
                safe_url,
                &final_display,
                total_output_bytes,
            );

            Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: current_url.clone(),
                redirects_followed,
                status: Some(status),
                bytes_written: total_output_bytes,
                saved_path: Some(saved_path),
                skipped_existing: false,
                content_type,
            })
        }
        OutputPlan::Discard | OutputPlan::SkipExisting { .. } => {
            unreachable!("non-output plan passed to handle_single_shot_partial_response")
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_partial_content_response<E: Write>(
    options: &Options,
    initial_url: &Url,
    current_url: &Url,
    redirects_followed: usize,
    output_plan: &OutputPlan,
    partial: &mut PartialTransferState,
    response: &mut TransportResponse,
    effective_cwd: &Path,
    safe_url: &str,
    transfer_start: Duration,
    controls: &DownloadControls,
    warc_resp_sink: Option<&mut WarcTempFile>,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError> {
    let is_fresh_start_pos = matches!(partial.backing, ActiveFileBacking::None);
    let expected_remote_offset = if is_fresh_start_pos {
        if options.start_pos == 0 {
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                "rwget: ERROR: unexpected HTTP 206 with no local partial data.",
            ));
        }
        options.start_pos
    } else {
        partial.remote_offset()
    };

    // Strictly validate Content-Range & Content-Length BEFORE touching any file on disk
    // or mutating partial state.
    let validated = validate_partial_response(
        expected_remote_offset,
        partial.expected_total,
        response.headers(),
    )?;

    // Reject conflicting resource validators (ETag / Last-Modified) BEFORE merging headers,
    // mutating partial state, or opening/writing any partial or target file.
    if let Some(conflict) = partial.validator.detect_conflict(response.headers()) {
        return Err(RwgetError::new(
            WgetExitCode::ServerError,
            format!(
                "{safe_url}: ERROR 206: {conflict}; refusing unsafe resume (original file/state preserved)."
            ),
        ));
    }

    let content_type = extract_content_type(response.headers());
    let server_mtime = if options.use_server_timestamps {
        parse_last_modified(response.headers())
    } else {
        None
    };

    // Guard on-disk resume sources (`OnDiskSidecar` / `OnDiskExistingTarget`) against
    // post-header target mismatches (`--trust-server-names`, `--content-disposition`, `-E`)
    // so an unrelated pre-existing file is NEVER spliced into a differently named target!
    if matches!(
        partial.backing,
        ActiveFileBacking::OnDiskSidecar { .. } | ActiveFileBacking::OnDiskExistingTarget { .. }
    ) {
        // A 206 may omit Content-Type under If-Range. Reuse the recorded
        // extension in that case, but still check any explicit naming headers.
        let base_plan = if content_type.is_none() {
            partial.resolved_plan.as_ref().unwrap_or(output_plan)
        } else {
            output_plan
        };
        let effective_plan = resolve_final_output_plan(
            options,
            base_plan,
            initial_url,
            current_url,
            response.headers(),
            content_type.as_deref(),
            effective_cwd,
        )?;
        if let OutputPlan::SkipExisting { path, display_name } = effective_plan {
            if warc_resp_sink.is_some() {
                drain_or_capture_body(
                    response,
                    &Method::GET,
                    StatusCode::PARTIAL_CONTENT,
                    warc_resp_sink,
                    options,
                    &controls.cancel,
                )
                .await?;
            }
            if options.verbosity == Verbosity::Verbose {
                let _ = writeln!(
                    stderr,
                    "File '{display_name}' already there; not retrieving."
                );
            }
            return Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: current_url.clone(),
                redirects_followed,
                status: Some(StatusCode::PARTIAL_CONTENT),
                bytes_written: 0,
                saved_path: Some(path),
                skipped_existing: true,
                content_type,
            });
        }

        let resolved_target: Option<PathBuf> = match &effective_plan {
            OutputPlan::OverwriteFile { target_path, .. }
            | OutputPlan::ResumeFile { target_path, .. } => Some(target_path.clone()),
            OutputPlan::UniqueFile {
                target_dir,
                base_name,
                ..
            } => Some(target_dir.join(base_name)),
            _ => None,
        };
        let loaded_target: Option<&Path> = match &partial.backing {
            ActiveFileBacking::OnDiskExistingTarget { target_path } => Some(target_path.as_path()),
            ActiveFileBacking::OnDiskSidecar { .. } => {
                match partial.resolved_plan.as_ref().unwrap_or(output_plan) {
                    OutputPlan::ResumeFile { target_path, .. } => Some(target_path.as_path()),
                    _ => None,
                }
            }
            _ => None,
        };
        if let (Some(resolved), Some(loaded)) = (resolved_target, loaded_target) {
            if resolved != loaded {
                return Err(RwgetError::new(
                    WgetExitCode::ServerError,
                    format!(
                        "{safe_url}: ERROR 206: resolved output target '{}' differs from local resume source '{}'; refusing unsafe resume (original files preserved).",
                        display_path_relative(&resolved, effective_cwd),
                        display_path_relative(loaded, effective_cwd),
                    ),
                ));
            }
        }
    }

    let (target_dir, create_dir) = match output_plan {
        OutputPlan::OverwriteFile {
            target_dir,
            create_dir,
            ..
        } => (target_dir.as_path(), *create_dir),
        OutputPlan::ResumeFile {
            target_dir,
            create_dir,
            ..
        } => (target_dir.as_path(), *create_dir),
        OutputPlan::UniqueFile {
            target_dir,
            create_dir,
            ..
        } => (target_dir.as_path(), *create_dir),
        _ => unreachable!("non-file plan passed to handle_partial_content_response"),
    };

    let backing = std::mem::replace(&mut partial.backing, ActiveFileBacking::None);
    let mut rate_limiter = controls.rate_limiter(options);
    let mut received_this_resp: u64 = 0;

    match backing {
        ActiveFileBacking::OnDiskSidecar {
            part_path,
            state_path,
        } => {
            let output_plan = partial.resolved_plan.as_ref().unwrap_or(output_plan);
            let mut part_file = match PartFile::open_verified(
                &part_path,
                &state_path,
                &partial.resume_state(initial_url),
            ) {
                Ok(pf) => pf,
                Err(err) => {
                    partial.backing = ActiveFileBacking::OnDiskSidecar {
                        part_path,
                        state_path,
                    };
                    return Err(err);
                }
            };

            let before_attempt = partial.resume_state(initial_url);
            partial.validator.merge_from_headers(response.headers());
            partial.expected_total = Some(validated.total);
            if let OutputPlan::ResumeFile { target_path, .. } = output_plan {
                part_file.enable_checkpoint(ResumeCheckpoint::new(
                    target_path,
                    initial_url,
                    partial.bytes_written,
                    partial.expected_total,
                    partial.validator.clone(),
                ));
            }

            let stream_res = stream_response_to_sink(
                response,
                &mut part_file,
                false,
                Some(validated.expected_chunk_len),
                options.read_timeout,
                &mut rate_limiter,
                controls,
                &mut received_this_resp,
                None,
                warc_resp_sink,
            )
            .await;

            partial.bytes_written = partial.bytes_written.saturating_add(received_this_resp);
            let is_complete = received_this_resp == validated.expected_chunk_len
                && partial.remote_offset() == validated.total;
            let stream_res = match stream_res {
                Ok(()) if is_complete => {
                    part_file
                        .verify_sha256(options.expected_sha256, &controls.cancel)
                        .await
                }
                other => other,
            };

            match stream_res {
                Ok(()) if is_complete => {
                    let target_path = match output_plan {
                        OutputPlan::ResumeFile { target_path, .. } => target_path,
                        _ => unreachable!("OnDiskSidecar only used with ResumeFile"),
                    };
                    let saved_path = part_file.commit_replace_with_options(
                        target_path,
                        options.backups,
                        options.unlink,
                        server_mtime,
                    )?;
                    let _ = fs::remove_file(&state_path);
                    let final_display = display_path_relative(&saved_path, effective_cwd);
                    let elapsed = controls.clock.now().saturating_sub(transfer_start);
                    let expected_output_total =
                        validated.total.saturating_sub(partial.remote_base_offset);
                    emit_progress_summary(
                        options,
                        &final_display,
                        partial.bytes_written,
                        Some(expected_output_total),
                        elapsed,
                        stderr,
                    );
                    log_saved(
                        options.verbosity,
                        stderr,
                        safe_url,
                        &final_display,
                        partial.bytes_written,
                    );
                    let total_written = partial.bytes_written;
                    *partial = PartialTransferState::fresh();
                    Ok(DownloadOutcome {
                        initial_url: initial_url.clone(),
                        final_url: current_url.clone(),
                        redirects_followed,
                        status: Some(StatusCode::PARTIAL_CONTENT),
                        bytes_written: total_written,
                        saved_path: Some(saved_path),
                        skipped_existing: false,
                        content_type,
                    })
                }
                Ok(()) => {
                    // Premature EOF or partial sub-range shorter than full `validated.total`.
                    part_file.flush_partial()?;
                    save_resume_state_atomic(&state_path, &partial.resume_state(initial_url))?;
                    partial.backing = ActiveFileBacking::OnDiskSidecar {
                        part_path,
                        state_path,
                    };
                    Err(RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        validated.retry_detail(received_this_resp),
                        format!(
                            "rwget: partial response incomplete at byte {}/{}",
                            partial.remote_offset(),
                            validated.total
                        ),
                    ))
                }
                Err(err) if err.detail() == ErrorDetail::ChecksumMismatch => {
                    part_file.restore(&state_path, &before_attempt)?;
                    Err(err)
                }
                Err(err) => {
                    part_file.flush_partial()?;
                    save_resume_state_atomic(&state_path, &partial.resume_state(initial_url))?;
                    partial.backing = ActiveFileBacking::OnDiskSidecar {
                        part_path,
                        state_path,
                    };
                    Err(err)
                }
            }
        }
        ActiveFileBacking::OnDiskExistingTarget { target_path: src } => {
            partial.validator.merge_from_headers(response.headers());
            partial.expected_total = Some(validated.total);
            let staged = match StagedFile::open_seeded_from(
                target_dir,
                create_dir,
                &src,
                partial.bytes_written,
            ) {
                Ok(s) => s,
                Err(err) => {
                    partial.backing = ActiveFileBacking::OnDiskExistingTarget { target_path: src };
                    return Err(err);
                }
            };
            stream_into_staged_partial(
                staged,
                validated,
                options,
                initial_url,
                current_url,
                redirects_followed,
                output_plan,
                partial,
                response,
                effective_cwd,
                safe_url,
                transfer_start,
                server_mtime,
                &mut rate_limiter,
                controls,
                warc_resp_sink,
                stderr,
            )
            .await
        }
        ActiveFileBacking::InMemoryStaged(staged) => {
            partial.validator.merge_from_headers(response.headers());
            partial.expected_total = Some(validated.total);
            stream_into_staged_partial(
                staged,
                validated,
                options,
                initial_url,
                current_url,
                redirects_followed,
                output_plan,
                partial,
                response,
                effective_cwd,
                safe_url,
                transfer_start,
                server_mtime,
                &mut rate_limiter,
                controls,
                warc_resp_sink,
                stderr,
            )
            .await
        }
        ActiveFileBacking::None => {
            // Fresh `--start-pos` `206` slice into a staged file (honoring post-header
            // filename resolution for `--trust-server-names` / `--content-disposition` / `-E`).
            let effective_plan = resolve_final_output_plan(
                options,
                output_plan,
                initial_url,
                current_url,
                response.headers(),
                content_type.as_deref(),
                effective_cwd,
            )?;
            if let OutputPlan::SkipExisting { path, display_name } = effective_plan {
                if warc_resp_sink.is_some() {
                    drain_or_capture_body(
                        response,
                        &Method::GET,
                        StatusCode::PARTIAL_CONTENT,
                        warc_resp_sink,
                        options,
                        &controls.cancel,
                    )
                    .await?;
                }
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(
                        stderr,
                        "File '{display_name}' already there; not retrieving."
                    );
                }
                return Ok(DownloadOutcome {
                    initial_url: initial_url.clone(),
                    final_url: current_url.clone(),
                    redirects_followed,
                    status: Some(StatusCode::PARTIAL_CONTENT),
                    bytes_written: 0,
                    saved_path: Some(path),
                    skipped_existing: true,
                    content_type,
                });
            }

            let (eff_target_dir, eff_create_dir, display_label) = match &effective_plan {
                OutputPlan::OverwriteFile {
                    target_dir,
                    display_name,
                    create_dir,
                    ..
                }
                | OutputPlan::ResumeFile {
                    target_dir,
                    display_name,
                    create_dir,
                    ..
                } => (
                    target_dir.as_path(),
                    *create_dir,
                    Some(display_name.as_str()),
                ),
                OutputPlan::UniqueFile {
                    target_dir,
                    create_dir,
                    ..
                } => (target_dir.as_path(), *create_dir, None),
                _ => unreachable!("non-file plan in handle_partial_content_response"),
            };

            if let Some(label) = display_label {
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(stderr, "Saving to: '{label}'");
                }
            }

            let staged = StagedFile::open(eff_target_dir, eff_create_dir)?;
            partial.remote_base_offset = options.start_pos;
            partial.bytes_written = 0;
            partial.expected_total = Some(validated.total);
            partial.validator.merge_from_headers(response.headers());
            partial.resolved_plan = Some(effective_plan);

            stream_into_staged_partial(
                staged,
                validated,
                options,
                initial_url,
                current_url,
                redirects_followed,
                output_plan,
                partial,
                response,
                effective_cwd,
                safe_url,
                transfer_start,
                server_mtime,
                &mut rate_limiter,
                controls,
                warc_resp_sink,
                stderr,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_into_staged_partial<E: Write>(
    mut staged: StagedFile,
    validated: crate::resume::ValidatedPartialRange,
    options: &Options,
    initial_url: &Url,
    current_url: &Url,
    redirects_followed: usize,
    output_plan: &OutputPlan,
    partial: &mut PartialTransferState,
    response: &mut TransportResponse,
    effective_cwd: &Path,
    safe_url: &str,
    transfer_start: Duration,
    server_mtime: Option<SystemTime>,
    rate_limiter: &mut RateLimiter,
    controls: &DownloadControls,
    warc_resp_sink: Option<&mut WarcTempFile>,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError> {
    let mut received_this_resp: u64 = 0;

    if let OutputPlan::ResumeFile { target_path, .. } =
        partial.resolved_plan.as_ref().unwrap_or(output_plan)
    {
        if partial.remote_base_offset == 0 {
            let checkpoint = ResumeCheckpoint::new(
                target_path,
                initial_url,
                partial.bytes_written,
                partial.expected_total,
                partial.validator.clone(),
            );
            staged
                .enable_checkpoint(checkpoint.keeping_existing(options.expected_sha256.is_some()));
        }
    }

    let stream_res = stream_response_to_sink(
        response,
        &mut staged,
        false,
        Some(validated.expected_chunk_len),
        options.read_timeout,
        rate_limiter,
        controls,
        &mut received_this_resp,
        None,
        warc_resp_sink,
    )
    .await;

    partial.bytes_written = partial.bytes_written.saturating_add(received_this_resp);
    let is_complete = received_this_resp == validated.expected_chunk_len
        && partial.remote_offset() == validated.total;
    let stream_res = match stream_res {
        Ok(()) if is_complete => {
            staged
                .verify_sha256(options.expected_sha256, &controls.cancel)
                .await
        }
        other => other,
    };

    match stream_res {
        Ok(()) if is_complete => {
            let content_type = extract_content_type(response.headers());
            let commit_plan = partial.resolved_plan.as_ref().unwrap_or(output_plan);
            let saved_path = commit_staged_for_plan(staged, commit_plan, options, server_mtime)?;
            let final_display = display_path_relative(&saved_path, effective_cwd);
            let elapsed = controls.clock.now().saturating_sub(transfer_start);
            let expected_output_total = validated.total.saturating_sub(partial.remote_base_offset);
            emit_progress_summary(
                options,
                &final_display,
                partial.bytes_written,
                Some(expected_output_total),
                elapsed,
                stderr,
            );
            log_saved(
                options.verbosity,
                stderr,
                safe_url,
                &final_display,
                partial.bytes_written,
            );
            let total_written = partial.bytes_written;
            *partial = PartialTransferState::fresh();
            Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: current_url.clone(),
                redirects_followed,
                status: Some(StatusCode::PARTIAL_CONTENT),
                bytes_written: total_written,
                saved_path: Some(saved_path),
                skipped_existing: false,
                content_type,
            })
        }
        Ok(()) => {
            let progress_remote = partial.remote_offset();
            if partial.bytes_written == 0 {
                *partial = PartialTransferState::fresh();
            } else {
                let _ = staged.flush();
                partial.backing = ActiveFileBacking::InMemoryStaged(staged);
            }
            Err(RwgetError::with_detail(
                WgetExitCode::NetworkError,
                validated.retry_detail(received_this_resp),
                format!(
                    "rwget: partial response incomplete at byte {progress_remote}/{}",
                    validated.total
                ),
            ))
        }
        Err(err) => {
            if partial.bytes_written == 0 || err.detail() == ErrorDetail::ChecksumMismatch {
                *partial = PartialTransferState::fresh();
            } else {
                let _ = staged.flush();
                partial.backing = ActiveFileBacking::InMemoryStaged(staged);
            }
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_range_not_satisfiable<E: Write>(
    client: &TransportClient,
    options: &Options,
    initial_url: &Url,
    current_url: &Url,
    active_headers: &HeaderMap,
    redirects_followed: usize,
    output_plan: &OutputPlan,
    partial: &mut PartialTransferState,
    response: TransportResponse,
    effective_cwd: &Path,
    safe_url: &str,
    controls: &DownloadControls,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError> {
    let mut remote_total: Option<u64> = None;
    let mut cr_conflict = false;
    for raw_val in response.headers().get_all(CONTENT_RANGE) {
        let parsed_total = raw_val
            .to_str()
            .ok()
            .and_then(|raw| ContentRange::parse(raw).ok())
            .and_then(|cr| match cr {
                ContentRange::Unsatisfied { total } => total,
                ContentRange::Satisfied { .. } => None,
            });
        match (remote_total, parsed_total) {
            (_, None) => {
                cr_conflict = true;
                break;
            }
            (None, Some(t)) => remote_total = Some(t),
            (Some(prev), Some(t)) if prev != t => {
                cr_conflict = true;
                break;
            }
            (Some(_), Some(_)) => {}
        }
    }
    if cr_conflict {
        remote_total = None;
    }

    let expected_remote_offset = partial.remote_offset();
    let mut confirmed = false;
    let mut server_mtime = if options.use_server_timestamps {
        parse_last_modified(response.headers())
    } else {
        None
    };

    if remote_total == Some(expected_remote_offset)
        && partial
            .expected_total
            .is_none_or(|exp| exp == expected_remote_offset)
        && partial.validator.has_validator()
    {
        if partial.validator.matches_response(response.headers()) {
            confirmed = true;
        } else if !partial
            .validator
            .has_conflicting_response(response.headers())
        {
            // 416 response omitted the validator header; confirm via a single HEAD request.
            drop(response);
            if let Ok(route) = proxy::route_for(current_url, options) {
                let head_req = TransportRequest::new(
                    Method::HEAD,
                    auth::strip_url_userinfo(current_url),
                    route,
                )
                .with_headers(active_headers.clone());
                if let Ok(head_resp) =
                    send_once_with_timeout(client, head_req, options.read_timeout, &controls.cancel)
                        .await
                {
                    if head_resp.status() == StatusCode::OK
                        && parse_strict_content_length(head_resp.headers())
                            .ok()
                            .flatten()
                            == Some(expected_remote_offset)
                        && partial.validator.matches_response(head_resp.headers())
                    {
                        if server_mtime.is_none() && options.use_server_timestamps {
                            server_mtime = parse_last_modified(head_resp.headers());
                        }
                        confirmed = true;
                    }
                }
            }
        }
    }

    if !confirmed {
        return Err(RwgetError::new(
            WgetExitCode::ServerError,
            format!(
                "{safe_url}: ERROR 416: Range Not Satisfiable (cannot confirm remote file length and identity; original file preserved — please re-download without -c or remove the stale file)."
            ),
        ));
    }

    if server_mtime.is_none() && options.use_server_timestamps {
        server_mtime = partial
            .validator
            .last_modified
            .as_deref()
            .and_then(|s| httpdate::parse_http_date(s).ok());
    }

    // Both length and validator identity are strictly confirmed: commit staged partial as complete.
    let backing = std::mem::replace(&mut partial.backing, ActiveFileBacking::None);
    let was_existing_target = matches!(backing, ActiveFileBacking::OnDiskExistingTarget { .. });
    let saved_path = match backing {
        ActiveFileBacking::OnDiskSidecar {
            part_path,
            state_path,
        } => {
            let target_path = match partial.resolved_plan.as_ref().unwrap_or(output_plan) {
                OutputPlan::ResumeFile { target_path, .. } => target_path,
                _ => unreachable!("OnDiskSidecar only used with ResumeFile"),
            };
            // The request (and possibly a HEAD probe) ran without holding a file lock.
            let mut file = PartFile::open_verified(
                &part_path,
                &state_path,
                &partial.resume_state(initial_url),
            )?;
            // On failure the partial file and its state stay exactly as they are.
            file.verify_sha256(options.expected_sha256, &controls.cancel)
                .await?;
            let saved = file.commit_replace_with_options(
                target_path,
                options.backups,
                options.unlink,
                server_mtime,
            )?;
            let _ = fs::remove_file(&state_path);
            saved
        }
        ActiveFileBacking::InMemoryStaged(mut staged) => {
            if let Err(err) = staged
                .verify_sha256(options.expected_sha256, &controls.cancel)
                .await
            {
                if err.detail() != ErrorDetail::ChecksumMismatch {
                    partial.backing = ActiveFileBacking::InMemoryStaged(staged);
                }
                return Err(err);
            }
            let commit_plan = partial.resolved_plan.as_ref().unwrap_or(output_plan);
            commit_staged_for_plan(staged, commit_plan, options, server_mtime)?
        }
        ActiveFileBacking::OnDiskExistingTarget { target_path } => target_path,
        ActiveFileBacking::None => {
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!("{safe_url}: ERROR 416: Range Not Satisfiable."),
            ));
        }
    };

    let total_bytes = partial.bytes_written;
    *partial = PartialTransferState::fresh();
    let final_display = display_path_relative(&saved_path, effective_cwd);
    match options.verbosity {
        Verbosity::Verbose => {
            let _ = writeln!(
                stderr,
                "The file '{final_display}' is already fully retrieved [{total_bytes} bytes]; nothing to do."
            );
        }
        Verbosity::NoVerbose => {
            let _ = writeln!(
                stderr,
                "{safe_url} -> '{final_display}' [{total_bytes}] (already complete)"
            );
        }
        Verbosity::Quiet => {}
    }

    Ok(DownloadOutcome {
        initial_url: initial_url.clone(),
        final_url: current_url.clone(),
        redirects_followed,
        status: Some(StatusCode::RANGE_NOT_SATISFIABLE),
        bytes_written: total_bytes,
        saved_path: Some(saved_path),
        skipped_existing: was_existing_target,
        content_type: None,
    })
}

pub(crate) fn extract_content_type(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let media = raw.split(';').next()?.trim().to_ascii_lowercase();
    if media.is_empty() {
        None
    } else {
        Some(media)
    }
}

/// Resolves the final output plan after receiving HTTP response headers, applying:
/// 1. `--trust-server-names` (re-deriving path from `current_url` when redirected),
/// 2. `--content-disposition` (RFC 6266 `filename*=` / `filename=`, strictly sanitized and
///    contained inside `target_dir`),
/// 3. `-E` / `--adjust-extension`.
pub(crate) fn resolve_final_output_plan(
    options: &Options,
    plan: &OutputPlan,
    initial_url: &Url,
    current_url: &Url,
    headers: &HeaderMap,
    content_type: Option<&str>,
    effective_cwd: &Path,
) -> Result<OutputPlan, RwgetError> {
    if options.output_document.is_some() {
        return Ok(plan.clone());
    }

    let mut current_plan = plan.clone();

    if options.trust_server_names && current_url != initial_url {
        current_plan = plan_output(options, current_url, effective_cwd)?;
        if matches!(current_plan, OutputPlan::SkipExisting { .. }) {
            return Ok(current_plan);
        }
    }

    if options.content_disposition {
        if let Some(raw_cd) = headers
            .get(CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_disposition)
        {
            let safe_cd = sanitize_filename_with_options(&raw_cd, options);
            current_plan = replace_plan_filename(options, &current_plan, &safe_cd, effective_cwd)?;
            if matches!(current_plan, OutputPlan::SkipExisting { .. }) {
                return Ok(current_plan);
            }
        }
    }

    maybe_adjust_output_plan(options, &current_plan, content_type, effective_cwd)
}

fn replace_plan_filename(
    options: &Options,
    plan: &OutputPlan,
    new_filename: &str,
    effective_cwd: &Path,
) -> Result<OutputPlan, RwgetError> {
    match plan {
        OutputPlan::OverwriteFile {
            target_dir,
            create_dir,
            ..
        } => {
            let new_path = verify_child_path_inside_dir(target_dir, new_filename)?;
            let display_name = display_path_relative(&new_path, effective_cwd);
            if options.no_clobber && fs::symlink_metadata(&new_path).is_ok() {
                return Ok(OutputPlan::SkipExisting {
                    path: new_path,
                    display_name,
                });
            }
            Ok(OutputPlan::OverwriteFile {
                target_path: new_path,
                target_dir: target_dir.clone(),
                display_name,
                create_dir: *create_dir,
            })
        }
        OutputPlan::UniqueFile {
            target_dir,
            create_dir,
            ..
        } => {
            let new_path = verify_child_path_inside_dir(target_dir, new_filename)?;
            if options.no_clobber && fs::symlink_metadata(&new_path).is_ok() {
                let display_name = display_path_relative(&new_path, effective_cwd);
                return Ok(OutputPlan::SkipExisting {
                    path: new_path,
                    display_name,
                });
            }
            Ok(OutputPlan::UniqueFile {
                target_dir: target_dir.clone(),
                base_name: new_filename.to_string(),
                create_dir: *create_dir,
            })
        }
        OutputPlan::ResumeFile {
            target_dir,
            create_dir,
            ..
        } => {
            let new_path = verify_child_path_inside_dir(target_dir, new_filename)?;
            let display_name = display_path_relative(&new_path, effective_cwd);
            if options.no_clobber && fs::symlink_metadata(&new_path).is_ok() {
                return Ok(OutputPlan::SkipExisting {
                    path: new_path,
                    display_name,
                });
            }
            Ok(OutputPlan::ResumeFile {
                target_path: new_path,
                target_dir: target_dir.clone(),
                display_name,
                create_dir: *create_dir,
            })
        }
        _ => Ok(plan.clone()),
    }
}

fn maybe_adjust_output_plan(
    options: &Options,
    plan: &OutputPlan,
    content_type: Option<&str>,
    effective_cwd: &Path,
) -> Result<OutputPlan, RwgetError> {
    if !options.adjust_extension || options.output_document.is_some() {
        return Ok(plan.clone());
    }

    match plan {
        OutputPlan::OverwriteFile {
            target_path,
            target_dir,
            create_dir,
            ..
        } => {
            let Some(orig_name) = target_path.file_name().and_then(|s| s.to_str()) else {
                return Ok(plan.clone());
            };
            let Some(adjusted_name) = adjust_filename_for_content_type(orig_name, content_type)
            else {
                return Ok(plan.clone());
            };
            let adjusted_path = verify_child_path_inside_dir(target_dir, &adjusted_name)?;
            let display_name = display_path_relative(&adjusted_path, effective_cwd);
            if options.no_clobber && fs::symlink_metadata(&adjusted_path).is_ok() {
                return Ok(OutputPlan::SkipExisting {
                    path: adjusted_path,
                    display_name,
                });
            }
            Ok(OutputPlan::OverwriteFile {
                target_path: adjusted_path,
                target_dir: target_dir.clone(),
                display_name,
                create_dir: *create_dir,
            })
        }
        OutputPlan::UniqueFile {
            target_dir,
            base_name,
            create_dir,
        } => {
            let Some(adjusted_name) = adjust_filename_for_content_type(base_name, content_type)
            else {
                return Ok(plan.clone());
            };
            let adjusted_path = verify_child_path_inside_dir(target_dir, &adjusted_name)?;
            if options.no_clobber && fs::symlink_metadata(&adjusted_path).is_ok() {
                let display_name = display_path_relative(&adjusted_path, effective_cwd);
                return Ok(OutputPlan::SkipExisting {
                    path: adjusted_path,
                    display_name,
                });
            }
            Ok(OutputPlan::UniqueFile {
                target_dir: target_dir.clone(),
                base_name: adjusted_name,
                create_dir: *create_dir,
            })
        }
        OutputPlan::ResumeFile {
            target_path,
            target_dir,
            create_dir,
            ..
        } => {
            let Some(orig_name) = target_path.file_name().and_then(|s| s.to_str()) else {
                return Ok(plan.clone());
            };
            let Some(adjusted_name) = adjust_filename_for_content_type(orig_name, content_type)
            else {
                return Ok(plan.clone());
            };
            let adjusted_path = verify_child_path_inside_dir(target_dir, &adjusted_name)?;
            let display_name = display_path_relative(&adjusted_path, effective_cwd);
            if options.no_clobber && fs::symlink_metadata(&adjusted_path).is_ok() {
                return Ok(OutputPlan::SkipExisting {
                    path: adjusted_path,
                    display_name,
                });
            }
            Ok(OutputPlan::ResumeFile {
                target_path: adjusted_path,
                target_dir: target_dir.clone(),
                display_name,
                create_dir: *create_dir,
            })
        }
        _ => Ok(plan.clone()),
    }
}

pub(crate) fn commit_staged_for_plan(
    staged: StagedFile,
    output_plan: &OutputPlan,
    options: &Options,
    server_mtime: Option<SystemTime>,
) -> Result<PathBuf, RwgetError> {
    match output_plan {
        OutputPlan::OverwriteFile { target_path, .. } => staged.commit_replace_with_options(
            target_path,
            options.backups,
            options.unlink,
            server_mtime,
        ),
        OutputPlan::ResumeFile { target_path, .. } => {
            let committed = staged.commit_replace_with_options(
                target_path,
                options.backups,
                options.unlink,
                server_mtime,
            )?;
            remove_sidecar_files(target_path);
            Ok(committed)
        }
        OutputPlan::UniqueFile {
            target_dir,
            base_name,
            ..
        } => staged.commit_unique_with_mtime(target_dir, base_name, server_mtime),
        _ => unreachable!("commit_staged_for_plan called for non-file output plan"),
    }
}

pub(crate) async fn send_once_with_timeout(
    client: &TransportClient,
    request: TransportRequest,
    read_timeout: Option<Duration>,
    cancel: &CancellationToken,
) -> Result<TransportResponse, RwgetError> {
    let slot = client.request_slot(cancel).await?;
    let response = match read_timeout {
        Some(rt) => {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(cancelled_error()),
                _ = tokio::time::sleep(rt) => Err(RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::Timeout,
                    "rwget: read timeout waiting for HTTP response headers",
                )),
                res = client.send_once(request) => res,
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(cancelled_error()),
                res = client.send_once(request) => res,
            }
        }
    }?;
    Ok(response.occupy(slot))
}

pub(crate) async fn next_chunk_with_timeout(
    response: &mut TransportResponse,
    read_timeout: Option<Duration>,
    ignore_length: bool,
    cancel: &CancellationToken,
) -> Result<Option<Bytes>, RwgetError> {
    if cancel.is_cancelled() {
        return Err(cancelled_error());
    }

    let deadline = read_timeout.map(|rt| tokio::time::Instant::now() + rt);

    loop {
        let next = match deadline {
            Some(dl) => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(cancelled_error()),
                    _ = tokio::time::sleep_until(dl) => {
                        return Err(RwgetError::with_detail(
                            WgetExitCode::NetworkError,
                            ErrorDetail::Timeout,
                            "rwget: read timeout waiting for response body",
                        ));
                    }
                    res = response.next_chunk_ignore_length(ignore_length) => res?,
                }
            }
            None => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(cancelled_error()),
                    res = response.next_chunk_ignore_length(ignore_length) => res?,
                }
            }
        };

        match next {
            Some(chunk) if chunk.is_empty() => continue,
            other => return Ok(other),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_response_to_sink<W: Write>(
    response: &mut TransportResponse,
    sink: &mut W,
    flush_each_chunk: bool,
    max_expected_bytes: Option<u64>,
    read_timeout: Option<Duration>,
    rate_limiter: &mut RateLimiter,
    controls: &DownloadControls,
    bytes_written: &mut u64,
    mut stdout_emitted_flag: Option<&mut bool>,
    mut warc_resp_sink: Option<&mut WarcTempFile>,
) -> Result<(), RwgetError> {
    while let Some(chunk) =
        next_chunk_with_timeout(response, read_timeout, false, &controls.cancel).await?
    {
        if chunk.is_empty() {
            continue;
        }
        let chunk_len = chunk.len() as u64;
        if let Some(limit) = max_expected_bytes {
            if bytes_written.saturating_add(chunk_len) > limit {
                return Err(RwgetError::new(
                    WgetExitCode::ServerError,
                    format!(
                        "rwget: ERROR: server sent more bytes than declared ({limit} bytes expected)."
                    ),
                ));
            }
        }

        if let Some(wt) = warc_resp_sink.as_deref_mut() {
            wt.write_all(&chunk).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: failed writing WARC response body: {err}"),
                )
            })?;
        }

        sink.write_all(&chunk).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: failed writing response body: {err}"),
            )
        })?;
        if let Some(flag) = stdout_emitted_flag.as_deref_mut() {
            *flag = true;
        }
        if flush_each_chunk {
            sink.flush().map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: failed flushing response body: {err}"),
                )
            })?;
        }
        *bytes_written = bytes_written.saturating_add(chunk_len);

        // Rate-limit throttling runs strictly OUTSIDE `next_chunk_with_timeout` so intentional
        // throttling pauses never eat into the per-chunk read inactivity timeout.
        rate_limiter
            .throttle(chunk_len, controls.clock.as_ref(), &controls.cancel)
            .await?;
    }

    if let Some(wt) = warc_resp_sink {
        wt.flush().map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: failed flushing WARC response body: {err}"),
            )
        })?;
    }

    sink.flush().map_err(|err| {
        RwgetError::new(
            WgetExitCode::FileIoError,
            format!("rwget: failed flushing response body: {err}"),
        )
    })?;

    Ok(())
}

/// Active streaming decompressor selected for a `2xx` full response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveDecoder {
    None,
    Gzip,
    AutoDeflate,
}

fn select_response_decoder(
    mode: CompressionMode,
    method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
) -> ActiveDecoder {
    if mode == CompressionMode::None
        || response_has_no_body(method, status)
        || status == StatusCode::PARTIAL_CONTENT
    {
        return ActiveDecoder::None;
    }
    let Some(raw) = headers.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()) else {
        return ActiveDecoder::None;
    };
    let enc = raw.trim().to_ascii_lowercase();
    match (mode, enc.as_str()) {
        (CompressionMode::Gzip | CompressionMode::Auto, "gzip" | "x-gzip") => ActiveDecoder::Gzip,
        (CompressionMode::Auto, "deflate") => ActiveDecoder::AutoDeflate,
        _ => ActiveDecoder::None,
    }
}

struct CountingSink<'a, W: Write> {
    inner: &'a mut W,
    skip_remaining: u64,
    bytes_written: &'a mut u64,
    had_io_error: bool,
    stdout_emitted_flag: Option<&'a mut bool>,
}

impl<'a, W: Write> CountingSink<'a, W> {
    fn new(
        inner: &'a mut W,
        skip_remaining: u64,
        bytes_written: &'a mut u64,
        stdout_emitted_flag: Option<&'a mut bool>,
    ) -> Self {
        Self {
            inner,
            skip_remaining,
            bytes_written,
            had_io_error: false,
            stdout_emitted_flag,
        }
    }
}

impl<W: Write> Write for CountingSink<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.skip_remaining > 0 {
            let to_skip = (buf.len() as u64).min(self.skip_remaining) as usize;
            self.skip_remaining -= to_skip as u64;
            return Ok(to_skip);
        }
        match self.inner.write(buf) {
            Ok(n) => {
                if n > 0 {
                    *self.bytes_written = self.bytes_written.saturating_add(n as u64);
                    if let Some(flag) = self.stdout_emitted_flag.as_deref_mut() {
                        *flag = true;
                    }
                }
                Ok(n)
            }
            Err(err) => {
                self.had_io_error = true;
                Err(err)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Err(err) = self.inner.flush() {
            self.had_io_error = true;
            Err(err)
        } else {
            Ok(())
        }
    }
}

enum AutoDeflateSink<'a, W: Write> {
    Probing {
        sink: Option<CountingSink<'a, W>>,
        prefix: Vec<u8>,
    },
    Zlib(ZlibDecoder<CountingSink<'a, W>>),
    Raw(DeflateDecoder<CountingSink<'a, W>>),
}

impl<'a, W: Write> AutoDeflateSink<'a, W> {
    fn new(sink: CountingSink<'a, W>) -> Self {
        Self::Probing {
            sink: Some(sink),
            prefix: Vec::with_capacity(2),
        }
    }

    fn had_io_error(&self) -> bool {
        match self {
            Self::Probing { sink, .. } => sink.as_ref().is_some_and(|s| s.had_io_error),
            Self::Zlib(dec) => dec.get_ref().had_io_error,
            Self::Raw(dec) => dec.get_ref().had_io_error,
        }
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if let Self::Probing { sink, prefix } = self {
            let need = 2usize.saturating_sub(prefix.len());
            let take = need.min(data.len());
            prefix.extend_from_slice(&data[..take]);
            let rest = &data[take..];

            if prefix.len() < 2 {
                return Ok(());
            }

            let is_zlib = is_valid_zlib_header(prefix[0], prefix[1]);
            let owned_sink = sink.take().expect("probing sink present");
            let initial_bytes = std::mem::take(prefix);
            if is_zlib {
                let mut dec = ZlibDecoder::new(owned_sink);
                dec.write_all(&initial_bytes)?;
                if !rest.is_empty() {
                    dec.write_all(rest)?;
                }
                *self = Self::Zlib(dec);
            } else {
                let mut dec = DeflateDecoder::new(owned_sink);
                dec.write_all(&initial_bytes)?;
                if !rest.is_empty() {
                    dec.write_all(rest)?;
                }
                *self = Self::Raw(dec);
            }
            return Ok(());
        }

        match self {
            Self::Zlib(dec) => dec.write_all(data),
            Self::Raw(dec) => dec.write_all(data),
            Self::Probing { .. } => unreachable!(),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Probing { .. } => Ok(()),
            Self::Zlib(dec) => dec.flush(),
            Self::Raw(dec) => dec.flush(),
        }
    }

    fn finish(self) -> Result<CountingSink<'a, W>, (io::Error, bool)> {
        match self {
            Self::Probing { sink, prefix } => {
                let owned_sink = sink.expect("probing sink present");
                let mut dec = DeflateDecoder::new(owned_sink);
                if !prefix.is_empty() {
                    if let Err(err) = dec.write_all(&prefix) {
                        let io_err = dec.get_ref().had_io_error;
                        return Err((err, io_err));
                    }
                }
                match dec.finish() {
                    Ok(mut s) => {
                        if let Err(err) = s.flush() {
                            return Err((err, true));
                        }
                        Ok(s)
                    }
                    Err(err) => Err((err, false)),
                }
            }
            Self::Zlib(dec) => match dec.finish() {
                Ok(mut s) => {
                    if let Err(err) = s.flush() {
                        return Err((err, true));
                    }
                    Ok(s)
                }
                Err(err) => Err((err, false)),
            },
            Self::Raw(dec) => match dec.finish() {
                Ok(mut s) => {
                    if let Err(err) = s.flush() {
                        return Err((err, true));
                    }
                    Ok(s)
                }
                Err(err) => Err((err, false)),
            },
        }
    }
}

fn is_valid_zlib_header(cmf: u8, flg: u8) -> bool {
    let cm = cmf & 0x0F;
    let cinfo = cmf >> 4;
    cm == 8 && cinfo <= 7 && ((u16::from(cmf) * 256 + u16::from(flg)) % 31 == 0)
}

enum ResponseDecoderSink<'a, W: Write> {
    Passthrough(CountingSink<'a, W>),
    Gzip(GzDecoder<CountingSink<'a, W>>),
    AutoDeflate(AutoDeflateSink<'a, W>),
}

impl<'a, W: Write> ResponseDecoderSink<'a, W> {
    fn new(kind: ActiveDecoder, sink: CountingSink<'a, W>) -> Self {
        match kind {
            ActiveDecoder::None => Self::Passthrough(sink),
            ActiveDecoder::Gzip => Self::Gzip(GzDecoder::new(sink)),
            ActiveDecoder::AutoDeflate => Self::AutoDeflate(AutoDeflateSink::new(sink)),
        }
    }

    fn write_chunk(&mut self, data: &[u8], flush_each: bool) -> Result<(), RwgetError> {
        let res: io::Result<()> = match self {
            Self::Passthrough(s) => {
                s.write_all(data)
                    .and_then(|()| if flush_each { s.flush() } else { Ok(()) })
            }
            Self::Gzip(dec) => {
                dec.write_all(data)
                    .and_then(|()| if flush_each { dec.flush() } else { Ok(()) })
            }
            Self::AutoDeflate(dec) => {
                dec.write_all(data)
                    .and_then(|()| if flush_each { dec.flush() } else { Ok(()) })
            }
        };

        res.map_err(|err| {
            let is_sink_io = match self {
                Self::Passthrough(_) => true,
                Self::Gzip(dec) => dec.get_ref().had_io_error,
                Self::AutoDeflate(dec) => dec.had_io_error(),
            };
            if is_sink_io {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: failed writing response body: {err}"),
                )
            } else {
                RwgetError::new(
                    WgetExitCode::ProtocolError,
                    format!("rwget: failed decompressing HTTP response body: {err}"),
                )
            }
        })
    }

    fn finish(self) -> Result<(), RwgetError> {
        match self {
            Self::Passthrough(mut s) => {
                s.flush().map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: failed flushing response body: {err}"),
                    )
                })?;
                Ok(())
            }
            Self::Gzip(dec) => {
                let mut s = dec.finish().map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::ProtocolError,
                        format!("rwget: invalid or truncated gzip response stream: {err}"),
                    )
                })?;
                s.flush().map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: failed flushing response body: {err}"),
                    )
                })?;
                Ok(())
            }
            Self::AutoDeflate(dec) => match dec.finish() {
                Ok(_) => Ok(()),
                Err((err, true)) => Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: failed flushing response body: {err}"),
                )),
                Err((err, false)) => Err(RwgetError::new(
                    WgetExitCode::ProtocolError,
                    format!("rwget: invalid or truncated deflate response stream: {err}"),
                )),
            },
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_response_with_decoder<W: Write>(
    response: &mut TransportResponse,
    sink: &mut W,
    decoder_kind: ActiveDecoder,
    flush_each_chunk: bool,
    max_expected_wire_bytes: Option<u64>,
    ignore_length: bool,
    skip_prefix_bytes: u64,
    read_timeout: Option<Duration>,
    rate_limiter: &mut RateLimiter,
    controls: &DownloadControls,
    wire_bytes_received: &mut u64,
    body_bytes_written: &mut u64,
    stdout_emitted_flag: Option<&mut bool>,
    mut warc_resp_sink: Option<&mut WarcTempFile>,
) -> Result<(), RwgetError> {
    let counting = CountingSink::new(
        sink,
        skip_prefix_bytes,
        body_bytes_written,
        stdout_emitted_flag,
    );
    let mut decoder = ResponseDecoderSink::new(decoder_kind, counting);

    while let Some(chunk) =
        next_chunk_with_timeout(response, read_timeout, ignore_length, &controls.cancel).await?
    {
        if chunk.is_empty() {
            continue;
        }
        let chunk_len = chunk.len() as u64;
        if let Some(limit) = max_expected_wire_bytes {
            if wire_bytes_received.saturating_add(chunk_len) > limit {
                return Err(RwgetError::new(
                    WgetExitCode::ServerError,
                    format!(
                        "rwget: ERROR: server sent more bytes than declared ({limit} bytes expected)."
                    ),
                ));
            }
        }

        if let Some(wt) = warc_resp_sink.as_deref_mut() {
            wt.write_all(&chunk).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: failed writing WARC response body: {err}"),
                )
            })?;
        }

        decoder.write_chunk(&chunk, flush_each_chunk)?;
        *wire_bytes_received = wire_bytes_received.saturating_add(chunk_len);

        // Rate-limit throttling runs strictly OUTSIDE `next_chunk_with_timeout` so intentional
        // throttling pauses never eat into the per-chunk read inactivity timeout.
        rate_limiter
            .throttle(chunk_len, controls.clock.as_ref(), &controls.cancel)
            .await?;
    }

    if let Some(wt) = warc_resp_sink {
        wt.flush().map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: failed flushing WARC response body: {err}"),
            )
        })?;
    }

    decoder.finish()
}

/// Builds the initial HTTP request header map from immutable `options`.
pub(crate) fn build_initial_headers(options: &Options) -> HeaderMap {
    let mut headers = HeaderMap::new();

    // User-Agent: default `rwget/<VERSION>`, custom `-U`, or omitted when `-U ""`.
    match options.user_agent.as_deref() {
        None => {
            if let Ok(val) = HeaderValue::from_str(&format!("rwget/{VERSION}")) {
                headers.insert(USER_AGENT, val);
            }
        }
        Some("") => {}
        Some(custom) => {
            if let Ok(val) = HeaderValue::from_str(custom) {
                headers.insert(USER_AGENT, val);
            }
        }
    }

    // Referer: applied when explicitly configured via `--referer` / `.wgetrc`.
    if let Some(referer) = options.referer.as_deref().filter(|s| !s.is_empty()) {
        if let Ok(val) = HeaderValue::from_str(referer) {
            headers.insert(REFERER, val);
        }
    }

    // `--no-cache`: insert Cache-Control & Pragma no-cache headers (before user `--header`).
    if !options.cache {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    }

    // `--no-http-keep-alive`: request non-persistent connection.
    if !options.http_keep_alive {
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
    }

    // Apply user `--header` directives in exact appearance order.
    for entry in &options.user_headers {
        match entry {
            UserHeader::Set { name, value } => {
                headers.insert(name.clone(), value.clone());
            }
            UserHeader::Remove { name } => {
                if *name == ACCEPT {
                    // Reqwest injects `accept: */*` when `accept` is absent; setting an empty
                    // value overrides `*/*` (matching C Wget `Accept:` header behavior).
                    headers.insert(ACCEPT, HeaderValue::from_static(""));
                } else {
                    headers.remove(name);
                }
            }
        }
    }

    headers
}

/// Strips credential-bearing and host-bound headers when following a cross-origin redirect.
pub(crate) fn strip_cross_origin_headers(headers: &mut HeaderMap) {
    headers.remove(AUTHORIZATION);
    headers.remove(PROXY_AUTHORIZATION);
    headers.remove(COOKIE);
    headers.remove(HOST);
}

fn is_redirect_status(status: StatusCode, headers: &HeaderMap) -> bool {
    match status {
        StatusCode::MOVED_PERMANENTLY
        | StatusCode::FOUND
        | StatusCode::SEE_OTHER
        | StatusCode::TEMPORARY_REDIRECT
        | StatusCode::PERMANENT_REDIRECT => true,
        StatusCode::MULTIPLE_CHOICES => headers.contains_key(LOCATION),
        _ => false,
    }
}

fn resolve_redirect_target(
    current_url: &Url,
    status: StatusCode,
    headers: &HeaderMap,
) -> Result<Url, RwgetError> {
    let Some(raw_loc) = headers.get(LOCATION) else {
        return Err(RwgetError::new(
            WgetExitCode::ServerError,
            format!(
                "rwget: ERROR: Redirection ({}) without Location header.",
                status.as_u16()
            ),
        ));
    };

    let loc_str = raw_loc.to_str().map(str::trim).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ProtocolError,
            format!(
                "rwget: ERROR: Redirection ({}) contained non-ASCII Location header.",
                status.as_u16()
            ),
        )
    })?;

    if loc_str.is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::ServerError,
            format!(
                "rwget: ERROR: Redirection ({}) with empty Location header.",
                status.as_u16()
            ),
        ));
    }

    current_url.join(loc_str).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ProtocolError,
            format!(
                "rwget: ERROR: Invalid redirect Location header on {}.",
                sanitize_url_for_log(current_url)
            ),
        )
    })
}

/// Dual-mode response body drain/capture helper:
/// - When `warc_sink` is `None`: fast bounded keep-alive drain (`MAX_REDIRECT_DRAIN_BYTES`,
///   `MAX_REDIRECT_DRAIN_TIMEOUT`) respecting cancellation, returning `Ok(())` on limit/timeout/EOF.
/// - When `warc_sink` is `Some`: unbounded O(chunk) streaming capture directly into `WarcTempFile`
///   using full `options.read_timeout`, propagating every disk I/O, network, timeout, cancel, and
///   premature-EOF (`wire_bytes < Content-Length`) error.
async fn drain_or_capture_body(
    response: &mut TransportResponse,
    method: &Method,
    status: StatusCode,
    warc_sink: Option<&mut WarcTempFile>,
    options: &Options,
    cancel: &CancellationToken,
) -> Result<(), RwgetError> {
    if cancel.is_cancelled() {
        return Err(cancelled_error());
    }
    if response_has_no_body(method, status) {
        return Ok(());
    }

    let Some(wt) = warc_sink else {
        let drain_timeout = Some(match options.read_timeout {
            Some(rt) => rt.min(MAX_REDIRECT_DRAIN_TIMEOUT),
            None => MAX_REDIRECT_DRAIN_TIMEOUT,
        });
        let mut drained = 0usize;
        while drained < MAX_REDIRECT_DRAIN_BYTES {
            match next_chunk_with_timeout(response, drain_timeout, false, cancel).await {
                Ok(Some(chunk)) => {
                    drained = drained.saturating_add(chunk.len());
                }
                Ok(None) => break,
                Err(err) if err.detail() == ErrorDetail::Cancelled => return Err(err),
                Err(_) => break,
            }
        }
        return Ok(());
    };

    let expected_wire_len = if options.ignore_length {
        None
    } else {
        // Treat malformed Content-Length on non-2xx/redirect responses as unknown length rather
        // than aborting before archiving the body.
        parse_strict_content_length(response.headers())
            .ok()
            .flatten()
    };

    let mut wire_bytes: u64 = 0;
    while let Some(chunk) = next_chunk_with_timeout(
        response,
        options.read_timeout,
        options.ignore_length,
        cancel,
    )
    .await?
    {
        if chunk.is_empty() {
            continue;
        }
        wt.write_all(&chunk).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: failed writing WARC response body: {err}"),
            )
        })?;
        wire_bytes = wire_bytes.saturating_add(chunk.len() as u64);
    }

    wt.flush().map_err(|err| {
        RwgetError::new(
            WgetExitCode::FileIoError,
            format!("rwget: failed flushing WARC response body: {err}"),
        )
    })?;

    if let Some(expected) = expected_wire_len {
        if wire_bytes < expected {
            return Err(RwgetError::with_detail(
                WgetExitCode::NetworkError,
                ErrorDetail::TransientNetwork,
                format!("rwget: connection closed prematurely at byte {wire_bytes}/{expected}"),
            ));
        }
    }

    Ok(())
}

/// Formats a URL for user-facing logs with any embedded userinfo strictly redacted.
pub fn sanitize_url_for_log(url: &Url) -> String {
    if url.username().is_empty() && url.password().is_none() {
        return url.as_str().to_string();
    }
    let mut cloned = url.clone();
    let _ = cloned.set_username("<redacted>");
    let _ = cloned.set_password(None);
    cloned.into()
}

pub(crate) fn log_saved<E: Write>(
    verbosity: Verbosity,
    stderr: &mut E,
    safe_url: &str,
    display_path: &str,
    bytes: u64,
) {
    match verbosity {
        Verbosity::Verbose => {
            let _ = writeln!(stderr, "Saved '{display_path}' [{bytes} bytes]");
        }
        Verbosity::NoVerbose => {
            let _ = writeln!(stderr, "{safe_url} -> '{display_path}' [{bytes}]");
        }
        Verbosity::Quiet => {}
    }
}

fn log_error<E: Write>(verbosity: Verbosity, stderr: &mut E, err: &RwgetError) {
    if verbosity != Verbosity::Quiet {
        let _ = writeln!(stderr, "{err}");
    }
}

#[cfg(test)]
mod tests {
    use http::header::{
        ACCEPT, AUTHORIZATION, CONTENT_ENCODING, COOKIE, HOST, PROXY_AUTHORIZATION, REFERER,
        USER_AGENT,
    };
    use http::{HeaderMap, HeaderValue, Method, StatusCode};
    use url::Url;

    use super::{
        build_initial_headers, response_has_no_body, sanitize_url_for_log, select_response_decoder,
        strip_cross_origin_headers, ActiveDecoder,
    };
    use crate::cli::{parse_user_header, CompressionMode};
    use crate::config::Options;
    use crate::VERSION;

    #[test]
    fn build_initial_headers_applies_defaults_custom_overrides_and_removals() {
        // Default: rwget/<VERSION>, no Referer.
        let default_hdrs = build_initial_headers(&Options::default());
        assert_eq!(
            default_hdrs.get(USER_AGENT).and_then(|v| v.to_str().ok()),
            Some(format!("rwget/{VERSION}").as_str())
        );
        assert!(!default_hdrs.contains_key(REFERER));

        // Empty `-U ""` omits User-Agent; `--referer` sets Referer.
        let opts_empty_ua = Options {
            user_agent: Some(String::new()),
            referer: Some("https://ref.invalid/source".to_string()),
            ..Options::default()
        };
        let hdrs = build_initial_headers(&opts_empty_ua);
        assert!(!hdrs.contains_key(USER_AGENT));
        assert_eq!(
            hdrs.get(REFERER).and_then(|v| v.to_str().ok()),
            Some("https://ref.invalid/source")
        );

        // `--header` overrides and removes headers cleanly in order.
        let opts_custom = Options {
            user_agent: Some("CustomUA/1".to_string()),
            user_headers: vec![
                parse_user_header("--header", "X-One: first")
                    .unwrap()
                    .unwrap(),
                parse_user_header("--header", "X-One: second")
                    .unwrap()
                    .unwrap(),
                parse_user_header("--header", "User-Agent:")
                    .unwrap()
                    .unwrap(),
                parse_user_header("--header", "Accept:").unwrap().unwrap(),
            ],
            ..Options::default()
        };
        let custom_hdrs = build_initial_headers(&opts_custom);
        assert!(!custom_hdrs.contains_key(USER_AGENT));
        assert_eq!(
            custom_hdrs.get("x-one").and_then(|v| v.to_str().ok()),
            Some("second")
        );
        assert_eq!(custom_hdrs.get(ACCEPT), Some(&HeaderValue::from_static("")));
    }

    #[test]
    fn strip_cross_origin_headers_removes_auth_proxy_auth_cookie_and_host() {
        let mut headers = build_initial_headers(&Options {
            user_headers: vec![
                parse_user_header("--header", "Authorization: Bearer secret")
                    .unwrap()
                    .unwrap(),
                parse_user_header("--header", "Proxy-Authorization: Basic c2VjcmV0")
                    .unwrap()
                    .unwrap(),
                parse_user_header("--header", "Cookie: sid=secret")
                    .unwrap()
                    .unwrap(),
                parse_user_header("--header", "Host: origin-a.invalid")
                    .unwrap()
                    .unwrap(),
                parse_user_header("--header", "X-Keep: yes")
                    .unwrap()
                    .unwrap(),
            ],
            ..Options::default()
        });

        strip_cross_origin_headers(&mut headers);
        assert!(!headers.contains_key(AUTHORIZATION));
        assert!(!headers.contains_key(PROXY_AUTHORIZATION));
        assert!(!headers.contains_key(COOKIE));
        assert!(!headers.contains_key(HOST));
        assert_eq!(
            headers.get("x-keep").and_then(|v| v.to_str().ok()),
            Some("yes")
        );
    }

    #[test]
    fn sanitize_url_for_log_redacts_embedded_credentials() {
        let u = Url::parse("https://alice:SuperSecret99@example.invalid:8443/a/b?k=v").unwrap();
        let safe = sanitize_url_for_log(&u);
        assert!(!safe.contains("SuperSecret99"));
        assert!(!safe.contains("alice"));
        assert!(safe.contains("example.invalid:8443/a/b?k=v"));
    }

    #[test]
    fn response_has_no_body_and_decoder_obey_rfc9110_bodiless_rules() {
        // HEAD never has a response body regardless of status code.
        assert!(response_has_no_body(&Method::HEAD, StatusCode::OK));
        assert!(response_has_no_body(&Method::HEAD, StatusCode::NOT_FOUND));
        assert!(response_has_no_body(
            &Method::HEAD,
            StatusCode::UNAUTHORIZED
        ));
        assert!(response_has_no_body(&Method::HEAD, StatusCode::FOUND));

        // 204, 304, and 1xx never have a response body regardless of method.
        assert!(response_has_no_body(&Method::GET, StatusCode::NO_CONTENT));
        assert!(response_has_no_body(
            &Method::DELETE,
            StatusCode::NO_CONTENT
        ));
        assert!(response_has_no_body(&Method::GET, StatusCode::NOT_MODIFIED));
        assert!(response_has_no_body(&Method::GET, StatusCode::CONTINUE));
        assert!(response_has_no_body(&Method::GET, StatusCode::EARLY_HINTS));

        // Regular GET/POST 200/404 responses may have bodies.
        assert!(!response_has_no_body(&Method::GET, StatusCode::OK));
        assert!(!response_has_no_body(&Method::POST, StatusCode::OK));
        assert!(!response_has_no_body(&Method::GET, StatusCode::NOT_FOUND));

        // `select_response_decoder` must disable decompression for all bodiless responses.
        let mut gzip_hdrs = HeaderMap::new();
        gzip_hdrs.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            select_response_decoder(
                CompressionMode::Auto,
                &Method::HEAD,
                StatusCode::OK,
                &gzip_hdrs
            ),
            ActiveDecoder::None
        );
        assert_eq!(
            select_response_decoder(
                CompressionMode::Gzip,
                &Method::GET,
                StatusCode::NO_CONTENT,
                &gzip_hdrs
            ),
            ActiveDecoder::None
        );
        assert_eq!(
            select_response_decoder(
                CompressionMode::Auto,
                &Method::GET,
                StatusCode::NOT_MODIFIED,
                &gzip_hdrs
            ),
            ActiveDecoder::None
        );
        assert_eq!(
            select_response_decoder(
                CompressionMode::Auto,
                &Method::GET,
                StatusCode::OK,
                &gzip_hdrs
            ),
            ActiveDecoder::Gzip
        );
    }

    #[test]
    fn warc_truncated_reason_and_error_precedence_match_iso28500_and_wget() {
        use super::{higher_priority_error, warc_truncated_reason};
        use crate::error::{ErrorDetail, RwgetError, WgetExitCode};
        use crate::retry::cancelled_error;
        use crate::warc::WarcTruncatedReason;

        let timeout = RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::Timeout,
            "timed out",
        );
        let disconnect = RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::TransientNetwork,
            "eof",
        );
        let net_general = RwgetError::new(WgetExitCode::NetworkError, "net fail");
        let io_err = RwgetError::new(WgetExitCode::FileIoError, "disk full");
        let auth_err =
            RwgetError::with_detail(WgetExitCode::AuthError, ErrorDetail::HttpStatus(401), "401");
        let server_err = RwgetError::with_detail(
            WgetExitCode::ServerError,
            ErrorDetail::HttpStatus(404),
            "404",
        );
        let cancel_err = cancelled_error();

        assert_eq!(warc_truncated_reason(&timeout), WarcTruncatedReason::Time);
        assert_eq!(
            warc_truncated_reason(&disconnect),
            WarcTruncatedReason::Disconnect
        );
        assert_eq!(
            warc_truncated_reason(&net_general),
            WarcTruncatedReason::Disconnect
        );
        assert_eq!(
            warc_truncated_reason(&io_err),
            WarcTruncatedReason::Unspecified
        );
        assert_eq!(
            warc_truncated_reason(&cancel_err),
            WarcTruncatedReason::Unspecified
        );
        assert_eq!(
            warc_truncated_reason(&server_err),
            WarcTruncatedReason::Unspecified
        );

        // Lowest-nonzero Wget exit precedence: FileIoError(3) < NetworkError(4) < AuthError(6) < ServerError(8).
        assert_eq!(
            higher_priority_error(server_err.clone(), io_err.clone()).exit_code(),
            WgetExitCode::FileIoError
        );
        assert_eq!(
            higher_priority_error(io_err.clone(), server_err.clone()).exit_code(),
            WgetExitCode::FileIoError
        );
        assert_eq!(
            higher_priority_error(server_err.clone(), disconnect.clone()).exit_code(),
            WgetExitCode::NetworkError
        );
        assert_eq!(
            higher_priority_error(auth_err.clone(), disconnect.clone()).exit_code(),
            WgetExitCode::NetworkError
        );
        assert_eq!(
            higher_priority_error(server_err.clone(), auth_err.clone()).exit_code(),
            WgetExitCode::AuthError
        );
        // Cancellation always wins.
        assert_eq!(
            higher_priority_error(io_err.clone(), cancel_err.clone()).detail(),
            ErrorDetail::Cancelled
        );
        assert_eq!(
            higher_priority_error(cancel_err, io_err).detail(),
            ErrorDetail::Cancelled
        );
    }
}
