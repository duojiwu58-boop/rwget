//! Async Tokio-based FTP (RFC 959 / RFC 2428) and FTPS (RFC 4217 explicit `AUTH TLS`
//! and implicit port-990 TLS) download engine.
//!
//! Supported features:
//! - Passive (`PASV` / `EPSV`) and Active (`PORT` / `EPRT` via `--no-passive-ftp`) data
//!   channels, NEVER silently falling back from passive to active.
//! - Explicit FTPS (`AUTH TLS` + `PBSZ 0` + `PROT P`/`PROT C`) with optional
//!   `--ftps-fallback-to-ftp`, `--ftps-clear-data-connection`, and `--ftps-resume-ssl`
//!   (sharing one `Arc<rustls::ClientConfig>` across control and data channels).
//! - Implicit FTPS (`--ftps-implicit`, default port 990) with immediate TLS handshake
//!   before reading the `220` greeting.
//! - Strict TLS certificate & hostname verification by default (`SslVerifyError` exit 5),
//!   honoring `--ca-certificate` and explicit `--no-check-certificate`.
//! - Safe resume (`-c` with `SIZE` + `REST` + `.rwget.part`/`.rwget.state` sidecars and
//!   clean byte-0 restart if `REST` is rejected), retries (`-t` / `--waitretry`), timeouts
//!   (`--dns-timeout` / `--connect-timeout` / `--read-timeout`), `--limit-rate`, `-O`,
//!   `-P`, `-nc`, `--spider`, directory listing HTML index + `--no-remove-listing`,
//!   globbing (`*`, `?`, `[...]`) + `--no-glob`, `--retr-symlinks`, `--preserve-permissions`,
//!   and HTTP/HTTPS forward proxy support for `ftp://`/`ftps://` (while strictly rejecting
//!   SOCKS5/5H proxies with exit 8 in `proxy::route_for`).

use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use http::header::{CONTENT_TYPE, IF_MODIFIED_SINCE, LAST_MODIFIED, LOCATION};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::checksum;
use crate::cli::{OutputDocument, UserHeader};
use crate::config::{Options, Verbosity};
use crate::download::{
    combine_optional_errors, compute_wait_duration, flush_warc_http_response, flush_warc_on_result,
    higher_priority_error, response_has_no_body, DownloadControls, DownloadOutcome, SessionState,
    WarcRespCapture,
};
use crate::error::{ErrorDetail, ExitStatusTracker, RwgetError, WgetExitCode};
use crate::ftp_ls::{
    ftp_glob_match_opts, generate_html_index, has_glob_wildcard, parse_listing_at,
    utc_datetime_to_system_time, FtpEntryType, FtpFileEntry, FtpTimestamp,
};
use crate::output::{
    display_path_relative, existing_target_metadata, plan_directory_for_url, plan_output,
    prune_empty_dirs_up_to, resolve_output_root, sanitize_windows_filename,
    verify_child_path_inside_dir, EarlierProgress, OutputPlan, PartFile, StagedFile,
};
use crate::proxy::{self, ProxyEndpoint, ProxyRoute, ProxyScheme};
use crate::resume::{
    inspect_resume_source, parse_strict_content_length, remove_sidecar_files,
    sanitize_url_for_state, save_resume_state_atomic, sidecar_part_path, sidecar_state_path,
    validate_partial_response, ResourceValidator, ResumeCheckpoint, ResumeOrigin, ResumeState,
};
use crate::retry::{
    cancelled_error, system_time_to_unix_secs, CancellationToken, RateLimiter, RetryPolicy,
};
use crate::tls::{classify_rustls_io_error, is_connection_refused_error, is_timeout_error};
use crate::transport::TransportClient;
use crate::warc::{
    format_warc_http_response_head, sanitize_warc_uri, WarcTempFile, WarcTruncatedReason,
    WarcWriter,
};
use crate::VERSION;

/// Maximum length of a single FTP control reply line (guards against unbounded memory).
const MAX_CONTROL_LINE_BYTES: usize = 64 * 1024;

/// Maximum lines in a single multi-line FTP reply.
const MAX_CONTROL_REPLY_LINES: usize = 1024;

/// Maximum buffered directory listing size (32 MiB safety cap).
const MAX_LISTING_BYTES: usize = 32 * 1024 * 1024;

/// Maximum HTTP proxy response header size (64 KiB).
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Streaming read buffer size for FTP/proxy data transfers.
const DATA_READ_BUF_SIZE: usize = 16 * 1024;

/// Best-effort timeout for sending `QUIT` on connection teardown.
const QUIT_TIMEOUT: Duration = Duration::from_secs(2);

static GLOB_PART_SEQ: AtomicU64 = AtomicU64::new(0);

/// Exclusive sibling temporary file target for one entry in a glob `-O FILE` concatenation.
/// Always removed on drop across normal completion, errors, and cancellations.
struct GlobPartTarget {
    path: PathBuf,
}

impl GlobPartTarget {
    fn allocate(target_dir: &Path) -> Result<Self, RwgetError> {
        let pid = std::process::id();
        let seq = GLOB_PART_SEQ.fetch_add(1, Ordering::Relaxed);
        for attempt in 0..1024u32 {
            let path = target_dir.join(format!(".rwget.glob.{pid}.{seq}.{attempt}"));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    drop(file);
                    return Ok(Self { path });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Cannot create temporary glob file in '{}': {err}",
                            target_dir.display()
                        ),
                    ));
                }
            }
        }
        Err(RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Failed to allocate temporary glob file in '{}'",
                target_dir.display()
            ),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for GlobPartTarget {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Lists an FTP/FTPS directory (`LIST`) for recursive mirroring, honoring retries,
/// timeouts, auth, passive/active mode, and FTPS TLS settings.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn list_ftp_directory<E: Write>(
    client: &TransportClient,
    options: &Options,
    dir_url: &Url,
    controls: &DownloadControls,
    stderr: &mut E,
) -> Result<Vec<u8>, RwgetError> {
    if controls.cancel.is_cancelled() {
        return Err(cancelled_error());
    }

    // Always gate direct FTP `LIST` through `proxy::route_for` so configured proxies
    // (SOCKS5 or HTTP) are NEVER bypassed via a silent direct connection to the FTP origin!
    match proxy::route_for(dir_url, options)? {
        ProxyRoute::Direct => {}
        ProxyRoute::Socks5 { endpoint, .. } => {
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!(
                    "rwget: Error in proxy URL {endpoint}: SOCKS5 proxy is only supported for HTTP and HTTPS."
                ),
            ));
        }
        ProxyRoute::Http(endpoint) => {
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!(
                    "rwget: Cannot perform direct FTP LIST when HTTP proxy {endpoint} is active."
                ),
            ));
        }
    }

    let (dir_segments, _, _) = split_ftp_url_path(dir_url)?;
    let policy = RetryPolicy::from_options(options);
    let mut attempt: usize = 0;

    loop {
        if controls.cancel.is_cancelled() {
            return Err(cancelled_error());
        }
        attempt = attempt.saturating_add(1);

        let list_res = async {
            let mut conn = FtpControlConn::connect_and_login(
                client,
                options,
                dir_url,
                &dir_segments,
                controls,
                stderr,
            )
            .await?;
            let bytes = conn.fetch_listing_bytes(options, controls).await?;
            conn.quit_best_effort().await;
            Ok(bytes)
        }
        .await;

        match list_res {
            Ok(bytes) => return Ok(bytes),
            Err(err) => {
                if !policy.should_retry(&err, attempt, false) {
                    return Err(err);
                }
                let backoff = policy.backoff_for_failed_attempt(attempt);
                if !controls.clock.sleep(backoff, &controls.cancel).await {
                    return Err(cancelled_error());
                }
            }
        }
    }
}

/// Persists a raw FTP `.listing` file in the directory corresponding to `dir_url`
/// (honoring `-P`, `-nd`, `-nH`, `--protocol-directories`, and `--cut-dirs`).
pub(crate) fn save_ftp_listing_for_url(
    options: &Options,
    dir_url: &Url,
    effective_cwd: &Path,
    raw_listing: &[u8],
) -> Result<(), RwgetError> {
    let (target_dir, create_dir) = plan_directory_for_url(options, dir_url, effective_cwd)?;
    write_listing_file(&target_dir, create_dir, raw_listing)
}

/// Builds a child FTP/FTPS URL inside `dir_url` for `entry_name` (`is_dir` appends `/`).
pub(crate) fn build_ftp_child_url(
    dir_url: &Url,
    entry_name: &str,
    is_dir: bool,
) -> Result<Url, RwgetError> {
    let (dir_segments, _, _) = split_ftp_url_path(dir_url)?;
    let mut child = build_entry_url(dir_url, &dir_segments, entry_name)?;
    if is_dir && !child.path().ends_with('/') {
        let with_slash = format!("{}/", child.path());
        child.set_path(&with_slash);
    }
    Ok(child)
}

/// Pre-parsed metadata from an FTP directory `LIST` entry passed into single-file
/// retrieval to avoid redundant `LIST` calls and support `-N` / `--use-server-timestamps`
/// and `--preserve-permissions`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FtpListingHint {
    /// Listed file size in bytes when present.
    pub size: Option<u64>,
    /// Structured UTC listing timestamp when parseable.
    pub timestamp: Option<FtpTimestamp>,
    /// Unix permission mode bits when present.
    pub permissions: Option<u32>,
}

/// Entry point dispatched from `download::download_url_with_session` for `ftp://` and `ftps://`.
#[allow(clippy::too_many_arguments)]
pub async fn download_ftp_url<O, E>(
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
    download_ftp_url_with_hint(
        client,
        options,
        initial_url,
        None,
        cwd,
        controls,
        session,
        stdout,
        stderr,
    )
    .await
}

/// Entry point for `ftp://` and `ftps://` accepting optional pre-parsed `LIST` metadata
/// (`hint`) from recursive mirroring or globbing.
#[allow(clippy::too_many_arguments)]
pub async fn download_ftp_url_with_hint<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    hint: Option<&FtpListingHint>,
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

    let effective_options = crate::download::sanitize_start_pos_continue(options, stderr);
    let options = effective_options.as_ref();

    let effective_cwd = if cwd.as_os_str().is_empty() {
        Path::new(".")
    } else {
        cwd
    };

    let route = match proxy::route_for(&initial_url, options) {
        Ok(route) => route,
        Err(err) => {
            log_error(options.verbosity, stderr, &err);
            return Err(err);
        }
    };

    let result = match route {
        ProxyRoute::Direct => {
            Box::pin(download_ftp_direct(
                client,
                options,
                initial_url,
                hint,
                effective_cwd,
                controls,
                session,
                stdout,
                stderr,
            ))
            .await
        }
        ProxyRoute::Http(_) if options.http_version.is_required() => {
            let err = RwgetError::new(
                WgetExitCode::ProtocolError,
                "rwget: FTP URLs behind an HTTP proxy cannot use --http-version=2 or 3",
            );
            log_error(options.verbosity, stderr, &err);
            Err(err)
        }
        ProxyRoute::Http(endpoint) => {
            let outcome = Box::pin(download_ftp_via_http_proxy(
                client,
                options,
                initial_url,
                endpoint,
                effective_cwd,
                controls,
                session.warc.as_mut(),
                stdout,
                stderr,
            ))
            .await?;
            Ok(FtpOutcome::Standard(outcome))
        }
        ProxyRoute::Socks5 { endpoint, .. } => {
            let err = RwgetError::new(
                WgetExitCode::ServerError,
                format!(
                    "rwget: Error in proxy URL {endpoint}: SOCKS5 proxy is only supported for HTTP and HTTPS."
                ),
            );
            log_error(options.verbosity, stderr, &err);
            Err(err)
        }
    }?;
    match result {
        FtpOutcome::AlreadyChecked(outcome) => Ok(outcome),
        FtpOutcome::Standard(outcome) => {
            crate::download::verify_download_outcome(outcome, options, controls, stderr).await
        }
    }
}

// ===========================================================================
// Stream & Control Connection Abstraction
// ===========================================================================

enum FtpStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl FtpStream {
    async fn read_chunk(
        &mut self,
        buf: &mut [u8],
        timeout: Option<Duration>,
        cancel: &CancellationToken,
    ) -> Result<usize, RwgetError> {
        let fut = async {
            match self {
                Self::Plain(s) => s.read(buf).await,
                Self::Tls(s) => s.read(buf).await,
            }
        };
        await_io_with_timeout(fut, timeout, cancel).await
    }

    async fn write_all_flush(
        &mut self,
        data: &[u8],
        timeout: Option<Duration>,
        cancel: &CancellationToken,
    ) -> Result<(), RwgetError> {
        let fut = async {
            match self {
                Self::Plain(s) => {
                    s.write_all(data).await?;
                    s.flush().await
                }
                Self::Tls(s) => {
                    s.write_all(data).await?;
                    s.flush().await
                }
            }
        };
        await_io_with_timeout(fut, timeout, cancel).await
    }

    async fn shutdown_best_effort(&mut self) {
        let fut = async {
            match self {
                Self::Plain(s) => {
                    let _ = s.shutdown().await;
                }
                Self::Tls(s) => {
                    let _ = s.shutdown().await;
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(500), fut).await;
    }
}

#[derive(Debug, Clone)]
struct FtpReply {
    code: u16,
    lines: Vec<String>,
}

impl FtpReply {
    fn first_line(&self) -> &str {
        self.lines.first().map(String::as_str).unwrap_or("")
    }

    fn is_preliminary(&self) -> bool {
        (100..200).contains(&self.code)
    }

    fn is_positive(&self) -> bool {
        (200..300).contains(&self.code)
    }

    fn is_intermediate(&self) -> bool {
        (300..400).contains(&self.code)
    }

    fn is_transient_negative(&self) -> bool {
        (400..500).contains(&self.code)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SizeProbe {
    Found(u64),
    NotFound,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MdtmProbe {
    Found(SystemTime),
    Unsupported,
}

enum PendingDataChannel {
    Passive(TcpStream),
    Active(TcpListener),
}

struct FtpControlConn {
    stream: Option<FtpStream>,
    read_buf: Vec<u8>,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    local_bind_ip: Option<IpAddr>,
    host_for_tls: String,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    using_control_tls: bool,
    using_data_tls: bool,
}

impl FtpControlConn {
    async fn connect_and_login<E: Write>(
        client: &TransportClient,
        options: &Options,
        url: &Url,
        dir_segments: &[String],
        controls: &DownloadControls,
        stderr: &mut E,
    ) -> Result<Self, RwgetError> {
        let raw_host = url.host_str().ok_or_else(|| {
            RwgetError::new(WgetExitCode::ParseError, "rwget: FTP URL is missing host")
        })?;
        let host = strip_ipv6_brackets(raw_host).to_string();
        let is_ftps = url.scheme() == "ftps";
        let port = url.port().unwrap_or(if is_ftps && options.ftps_implicit {
            990
        } else {
            21
        });

        let tls_config = if is_ftps {
            Some(
                client
                    .config()
                    .tls
                    .build_rustls_client_config(Vec::new(), options.ftps_resume_ssl)?,
            )
        } else {
            None
        };

        if options.debug && options.verbosity != Verbosity::Quiet {
            let _ = writeln!(
                stderr,
                "DEBUG: ftp connect host={host} port={port} ftps={is_ftps} bind={:?}",
                client.config().local_address
            );
        }

        let tcp = connect_tcp_host_via_client(
            client,
            &host,
            port,
            options.connect_timeout,
            &controls.cancel,
        )
        .await?;
        let local_addr = tcp.local_addr().map_err(|e| classify_rustls_io_error(&e))?;
        let peer_addr = tcp.peer_addr().map_err(|e| classify_rustls_io_error(&e))?;

        let mut conn = Self {
            stream: Some(FtpStream::Plain(tcp)),
            read_buf: Vec::with_capacity(4096),
            local_addr,
            peer_addr,
            local_bind_ip: client.config().local_address,
            host_for_tls: host,
            tls_config,
            using_control_tls: false,
            using_data_tls: false,
        };

        // 1. FTPS implicit vs explicit handshake + 220 greeting.
        if is_ftps && options.ftps_implicit {
            conn.upgrade_control_to_tls(options.connect_timeout.or(options.read_timeout), controls)
                .await?;
            let greeting = conn.read_reply(options.read_timeout, controls).await?;
            log_ftp_server_response(options, stderr, &greeting);
            if !greeting.is_positive() {
                return Err(classify_control_failure(
                    &greeting,
                    "server rejected connection greeting",
                ));
            }
        } else {
            let greeting = conn.read_reply(options.read_timeout, controls).await?;
            log_ftp_server_response(options, stderr, &greeting);
            if !greeting.is_positive() {
                return Err(classify_control_failure(
                    &greeting,
                    "server rejected connection greeting",
                ));
            }
            if is_ftps {
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(stderr, "==> AUTH TLS ...");
                }
                let auth_reply = conn
                    .send_command("AUTH TLS", options.read_timeout, controls)
                    .await?;
                log_ftp_server_response(options, stderr, &auth_reply);
                if auth_reply.is_positive() {
                    conn.upgrade_control_to_tls(
                        options.connect_timeout.or(options.read_timeout),
                        controls,
                    )
                    .await?;
                } else if options.ftps_fallback_to_ftp {
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(
                            stderr,
                            "Server does not support AUTH TLS. Falling back to FTP."
                        );
                    }
                    conn.using_control_tls = false;
                } else {
                    conn.close_best_effort().await;
                    return Err(RwgetError::new(
                        WgetExitCode::ProtocolError,
                        format!(
                            "rwget: Server does not support AUTH TLS ({}).",
                            auth_reply.code
                        ),
                    ));
                }
            }
        }

        // 2. Login (USER / PASS) with strict credential precedence and zero password logging.
        let (username, password) = resolve_ftp_credentials(options, url)?;
        if options.verbosity == Verbosity::Verbose {
            let _ = writeln!(stderr, "Logging in as {username} ...");
        }
        let user_reply = conn
            .send_command(&format!("USER {username}"), options.read_timeout, controls)
            .await?;
        log_ftp_server_response(options, stderr, &user_reply);

        if user_reply.is_intermediate() {
            let pass_reply = conn
                .send_command(&format!("PASS {password}"), options.read_timeout, controls)
                .await?;
            log_ftp_server_response(options, stderr, &pass_reply);
            if !pass_reply.is_positive() {
                return Err(RwgetError::new(
                    WgetExitCode::AuthError,
                    format!("rwget: Login incorrect ({}).", pass_reply.code),
                ));
            }
        } else if !user_reply.is_positive() {
            return Err(RwgetError::new(
                WgetExitCode::AuthError,
                format!("rwget: The server refuses login ({}).", user_reply.code),
            ));
        }

        // 3. RFC 2228 / 4217 PBSZ 0 and PROT P/C when control TLS is active.
        if conn.using_control_tls {
            let pbsz_reply = conn
                .send_command("PBSZ 0", options.read_timeout, controls)
                .await?;
            log_ftp_server_response(options, stderr, &pbsz_reply);
            if !pbsz_reply.is_positive() {
                return Err(RwgetError::new(
                    WgetExitCode::ProtocolError,
                    format!(
                        "rwget: Server did not accept 'PBSZ 0' ({}).",
                        pbsz_reply.code
                    ),
                ));
            }

            let prot_char = if options.ftps_clear_data_connection {
                'C'
            } else {
                'P'
            };
            let prot_reply = conn
                .send_command(&format!("PROT {prot_char}"), options.read_timeout, controls)
                .await?;
            log_ftp_server_response(options, stderr, &prot_reply);
            if !prot_reply.is_positive() {
                return Err(RwgetError::new(
                    WgetExitCode::ProtocolError,
                    format!(
                        "rwget: Server did not accept 'PROT {prot_char}' ({}).",
                        prot_reply.code
                    ),
                ));
            }
            conn.using_data_tls = !options.ftps_clear_data_connection;
        }

        // 4. Optional SYST & PWD (non-fatal if server replies 5xx).
        let syst_reply = conn
            .send_command("SYST", options.read_timeout, controls)
            .await?;
        log_ftp_server_response(options, stderr, &syst_reply);
        let pwd_reply = conn
            .send_command("PWD", options.read_timeout, controls)
            .await?;
        log_ftp_server_response(options, stderr, &pwd_reply);

        // 5. Binary transfer mode (`TYPE I`).
        let type_reply = conn
            .send_command("TYPE I", options.read_timeout, controls)
            .await?;
        log_ftp_server_response(options, stderr, &type_reply);
        if !type_reply.is_positive() {
            return Err(classify_control_failure(
                &type_reply,
                "failed to set binary transfer mode (TYPE I)",
            ));
        }

        // 6. Navigate directory segments via `CWD`.
        for segment in dir_segments {
            validate_ftp_arg(segment)?;
            let cwd_reply = conn
                .send_command(&format!("CWD {segment}"), options.read_timeout, controls)
                .await?;
            log_ftp_server_response(options, stderr, &cwd_reply);
            if !cwd_reply.is_positive() {
                return Err(classify_control_failure(
                    &cwd_reply,
                    &format!("No such directory '{segment}'"),
                ));
            }
        }

        Ok(conn)
    }

    async fn upgrade_control_to_tls(
        &mut self,
        timeout: Option<Duration>,
        controls: &DownloadControls,
    ) -> Result<(), RwgetError> {
        let tls_cfg = self.tls_config.as_ref().ok_or_else(|| {
            RwgetError::new(
                WgetExitCode::SslVerifyError,
                "rwget: TLS configuration missing for FTPS connection",
            )
        })?;
        // Never carry plaintext buffered bytes across a STARTTLS / AUTH TLS boundary.
        self.read_buf.clear();

        let plain_tcp = match self.stream.take() {
            Some(FtpStream::Plain(tcp)) => tcp,
            Some(FtpStream::Tls(tls)) => {
                self.stream = Some(FtpStream::Tls(tls));
                return Ok(());
            }
            None => {
                return Err(RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::TransientNetwork,
                    "rwget: FTP control connection already closed",
                ));
            }
        };

        let server_name = make_tls_server_name(&self.host_for_tls)?;
        let connector = TlsConnector::from(Arc::clone(tls_cfg));
        let tls_stream = await_io_with_timeout(
            connector.connect(server_name, plain_tcp),
            timeout,
            &controls.cancel,
        )
        .await?;
        self.stream = Some(FtpStream::Tls(Box::new(tls_stream)));
        self.using_control_tls = true;
        Ok(())
    }

    async fn send_command(
        &mut self,
        cmd: &str,
        timeout: Option<Duration>,
        controls: &DownloadControls,
    ) -> Result<FtpReply, RwgetError> {
        if cmd.contains('\r') || cmd.contains('\n') || cmd.contains('\0') {
            return Err(RwgetError::new(
                WgetExitCode::ProtocolError,
                "rwget: refused FTP command containing control characters",
            ));
        }
        let wire = format!("{cmd}\r\n");
        let stream = self.stream.as_mut().ok_or_else(|| {
            RwgetError::with_detail(
                WgetExitCode::NetworkError,
                ErrorDetail::TransientNetwork,
                "rwget: FTP control connection closed",
            )
        })?;
        stream
            .write_all_flush(wire.as_bytes(), timeout, &controls.cancel)
            .await?;
        self.read_reply(timeout, controls).await
    }

    async fn read_reply(
        &mut self,
        timeout: Option<Duration>,
        controls: &DownloadControls,
    ) -> Result<FtpReply, RwgetError> {
        let first_line = self.read_line(timeout, controls).await?;
        let Some(code) = parse_reply_code(&first_line) else {
            return Err(RwgetError::with_detail(
                WgetExitCode::NetworkError,
                ErrorDetail::TransientNetwork,
                format!("rwget: malformed FTP control response '{first_line}'"),
            ));
        };

        let mut lines = vec![first_line.clone()];
        let is_multiline = first_line.as_bytes().get(3) == Some(&b'-');
        if is_multiline {
            let expected_prefix = format!("{code:03}");
            loop {
                if lines.len() >= MAX_CONTROL_REPLY_LINES {
                    return Err(RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        ErrorDetail::TransientNetwork,
                        "rwget: FTP multi-line response exceeded maximum line count",
                    ));
                }
                let next_line = self.read_line(timeout, controls).await?;
                let terminates = next_line.starts_with(&expected_prefix)
                    && matches!(next_line.as_bytes().get(3), None | Some(&b' '));
                lines.push(next_line);
                if terminates {
                    break;
                }
            }
        }

        Ok(FtpReply { code, lines })
    }

    async fn read_line(
        &mut self,
        timeout: Option<Duration>,
        controls: &DownloadControls,
    ) -> Result<String, RwgetError> {
        loop {
            if let Some(nl_pos) = self.read_buf.iter().position(|&b| b == b'\n') {
                let mut line_bytes: Vec<u8> = self.read_buf.drain(..=nl_pos).collect();
                if line_bytes.ends_with(b"\n") {
                    line_bytes.pop();
                }
                if line_bytes.ends_with(b"\r") {
                    line_bytes.pop();
                }
                return Ok(String::from_utf8_lossy(&line_bytes).into_owned());
            }

            if self.read_buf.len() >= MAX_CONTROL_LINE_BYTES {
                return Err(RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::TransientNetwork,
                    "rwget: FTP control line exceeded maximum length",
                ));
            }

            let stream = self.stream.as_mut().ok_or_else(|| {
                RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::TransientNetwork,
                    "rwget: FTP control connection closed",
                )
            })?;
            let mut chunk = [0u8; 1024];
            let n = stream
                .read_chunk(&mut chunk, timeout, &controls.cancel)
                .await?;
            if n == 0 {
                return Err(RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::TransientNetwork,
                    "rwget: FTP control connection closed unexpectedly",
                ));
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn probe_size(
        &mut self,
        filename: &str,
        options: &Options,
        controls: &DownloadControls,
    ) -> Result<SizeProbe, RwgetError> {
        validate_ftp_arg(filename)?;
        let reply = self
            .send_command(&format!("SIZE {filename}"), options.read_timeout, controls)
            .await?;
        if reply.code == 213 {
            let text = reply.first_line();
            let size_str = text.get(3..).unwrap_or("").trim();
            if let Ok(size) = size_str.parse::<u64>() {
                return Ok(SizeProbe::Found(size));
            }
            return Ok(SizeProbe::Unsupported);
        }
        if reply.code == 550 {
            return Ok(SizeProbe::NotFound);
        }
        Ok(SizeProbe::Unsupported)
    }

    async fn probe_mdtm(
        &mut self,
        remote_file: &str,
        options: &Options,
        controls: &DownloadControls,
    ) -> Result<MdtmProbe, RwgetError> {
        validate_ftp_arg(remote_file)?;
        let reply = self
            .send_command(
                &format!("MDTM {remote_file}"),
                options.read_timeout,
                controls,
            )
            .await?;
        if reply.code == 213 {
            if let Some(ts) = parse_mdtm_213_reply(reply.first_line()) {
                return Ok(MdtmProbe::Found(ts));
            }
        }
        Ok(MdtmProbe::Unsupported)
    }

    /// Sets up either a passive (`PASV`/`EPSV`) or active (`PORT`/`EPRT`) data channel.
    /// NEVER silently falls back from passive mode to active mode.
    async fn setup_data_channel(
        &mut self,
        options: &Options,
        controls: &DownloadControls,
    ) -> Result<PendingDataChannel, RwgetError> {
        if options.passive_ftp {
            let data_addr = if self.peer_addr.is_ipv6() {
                self.negotiate_epsv(options, controls).await?
            } else {
                let pasv_reply = self
                    .send_command("PASV", options.read_timeout, controls)
                    .await?;
                if pasv_reply.code == 227 {
                    parse_pasv_response(pasv_reply.first_line())?
                } else if matches!(pasv_reply.code, 500 | 502 | 522) {
                    // Passive fallback from PASV to EPSV (still passive, never active PORT!).
                    self.negotiate_epsv(options, controls).await?
                } else {
                    return Err(RwgetError::new(
                        WgetExitCode::ServerError,
                        format!("rwget: Passive FTP (PASV) failed ({}).", pasv_reply.code),
                    ));
                }
            };

            let tcp = connect_tcp_addr_bound(
                data_addr,
                self.local_bind_ip,
                options.connect_timeout,
                &controls.cancel,
            )
            .await?;
            Ok(PendingDataChannel::Passive(tcp))
        } else {
            let bind_addr = SocketAddr::new(self.local_addr.ip(), 0);
            let listener = TcpListener::bind(bind_addr).await.map_err(|err| {
                RwgetError::new(
                    WgetExitCode::ServerError,
                    format!("rwget: Failed to bind local active FTP data port: {err}"),
                )
            })?;
            let listen_addr = listener.local_addr().map_err(|err| {
                RwgetError::new(
                    WgetExitCode::ServerError,
                    format!("rwget: Failed to inspect local active FTP data port: {err}"),
                )
            })?;

            let cmd = match listen_addr.ip() {
                IpAddr::V4(v4) => {
                    let [a, b, c, d] = v4.octets();
                    let p1 = (listen_addr.port() >> 8) as u8;
                    let p2 = (listen_addr.port() & 0xFF) as u8;
                    format!("PORT {a},{b},{c},{d},{p1},{p2}")
                }
                IpAddr::V6(v6) => {
                    format!("EPRT |2|{v6}|{}|", listen_addr.port())
                }
            };

            let reply = self
                .send_command(&cmd, options.read_timeout, controls)
                .await?;
            if !reply.is_positive() {
                return Err(RwgetError::new(
                    WgetExitCode::ServerError,
                    format!("rwget: Active FTP PORT/EPRT rejected ({}).", reply.code),
                ));
            }

            Ok(PendingDataChannel::Active(listener))
        }
    }

    async fn negotiate_epsv(
        &mut self,
        options: &Options,
        controls: &DownloadControls,
    ) -> Result<SocketAddr, RwgetError> {
        let epsv_reply = self
            .send_command("EPSV", options.read_timeout, controls)
            .await?;
        if epsv_reply.code == 229 {
            let port = parse_epsv_response(epsv_reply.first_line())?;
            Ok(SocketAddr::new(self.peer_addr.ip(), port))
        } else {
            Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!("rwget: Passive FTP (EPSV) failed ({}).", epsv_reply.code),
            ))
        }
    }

    /// Accepts the active-mode connection (if applicable) and upgrades the data channel
    /// to TLS using the shared `Arc<rustls::ClientConfig>` when `PROT P` is active.
    async fn complete_data_channel(
        &self,
        pending: PendingDataChannel,
        options: &Options,
        controls: &DownloadControls,
    ) -> Result<FtpStream, RwgetError> {
        let tcp = match pending {
            PendingDataChannel::Passive(stream) => stream,
            PendingDataChannel::Active(listener) => {
                let accept_timeout = options.connect_timeout.or(options.read_timeout);
                let (stream, _peer) =
                    await_io_with_timeout(listener.accept(), accept_timeout, &controls.cancel)
                        .await?;
                stream
            }
        };

        if self.using_data_tls {
            let tls_cfg = self.tls_config.as_ref().ok_or_else(|| {
                RwgetError::new(
                    WgetExitCode::SslVerifyError,
                    "rwget: TLS configuration missing for FTPS data connection",
                )
            })?;
            let server_name = make_tls_server_name(&self.host_for_tls)?;
            let connector = TlsConnector::from(Arc::clone(tls_cfg));
            let tls_timeout = options.connect_timeout.or(options.read_timeout);
            let tls_stream = await_io_with_timeout(
                connector.connect(server_name, tcp),
                tls_timeout,
                &controls.cancel,
            )
            .await?;
            Ok(FtpStream::Tls(Box::new(tls_stream)))
        } else {
            Ok(FtpStream::Plain(tcp))
        }
    }

    async fn fetch_listing_bytes(
        &mut self,
        options: &Options,
        controls: &DownloadControls,
    ) -> Result<Vec<u8>, RwgetError> {
        let pending = self.setup_data_channel(options, controls).await?;
        let list_reply = self
            .send_command("LIST", options.read_timeout, controls)
            .await?;
        if !list_reply.is_preliminary() {
            return Err(classify_control_failure(
                &list_reply,
                "failed to retrieve FTP directory listing",
            ));
        }

        let mut data_stream = self
            .complete_data_channel(pending, options, controls)
            .await?;
        let mut listing = Vec::new();
        let mut buf = vec![0u8; DATA_READ_BUF_SIZE];
        let mut limiter = RateLimiter::new(options.limit_rate, controls.clock.now());

        loop {
            let n = data_stream
                .read_chunk(&mut buf, options.read_timeout, &controls.cancel)
                .await?;
            if n == 0 {
                break;
            }
            if listing.len().saturating_add(n) > MAX_LISTING_BYTES {
                return Err(RwgetError::new(
                    WgetExitCode::ProtocolError,
                    "rwget: FTP directory listing exceeded maximum supported size",
                ));
            }
            listing.extend_from_slice(&buf[..n]);
            limiter
                .throttle(n as u64, controls.clock.as_ref(), &controls.cancel)
                .await?;
        }

        data_stream.shutdown_best_effort().await;
        drop(data_stream);

        let done_reply = self.read_reply(options.read_timeout, controls).await?;
        if !done_reply.is_positive() {
            return Err(classify_transfer_completion_failure(
                &done_reply,
                self.using_control_tls,
            ));
        }

        Ok(listing)
    }

    async fn quit_best_effort(&mut self) {
        if let Some(stream) = self.stream.as_mut() {
            let _ = tokio::time::timeout(QUIT_TIMEOUT, async {
                let _ = stream
                    .write_all_flush(b"QUIT\r\n", Some(QUIT_TIMEOUT), &CancellationToken::new())
                    .await;
                stream.shutdown_best_effort().await;
            })
            .await;
        }
        self.stream = None;
    }

    async fn close_best_effort(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            stream.shutdown_best_effort().await;
        }
    }
}

// ===========================================================================
// Direct FTP / FTPS Dispatch (Single File, Directory Listing, Glob)
// ===========================================================================

enum FtpTargetMode {
    DirectoryListing,
    Glob { pattern: String },
    SingleFile { filename: String },
}

/// A complete resume target is checked before cleanup, unlike a file skipped by `-nc` or `-N`.
enum FtpOutcome {
    Standard(DownloadOutcome),
    AlreadyChecked(DownloadOutcome),
}

#[allow(clippy::too_many_arguments)]
async fn download_ftp_direct<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    hint: Option<&FtpListingHint>,
    effective_cwd: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<FtpOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    let (dir_segments, raw_filename, decoded_filename) = match split_ftp_url_path(&initial_url) {
        Ok(parts) => parts,
        Err(err) => {
            log_error(options.verbosity, stderr, &err);
            return Err(err);
        }
    };

    let mode = if raw_filename.is_empty() {
        FtpTargetMode::DirectoryListing
    } else if options.glob && has_glob_wildcard(&raw_filename) {
        FtpTargetMode::Glob {
            pattern: decoded_filename,
        }
    } else {
        FtpTargetMode::SingleFile {
            filename: decoded_filename,
        }
    };

    match mode {
        FtpTargetMode::DirectoryListing => {
            let outcome = Box::pin(download_ftp_directory_listing(
                client,
                options,
                initial_url,
                &dir_segments,
                effective_cwd,
                controls,
                session.warc.as_mut(),
                stdout,
                stderr,
            ))
            .await?;
            Ok(FtpOutcome::Standard(outcome))
        }
        FtpTargetMode::Glob { pattern } => {
            let outcome = Box::pin(download_ftp_glob(
                client,
                options,
                initial_url,
                &dir_segments,
                &pattern,
                effective_cwd,
                controls,
                session,
                stdout,
                stderr,
            ))
            .await?;
            Ok(FtpOutcome::Standard(outcome))
        }
        FtpTargetMode::SingleFile { filename } => {
            Box::pin(download_ftp_single_file(
                client,
                options,
                initial_url,
                &dir_segments,
                &filename,
                hint,
                effective_cwd,
                controls,
                session.warc.as_mut(),
                stdout,
                stderr,
            ))
            .await
        }
    }
}

// ===========================================================================
// Partial Transfer & Sidecar Resume State (reusing `resume.rs` & `output.rs`)
// ===========================================================================

enum FtpFileBacking {
    None,
    OnDiskSidecar {
        part_path: PathBuf,
        state_path: PathBuf,
        // Keep the writer locked across retries until the final state is saved.
        writer: Option<PartFile>,
    },
    OnDiskExistingTarget {
        target_path: PathBuf,
    },
    InMemoryStaged(StagedFile),
}

struct FtpPartialState {
    backing: FtpFileBacking,
    /// Remote byte offset where local output byte 0 begins (`options.start_pos` for
    /// `--start-pos`, `0` otherwise).
    remote_base_offset: u64,
    /// Local payload bytes written into `backing`.
    bytes_written: u64,
    /// Full remote resource total length (NOT slice length).
    expected_total: Option<u64>,
    validator: ResourceValidator,
}

impl FtpPartialState {
    fn fresh() -> Self {
        Self {
            backing: FtpFileBacking::None,
            remote_base_offset: 0,
            bytes_written: 0,
            expected_total: None,
            validator: ResourceValidator::default(),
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

fn init_ftp_partial_state(output_plan: &OutputPlan, initial_url: &Url) -> FtpPartialState {
    match output_plan {
        OutputPlan::ResumeFile { target_path, .. } => {
            match inspect_resume_source(target_path, initial_url) {
                ResumeOrigin::Sidecar {
                    part_path,
                    state_path,
                    bytes_written,
                    validator,
                    expected_total,
                } => FtpPartialState {
                    backing: FtpFileBacking::OnDiskSidecar {
                        part_path,
                        state_path,
                        writer: None,
                    },
                    remote_base_offset: 0,
                    bytes_written,
                    expected_total,
                    validator,
                },
                ResumeOrigin::ExistingTarget {
                    target_path,
                    bytes_written,
                } => FtpPartialState {
                    backing: FtpFileBacking::OnDiskExistingTarget { target_path },
                    remote_base_offset: 0,
                    bytes_written,
                    expected_total: None,
                    validator: ResourceValidator::default(),
                },
                ResumeOrigin::Fresh => FtpPartialState::fresh(),
            }
        }
        _ => FtpPartialState::fresh(),
    }
}

/// Remembers an earlier run's progress so that a `--sha256` mismatch can restore it.
fn earlier_ftp_progress(
    options: &Options,
    initial_url: &Url,
    partial: &FtpPartialState,
) -> Option<EarlierProgress> {
    match &partial.backing {
        FtpFileBacking::OnDiskSidecar {
            part_path,
            state_path,
            ..
        } if options.expected_sha256.is_some() => Some(EarlierProgress::new(
            part_path,
            state_path,
            partial.resume_state(initial_url),
        )),
        _ => None,
    }
}

fn note_ftp_progress(earlier: &mut Option<EarlierProgress>, partial: &FtpPartialState) {
    if let (Some(earlier), FtpFileBacking::OnDiskSidecar { .. }) = (earlier, &partial.backing) {
        earlier.note_length(partial.bytes_written);
    }
}

fn finalize_failed_ftp_partial(
    output_plan: &OutputPlan,
    initial_url: &Url,
    partial: FtpPartialState,
    earlier: Option<EarlierProgress>,
    err: &RwgetError,
) -> Result<(), RwgetError> {
    if err.detail() == ErrorDetail::ChecksumMismatch {
        // Nothing this command received may survive, not even from earlier attempts.
        drop(partial);
        return earlier.map_or(Ok(()), |earlier| earlier.restore());
    }
    if let OutputPlan::ResumeFile { target_path, .. } = output_plan {
        if partial.bytes_written > 0 {
            let state = partial.resume_state(initial_url);
            match partial.backing {
                FtpFileBacking::InMemoryStaged(staged) => {
                    staged.persist_resume(
                        &sidecar_part_path(target_path),
                        &sidecar_state_path(target_path),
                        &state,
                    )?;
                }
                FtpFileBacking::OnDiskSidecar {
                    state_path,
                    writer: Some(mut writer),
                    ..
                } => {
                    writer.flush_partial()?;
                    save_resume_state_atomic(&state_path, &state)?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

enum ActiveFileSink {
    Staged(StagedFile),
    Part {
        file: PartFile,
        part_path: PathBuf,
        state_path: PathBuf,
    },
}

impl ActiveFileSink {
    /// Records `-c` progress periodically; no-op for other output plans.
    fn enable_checkpoint(
        &mut self,
        options: &Options,
        output_plan: &OutputPlan,
        initial_url: &Url,
        bytes_written: u64,
        expected_total: Option<u64>,
        validator: ResourceValidator,
    ) {
        let OutputPlan::ResumeFile { target_path, .. } = output_plan else {
            return;
        };
        let checkpoint = ResumeCheckpoint::new(
            target_path,
            initial_url,
            bytes_written,
            expected_total,
            validator,
        )
        .keeping_existing(options.expected_sha256.is_some());
        match self {
            Self::Staged(staged) => staged.enable_checkpoint(checkpoint),
            Self::Part { file, .. } => file.enable_checkpoint(checkpoint),
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), RwgetError> {
        let res = match self {
            Self::Staged(s) => s.write_all(buf),
            Self::Part { file, .. } => file.write_all(buf),
        };
        res.map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: Failed writing FTP output file: {err}"),
            )
        })
    }

    fn flush(&mut self) -> Result<(), RwgetError> {
        let res = match self {
            Self::Staged(s) => s.flush(),
            Self::Part { file, .. } => file.flush(),
        };
        res.map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: Failed flushing FTP output file: {err}"),
            )
        })
    }

    fn abort_over_delivery(self, original_len: u64) {
        match self {
            Self::Staged(staged) => {
                // Dropping uncommitted `StagedFile` removes the sibling temp file.
                drop(staged);
            }
            Self::Part { file, .. } => {
                // Truncate `<target>.rwget.part` back to its exact pre-transfer length so
                // an over-delivering server never corrupts the saved sidecar.
                file.truncate_and_close(original_len);
            }
        }
    }

    fn preserve_into_partial(
        mut self,
        partial: &mut FtpPartialState,
        remote_base_offset: u64,
        bytes_written: u64,
        expected_total: Option<u64>,
        validator: ResourceValidator,
    ) {
        let _ = self.flush();
        match self {
            Self::Staged(staged) => {
                *partial = FtpPartialState {
                    backing: FtpFileBacking::InMemoryStaged(staged),
                    remote_base_offset,
                    bytes_written,
                    expected_total,
                    validator,
                };
            }
            Self::Part {
                file,
                part_path,
                state_path,
            } => {
                *partial = FtpPartialState {
                    backing: FtpFileBacking::OnDiskSidecar {
                        part_path,
                        state_path,
                        writer: Some(file),
                    },
                    remote_base_offset,
                    bytes_written,
                    expected_total,
                    validator,
                };
            }
        }
    }

    /// Checks the finished file against `--sha256` before it may be committed.
    ///
    /// Rejected content is discarded, and an on-disk partial file returns to the state
    /// recorded in `partial`. After any other failure the complete transfer described by the
    /// remaining arguments is kept as progress.
    #[allow(clippy::too_many_arguments)]
    async fn verified(
        mut self,
        options: &Options,
        controls: &DownloadControls,
        initial_url: &Url,
        partial: &mut FtpPartialState,
        remote_base_offset: u64,
        bytes_written: u64,
        expected_total: Option<u64>,
        validator: ResourceValidator,
    ) -> Result<Self, RwgetError> {
        let expected = options.expected_sha256;
        let verdict = match &mut self {
            Self::Staged(staged) => staged.verify_sha256(expected, &controls.cancel).await,
            Self::Part { file, .. } => file.verify_sha256(expected, &controls.cancel).await,
        };
        let Err(err) = verdict else {
            return Ok(self);
        };
        if err.detail() == ErrorDetail::ChecksumMismatch {
            let before = partial.resume_state(initial_url);
            *partial = FtpPartialState::fresh();
            if let Self::Part {
                file, state_path, ..
            } = self
            {
                file.restore(&state_path, &before)?;
            }
        } else {
            self.preserve_into_partial(
                partial,
                remote_base_offset,
                bytes_written,
                expected_total,
                validator,
            );
        }
        Err(err)
    }

    fn commit(
        self,
        output_plan: &OutputPlan,
        options: &Options,
        mtime: Option<SystemTime>,
    ) -> Result<PathBuf, RwgetError> {
        match (self, output_plan) {
            (
                Self::Part {
                    file, state_path, ..
                },
                OutputPlan::ResumeFile { target_path, .. },
            ) => {
                let committed = file.commit_replace_with_options(
                    target_path,
                    options.backups,
                    options.unlink,
                    mtime,
                )?;
                let _ = fs::remove_file(state_path);
                Ok(committed)
            }
            (Self::Staged(staged), OutputPlan::OverwriteFile { target_path, .. }) => staged
                .commit_replace_with_options(target_path, options.backups, options.unlink, mtime),
            (Self::Staged(staged), OutputPlan::ResumeFile { target_path, .. }) => {
                let committed = staged.commit_replace_with_options(
                    target_path,
                    options.backups,
                    options.unlink,
                    mtime,
                )?;
                remove_sidecar_files(target_path);
                Ok(committed)
            }
            (
                Self::Staged(staged),
                OutputPlan::UniqueFile {
                    target_dir,
                    base_name,
                    ..
                },
            ) => staged.commit_unique_with_mtime(target_dir, base_name, mtime),
            _ => Err(RwgetError::new(
                WgetExitCode::FileIoError,
                "rwget: internal mismatch committing FTP output file",
            )),
        }
    }
}

fn open_file_sink(
    output_plan: &OutputPlan,
    initial_url: &Url,
    partial: &mut FtpPartialState,
    resuming_from: u64,
) -> Result<ActiveFileSink, RwgetError> {
    let (target_dir, create_dir) = match output_plan {
        OutputPlan::OverwriteFile {
            target_dir,
            create_dir,
            ..
        }
        | OutputPlan::ResumeFile {
            target_dir,
            create_dir,
            ..
        }
        | OutputPlan::UniqueFile {
            target_dir,
            create_dir,
            ..
        } => (target_dir.as_path(), *create_dir),
        _ => {
            return Err(RwgetError::new(
                WgetExitCode::FileIoError,
                "rwget: cannot open file sink for non-file output plan",
            ));
        }
    };

    if resuming_from == 0 {
        let staged = StagedFile::open(target_dir, create_dir)?;
        return Ok(ActiveFileSink::Staged(staged));
    }

    let backing = std::mem::replace(&mut partial.backing, FtpFileBacking::None);
    match backing {
        FtpFileBacking::OnDiskSidecar {
            part_path,
            state_path,
            writer,
        } => {
            let file = match writer {
                Some(file) => file,
                None => PartFile::open_verified(
                    &part_path,
                    &state_path,
                    &partial.resume_state(initial_url),
                )?,
            };
            Ok(ActiveFileSink::Part {
                file,
                part_path,
                state_path,
            })
        }
        FtpFileBacking::OnDiskExistingTarget { target_path } => {
            let staged =
                StagedFile::open_seeded_from(target_dir, create_dir, &target_path, resuming_from)?;
            Ok(ActiveFileSink::Staged(staged))
        }
        FtpFileBacking::InMemoryStaged(staged) => Ok(ActiveFileSink::Staged(staged)),
        FtpFileBacking::None => {
            let staged = StagedFile::open(target_dir, create_dir)?;
            Ok(ActiveFileSink::Staged(staged))
        }
    }
}

/// Commits a file that already has its full size, after checking it against `--sha256`.
///
/// Also returns whether the file is an existing target that was left in place.
async fn commit_already_complete_partial(
    output_plan: &OutputPlan,
    initial_url: &Url,
    options: &Options,
    controls: &DownloadControls,
    partial: &mut FtpPartialState,
    mtime: Option<SystemTime>,
) -> Result<(PathBuf, bool), RwgetError> {
    let backing = std::mem::replace(&mut partial.backing, FtpFileBacking::None);
    let sink = match backing {
        FtpFileBacking::InMemoryStaged(staged) => ActiveFileSink::Staged(staged),
        FtpFileBacking::OnDiskSidecar {
            part_path,
            state_path,
            writer,
        } => {
            let file = match writer {
                Some(file) => file,
                None => PartFile::open_verified(
                    &part_path,
                    &state_path,
                    &partial.resume_state(initial_url),
                )?,
            };
            ActiveFileSink::Part {
                file,
                part_path,
                state_path,
            }
        }
        FtpFileBacking::OnDiskExistingTarget { target_path } => {
            if let Some(expected) = options.expected_sha256 {
                checksum::verify_saved_file(&target_path, expected, &controls.cancel).await?;
            }
            remove_sidecar_files(&target_path);
            return Ok((target_path, true));
        }
        FtpFileBacking::None => {
            return match output_plan {
                OutputPlan::ResumeFile { target_path, .. }
                | OutputPlan::OverwriteFile { target_path, .. } => {
                    if let Some(expected) = options.expected_sha256 {
                        checksum::verify_saved_file(target_path, expected, &controls.cancel)
                            .await?;
                    }
                    Ok((target_path.clone(), false))
                }
                _ => Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    "rwget: cannot commit already-complete file without target path",
                )),
            };
        }
    };
    let (base, written, total, validator) = (
        partial.remote_base_offset,
        partial.bytes_written,
        partial.expected_total,
        partial.validator.clone(),
    );
    let sink = sink
        .verified(
            options,
            controls,
            initial_url,
            partial,
            base,
            written,
            total,
            validator,
        )
        .await?;
    Ok((sink.commit(output_plan, options, mtime)?, false))
}

// ===========================================================================
// Single File FTP/FTPS Download
// ===========================================================================

#[allow(clippy::too_many_arguments)]
async fn download_ftp_single_file<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    dir_segments: &[String],
    filename: &str,
    hint: Option<&FtpListingHint>,
    effective_cwd: &Path,
    controls: &DownloadControls,
    mut warc: Option<&mut WarcWriter>,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<FtpOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    let output_plan = match plan_output(options, &initial_url, effective_cwd) {
        Ok(plan) => plan,
        Err(err) => {
            log_error(options.verbosity, stderr, &err);
            return Err(err);
        }
    };

    if let OutputPlan::SkipExisting { path, display_name } = output_plan {
        if options.verbosity == Verbosity::Verbose {
            let _ = writeln!(
                stderr,
                "File '{display_name}' already there; not retrieving."
            );
        }
        return Ok(FtpOutcome::Standard(DownloadOutcome {
            initial_url: initial_url.clone(),
            final_url: initial_url,
            redirects_followed: 0,
            status: None,
            bytes_written: 0,
            saved_path: Some(path),
            skipped_existing: true,
            content_type: None,
        }));
    }

    let policy = RetryPolicy::from_options(options);
    let mut partial = init_ftp_partial_state(&output_plan, &initial_url);
    let mut earlier = earlier_ftp_progress(options, &initial_url, &partial);
    let mut stdout_bytes_emitted = false;
    let mut attempt: usize = 0;

    let result = loop {
        if controls.cancel.is_cancelled() {
            break Err(cancelled_error());
        }

        attempt = attempt.saturating_add(1);
        let safe_url = sanitize_url_for_log(&initial_url);
        if options.verbosity == Verbosity::Verbose {
            if attempt > 1 {
                let _ = writeln!(stderr, "--  {safe_url}  (try:{attempt:2})");
            } else {
                let _ = writeln!(stderr, "--  {safe_url}");
            }
        }

        let attempt_res = execute_ftp_single_file_attempt(
            client,
            options,
            &initial_url,
            dir_segments,
            filename,
            hint,
            &output_plan,
            &mut partial,
            &mut stdout_bytes_emitted,
            effective_cwd,
            controls,
            warc.as_deref_mut(),
            stdout,
            stderr,
        )
        .await;

        match attempt_res {
            Ok(outcome) => break Ok(outcome),
            Err(err) => {
                note_ftp_progress(&mut earlier, &partial);
                if !policy.should_retry(&err, attempt, stdout_bytes_emitted) {
                    break Err(err);
                }
                let backoff = policy.backoff_for_failed_attempt(attempt);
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
            if let Err(persist_err) =
                finalize_failed_ftp_partial(&output_plan, &initial_url, partial, earlier, &err)
            {
                log_error(options.verbosity, stderr, &persist_err);
                return Err(persist_err);
            }
            log_error(options.verbosity, stderr, &err);
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_ftp_single_file_attempt<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: &Url,
    dir_segments: &[String],
    filename: &str,
    hint: Option<&FtpListingHint>,
    output_plan: &OutputPlan,
    partial: &mut FtpPartialState,
    stdout_bytes_emitted: &mut bool,
    effective_cwd: &Path,
    controls: &DownloadControls,
    warc: Option<&mut WarcWriter>,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<FtpOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    validate_ftp_arg(filename)?;
    let mut conn = FtpControlConn::connect_and_login(
        client,
        options,
        initial_url,
        dir_segments,
        controls,
        stderr,
    )
    .await?;

    // `--spider` mode: probe existence via SIZE, falling back to LIST if SIZE unsupported.
    if matches!(output_plan, OutputPlan::Discard) {
        let probe = conn.probe_size(filename, options, controls).await?;
        let exists = match probe {
            SizeProbe::Found(_) => true,
            SizeProbe::NotFound => false,
            SizeProbe::Unsupported => {
                let raw_list = conn.fetch_listing_bytes(options, controls).await?;
                let entries = parse_listing_at(&raw_list, controls.wall_clock.now());
                entries.iter().any(|e| e.name == filename)
            }
        };
        conn.quit_best_effort().await;
        if exists {
            if options.verbosity == Verbosity::Verbose {
                let _ = writeln!(stderr, "Remote file exists.");
            }
            return Ok(FtpOutcome::Standard(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: initial_url.clone(),
                redirects_followed: 0,
                status: None,
                bytes_written: 0,
                saved_path: None,
                skipped_existing: false,
                content_type: None,
            }));
        }
        return Err(RwgetError::new(
            WgetExitCode::ServerError,
            format!("rwget: No such file '{filename}'."),
        ));
    }

    let is_file_plan = matches!(
        output_plan,
        OutputPlan::OverwriteFile { .. }
            | OutputPlan::ResumeFile { .. }
            | OutputPlan::UniqueFile { .. }
    );

    let mut mode_bits = hint.and_then(|h| h.permissions);

    // Optional `SIZE` check (used for `-N` timestamp comparison, `-c` already-complete check,
    // and truncation detection), falling back to caller-supplied `LIST` hint size.
    let mut remote_size = match conn.probe_size(filename, options, controls).await? {
        SizeProbe::Found(sz) => Some(sz),
        SizeProbe::NotFound | SizeProbe::Unsupported => None,
    };
    if remote_size.is_none() {
        remote_size = hint.and_then(|h| h.size);
    }

    // Control-channel `MDTM` probe (0 extra connections, 0 extra data channels) when
    // `-N` timestamping, `--use-server-timestamps`, `-c`, retries, or resume state are active.
    let need_mdtm = is_file_plan
        && (options.timestamping
            || options.use_server_timestamps
            || options.continue_download
            || partial.bytes_written > 0
            || options.tries != 1);
    let mut remote_mtime: Option<SystemTime> = if need_mdtm {
        match conn.probe_mdtm(filename, options, controls).await? {
            MdtmProbe::Found(ts) => Some(ts),
            MdtmProbe::Unsupported => hint.and_then(|h| h.timestamp.map(|t| t.system_time)),
        }
    } else {
        None
    };

    // Fetch directory `LIST` at most once when caller did NOT already supply `hint` and we
    // still need size or modification time for timestamping, or
    // `--preserve-permissions`. NEVER runs on plain non-`-N`, non-`--preserve-permissions`
    // single-file downloads so data-channel counts stay exact!
    let need_list_for_ts = is_file_plan
        && options.timestamping
        && !options.spider
        && options.output_document.is_none()
        && (remote_mtime.is_none() || remote_size.is_none())
        && hint.is_none();
    let need_list_for_perms =
        is_file_plan && options.preserve_permissions && mode_bits.is_none() && hint.is_none();
    if need_list_for_ts || need_list_for_perms {
        if let Ok(raw_list) = conn.fetch_listing_bytes(options, controls).await {
            let entries = parse_listing_at(&raw_list, controls.wall_clock.now());
            let matched = entries.iter().find(|e| e.name == filename).or_else(|| {
                if options.ignore_case {
                    entries
                        .iter()
                        .find(|e| e.name.eq_ignore_ascii_case(filename))
                } else {
                    None
                }
            });
            if let Some(entry) = matched {
                // Only adopt `LIST` size/timestamp for regular files — NEVER adopt a symlink
                // entry's own inode size/timestamp as if it were the symlink target's metadata!
                if entry.entry_type == FtpEntryType::File {
                    if remote_mtime.is_none() {
                        remote_mtime = entry.parsed_timestamp.map(|t| t.system_time);
                    }
                    if remote_size.is_none() {
                        remote_size = entry.size;
                    }
                }
                if mode_bits.is_none() {
                    mode_bits = entry.permissions;
                }
            }
        }
    }

    let commit_mtime = if options.use_server_timestamps {
        remote_mtime
    } else {
        None
    };

    // `-N` / `-m` timestamp comparison: MUST run BEFORE `-c` (`partial.bytes_written > 0`)
    // and BEFORE `setup_data_channel` / `RETR` so stale local files are never falsely
    // skipped or spliced under `-m -c`, and up-to-date local files never trigger `RETR`!
    if is_file_plan && options.timestamping && !options.spider && options.output_document.is_none()
    {
        if let Some((local_path, local_mtime, local_len)) = existing_target_metadata(output_plan) {
            let label = display_path_relative(&local_path, effective_cwd);
            if let Some(remote_ts) = remote_mtime {
                let remote_secs = system_time_to_unix_secs(remote_ts);
                let local_secs = system_time_to_unix_secs(local_mtime);
                let size_matches = remote_size == Some(local_len);
                if remote_secs <= local_secs && size_matches {
                    if options.verbosity == Verbosity::Verbose {
                        let _ = writeln!(
                            stderr,
                            "Remote file no newer than local file '{label}' -- not retrieving."
                        );
                    }
                    conn.quit_best_effort().await;
                    return Ok(FtpOutcome::Standard(DownloadOutcome {
                        initial_url: initial_url.clone(),
                        final_url: initial_url.clone(),
                        redirects_followed: 0,
                        status: None,
                        bytes_written: 0,
                        saved_path: Some(local_path),
                        skipped_existing: true,
                        content_type: None,
                    }));
                }

                if options.verbosity == Verbosity::Verbose {
                    if remote_secs > local_secs {
                        let _ = writeln!(
                            stderr,
                            "Remote file is newer than local file '{label}' -- retrieving."
                        );
                    } else {
                        let _ = writeln!(
                            stderr,
                            "The sizes do not match (local {local_len}) -- retrieving."
                        );
                    }
                }
            } else if options.verbosity == Verbosity::Verbose {
                let _ = writeln!(
                    stderr,
                    "Remote timestamp unavailable for '{label}' -- retrieving."
                );
            }
        }

        // Timestamping may reuse a partial download only if it carries identity
        // and size information confirmed by this connection. A pre-existing
        // target has no such validator. SIZE alone cannot establish identity.
        if partial.bytes_written > 0 {
            let confirmed = remote_size.is_some()
                && remote_size == partial.expected_total
                && remote_mtime.is_some_and(|t| {
                    partial.validator.last_modified.as_deref()
                        == Some(httpdate::fmt_http_date(t).as_str())
                });
            if !confirmed {
                *partial = FtpPartialState::fresh();
            }
        }
    }

    if is_file_plan && partial.bytes_written > 0 {
        if let (Some(total), Some(exp)) = (remote_size, partial.expected_total) {
            if total != exp {
                conn.quit_best_effort().await;
                return Err(RwgetError::new(
                    WgetExitCode::ServerError,
                    format!(
                        "rwget: Remote FTP file size changed during resume (expected {exp}, server reported {total}); refusing unsafe resume (original file/state preserved)."
                    ),
                ));
            }
        }
        let mdtm_conflict = matches!(
            (remote_mtime, partial.validator.last_modified.as_deref()),
            (Some(ts), Some(prev_lm)) if httpdate::fmt_http_date(ts) != prev_lm
        );
        if mdtm_conflict {
            let prev_lm = partial.validator.last_modified.as_deref().unwrap_or("");
            let current_lm = remote_mtime
                .map(httpdate::fmt_http_date)
                .unwrap_or_default();
            conn.quit_best_effort().await;
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!(
                    "rwget: Remote FTP file timestamp changed during resume (expected '{prev_lm}', server reported '{current_lm}'); refusing unsafe resume (original file/state preserved)."
                ),
            ));
        }

        if let Some(total) = remote_size {
            let remote_pos = partial.remote_offset();
            if remote_pos > total {
                conn.quit_best_effort().await;
                return Err(RwgetError::new(
                    WgetExitCode::ServerError,
                    format!(
                        "rwget: Local file size ({remote_pos}) exceeds remote FTP file size ({total}); refusing unsafe resume. Remove the local file or retry without -c."
                    ),
                ));
            }
            if remote_pos == total
                && partial.expected_total.is_none_or(|exp| exp == total)
                && !mdtm_conflict
            {
                let written_bytes = partial.bytes_written;
                let (saved_path, was_existing_target) = commit_already_complete_partial(
                    output_plan,
                    initial_url,
                    options,
                    controls,
                    partial,
                    commit_mtime,
                )
                .await?;
                *partial = FtpPartialState::fresh();
                if options.preserve_permissions {
                    if let Some(mode) = mode_bits {
                        apply_preserved_permissions(&saved_path, mode)?;
                    }
                }
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(
                        stderr,
                        "The file is already fully retrieved; nothing to do."
                    );
                }
                conn.quit_best_effort().await;
                return Ok(FtpOutcome::AlreadyChecked(DownloadOutcome {
                    initial_url: initial_url.clone(),
                    final_url: initial_url.clone(),
                    redirects_followed: 0,
                    status: None,
                    bytes_written: if was_existing_target {
                        0
                    } else {
                        written_bytes
                    },
                    saved_path: Some(saved_path),
                    skipped_existing: was_existing_target,
                    content_type: None,
                }));
            }
        }
    }

    let pending = conn.setup_data_channel(options, controls).await?;

    // Send `REST N` if resuming from a verified non-zero byte offset OR `--start-pos=OFFSET`.
    let mut local_resume_offset: u64 = 0;
    let mut active_remote_base: u64 = 0;
    if is_file_plan && partial.bytes_written > 0 {
        let offset = partial.remote_offset();
        if options.verbosity == Verbosity::Verbose {
            let _ = writeln!(stderr, "==> REST {offset} ...");
        }
        let rest_reply = conn
            .send_command(&format!("REST {offset}"), options.read_timeout, controls)
            .await?;
        log_ftp_server_response(options, stderr, &rest_reply);
        if rest_reply.is_intermediate() {
            local_resume_offset = partial.bytes_written;
            active_remote_base = partial.remote_base_offset;
        } else if partial.remote_base_offset > 0 || options.start_pos > 0 {
            conn.quit_best_effort().await;
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!(
                    "rwget: FTP server rejected REST {offset} ({}).",
                    rest_reply.code
                ),
            ));
        } else {
            if options.verbosity == Verbosity::Verbose {
                let _ = writeln!(stderr, "REST failed, starting from scratch.");
            }
            *partial = FtpPartialState::fresh();
            local_resume_offset = 0;
            active_remote_base = 0;
        }
    } else if options.start_pos > 0 {
        let offset = options.start_pos;
        if let Some(total) = remote_size {
            if offset > total {
                conn.quit_best_effort().await;
                return Err(RwgetError::new(
                    WgetExitCode::ServerError,
                    format!(
                        "rwget: --start-pos ({offset}) exceeds remote FTP file size ({total})."
                    ),
                ));
            }
        }
        if options.verbosity == Verbosity::Verbose {
            let _ = writeln!(stderr, "==> REST {offset} ...");
        }
        let rest_reply = conn
            .send_command(&format!("REST {offset}"), options.read_timeout, controls)
            .await?;
        log_ftp_server_response(options, stderr, &rest_reply);
        if rest_reply.is_intermediate() {
            active_remote_base = offset;
            local_resume_offset = 0;
        } else {
            conn.quit_best_effort().await;
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!(
                    "rwget: FTP server rejected REST {offset} ({}).",
                    rest_reply.code
                ),
            ));
        }
    }

    let retr_reply = conn
        .send_command(&format!("RETR {filename}"), options.read_timeout, controls)
        .await?;
    log_ftp_server_response(options, stderr, &retr_reply);
    if !retr_reply.is_preliminary() {
        conn.quit_best_effort().await;
        return Err(classify_control_failure(
            &retr_reply,
            &format!("No such file '{filename}'"),
        ));
    }

    // After REST the optional 150 byte count may describe either the whole
    // file or just this transfer. Never persist an ambiguous count as SIZE.
    let restart = active_remote_base.saturating_add(local_resume_offset);
    let mut transfer_hint = None;
    if remote_size.is_none() {
        if let Some(count) = parse_150_expected_bytes(retr_reply.first_line()) {
            if restart == 0 {
                remote_size = Some(count);
            } else if let Some(total) = partial.expected_total {
                if count != total && total.checked_sub(restart) != Some(count) {
                    drop(pending);
                    conn.close_best_effort().await;
                    return Err(RwgetError::new(
                        WgetExitCode::ServerError,
                        format!(
                            "rwget: Remote FTP file size changed during resume (expected {total}, server reported {count}); refusing unsafe resume (original file/state preserved)."
                        ),
                    ));
                }
                remote_size = Some(total);
            } else {
                transfer_hint = Some(count);
            }
        }
    }
    let max_local_len = remote_size
        .or(partial.expected_total)
        .map(|total| total.saturating_sub(active_remote_base))
        .or_else(|| transfer_hint.map(|n| local_resume_offset.saturating_add(n)));
    let matches_full_size_hint = |written: u64| {
        transfer_hint.is_some_and(|n| n.checked_sub(active_remote_base) == Some(written))
    };

    let mut data_stream = conn
        .complete_data_channel(pending, options, controls)
        .await?;

    let mut limiter = RateLimiter::new(options.limit_rate, controls.clock.now());
    let mut buf = vec![0u8; DATA_READ_BUF_SIZE];
    // For resumed/retried file downloads (`local_resume_offset > 0`), we archive the complete
    // committed `saved_path` directly via `write_resource_from_file` after commit rather than
    // capturing only the final `REST` tail slice into a temp file.
    let need_stream_warc_temp =
        matches!(output_plan, OutputPlan::Stdout) || local_resume_offset == 0;
    let mut warc_temp: Option<WarcTempFile> = if need_stream_warc_temp {
        match warc.as_deref() {
            Some(w) => Some(w.create_temp_file()?),
            None => None,
        }
    } else {
        None
    };

    match output_plan {
        OutputPlan::Stdout => {
            if options.verbosity == Verbosity::Verbose {
                let _ = writeln!(stderr, "Saving to: 'STDOUT'");
            }
            let mut total_written: u64 = 0;
            loop {
                let n = data_stream
                    .read_chunk(&mut buf, options.read_timeout, &controls.cancel)
                    .await?;
                if n == 0 {
                    break;
                }
                if active_remote_base > 0 {
                    if let Some(exp) = max_local_len {
                        if total_written.saturating_add(n as u64) > exp {
                            let got = total_written.saturating_add(n as u64);
                            data_stream.shutdown_best_effort().await;
                            drop(data_stream);
                            conn.close_best_effort().await;
                            return Err(RwgetError::new(
                                WgetExitCode::ServerError,
                                format!(
                                    "rwget: FTP server over-delivered after REST {active_remote_base} (received at least {got} bytes, expected at most {exp})."
                                ),
                            ));
                        }
                    }
                }
                if let Some(wt) = warc_temp.as_mut() {
                    wt.write_all(&buf[..n]).map_err(|err| {
                        RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!("rwget: Failed writing WARC temp file: {err}"),
                        )
                    })?;
                }
                stdout.write_all(&buf[..n]).map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: Failed writing FTP stream to stdout: {err}"),
                    )
                })?;
                *stdout_bytes_emitted = true;
                total_written = total_written.saturating_add(n as u64);
                limiter
                    .throttle(n as u64, controls.clock.as_ref(), &controls.cancel)
                    .await?;
            }
            stdout.flush().map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: Failed flushing stdout: {err}"),
                )
            })?;
            data_stream.shutdown_best_effort().await;
            drop(data_stream);

            let done_reply = conn.read_reply(options.read_timeout, controls).await?;
            log_ftp_server_response(options, stderr, &done_reply);
            if !done_reply.is_positive() {
                return Err(classify_transfer_completion_failure(
                    &done_reply,
                    conn.using_control_tls,
                ));
            }
            if let Some(exp) = max_local_len {
                if total_written < exp && !matches_full_size_hint(total_written) {
                    return Err(RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        ErrorDetail::TransientNetwork,
                        format!(
                            "rwget: FTP stdout transfer truncated at byte {total_written}/{exp}"
                        ),
                    ));
                }
                if active_remote_base > 0 && total_written > exp {
                    return Err(RwgetError::new(
                        WgetExitCode::ServerError,
                        format!(
                            "rwget: FTP server over-delivered after REST {active_remote_base} (received {total_written} bytes, expected {exp})."
                        ),
                    ));
                }
            }

            let warc_truncated = if active_remote_base > 0 {
                Some(WarcTruncatedReason::Length)
            } else {
                None
            };
            if let (Some(w), Some(mut wt)) = (warc, warc_temp) {
                w.write_resource_from_temp(
                    &sanitize_warc_uri(initial_url),
                    "application/octet-stream",
                    None,
                    &mut wt,
                    warc_truncated,
                    controls.wall_clock.now(),
                )?;
            }

            conn.quit_best_effort().await;
            Ok(FtpOutcome::Standard(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: initial_url.clone(),
                redirects_followed: 0,
                status: None,
                bytes_written: total_written,
                saved_path: None,
                skipped_existing: false,
                content_type: None,
            }))
        }
        OutputPlan::OverwriteFile { .. }
        | OutputPlan::ResumeFile { .. }
        | OutputPlan::UniqueFile { .. } => {
            // Preserve any already-recorded validator via merge semantics (never overwrite!).
            let mut effective_validator = partial.validator.clone();
            if effective_validator.last_modified.is_none() {
                effective_validator.last_modified = remote_mtime.map(httpdate::fmt_http_date);
            }

            let expected_remote_total = remote_size.or(partial.expected_total);
            let used_rest = local_resume_offset > 0 || active_remote_base > 0;
            let mut sink = open_file_sink(output_plan, initial_url, partial, local_resume_offset)?;
            let mut total_local_bytes = local_resume_offset;
            if active_remote_base == 0 {
                sink.enable_checkpoint(
                    options,
                    output_plan,
                    initial_url,
                    local_resume_offset,
                    expected_remote_total,
                    effective_validator.clone(),
                );
            }

            loop {
                let n = match data_stream
                    .read_chunk(&mut buf, options.read_timeout, &controls.cancel)
                    .await
                {
                    Ok(n) => n,
                    Err(err) => {
                        if total_local_bytes > 0 {
                            sink.preserve_into_partial(
                                partial,
                                active_remote_base,
                                total_local_bytes,
                                expected_remote_total,
                                effective_validator.clone(),
                            );
                        } else {
                            *partial = FtpPartialState::fresh();
                        }
                        return Err(err);
                    }
                };
                if n == 0 {
                    break;
                }
                if used_rest {
                    if let Some(exp) = max_local_len {
                        let next_total = total_local_bytes.saturating_add(n as u64);
                        if next_total > exp {
                            sink.abort_over_delivery(local_resume_offset);
                            *partial = FtpPartialState::fresh();
                            data_stream.shutdown_best_effort().await;
                            drop(data_stream);
                            conn.close_best_effort().await;
                            return Err(RwgetError::new(
                                WgetExitCode::ServerError,
                                format!(
                                    "rwget: FTP server over-delivered after REST (received at least {next_total} bytes, expected at most {exp}); refusing corrupted commit."
                                ),
                            ));
                        }
                    }
                }
                // Write to `warc_temp` BEFORE `sink.write_all` and preserve partial state on
                // error so a WARC I/O error never desyncs `.rwget.part` from `.rwget.state`.
                if let Some(wt) = warc_temp.as_mut() {
                    if let Err(err) = wt.write_all(&buf[..n]) {
                        if total_local_bytes > 0 {
                            sink.preserve_into_partial(
                                partial,
                                active_remote_base,
                                total_local_bytes,
                                expected_remote_total,
                                effective_validator.clone(),
                            );
                        } else {
                            *partial = FtpPartialState::fresh();
                        }
                        return Err(RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!("rwget: Failed writing WARC temp file: {err}"),
                        ));
                    }
                }
                if let Err(io_err) = sink.write_all(&buf[..n]) {
                    if total_local_bytes > 0 {
                        sink.preserve_into_partial(
                            partial,
                            active_remote_base,
                            total_local_bytes,
                            expected_remote_total,
                            effective_validator.clone(),
                        );
                    } else {
                        *partial = FtpPartialState::fresh();
                    }
                    return Err(io_err);
                }
                total_local_bytes = total_local_bytes.saturating_add(n as u64);
                if let Err(cancel_err) = limiter
                    .throttle(n as u64, controls.clock.as_ref(), &controls.cancel)
                    .await
                {
                    if total_local_bytes > 0 {
                        sink.preserve_into_partial(
                            partial,
                            active_remote_base,
                            total_local_bytes,
                            expected_remote_total,
                            effective_validator.clone(),
                        );
                    } else {
                        *partial = FtpPartialState::fresh();
                    }
                    return Err(cancel_err);
                }
            }

            if let Err(flush_err) = sink.flush() {
                if total_local_bytes > 0 {
                    sink.preserve_into_partial(
                        partial,
                        active_remote_base,
                        total_local_bytes,
                        expected_remote_total,
                        effective_validator.clone(),
                    );
                } else {
                    *partial = FtpPartialState::fresh();
                }
                return Err(flush_err);
            }
            data_stream.shutdown_best_effort().await;
            drop(data_stream);

            let done_reply = match conn.read_reply(options.read_timeout, controls).await {
                Ok(reply) => reply,
                Err(err) => {
                    if total_local_bytes > 0 {
                        sink.preserve_into_partial(
                            partial,
                            active_remote_base,
                            total_local_bytes,
                            expected_remote_total,
                            effective_validator.clone(),
                        );
                    } else {
                        *partial = FtpPartialState::fresh();
                    }
                    return Err(err);
                }
            };
            log_ftp_server_response(options, stderr, &done_reply);

            if !done_reply.is_positive() {
                if total_local_bytes > 0 {
                    sink.preserve_into_partial(
                        partial,
                        active_remote_base,
                        total_local_bytes,
                        expected_remote_total,
                        effective_validator.clone(),
                    );
                } else {
                    *partial = FtpPartialState::fresh();
                }
                return Err(classify_transfer_completion_failure(
                    &done_reply,
                    conn.using_control_tls,
                ));
            }

            if let Some(exp) = max_local_len {
                if total_local_bytes < exp && !matches_full_size_hint(total_local_bytes) {
                    if total_local_bytes > 0 {
                        sink.preserve_into_partial(
                            partial,
                            active_remote_base,
                            total_local_bytes,
                            expected_remote_total,
                            effective_validator.clone(),
                        );
                    } else {
                        *partial = FtpPartialState::fresh();
                    }
                    return Err(RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        ErrorDetail::TransientNetwork,
                        format!(
                            "rwget: FTP data connection closed prematurely at byte {total_local_bytes}/{exp}"
                        ),
                    ));
                }
                if used_rest && total_local_bytes > exp {
                    sink.abort_over_delivery(local_resume_offset);
                    *partial = FtpPartialState::fresh();
                    conn.close_best_effort().await;
                    return Err(RwgetError::new(
                        WgetExitCode::ServerError,
                        format!(
                            "rwget: FTP server over-delivered after REST (received {total_local_bytes} bytes, expected {exp}); refusing corrupted commit."
                        ),
                    ));
                }
            }

            let sink = sink
                .verified(
                    options,
                    controls,
                    initial_url,
                    partial,
                    active_remote_base,
                    total_local_bytes,
                    expected_remote_total,
                    effective_validator,
                )
                .await?;
            let saved_path = sink.commit(output_plan, options, commit_mtime)?;
            *partial = FtpPartialState::fresh();
            if options.preserve_permissions {
                if let Some(mode) = mode_bits {
                    apply_preserved_permissions(&saved_path, mode)?;
                }
            }

            let warc_truncated = if active_remote_base > 0 {
                Some(WarcTruncatedReason::Length)
            } else {
                None
            };
            if let Some(w) = warc {
                if local_resume_offset > 0 {
                    // Resumed/retried download committed the full file (`0..total`) or full
                    // `--start-pos` slice to `saved_path`; archive it directly so WARC never
                    // stores only the final `REST` tail slice as a complete resource.
                    w.write_resource_from_file(
                        &sanitize_warc_uri(initial_url),
                        "application/octet-stream",
                        None,
                        &saved_path,
                        warc_truncated,
                        controls.wall_clock.now(),
                    )?;
                } else if let Some(mut wt) = warc_temp {
                    w.write_resource_from_temp(
                        &sanitize_warc_uri(initial_url),
                        "application/octet-stream",
                        None,
                        &mut wt,
                        warc_truncated,
                        controls.wall_clock.now(),
                    )?;
                }
            }

            let display_saved = display_path_relative(&saved_path, effective_cwd);
            match options.verbosity {
                Verbosity::Verbose => {
                    let _ = writeln!(stderr, "'{display_saved}' saved [{total_local_bytes}]");
                }
                Verbosity::NoVerbose => {
                    let _ = writeln!(
                        stderr,
                        "{} -> \"{display_saved}\" [{total_local_bytes}]",
                        sanitize_url_for_log(initial_url)
                    );
                }
                Verbosity::Quiet => {}
            }

            conn.quit_best_effort().await;
            Ok(FtpOutcome::Standard(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: initial_url.clone(),
                redirects_followed: 0,
                status: None,
                bytes_written: total_local_bytes,
                saved_path: Some(saved_path),
                skipped_existing: false,
                content_type: None,
            }))
        }
        OutputPlan::Discard | OutputPlan::SkipExisting { .. } => {
            unreachable!("handled before data transfer")
        }
    }
}

// ===========================================================================
// Directory Listing & HTML Index Generation (`ftp://host/dir/`)
// ===========================================================================

#[allow(clippy::too_many_arguments)]
async fn download_ftp_directory_listing<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    dir_segments: &[String],
    effective_cwd: &Path,
    controls: &DownloadControls,
    mut warc: Option<&mut WarcWriter>,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    let output_plan = match plan_output(options, &initial_url, effective_cwd) {
        Ok(plan) => plan,
        Err(err) => {
            log_error(options.verbosity, stderr, &err);
            return Err(err);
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
    let mut attempt: usize = 0;

    let result = loop {
        if controls.cancel.is_cancelled() {
            break Err(cancelled_error());
        }
        attempt = attempt.saturating_add(1);

        let attempt_res = async {
            let mut conn = FtpControlConn::connect_and_login(
                client,
                options,
                &initial_url,
                dir_segments,
                controls,
                stderr,
            )
            .await?;

            if matches!(output_plan, OutputPlan::Discard) {
                conn.quit_best_effort().await;
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(stderr, "Remote directory exists.");
                }
                return Ok(DownloadOutcome {
                    initial_url: initial_url.clone(),
                    final_url: initial_url.clone(),
                    redirects_followed: 0,
                    status: None,
                    bytes_written: 0,
                    saved_path: None,
                    skipped_existing: false,
                    content_type: Some("text/html".to_string()),
                });
            }

            let raw_listing = conn.fetch_listing_bytes(options, controls).await?;
            conn.quit_best_effort().await;

            // Persist `.listing` ONLY when `--no-remove-listing` / `--dont-remove-listing` is set
            // and `--delete-after` is not active.
            if !options.remove_listing && !options.delete_after {
                let (listing_dir, create_dir) = listing_target_dir(&output_plan, effective_cwd);
                write_listing_file(listing_dir, create_dir, &raw_listing)?;
            }

            let entries = parse_listing_at(&raw_listing, controls.wall_clock.now());
            let html = generate_html_index(&initial_url, &entries);
            let html_bytes = html.as_bytes();

            if let Some(w) = warc.as_deref_mut() {
                let mut wt = w.create_temp_file()?;
                wt.write_all(&raw_listing).map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: Failed writing WARC temp file: {err}"),
                    )
                })?;
                w.write_resource_from_temp(
                    &sanitize_warc_uri(&initial_url),
                    "text/plain",
                    None,
                    &mut wt,
                    None,
                    controls.wall_clock.now(),
                )?;
            }

            match &output_plan {
                OutputPlan::Stdout => {
                    stdout.write_all(html_bytes).map_err(|err| {
                        RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!("rwget: Failed writing FTP directory index to stdout: {err}"),
                        )
                    })?;
                    stdout.flush().map_err(|err| {
                        RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!("rwget: Failed flushing stdout: {err}"),
                        )
                    })?;
                    Ok(DownloadOutcome {
                        initial_url: initial_url.clone(),
                        final_url: initial_url.clone(),
                        redirects_followed: 0,
                        status: None,
                        bytes_written: html_bytes.len() as u64,
                        saved_path: None,
                        skipped_existing: false,
                        content_type: Some("text/html".to_string()),
                    })
                }
                OutputPlan::OverwriteFile {
                    target_path,
                    target_dir,
                    create_dir,
                    ..
                }
                | OutputPlan::ResumeFile {
                    target_path,
                    target_dir,
                    create_dir,
                    ..
                } => {
                    let mut staged = StagedFile::open(target_dir, *create_dir)?;
                    staged.write_all(html_bytes).map_err(|err| {
                        RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!("rwget: Failed writing HTML index: {err}"),
                        )
                    })?;
                    let saved_path = staged.commit_replace_with_options(
                        target_path,
                        options.backups,
                        options.unlink,
                        None,
                    )?;
                    Ok(DownloadOutcome {
                        initial_url: initial_url.clone(),
                        final_url: initial_url.clone(),
                        redirects_followed: 0,
                        status: None,
                        bytes_written: html_bytes.len() as u64,
                        saved_path: Some(saved_path),
                        skipped_existing: false,
                        content_type: Some("text/html".to_string()),
                    })
                }
                OutputPlan::UniqueFile {
                    target_dir,
                    base_name,
                    create_dir,
                } => {
                    let mut staged = StagedFile::open(target_dir, *create_dir)?;
                    staged.write_all(html_bytes).map_err(|err| {
                        RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!("rwget: Failed writing HTML index: {err}"),
                        )
                    })?;
                    let saved_path = staged.commit_unique(target_dir, base_name)?;
                    Ok(DownloadOutcome {
                        initial_url: initial_url.clone(),
                        final_url: initial_url.clone(),
                        redirects_followed: 0,
                        status: None,
                        bytes_written: html_bytes.len() as u64,
                        saved_path: Some(saved_path),
                        skipped_existing: false,
                        content_type: Some("text/html".to_string()),
                    })
                }
                OutputPlan::Discard | OutputPlan::SkipExisting { .. } => unreachable!(),
            }
        }
        .await;

        match attempt_res {
            Ok(outcome) => break Ok(outcome),
            Err(err) => {
                if !policy.should_retry(&err, attempt, false) {
                    break Err(err);
                }
                let backoff = policy.backoff_for_failed_attempt(attempt);
                if !controls.clock.sleep(backoff, &controls.cancel).await {
                    break Err(cancelled_error());
                }
            }
        }
    };

    if let Err(err) = &result {
        log_error(options.verbosity, stderr, err);
    }
    result
}

// ===========================================================================
// Globbing (`ftp://host/dir/*.bin`)
// ===========================================================================

#[allow(clippy::too_many_arguments)]
async fn download_ftp_glob<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    dir_segments: &[String],
    pattern: &str,
    effective_cwd: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    let policy = RetryPolicy::from_options(options);
    let mut attempt: usize = 0;

    let raw_listing = loop {
        if controls.cancel.is_cancelled() {
            let err = cancelled_error();
            log_error(options.verbosity, stderr, &err);
            return Err(err);
        }
        attempt = attempt.saturating_add(1);

        let list_res = async {
            let mut conn = FtpControlConn::connect_and_login(
                client,
                options,
                &initial_url,
                dir_segments,
                controls,
                stderr,
            )
            .await?;
            let bytes = conn.fetch_listing_bytes(options, controls).await?;
            conn.quit_best_effort().await;
            Ok(bytes)
        }
        .await;

        match list_res {
            Ok(bytes) => break bytes,
            Err(err) => {
                if !policy.should_retry(&err, attempt, false) {
                    log_error(options.verbosity, stderr, &err);
                    return Err(err);
                }
                let backoff = policy.backoff_for_failed_attempt(attempt);
                if !controls.clock.sleep(backoff, &controls.cancel).await {
                    let cerr = cancelled_error();
                    log_error(options.verbosity, stderr, &cerr);
                    return Err(cerr);
                }
            }
        }
    };

    if !options.remove_listing && !options.spider && !options.delete_after {
        let save_res = if options.dirstruct {
            save_ftp_listing_for_url(options, &initial_url, effective_cwd, &raw_listing)
        } else {
            let (listing_dir, create_dir) = resolve_glob_base_dir(options, effective_cwd);
            write_listing_file(&listing_dir, create_dir, &raw_listing)
        };
        if let Err(err) = save_res {
            log_error(options.verbosity, stderr, &err);
            return Err(err);
        }
    }

    let entries = parse_listing_at(&raw_listing, controls.wall_clock.now());
    let mut matched: Vec<FtpFileEntry> = Vec::new();
    for entry in entries {
        if !ftp_glob_match_opts(pattern, &entry.name, options.ignore_case) {
            continue;
        }
        match entry.entry_type {
            FtpEntryType::File => matched.push(entry),
            FtpEntryType::Symlink => {
                if options.retr_symlinks {
                    matched.push(entry);
                } else if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(
                        stderr,
                        "Skipping symbolic link '{}' (--no-retr-symlinks; local symlinks are disabled).",
                        entry.name
                    );
                }
            }
            FtpEntryType::Directory | FtpEntryType::Unknown => {}
        }
    }

    if matched.is_empty() {
        let err = RwgetError::new(
            WgetExitCode::ServerError,
            format!("rwget: No matches on pattern '{pattern}'."),
        );
        log_error(options.verbosity, stderr, &err);
        return Err(err);
    }

    if options.spider {
        if options.verbosity == Verbosity::Verbose {
            let _ = writeln!(
                stderr,
                "Remote glob pattern '{pattern}' matched {} file(s).",
                matched.len()
            );
        }
        return Ok(DownloadOutcome {
            initial_url: initial_url.clone(),
            final_url: initial_url,
            redirects_followed: 0,
            status: None,
            bytes_written: 0,
            saved_path: None,
            skipped_existing: false,
            content_type: None,
        });
    }

    let initial_session_bytes = session.total_downloaded_bytes;

    // Handle `-O FILE` concatenation across all matched glob entries safely via one `StagedFile`.
    if let Some(OutputDocument::File(_)) = &options.output_document {
        let plan = match plan_output(options, &initial_url, effective_cwd) {
            Ok(p) => p,
            Err(err) => {
                log_error(options.verbosity, stderr, &err);
                return Err(err);
            }
        };
        let (target_path, target_dir) = match plan {
            OutputPlan::SkipExisting { path, display_name } => {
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
            OutputPlan::OverwriteFile {
                target_path,
                target_dir,
                ..
            }
            | OutputPlan::ResumeFile {
                target_path,
                target_dir,
                ..
            } => (target_path, target_dir),
            _ => unreachable!(),
        };

        let mut combined = StagedFile::open(&target_dir, false)?;
        let mut total_written: u64 = 0;
        let mut downloaded_any = false;

        for (idx, entry) in matched.iter().enumerate() {
            if controls.cancel.is_cancelled() {
                let err = cancelled_error();
                log_error(options.verbosity, stderr, &err);
                return Err(err);
            }
            if let Some(limit) = options.quota {
                if initial_session_bytes.saturating_add(total_written) >= limit {
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(stderr, "Download quota of {limit} bytes EXCEEDED!");
                    }
                    break;
                }
            }
            if idx > 0 {
                if let Some(base_wait) = options.wait {
                    let dur = compute_wait_duration(base_wait, options.random_wait);
                    if !controls.clock.sleep(dur, &controls.cancel).await {
                        let err = cancelled_error();
                        log_error(options.verbosity, stderr, &err);
                        return Err(err);
                    }
                }
            }

            let entry_url = build_entry_url(&initial_url, dir_segments, &entry.name)?;
            let part_guard = GlobPartTarget::allocate(&target_dir)?;
            let mut per_entry_opts = options.clone();
            per_entry_opts.output_document =
                Some(OutputDocument::File(part_guard.path().to_path_buf()));
            per_entry_opts.no_clobber = false;
            per_entry_opts.continue_download = false;
            per_entry_opts.backups = 0;
            per_entry_opts.unlink = false;
            per_entry_opts.delete_after = false;

            let entry_hint = listing_hint_for_entry(entry);
            Box::pin(download_ftp_single_file(
                client,
                &per_entry_opts,
                entry_url,
                dir_segments,
                &entry.name,
                Some(&entry_hint),
                effective_cwd,
                controls,
                session.warc.as_mut(),
                stdout,
                stderr,
            ))
            .await?;

            let copied = fs::File::open(part_guard.path())
                .and_then(|mut src| io::copy(&mut src, &mut combined))
                .map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: Failed combining glob output: {err}"),
                    )
                })?;
            total_written = total_written.saturating_add(copied);
            downloaded_any = true;
        }

        let saved_path = if downloaded_any {
            Some(combined.commit_replace_with_options(
                &target_path,
                options.backups,
                options.unlink,
                None,
            )?)
        } else {
            None
        };
        return Ok(DownloadOutcome {
            initial_url: initial_url.clone(),
            final_url: initial_url,
            redirects_followed: 0,
            status: None,
            bytes_written: total_written,
            saved_path,
            skipped_existing: false,
            content_type: None,
        });
    }

    // Default / `-P PREFIX` / `-O -`: download each matching entry sequentially.
    let mut tracker = ExitStatusTracker::new();
    let mut total_written: u64 = 0;
    let mut last_saved: Option<PathBuf> = None;
    let mut any_saved = false;
    let mut all_skipped = true;
    let mut first_err: Option<RwgetError> = None;
    let output_root = resolve_output_root(options, effective_cwd)
        .ok()
        .map(|(root, _)| root);

    for (idx, entry) in matched.iter().enumerate() {
        if controls.cancel.is_cancelled() {
            let err = cancelled_error();
            log_error(options.verbosity, stderr, &err);
            return Err(err);
        }

        if let Some(limit) = options.quota {
            if initial_session_bytes.saturating_add(total_written) >= limit {
                if options.verbosity != Verbosity::Quiet {
                    let _ = writeln!(stderr, "Download quota of {limit} bytes EXCEEDED!");
                }
                break;
            }
        }

        if idx > 0 {
            if let Some(base_wait) = options.wait {
                let dur = compute_wait_duration(base_wait, options.random_wait);
                if !controls.clock.sleep(dur, &controls.cancel).await {
                    let err = cancelled_error();
                    log_error(options.verbosity, stderr, &err);
                    return Err(err);
                }
            }
        }

        let safe_local = sanitize_windows_filename(&entry.name);
        let (base_dir, _) = resolve_glob_base_dir(options, effective_cwd);
        if let Err(err) = verify_child_path_inside_dir(&base_dir, &safe_local) {
            log_error(options.verbosity, stderr, &err);
            tracker.inform(err.exit_code());
            if first_err.is_none() {
                first_err = Some(err);
            }
            continue;
        }

        let entry_url = build_entry_url(&initial_url, dir_segments, &entry.name)?;
        let entry_hint = listing_hint_for_entry(entry);
        match Box::pin(download_ftp_single_file(
            client,
            options,
            entry_url,
            dir_segments,
            &entry.name,
            Some(&entry_hint),
            effective_cwd,
            controls,
            session.warc.as_mut(),
            stdout,
            stderr,
        ))
        .await
        {
            Ok(FtpOutcome::Standard(outcome) | FtpOutcome::AlreadyChecked(outcome)) => {
                total_written = total_written.saturating_add(outcome.bytes_written);
                if let Some(saved_path) = outcome.saved_path {
                    if options.delete_after {
                        if !outcome.skipped_existing {
                            let _ = fs::remove_file(&saved_path);
                            if options.output_document.is_none() {
                                if let Some(root) = &output_root {
                                    prune_empty_dirs_up_to(&saved_path, root);
                                }
                            }
                        }
                    } else {
                        any_saved = true;
                        if !outcome.skipped_existing {
                            all_skipped = false;
                        }
                        last_saved = Some(saved_path);
                    }
                }
                tracker.inform(WgetExitCode::Ok);
            }
            Err(err) => {
                let is_cancelled = err.detail() == ErrorDetail::Cancelled;
                tracker.inform(err.exit_code());
                if first_err.is_none() {
                    first_err = Some(err);
                }
                if is_cancelled {
                    break;
                }
            }
        }
    }

    let final_code = tracker.finish();
    if final_code == WgetExitCode::Ok {
        Ok(DownloadOutcome {
            initial_url: initial_url.clone(),
            final_url: initial_url,
            redirects_followed: 0,
            status: None,
            bytes_written: total_written,
            saved_path: if options.delete_after {
                None
            } else {
                last_saved
            },
            skipped_existing: if options.delete_after {
                false
            } else {
                any_saved && all_skipped
            },
            content_type: None,
        })
    } else {
        Err(first_err.unwrap_or_else(|| {
            RwgetError::new(final_code, "rwget: one or more FTP glob files failed")
        }))
    }
}

// ===========================================================================
// HTTP / HTTPS Forward Proxy for `ftp://` and `ftps://`
// ===========================================================================

#[allow(clippy::too_many_arguments)]
async fn download_ftp_via_http_proxy<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: Url,
    endpoint: ProxyEndpoint,
    effective_cwd: &Path,
    controls: &DownloadControls,
    mut warc: Option<&mut WarcWriter>,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    let output_plan = match plan_output(options, &initial_url, effective_cwd) {
        Ok(plan) => plan,
        Err(err) => {
            log_error(options.verbosity, stderr, &err);
            return Err(err);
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
    let mut partial = init_ftp_partial_state(&output_plan, &initial_url);
    let mut earlier = earlier_ftp_progress(options, &initial_url, &partial);
    let mut stdout_bytes_emitted = false;
    let mut use_head = options.spider;
    let mut attempt: usize = 0;

    let result = loop {
        if controls.cancel.is_cancelled() {
            break Err(cancelled_error());
        }
        attempt = attempt.saturating_add(1);

        let attempt_res = execute_ftp_http_proxy_attempt(
            client,
            options,
            &initial_url,
            &endpoint,
            &output_plan,
            &mut partial,
            &mut stdout_bytes_emitted,
            &mut use_head,
            effective_cwd,
            controls,
            warc.as_deref_mut(),
            stdout,
            stderr,
        )
        .await;

        match attempt_res {
            Ok(outcome) => break Ok(outcome),
            Err(err) => {
                note_ftp_progress(&mut earlier, &partial);
                if !policy.should_retry(&err, attempt, stdout_bytes_emitted) {
                    break Err(err);
                }
                let backoff = policy.backoff_for_failed_attempt(attempt);
                if !controls.clock.sleep(backoff, &controls.cancel).await {
                    break Err(cancelled_error());
                }
            }
        }
    };

    match result {
        Ok(outcome) => Ok(outcome),
        Err(err) => {
            if let Err(persist_err) =
                finalize_failed_ftp_partial(&output_plan, &initial_url, partial, earlier, &err)
            {
                log_error(options.verbosity, stderr, &persist_err);
                return Err(persist_err);
            }
            log_error(options.verbosity, stderr, &err);
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_ftp_http_proxy_attempt<O, E>(
    client: &TransportClient,
    options: &Options,
    initial_url: &Url,
    endpoint: &ProxyEndpoint,
    output_plan: &OutputPlan,
    partial: &mut FtpPartialState,
    stdout_bytes_emitted: &mut bool,
    use_head: &mut bool,
    effective_cwd: &Path,
    controls: &DownloadControls,
    mut warc: Option<&mut WarcWriter>,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<DownloadOutcome, RwgetError>
where
    O: Write,
    E: Write,
{
    // Validate `User-Agent` and normalize the RFC 9110 request-target (strip `#fragment`)
    // before opening any proxy connection so CRLF header injection is impossible.
    let validated_user_agent: Option<String> = match &options.user_agent {
        None => Some(format!("rwget/{VERSION}")),
        Some(ua) if ua.is_empty() => None,
        Some(ua) => {
            if ua.contains('\r')
                || ua.contains('\n')
                || ua.contains('\0')
                || HeaderValue::from_str(ua).is_err()
            {
                return Err(RwgetError::new(
                    WgetExitCode::ParseError,
                    "rwget: Invalid User-Agent header value for HTTP proxy request.",
                ));
            }
            Some(ua.clone())
        }
    };

    let mut wire_target_url = initial_url.clone();
    wire_target_url.set_fragment(None);
    let request_target = wire_target_url.as_str().to_string();
    if request_target.contains('\r') || request_target.contains('\n') {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            "rwget: Refused HTTP proxy request target containing control characters.",
        ));
    }

    let user_touched_ims = options
        .user_headers
        .iter()
        .any(|h| h.name() == IF_MODIFIED_SINCE);

    let is_file_plan = matches!(
        output_plan,
        OutputPlan::OverwriteFile { .. }
            | OutputPlan::ResumeFile { .. }
            | OutputPlan::UniqueFile { .. }
    );
    let mut local_timestamp_info: Option<(PathBuf, SystemTime, u64)> = if is_file_plan
        && options.timestamping
        && !options.spider
        && options.output_document.is_none()
    {
        existing_target_metadata(output_plan)
    } else {
        None
    };
    let mut timestamp_head_probe = local_timestamp_info.is_some()
        && (!options.if_modified_since || options.continue_download)
        && !options.spider
        && !matches!(partial.backing, FtpFileBacking::InMemoryStaged(_));

    loop {
        let proxy_host = strip_ipv6_brackets(endpoint.host());
        let tcp = connect_tcp_host_via_client(
            client,
            proxy_host,
            endpoint.port(),
            options.connect_timeout,
            &controls.cancel,
        )
        .await?;

        let mut stream = match endpoint.scheme() {
            ProxyScheme::Http => FtpStream::Plain(tcp),
            ProxyScheme::Https => {
                let tls_cfg = client
                    .config()
                    .tls
                    .build_rustls_client_config(Vec::new(), false)?;
                let server_name = make_tls_server_name(proxy_host)?;
                let connector = TlsConnector::from(tls_cfg);
                let tls = await_io_with_timeout(
                    connector.connect(server_name, tcp),
                    options.connect_timeout.or(options.read_timeout),
                    &controls.cancel,
                )
                .await?;
                FtpStream::Tls(Box::new(tls))
            }
            other => {
                return Err(RwgetError::new(
                    WgetExitCode::ServerError,
                    format!("rwget: unsupported proxy scheme '{other}' for FTP HTTP proxy"),
                ));
            }
        };

        let is_head_probe = *use_head || timestamp_head_probe;
        let method = if is_head_probe {
            Method::HEAD
        } else {
            Method::GET
        };
        let method_str = method.as_str();
        let can_resume_in_process =
            is_file_plan && (!options.save_headers || options.start_pos == 0);
        let resuming_partial = !is_head_probe && can_resume_in_process && partial.bytes_written > 0;
        let requested_range_offset: Option<u64> = if !is_head_probe {
            if resuming_partial {
                Some(partial.remote_offset())
            } else if options.start_pos > 0 {
                Some(options.start_pos)
            } else {
                None
            }
        } else {
            None
        };

        let target_host_header = format_host_header(&wire_target_url, options.ftps_implicit);

        let mut wire_headers: Vec<(String, String)> = Vec::new();
        set_wire_header(&mut wire_headers, "Host", target_host_header);
        if let Some(ua) = &validated_user_agent {
            set_wire_header(&mut wire_headers, "User-Agent", ua.clone());
        }
        set_wire_header(&mut wire_headers, "Accept", "*/*".to_string());
        if let Some(referer) = options.referer.as_deref().filter(|s| !s.is_empty()) {
            if !referer.contains('\r') && !referer.contains('\n') && !referer.contains('\0') {
                set_wire_header(&mut wire_headers, "Referer", referer.to_string());
            }
        }
        if !options.cache {
            set_wire_header(&mut wire_headers, "Cache-Control", "no-cache".to_string());
            set_wire_header(&mut wire_headers, "Pragma", "no-cache".to_string());
        }
        for entry in &options.user_headers {
            match entry {
                UserHeader::Set { name, value } => {
                    if let Ok(val_str) = value.to_str() {
                        set_wire_header(&mut wire_headers, name.as_str(), val_str.to_string());
                    }
                }
                UserHeader::Remove { name } => {
                    remove_wire_header(&mut wire_headers, name.as_str());
                }
            }
        }
        if let Some(creds) = endpoint.credentials() {
            let raw = format!("{}:{}", creds.username(), creds.password());
            let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
            set_wire_header(
                &mut wire_headers,
                "Proxy-Authorization",
                format!("Basic {encoded}"),
            );
        }
        if let Some(req_off) = requested_range_offset {
            set_wire_header(&mut wire_headers, "Range", format!("bytes={req_off}-"));
            if resuming_partial {
                if let Some(if_range) = partial.validator.if_range_value() {
                    set_wire_header(&mut wire_headers, "If-Range", if_range.to_string());
                }
            }
        }
        if !is_head_probe
            && requested_range_offset.is_none()
            && options.timestamping
            && options.if_modified_since
            && !user_touched_ims
            && !has_wire_header(&wire_headers, "If-Modified-Since")
        {
            if let Some((_, local_mtime, _)) = &local_timestamp_info {
                set_wire_header(
                    &mut wire_headers,
                    "If-Modified-Since",
                    httpdate::fmt_http_date(*local_mtime),
                );
            }
        }
        set_wire_header(&mut wire_headers, "Connection", "close".to_string());

        let mut req = format!("{method_str} {request_target} HTTP/1.1\r\n");
        for (name, val) in &wire_headers {
            req.push_str(&format!("{name}: {val}\r\n"));
        }
        req.push_str("\r\n");

        // Capture timestamp before sending, and defer writing `WARC-Type: request` until
        // AFTER response headers arrive so connection/proxy failures never leave orphan requests.
        let req_now = controls.wall_clock.now();

        stream
            .write_all_flush(req.as_bytes(), options.read_timeout, &controls.cancel)
            .await?;

        let (status, headers, raw_head_bytes, initial_body) =
            read_http_proxy_response_head(&mut stream, options.read_timeout, &controls.cancel)
                .await?;

        let now = controls.wall_clock.now();
        let has_body = !response_has_no_body(&method, status);
        let resp_version = parse_proxy_http_version(&raw_head_bytes);

        let mut warc_resp_capture: Option<WarcRespCapture> = if let Some(w) = warc.as_deref_mut() {
            let mut tmp = w.create_temp_file()?;
            let resp_head = format_warc_http_response_head(resp_version, status, &headers);
            tmp.write_all(&resp_head).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: Failed writing WARC response headers: {err}"),
                )
            })?;
            let warc_req_headers = wire_headers_to_header_map(&wire_headers);
            let req_uuid =
                w.write_http_request(&wire_target_url, &method, &warc_req_headers, None, req_now)?;
            Some(WarcRespCapture::new(
                req_uuid,
                tmp,
                resp_head.len() as u64,
                has_body,
                &headers,
                options.ignore_length,
            ))
        } else {
            None
        };

        if options.server_response && options.verbosity != Verbosity::Quiet {
            crate::download::log_response_head(&raw_head_bytes, stderr);
        }

        let response_ct = extract_proxy_content_type(&headers);
        let redirect_location = headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        if is_head_probe
            && matches!(
                status,
                StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
            )
        {
            flush_warc_http_response(
                warc.as_deref_mut(),
                warc_resp_capture.take(),
                &wire_target_url,
                status,
                response_ct.as_deref(),
                redirect_location.as_deref(),
                None,
                now,
            )?;
            if timestamp_head_probe {
                timestamp_head_probe = false;
                if options.continue_download
                    && matches!(
                        partial.backing,
                        FtpFileBacking::OnDiskExistingTarget { .. }
                            | FtpFileBacking::OnDiskSidecar { .. }
                    )
                    && !partial.validator.has_validator()
                {
                    *partial = FtpPartialState::fresh();
                }
            } else {
                *use_head = false;
            }
            stream.shutdown_best_effort().await;
            continue;
        }

        // Handle `304 Not Modified` for `-N` (`If-Modified-Since`).
        if status == StatusCode::NOT_MODIFIED && options.timestamping {
            flush_warc_http_response(
                warc.as_deref_mut(),
                warc_resp_capture.take(),
                &wire_target_url,
                status,
                response_ct.as_deref(),
                redirect_location.as_deref(),
                None,
                now,
            )?;
            stream.shutdown_best_effort().await;
            let saved_path = local_timestamp_info.as_ref().map(|(p, _, _)| p.clone());
            if options.verbosity == Verbosity::Verbose {
                let label = saved_path
                    .as_deref()
                    .map(|p| display_path_relative(p, effective_cwd))
                    .unwrap_or_else(|| sanitize_url_for_log(initial_url));
                let _ = writeln!(
                    stderr,
                    "Server file no newer than local file '{label}' -- not retrieving."
                );
            }
            return Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: initial_url.clone(),
                redirects_followed: 0,
                status: Some(status),
                bytes_written: 0,
                saved_path,
                skipped_existing: true,
                content_type: response_ct,
            });
        }

        // Handle `HEAD` timestamping probe (`-N --no-if-modified-since` and `-N -c`).
        if timestamp_head_probe && status.is_success() {
            let remote_mtime = headers
                .get(LAST_MODIFIED)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| httpdate::parse_http_date(s.trim()).ok());
            let remote_len = if options.ignore_length {
                None
            } else {
                parse_strict_content_length(&headers).ok().flatten()
            };
            let sidecar_validator_confirmed =
                partial.validator.has_validator() && partial.validator.matches_response(&headers);
            flush_warc_http_response(
                warc.as_deref_mut(),
                warc_resp_capture.take(),
                &wire_target_url,
                status,
                response_ct.as_deref(),
                redirect_location.as_deref(),
                None,
                now,
            )?;
            stream.shutdown_best_effort().await;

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
                        final_url: initial_url.clone(),
                        redirects_followed: 0,
                        status: Some(status),
                        bytes_written: 0,
                        saved_path: Some(local_path.clone()),
                        skipped_existing: true,
                        content_type: response_ct,
                    });
                }
            }

            if options.continue_download {
                match &partial.backing {
                    FtpFileBacking::OnDiskExistingTarget { .. } => {
                        *partial = FtpPartialState::fresh();
                    }
                    FtpFileBacking::OnDiskSidecar { .. } => {
                        let size_conflict = partial
                            .expected_total
                            .is_some_and(|exp| remote_len.is_some_and(|rl| rl != exp));
                        if size_conflict || !sidecar_validator_confirmed {
                            *partial = FtpPartialState::fresh();
                        }
                    }
                    FtpFileBacking::None | FtpFileBacking::InMemoryStaged(_) => {}
                }
            }

            // HEAD already ruled out a timestamp skip. A conditional GET using
            // the old local mtime could still return 304 for a short local file.
            local_timestamp_info = None;
            timestamp_head_probe = false;
            continue;
        }

        let is_chunked = headers
            .get_all("transfer-encoding")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.to_ascii_lowercase().contains("chunked"));
        let content_length_res = if !has_body || is_chunked || options.ignore_length {
            Ok(None)
        } else {
            parse_strict_content_length(&headers)
        };
        let mut limiter = RateLimiter::new(options.limit_rate, controls.clock.now());

        if !status.is_success() {
            let http_err = if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                RwgetError::new(
                    WgetExitCode::ServerError,
                    "rwget: HTTP proxy authentication required (407)",
                )
            } else if status == StatusCode::UNAUTHORIZED {
                RwgetError::with_detail(
                    WgetExitCode::AuthError,
                    ErrorDetail::HttpStatus(401),
                    "rwget: ERROR 401: Unauthorized.",
                )
            } else {
                RwgetError::with_detail(
                    WgetExitCode::ServerError,
                    ErrorDetail::HttpStatus(status.as_u16()),
                    format!(
                        "{}: ERROR {}: {}.",
                        sanitize_url_for_log(initial_url),
                        status.as_u16(),
                        status.canonical_reason().unwrap_or("Error")
                    ),
                )
            };

            let capture_res: Result<(), RwgetError> = if warc_resp_capture.is_some() && has_body {
                match content_length_res {
                    Ok(cl) => {
                        let wt = warc_resp_capture.as_mut().map(|c| &mut c.temp);
                        capture_proxy_body_to_warc(
                            &mut stream,
                            initial_body,
                            is_chunked,
                            cl,
                            options.read_timeout,
                            &mut limiter,
                            controls,
                            wt,
                        )
                        .await
                    }
                    Err(e) => Err(e),
                }
            } else {
                Ok(())
            };
            let flush_res = flush_warc_on_result(
                warc.as_deref_mut(),
                warc_resp_capture.take(),
                &wire_target_url,
                status,
                response_ct.as_deref(),
                redirect_location.as_deref(),
                now,
                capture_res.as_ref().err(),
            );
            stream.shutdown_best_effort().await;
            let final_err = match combine_optional_errors(capture_res.err(), flush_res.err()) {
                Some(io_or_net_err) => higher_priority_error(http_err, io_or_net_err),
                None => http_err,
            };
            return Err(final_err);
        }

        if matches!(output_plan, OutputPlan::Discard) {
            let capture_res: Result<(), RwgetError> = if warc_resp_capture.is_some() && has_body {
                match content_length_res {
                    Ok(cl) => {
                        let wt = warc_resp_capture.as_mut().map(|c| &mut c.temp);
                        capture_proxy_body_to_warc(
                            &mut stream,
                            initial_body,
                            is_chunked,
                            cl,
                            options.read_timeout,
                            &mut limiter,
                            controls,
                            wt,
                        )
                        .await
                    }
                    Err(e) => Err(e),
                }
            } else {
                Ok(())
            };
            let flush_res = flush_warc_on_result(
                warc.as_deref_mut(),
                warc_resp_capture.take(),
                &wire_target_url,
                status,
                response_ct.as_deref(),
                redirect_location.as_deref(),
                now,
                capture_res.as_ref().err(),
            );
            stream.shutdown_best_effort().await;
            if let Some(err) = combine_optional_errors(capture_res.err(), flush_res.err()) {
                return Err(err);
            }
            return Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: initial_url.clone(),
                redirects_followed: 0,
                status: Some(status),
                bytes_written: 0,
                saved_path: None,
                skipped_existing: false,
                content_type: response_ct,
            });
        }

        if !has_body {
            flush_warc_http_response(
                warc.as_deref_mut(),
                warc_resp_capture.take(),
                &wire_target_url,
                status,
                response_ct.as_deref(),
                redirect_location.as_deref(),
                None,
                now,
            )?;
            stream.shutdown_best_effort().await;
            return Ok(DownloadOutcome {
                initial_url: initial_url.clone(),
                final_url: initial_url.clone(),
                redirects_followed: 0,
                status: Some(status),
                bytes_written: 0,
                saved_path: None,
                skipped_existing: false,
                content_type: response_ct,
            });
        }

        let content_length = match content_length_res {
            Ok(cl) => cl,
            Err(cl_err) => {
                let flush_res = flush_warc_on_result(
                    warc.as_deref_mut(),
                    warc_resp_capture.take(),
                    &wire_target_url,
                    status,
                    response_ct.as_deref(),
                    redirect_location.as_deref(),
                    now,
                    Some(&cl_err),
                );
                stream.shutdown_best_effort().await;
                return Err(match flush_res.err() {
                    Some(ferr) => higher_priority_error(cl_err, ferr),
                    None => cl_err,
                });
            }
        };

        if status == StatusCode::PARTIAL_CONTENT {
            let Some(req_off) = requested_range_offset else {
                let http_err = RwgetError::new(
                    WgetExitCode::ServerError,
                    format!(
                        "{}: ERROR 206: Unexpected Partial Content without Range request.",
                        sanitize_url_for_log(initial_url)
                    ),
                );
                let capture_res = if warc_resp_capture.is_some() {
                    let wt = warc_resp_capture.as_mut().map(|c| &mut c.temp);
                    capture_proxy_body_to_warc(
                        &mut stream,
                        initial_body,
                        is_chunked,
                        content_length,
                        options.read_timeout,
                        &mut limiter,
                        controls,
                        wt,
                    )
                    .await
                } else {
                    Ok(())
                };
                let flush_res = flush_warc_on_result(
                    warc.as_deref_mut(),
                    warc_resp_capture.take(),
                    &wire_target_url,
                    status,
                    response_ct.as_deref(),
                    redirect_location.as_deref(),
                    now,
                    capture_res.as_ref().err(),
                );
                stream.shutdown_best_effort().await;
                let final_err = match combine_optional_errors(capture_res.err(), flush_res.err()) {
                    Some(io_or_net_err) => higher_priority_error(http_err, io_or_net_err),
                    None => http_err,
                };
                return Err(final_err);
            };

            let validated =
                match validate_partial_response(req_off, partial.expected_total, &headers) {
                    Ok(v) => v,
                    Err(err) => {
                        let flush_res = flush_warc_on_result(
                            warc.as_deref_mut(),
                            warc_resp_capture.take(),
                            &wire_target_url,
                            status,
                            response_ct.as_deref(),
                            redirect_location.as_deref(),
                            now,
                            Some(&err),
                        );
                        stream.shutdown_best_effort().await;
                        return Err(match flush_res.err() {
                            Some(ferr) => higher_priority_error(err, ferr),
                            None => err,
                        });
                    }
                };
            if let Some(conflict) = partial.validator.detect_conflict(&headers) {
                let err = RwgetError::new(
                    WgetExitCode::ServerError,
                    format!(
                        "{}: ERROR 206: {conflict}; refusing unsafe resume (original file/state preserved).",
                        sanitize_url_for_log(initial_url)
                    ),
                );
                let flush_res = flush_warc_on_result(
                    warc.as_deref_mut(),
                    warc_resp_capture.take(),
                    &wire_target_url,
                    status,
                    response_ct.as_deref(),
                    redirect_location.as_deref(),
                    now,
                    Some(&err),
                );
                stream.shutdown_best_effort().await;
                return Err(match flush_res.err() {
                    Some(ferr) => higher_priority_error(err, ferr),
                    None => err,
                });
            }

            match output_plan {
                OutputPlan::Stdout => {
                    let body_res: Result<DownloadOutcome, RwgetError> = async {
                        if validated.end.saturating_add(1) != validated.total {
                            return Err(RwgetError::new(
                                WgetExitCode::ServerError,
                                format!(
                                    "{}: ERROR 206: Content-Range {}-{} does not reach end of resource (total {}); refusing truncated single-shot slice.",
                                    sanitize_url_for_log(initial_url),
                                    validated.start,
                                    validated.end,
                                    validated.total
                                ),
                            ));
                        }
                        let mut header_bytes_written = 0u64;
                        if options.save_headers {
                            stdout.write_all(&raw_head_bytes).map_err(|err| {
                                RwgetError::new(
                                    WgetExitCode::FileIoError,
                                    format!("rwget: Failed writing saved headers to stdout: {err}"),
                                )
                            })?;
                            *stdout_bytes_emitted = true;
                            header_bytes_written = raw_head_bytes.len() as u64;
                        }
                        let mut received_this_resp = 0u64;
                        let mut warc_tmp = warc_resp_capture.as_mut().map(|c| &mut c.temp);
                        stream_http_proxy_body(
                            &mut stream,
                            initial_body,
                            is_chunked,
                            content_length,
                            options.read_timeout,
                            &mut limiter,
                            controls,
                            &mut |chunk| {
                                let clen = chunk.len() as u64;
                                if received_this_resp.saturating_add(clen)
                                    > validated.expected_chunk_len
                                {
                                    return Err(RwgetError::new(
                                        WgetExitCode::ServerError,
                                        format!(
                                            "rwget: ERROR: proxy sent more bytes than declared ({} bytes expected).",
                                            validated.expected_chunk_len
                                        ),
                                    ));
                                }
                                write_proxy_warc_chunk(warc_tmp.as_deref_mut(), chunk)?;
                                stdout.write_all(chunk).map_err(|err| {
                                    RwgetError::new(
                                        WgetExitCode::FileIoError,
                                        format!("rwget: Failed writing to stdout: {err}"),
                                    )
                                })?;
                                *stdout_bytes_emitted = true;
                                received_this_resp = received_this_resp.saturating_add(clen);
                                Ok(())
                            },
                        )
                        .await?;
                        stdout.flush().map_err(|err| {
                            RwgetError::new(
                                WgetExitCode::FileIoError,
                                format!("rwget: Failed flushing stdout: {err}"),
                            )
                        })?;
                        if received_this_resp < validated.expected_chunk_len {
                            return Err(RwgetError::with_detail(
                                WgetExitCode::NetworkError,
                                ErrorDetail::TransientNetwork,
                                format!(
                                    "rwget: HTTP proxy 206 stdout stream truncated at byte {received_this_resp}/{}",
                                    validated.expected_chunk_len
                                ),
                            ));
                        }
                        Ok(DownloadOutcome {
                            initial_url: initial_url.clone(),
                            final_url: initial_url.clone(),
                            redirects_followed: 0,
                            status: Some(status),
                            bytes_written: header_bytes_written.saturating_add(received_this_resp),
                            saved_path: None,
                            skipped_existing: false,
                            content_type: response_ct.clone(),
                        })
                    }
                    .await;
                    stream.shutdown_best_effort().await;
                    let flush_res = flush_warc_on_result(
                        warc.as_deref_mut(),
                        warc_resp_capture.take(),
                        &wire_target_url,
                        status,
                        response_ct.as_deref(),
                        redirect_location.as_deref(),
                        now,
                        body_res.as_ref().err(),
                    );
                    return match (body_res, flush_res) {
                        (Ok(outcome), Ok(())) => Ok(outcome),
                        (Ok(_), Err(ferr)) => Err(ferr),
                        (Err(err), Ok(())) => Err(err),
                        (Err(err), Err(ferr)) => Err(higher_priority_error(err, ferr)),
                    };
                }
                OutputPlan::OverwriteFile { .. }
                | OutputPlan::ResumeFile { .. }
                | OutputPlan::UniqueFile { .. } => {
                    let mut response_validator = partial.validator.clone();
                    response_validator.merge_from_headers(&headers);
                    let active_remote_base = if resuming_partial {
                        partial.remote_base_offset
                    } else {
                        options.start_pos
                    };
                    let local_resume_offset = if resuming_partial {
                        partial.bytes_written
                    } else {
                        0
                    };
                    let mut sink = match open_file_sink(
                        output_plan,
                        initial_url,
                        partial,
                        local_resume_offset,
                    ) {
                        Ok(s) => s,
                        Err(err) => {
                            let flush_res = flush_warc_on_result(
                                warc.as_deref_mut(),
                                warc_resp_capture.take(),
                                &wire_target_url,
                                status,
                                response_ct.as_deref(),
                                redirect_location.as_deref(),
                                now,
                                Some(&err),
                            );
                            stream.shutdown_best_effort().await;
                            return Err(match flush_res.err() {
                                Some(ferr) => higher_priority_error(err, ferr),
                                None => err,
                            });
                        }
                    };
                    let mut header_bytes_written = 0u64;
                    if options.save_headers && local_resume_offset == 0 {
                        if let Err(err) = sink.write_all(&raw_head_bytes) {
                            *partial = FtpPartialState::fresh();
                            let flush_res = flush_warc_on_result(
                                warc.as_deref_mut(),
                                warc_resp_capture.take(),
                                &wire_target_url,
                                status,
                                response_ct.as_deref(),
                                redirect_location.as_deref(),
                                now,
                                Some(&err),
                            );
                            stream.shutdown_best_effort().await;
                            return Err(match flush_res.err() {
                                Some(ferr) => higher_priority_error(err, ferr),
                                None => err,
                            });
                        }
                        header_bytes_written = raw_head_bytes.len() as u64;
                    }
                    if !options.save_headers && active_remote_base == 0 {
                        sink.enable_checkpoint(
                            options,
                            output_plan,
                            initial_url,
                            local_resume_offset,
                            Some(validated.total),
                            response_validator.clone(),
                        );
                    }
                    let mut received_this_resp = 0u64;
                    let mut total_local_bytes = local_resume_offset;
                    let mut warc_tmp = warc_resp_capture.as_mut().map(|c| &mut c.temp);

                    let stream_res = stream_http_proxy_body(
                        &mut stream,
                        initial_body,
                        is_chunked,
                        content_length,
                        options.read_timeout,
                        &mut limiter,
                        controls,
                        &mut |chunk| {
                            let clen = chunk.len() as u64;
                            if received_this_resp.saturating_add(clen)
                                > validated.expected_chunk_len
                            {
                                return Err(RwgetError::new(
                                    WgetExitCode::ServerError,
                                    format!(
                                        "rwget: ERROR: proxy sent more bytes than declared ({} bytes expected).",
                                        validated.expected_chunk_len
                                    ),
                                ));
                            }
                            // Write to WARC temp BEFORE `sink.write_all` so a WARC `FileIoError`
                            // never desyncs `.rwget.part` from `.rwget.state`.
                            write_proxy_warc_chunk(warc_tmp.as_deref_mut(), chunk)?;
                            sink.write_all(chunk)?;
                            received_this_resp = received_this_resp.saturating_add(clen);
                            total_local_bytes = total_local_bytes.saturating_add(clen);
                            Ok(())
                        },
                    )
                    .await;

                    if let Err(err) = stream_res {
                        if !options.save_headers && total_local_bytes > 0 {
                            sink.preserve_into_partial(
                                partial,
                                active_remote_base,
                                total_local_bytes,
                                Some(validated.total),
                                response_validator,
                            );
                        } else {
                            *partial = FtpPartialState::fresh();
                        }
                        stream.shutdown_best_effort().await;
                        let flush_res = flush_warc_on_result(
                            warc.as_deref_mut(),
                            warc_resp_capture.take(),
                            &wire_target_url,
                            status,
                            response_ct.as_deref(),
                            redirect_location.as_deref(),
                            now,
                            Some(&err),
                        );
                        return Err(match flush_res.err() {
                            Some(ferr) => higher_priority_error(err, ferr),
                            None => err,
                        });
                    }

                    if let Err(err) = sink.flush() {
                        if !options.save_headers && total_local_bytes > 0 {
                            sink.preserve_into_partial(
                                partial,
                                active_remote_base,
                                total_local_bytes,
                                Some(validated.total),
                                response_validator,
                            );
                        } else {
                            *partial = FtpPartialState::fresh();
                        }
                        stream.shutdown_best_effort().await;
                        let flush_res = flush_warc_on_result(
                            warc.as_deref_mut(),
                            warc_resp_capture.take(),
                            &wire_target_url,
                            status,
                            response_ct.as_deref(),
                            redirect_location.as_deref(),
                            now,
                            Some(&err),
                        );
                        return Err(match flush_res.err() {
                            Some(ferr) => higher_priority_error(err, ferr),
                            None => err,
                        });
                    }
                    stream.shutdown_best_effort().await;

                    let remote_progress = active_remote_base.saturating_add(total_local_bytes);
                    if received_this_resp != validated.expected_chunk_len
                        || remote_progress != validated.total
                    {
                        if !options.save_headers && total_local_bytes > 0 {
                            sink.preserve_into_partial(
                                partial,
                                active_remote_base,
                                total_local_bytes,
                                Some(validated.total),
                                response_validator,
                            );
                        } else {
                            *partial = FtpPartialState::fresh();
                        }
                        let err = RwgetError::with_detail(
                            WgetExitCode::NetworkError,
                            validated.retry_detail(received_this_resp),
                            format!(
                                "rwget: HTTP proxy partial response incomplete at byte {remote_progress}/{}",
                                validated.total
                            ),
                        );
                        let flush_res = flush_warc_on_result(
                            warc.as_deref_mut(),
                            warc_resp_capture.take(),
                            &wire_target_url,
                            status,
                            response_ct.as_deref(),
                            redirect_location.as_deref(),
                            now,
                            Some(&err),
                        );
                        return Err(match flush_res.err() {
                            Some(ferr) => higher_priority_error(err, ferr),
                            None => err,
                        });
                    }

                    let proxy_mtime = if options.use_server_timestamps {
                        headers
                            .get(LAST_MODIFIED)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| httpdate::parse_http_date(s.trim()).ok())
                    } else {
                        None
                    };
                    let commit_res = match sink
                        .verified(
                            options,
                            controls,
                            initial_url,
                            partial,
                            active_remote_base,
                            total_local_bytes,
                            Some(validated.total),
                            response_validator,
                        )
                        .await
                    {
                        Ok(sink) => {
                            *partial = FtpPartialState::fresh();
                            sink.commit(output_plan, options, proxy_mtime)
                        }
                        Err(err) => Err(err),
                    };
                    let flush_res = flush_warc_http_response(
                        warc.as_deref_mut(),
                        warc_resp_capture.take(),
                        &wire_target_url,
                        status,
                        response_ct.as_deref(),
                        redirect_location.as_deref(),
                        None,
                        now,
                    );
                    let saved_path = match (commit_res, flush_res) {
                        (Ok(p), Ok(())) => p,
                        (Ok(_), Err(ferr)) => return Err(ferr),
                        (Err(cerr), Ok(())) => return Err(cerr),
                        (Err(cerr), Err(ferr)) => return Err(higher_priority_error(cerr, ferr)),
                    };

                    let total_output_bytes = header_bytes_written.saturating_add(total_local_bytes);
                    let display_saved = display_path_relative(&saved_path, effective_cwd);
                    if options.verbosity == Verbosity::Verbose {
                        let _ = writeln!(stderr, "'{display_saved}' saved [{total_output_bytes}]");
                    }
                    return Ok(DownloadOutcome {
                        initial_url: initial_url.clone(),
                        final_url: initial_url.clone(),
                        redirects_followed: 0,
                        status: Some(status),
                        bytes_written: total_output_bytes,
                        saved_path: Some(saved_path),
                        skipped_existing: false,
                        content_type: response_ct,
                    });
                }
                OutputPlan::Discard | OutputPlan::SkipExisting { .. } => unreachable!(),
            }
        }

        // Non-206 2xx response (`200 OK` etc.): stream-skip `options.start_pos` prefix bytes
        // in O(1) memory when server ignored our `Range` request, while still capturing ALL
        // raw wire bytes into WARC before prefix skipping.
        let skip_prefix = if status == StatusCode::OK
            && requested_range_offset.is_some()
            && options.start_pos > 0
        {
            options.start_pos
        } else {
            0
        };
        let response_validator = ResourceValidator::from_headers(&headers);

        match output_plan {
            OutputPlan::Stdout => {
                let body_res: Result<DownloadOutcome, RwgetError> = async {
                    let mut skip_remaining = skip_prefix;
                    let mut header_bytes_written = 0u64;
                    if options.save_headers {
                        stdout.write_all(&raw_head_bytes).map_err(|err| {
                            RwgetError::new(
                                WgetExitCode::FileIoError,
                                format!("rwget: Failed writing saved headers to stdout: {err}"),
                            )
                        })?;
                        *stdout_bytes_emitted = true;
                        header_bytes_written = raw_head_bytes.len() as u64;
                    }
                    let mut total_written = 0u64;
                    let mut warc_tmp = warc_resp_capture.as_mut().map(|c| &mut c.temp);
                    stream_http_proxy_body(
                        &mut stream,
                        initial_body,
                        is_chunked,
                        content_length,
                        options.read_timeout,
                        &mut limiter,
                        controls,
                        &mut |chunk| {
                            // Capture raw wire bytes into WARC BEFORE `--start-pos` skipping.
                            write_proxy_warc_chunk(warc_tmp.as_deref_mut(), chunk)?;
                            let tail = if skip_remaining > 0 {
                                let to_skip = (chunk.len() as u64).min(skip_remaining) as usize;
                                skip_remaining -= to_skip as u64;
                                &chunk[to_skip..]
                            } else {
                                chunk
                            };
                            if tail.is_empty() {
                                return Ok(());
                            }
                            stdout.write_all(tail).map_err(|err| {
                                RwgetError::new(
                                    WgetExitCode::FileIoError,
                                    format!("rwget: Failed writing to stdout: {err}"),
                                )
                            })?;
                            *stdout_bytes_emitted = true;
                            total_written = total_written.saturating_add(tail.len() as u64);
                            Ok(())
                        },
                    )
                    .await?;
                    stdout.flush().map_err(|err| {
                        RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!("rwget: Failed flushing stdout: {err}"),
                        )
                    })?;
                    Ok(DownloadOutcome {
                        initial_url: initial_url.clone(),
                        final_url: initial_url.clone(),
                        redirects_followed: 0,
                        status: Some(status),
                        bytes_written: header_bytes_written.saturating_add(total_written),
                        saved_path: None,
                        skipped_existing: false,
                        content_type: response_ct.clone(),
                    })
                }
                .await;
                stream.shutdown_best_effort().await;
                let flush_res = flush_warc_on_result(
                    warc.as_deref_mut(),
                    warc_resp_capture.take(),
                    &wire_target_url,
                    status,
                    response_ct.as_deref(),
                    redirect_location.as_deref(),
                    now,
                    body_res.as_ref().err(),
                );
                return match (body_res, flush_res) {
                    (Ok(outcome), Ok(())) => Ok(outcome),
                    (Ok(_), Err(ferr)) => Err(ferr),
                    (Err(err), Ok(())) => Err(err),
                    (Err(err), Err(ferr)) => Err(higher_priority_error(err, ferr)),
                };
            }
            OutputPlan::OverwriteFile { .. }
            | OutputPlan::ResumeFile { .. }
            | OutputPlan::UniqueFile { .. } => {
                let mut sink = match open_file_sink(output_plan, initial_url, partial, 0) {
                    Ok(s) => s,
                    Err(err) => {
                        let flush_res = flush_warc_on_result(
                            warc.as_deref_mut(),
                            warc_resp_capture.take(),
                            &wire_target_url,
                            status,
                            response_ct.as_deref(),
                            redirect_location.as_deref(),
                            now,
                            Some(&err),
                        );
                        stream.shutdown_best_effort().await;
                        return Err(match flush_res.err() {
                            Some(ferr) => higher_priority_error(err, ferr),
                            None => err,
                        });
                    }
                };
                let mut header_bytes_written = 0u64;
                if options.save_headers {
                    if let Err(err) = sink.write_all(&raw_head_bytes) {
                        *partial = FtpPartialState::fresh();
                        let flush_res = flush_warc_on_result(
                            warc.as_deref_mut(),
                            warc_resp_capture.take(),
                            &wire_target_url,
                            status,
                            response_ct.as_deref(),
                            redirect_location.as_deref(),
                            now,
                            Some(&err),
                        );
                        stream.shutdown_best_effort().await;
                        return Err(match flush_res.err() {
                            Some(ferr) => higher_priority_error(err, ferr),
                            None => err,
                        });
                    }
                    header_bytes_written = raw_head_bytes.len() as u64;
                }
                if status == StatusCode::OK && !options.save_headers && skip_prefix == 0 {
                    sink.enable_checkpoint(
                        options,
                        output_plan,
                        initial_url,
                        0,
                        content_length,
                        response_validator.clone(),
                    );
                }
                let mut skip_remaining = skip_prefix;
                let mut output_bytes_written = 0u64;
                let mut warc_tmp = warc_resp_capture.as_mut().map(|c| &mut c.temp);

                let stream_res = stream_http_proxy_body(
                    &mut stream,
                    initial_body,
                    is_chunked,
                    content_length,
                    options.read_timeout,
                    &mut limiter,
                    controls,
                    &mut |chunk| {
                        // Capture raw wire bytes into WARC BEFORE `--start-pos` skipping.
                        write_proxy_warc_chunk(warc_tmp.as_deref_mut(), chunk)?;
                        let tail = if skip_remaining > 0 {
                            let to_skip = (chunk.len() as u64).min(skip_remaining) as usize;
                            skip_remaining -= to_skip as u64;
                            &chunk[to_skip..]
                        } else {
                            chunk
                        };
                        if tail.is_empty() {
                            return Ok(());
                        }
                        sink.write_all(tail)?;
                        output_bytes_written =
                            output_bytes_written.saturating_add(tail.len() as u64);
                        Ok(())
                    },
                )
                .await;

                if let Err(err) = stream_res {
                    if !options.save_headers && output_bytes_written > 0 {
                        sink.preserve_into_partial(
                            partial,
                            skip_prefix,
                            output_bytes_written,
                            content_length,
                            response_validator,
                        );
                    } else if skip_prefix > 0 || options.save_headers {
                        *partial = FtpPartialState::fresh();
                    }
                    stream.shutdown_best_effort().await;
                    let flush_res = flush_warc_on_result(
                        warc.as_deref_mut(),
                        warc_resp_capture.take(),
                        &wire_target_url,
                        status,
                        response_ct.as_deref(),
                        redirect_location.as_deref(),
                        now,
                        Some(&err),
                    );
                    return Err(match flush_res.err() {
                        Some(ferr) => higher_priority_error(err, ferr),
                        None => err,
                    });
                }

                if let Err(err) = sink.flush() {
                    if !options.save_headers && output_bytes_written > 0 {
                        sink.preserve_into_partial(
                            partial,
                            skip_prefix,
                            output_bytes_written,
                            content_length,
                            response_validator,
                        );
                    } else if skip_prefix > 0 || options.save_headers {
                        *partial = FtpPartialState::fresh();
                    }
                    stream.shutdown_best_effort().await;
                    let flush_res = flush_warc_on_result(
                        warc.as_deref_mut(),
                        warc_resp_capture.take(),
                        &wire_target_url,
                        status,
                        response_ct.as_deref(),
                        redirect_location.as_deref(),
                        now,
                        Some(&err),
                    );
                    return Err(match flush_res.err() {
                        Some(ferr) => higher_priority_error(err, ferr),
                        None => err,
                    });
                }
                stream.shutdown_best_effort().await;
                let proxy_mtime = if options.use_server_timestamps {
                    headers
                        .get(LAST_MODIFIED)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| httpdate::parse_http_date(s.trim()).ok())
                } else {
                    None
                };
                let commit_res = match sink
                    .verified(
                        options,
                        controls,
                        initial_url,
                        partial,
                        skip_prefix,
                        output_bytes_written,
                        content_length,
                        response_validator,
                    )
                    .await
                {
                    Ok(sink) => {
                        *partial = FtpPartialState::fresh();
                        sink.commit(output_plan, options, proxy_mtime)
                    }
                    Err(err) => Err(err),
                };
                let flush_res = flush_warc_http_response(
                    warc.as_deref_mut(),
                    warc_resp_capture.take(),
                    &wire_target_url,
                    status,
                    response_ct.as_deref(),
                    redirect_location.as_deref(),
                    None,
                    now,
                );
                let saved_path = match (commit_res, flush_res) {
                    (Ok(p), Ok(())) => p,
                    (Ok(_), Err(ferr)) => return Err(ferr),
                    (Err(cerr), Ok(())) => return Err(cerr),
                    (Err(cerr), Err(ferr)) => return Err(higher_priority_error(cerr, ferr)),
                };

                let total_output_bytes = header_bytes_written.saturating_add(output_bytes_written);
                let display_saved = display_path_relative(&saved_path, effective_cwd);
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(stderr, "'{display_saved}' saved [{total_output_bytes}]");
                }
                return Ok(DownloadOutcome {
                    initial_url: initial_url.clone(),
                    final_url: initial_url.clone(),
                    redirects_followed: 0,
                    status: Some(status),
                    bytes_written: total_output_bytes,
                    saved_path: Some(saved_path),
                    skipped_existing: false,
                    content_type: response_ct,
                });
            }
            OutputPlan::Discard | OutputPlan::SkipExisting { .. } => unreachable!(),
        }
    }
}

fn wire_headers_to_header_map(wire_headers: &[(String, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, val) in wire_headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(val),
        ) {
            map.append(hn, hv);
        }
    }
    map
}

fn parse_proxy_http_version(raw_head_bytes: &[u8]) -> Version {
    if raw_head_bytes.starts_with(b"HTTP/1.0") {
        Version::HTTP_10
    } else if raw_head_bytes.starts_with(b"HTTP/0.9") {
        Version::HTTP_09
    } else {
        Version::HTTP_11
    }
}

fn write_proxy_warc_chunk(
    warc_tmp: Option<&mut WarcTempFile>,
    chunk: &[u8],
) -> Result<(), RwgetError> {
    if let Some(wt) = warc_tmp {
        wt.write_all(chunk).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: Failed writing WARC temp file: {err}"),
            )
        })?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn capture_proxy_body_to_warc(
    stream: &mut FtpStream,
    initial_body: Vec<u8>,
    is_chunked: bool,
    content_length: Option<u64>,
    read_timeout: Option<Duration>,
    limiter: &mut RateLimiter,
    controls: &DownloadControls,
    mut warc_tmp: Option<&mut WarcTempFile>,
) -> Result<(), RwgetError> {
    stream_http_proxy_body(
        stream,
        initial_body,
        is_chunked,
        content_length,
        read_timeout,
        limiter,
        controls,
        &mut |chunk| write_proxy_warc_chunk(warc_tmp.as_deref_mut(), chunk),
    )
    .await
}

fn set_wire_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    headers.push((name.to_string(), value));
}

fn remove_wire_header(headers: &mut Vec<(String, String)>, name: &str) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
}

fn has_wire_header(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
}

fn extract_proxy_content_type(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let media = raw.split(';').next()?.trim().to_ascii_lowercase();
    if media.is_empty() {
        None
    } else {
        Some(media)
    }
}

async fn read_http_proxy_response_head(
    stream: &mut FtpStream,
    timeout: Option<Duration>,
    cancel: &CancellationToken,
) -> Result<(StatusCode, HeaderMap, Vec<u8>, Vec<u8>), RwgetError> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];

    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(RwgetError::new(
                WgetExitCode::ProtocolError,
                "rwget: HTTP proxy response header exceeded limit",
            ));
        }
        let n = stream.read_chunk(&mut chunk, timeout, cancel).await?;
        if n == 0 {
            return Err(RwgetError::with_detail(
                WgetExitCode::NetworkError,
                ErrorDetail::TransientNetwork,
                "rwget: HTTP proxy closed connection before sending response headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let trailing = buf.split_off(head_end);
    let head_text = String::from_utf8_lossy(&buf);
    let mut lines = head_text.split("\r\n");
    let status_line = lines.next().ok_or_else(|| {
        RwgetError::new(
            WgetExitCode::ProtocolError,
            "rwget: HTTP proxy sent empty response",
        )
    })?;

    let mut status_parts = status_line.split_whitespace();
    let _http_ver = status_parts.next();
    let code_str = status_parts.next().ok_or_else(|| {
        RwgetError::new(
            WgetExitCode::ProtocolError,
            "rwget: malformed HTTP proxy status line",
        )
    })?;
    let code = code_str.parse::<u16>().map_err(|_| {
        RwgetError::new(
            WgetExitCode::ProtocolError,
            "rwget: invalid HTTP status code from proxy",
        )
    })?;
    let status = StatusCode::from_u16(code).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ProtocolError,
            "rwget: invalid HTTP status code from proxy",
        )
    })?;

    let mut headers = HeaderMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((raw_name, raw_val)) = line.split_once(':') {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(raw_name.trim().as_bytes()),
                HeaderValue::from_str(raw_val.trim()),
            ) {
                headers.append(name, val);
            }
        }
    }

    Ok((status, headers, buf, trailing))
}

#[allow(clippy::too_many_arguments)]
async fn stream_http_proxy_body<F>(
    stream: &mut FtpStream,
    initial_body: Vec<u8>,
    is_chunked: bool,
    content_length: Option<u64>,
    read_timeout: Option<Duration>,
    limiter: &mut RateLimiter,
    controls: &DownloadControls,
    on_chunk: &mut F,
) -> Result<(), RwgetError>
where
    F: FnMut(&[u8]) -> Result<(), RwgetError>,
{
    if is_chunked {
        return stream_http_chunked_body(
            stream,
            initial_body,
            read_timeout,
            limiter,
            controls,
            on_chunk,
        )
        .await;
    }

    let mut received: u64 = 0;
    if !initial_body.is_empty() {
        let take = match content_length {
            Some(cl) => (initial_body.len() as u64).min(cl) as usize,
            None => initial_body.len(),
        };
        if take > 0 {
            on_chunk(&initial_body[..take])?;
            received = received.saturating_add(take as u64);
            limiter
                .throttle(take as u64, controls.clock.as_ref(), &controls.cancel)
                .await?;
        }
    }

    let mut buf = vec![0u8; DATA_READ_BUF_SIZE];
    loop {
        if let Some(cl) = content_length {
            if received >= cl {
                break;
            }
        }
        let n = stream
            .read_chunk(&mut buf, read_timeout, &controls.cancel)
            .await?;
        if n == 0 {
            if let Some(cl) = content_length {
                if received < cl {
                    return Err(RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        ErrorDetail::TransientNetwork,
                        format!("rwget: HTTP proxy response truncated at byte {received}/{cl}"),
                    ));
                }
            }
            break;
        }
        let take = match content_length {
            Some(cl) => (n as u64).min(cl - received) as usize,
            None => n,
        };
        if take > 0 {
            on_chunk(&buf[..take])?;
            received = received.saturating_add(take as u64);
            limiter
                .throttle(take as u64, controls.clock.as_ref(), &controls.cancel)
                .await?;
        }
    }
    Ok(())
}

async fn stream_http_chunked_body<F>(
    stream: &mut FtpStream,
    mut buf: Vec<u8>,
    read_timeout: Option<Duration>,
    limiter: &mut RateLimiter,
    controls: &DownloadControls,
    on_chunk: &mut F,
) -> Result<(), RwgetError>
where
    F: FnMut(&[u8]) -> Result<(), RwgetError>,
{
    let mut read_scratch = vec![0u8; DATA_READ_BUF_SIZE];

    loop {
        // Read chunk-size line terminated by `\r\n`.
        let crlf_pos = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            let n = stream
                .read_chunk(&mut read_scratch, read_timeout, &controls.cancel)
                .await?;
            if n == 0 {
                return Err(RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::TransientNetwork,
                    "rwget: premature EOF in chunked HTTP proxy response",
                ));
            }
            buf.extend_from_slice(&read_scratch[..n]);
        };

        let size_line = String::from_utf8_lossy(&buf[..crlf_pos]).into_owned();
        buf.drain(..crlf_pos + 2);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let mut remaining = usize::from_str_radix(hex_part, 16).map_err(|_| {
            RwgetError::new(
                WgetExitCode::ProtocolError,
                "rwget: invalid chunk size in HTTP proxy response",
            )
        })?;

        if remaining == 0 {
            return Ok(());
        }

        while remaining > 0 {
            if buf.is_empty() {
                let n = stream
                    .read_chunk(&mut read_scratch, read_timeout, &controls.cancel)
                    .await?;
                if n == 0 {
                    return Err(RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        ErrorDetail::TransientNetwork,
                        "rwget: premature EOF reading chunk body from HTTP proxy",
                    ));
                }
                buf.extend_from_slice(&read_scratch[..n]);
            }
            let take = remaining.min(buf.len());
            on_chunk(&buf[..take])?;
            buf.drain(..take);
            remaining -= take;
            limiter
                .throttle(take as u64, controls.clock.as_ref(), &controls.cancel)
                .await?;
        }

        // Consume trailing `\r\n` after chunk payload.
        while buf.len() < 2 {
            let n = stream
                .read_chunk(&mut read_scratch, read_timeout, &controls.cancel)
                .await?;
            if n == 0 {
                return Err(RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::TransientNetwork,
                    "rwget: premature EOF expecting chunk terminator from HTTP proxy",
                ));
            }
            buf.extend_from_slice(&read_scratch[..n]);
        }
        if &buf[..2] != b"\r\n" {
            return Err(RwgetError::new(
                WgetExitCode::ProtocolError,
                "rwget: invalid chunk terminator in HTTP proxy response",
            ));
        }
        buf.drain(..2);
    }
}

// ===========================================================================
// Protocol Parsers, Helpers & Network Primitives
// ===========================================================================

/// Parses an RFC 959 `227` `PASV` reply into a validated IPv4 `SocketAddr` (port > 0).
/// Invalid format or port 0 returns [`WgetExitCode::NetworkError`] (4, matching `FTPINVPASV`).
pub fn parse_pasv_response(line: &str) -> Result<SocketAddr, RwgetError> {
    let body = line.get(3..).unwrap_or(line);
    let candidate = if let (Some(open), Some(close)) = (body.find('('), body.rfind(')')) {
        if open < close {
            &body[open + 1..close]
        } else {
            body
        }
    } else {
        body
    };

    // Find the first digit and parse exactly 6 comma-separated u8 octets.
    let start = candidate
        .find(|c: char| c.is_ascii_digit())
        .ok_or_else(invalid_pasv_error)?;
    let tail = &candidate[start..];
    let mut nums = [0u8; 6];
    let mut parts = tail.split(',');
    for (idx, slot) in nums.iter_mut().enumerate() {
        let raw = parts.next().ok_or_else(invalid_pasv_error)?.trim();
        let digits = if idx == 5 {
            let end = raw.find(|c: char| !c.is_ascii_digit()).unwrap_or(raw.len());
            &raw[..end]
        } else {
            raw
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid_pasv_error());
        }
        *slot = digits.parse::<u8>().map_err(|_| invalid_pasv_error())?;
    }

    let port = (u16::from(nums[4]) << 8) | u16::from(nums[5]);
    if port == 0 {
        return Err(invalid_pasv_error());
    }

    let ip = Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3]);
    Ok(SocketAddr::new(IpAddr::V4(ip), port))
}

/// Parses an RFC 2428 `229` `EPSV` reply (`(...|||port|...)`) into a validated TCP port (> 0).
/// Invalid format or port 0 returns [`WgetExitCode::NetworkError`] (4, matching `FTPINVPASV`).
pub fn parse_epsv_response(line: &str) -> Result<u16, RwgetError> {
    let body = line.get(3..).unwrap_or(line);
    let open = body.find('(').ok_or_else(invalid_pasv_error)?;
    let close = body.rfind(')').ok_or_else(invalid_pasv_error)?;
    if open + 4 >= close {
        return Err(invalid_pasv_error());
    }
    let inside = &body[open + 1..close];
    let delim = inside.as_bytes()[0];
    if !(33..=126).contains(&delim) || inside.as_bytes().last() != Some(&delim) {
        return Err(invalid_pasv_error());
    }
    let delim_char = delim as char;
    let fields: Vec<&str> = inside.split(delim_char).collect();
    // Expected for `|||12345|`: `["", "", "", "12345", ""]` (5 elements).
    if fields.len() != 5 || !fields[0].is_empty() || !fields[4].is_empty() {
        return Err(invalid_pasv_error());
    }
    let port_str = fields[3];
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_pasv_error());
    }
    let port = port_str.parse::<u16>().map_err(|_| invalid_pasv_error())?;
    if port == 0 {
        return Err(invalid_pasv_error());
    }
    Ok(port)
}

fn invalid_pasv_error() -> RwgetError {
    RwgetError::with_detail(
        WgetExitCode::NetworkError,
        ErrorDetail::General,
        "rwget: Invalid PASV/EPSV response from FTP server.",
    )
}

fn listing_hint_for_entry(entry: &FtpFileEntry) -> FtpListingHint {
    match entry.entry_type {
        FtpEntryType::File => FtpListingHint {
            size: entry.size,
            timestamp: entry.parsed_timestamp,
            permissions: entry.permissions,
        },
        _ => FtpListingHint {
            size: None,
            timestamp: None,
            permissions: entry.permissions,
        },
    }
}

/// Parses an RFC 3659 `213 YYYYMMDDHHMMSS[.sss]` `MDTM` reply into a validated UTC [`SystemTime`].
pub(crate) fn parse_mdtm_213_reply(line: &str) -> Option<SystemTime> {
    let rest = line.get(3..)?.trim();
    let tok = rest.split_whitespace().next()?;
    let (whole, frac_opt) = match tok.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (tok, None),
    };
    if whole.len() != 14 || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(frac) = frac_opt {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let year = whole[0..4].parse::<i64>().ok()?;
    let month = whole[4..6].parse::<u32>().ok()?;
    let day = whole[6..8].parse::<u32>().ok()?;
    let hour = whole[8..10].parse::<u32>().ok()?;
    let min = whole[10..12].parse::<u32>().ok()?;
    let sec = whole[12..14].parse::<u32>().ok()?;
    utc_datetime_to_system_time(year, month, day, hour, min, sec)
}

fn parse_reply_code(line: &str) -> Option<u16> {
    let bytes = line.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
        || !bytes[2].is_ascii_digit()
    {
        return None;
    }
    std::str::from_utf8(&bytes[..3]).ok()?.parse::<u16>().ok()
}

fn parse_150_expected_bytes(line: &str) -> Option<u64> {
    let lower = line.to_ascii_lowercase();
    let bytes_idx = lower.rfind(" bytes)")?;
    let before = &line[..bytes_idx];
    let open_paren = before.rfind('(')?;
    let num_str = before[open_paren + 1..].trim();
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    num_str.parse::<u64>().ok()
}

fn resolve_ftp_credentials(options: &Options, url: &Url) -> Result<(String, String), RwgetError> {
    let url_user = if url.username().is_empty() {
        None
    } else {
        Some(percent_decode_utf8(url.username()))
    };
    let url_pass = url.password().map(percent_decode_utf8);

    let netrc = url
        .host_str()
        .and_then(|host| crate::netrc::lookup_netrc_for_host(options, host));

    let explicit_or_url_user = options
        .ftp_user
        .clone()
        .or_else(|| options.user.clone())
        .or(url_user);

    let username = explicit_or_url_user
        .clone()
        .or_else(|| netrc.as_ref().and_then(|n| n.login.clone()))
        .unwrap_or_else(|| "anonymous".to_string());

    let netrc_pass = netrc.as_ref().and_then(|n| {
        if explicit_or_url_user.is_none() || n.login.as_deref().is_none_or(|nl| nl == username) {
            n.password.as_ref().map(|s| s.as_str().to_string())
        } else {
            None
        }
    });

    let password = options
        .ftp_password
        .as_ref()
        .map(|s| s.as_str().to_string())
        .or_else(|| options.password.as_ref().map(|s| s.as_str().to_string()))
        .or(url_pass)
        .or(netrc_pass)
        .unwrap_or_else(|| {
            if username.eq_ignore_ascii_case("anonymous") {
                "-wget@".to_string()
            } else {
                String::new()
            }
        });

    validate_ftp_arg(&username)?;
    validate_ftp_arg(&password)?;
    Ok((username, password))
}

fn validate_ftp_arg(arg: &str) -> Result<(), RwgetError> {
    if arg.contains('\r') || arg.contains('\n') || arg.contains('\0') {
        return Err(RwgetError::new(
            WgetExitCode::ProtocolError,
            "rwget: refused FTP argument containing control characters",
        ));
    }
    Ok(())
}

fn split_ftp_url_path(url: &Url) -> Result<(Vec<String>, String, String), RwgetError> {
    let raw_path = url.path();
    let trimmed = raw_path.strip_prefix('/').unwrap_or(raw_path);
    if trimmed.is_empty() {
        return Ok((Vec::new(), String::new(), String::new()));
    }

    if trimmed.ends_with('/') {
        let mut dirs = Vec::new();
        for seg in trimmed.split('/') {
            if seg.is_empty() {
                continue;
            }
            let decoded = percent_decode_utf8(seg);
            validate_ftp_arg(&decoded)?;
            dirs.push(decoded);
        }
        return Ok((dirs, String::new(), String::new()));
    }

    let parts: Vec<&str> = trimmed.split('/').collect();
    let raw_file = (*parts.last().unwrap_or(&"")).to_string();
    let decoded_file = percent_decode_utf8(&raw_file);
    validate_ftp_arg(&decoded_file)?;

    let mut dirs = Vec::new();
    for seg in &parts[..parts.len() - 1] {
        if seg.is_empty() {
            continue;
        }
        let decoded = percent_decode_utf8(seg);
        validate_ftp_arg(&decoded)?;
        dirs.push(decoded);
    }

    Ok((dirs, raw_file, decoded_file))
}

fn build_entry_url(
    base_url: &Url,
    dir_segments: &[String],
    entry_name: &str,
) -> Result<Url, RwgetError> {
    let mut new_path = String::from("/");
    for seg in dir_segments {
        new_path.push_str(&percent_encode_path_segment(seg));
        new_path.push('/');
    }
    new_path.push_str(&percent_encode_path_segment(entry_name));

    let mut cloned = base_url.clone();
    cloned.set_path(&new_path);
    cloned.set_query(None);
    cloned.set_fragment(None);
    Ok(cloned)
}

fn percent_decode_utf8(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded != 0 {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

fn percent_encode_path_segment(seg: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(seg.len());
    for &b in seg.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn make_tls_server_name(host: &str) -> Result<ServerName<'static>, RwgetError> {
    let unbracketed = strip_ipv6_brackets(host);
    ServerName::try_from(unbracketed.to_string()).map_err(|_| {
        RwgetError::new(
            WgetExitCode::SslVerifyError,
            format!("rwget: invalid TLS server name '{unbracketed}'"),
        )
    })
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn format_host_header(url: &Url, ftps_implicit: bool) -> String {
    let host = url.host_str().unwrap_or("");
    let default_port = if url.scheme() == "ftps" && ftps_implicit {
        990
    } else {
        21
    };
    match url.port() {
        Some(p) if p != default_port => format!("{host}:{p}"),
        _ => host.to_string(),
    }
}

fn listing_target_dir<'a>(
    output_plan: &'a OutputPlan,
    effective_cwd: &'a Path,
) -> (&'a Path, bool) {
    match output_plan {
        OutputPlan::OverwriteFile {
            target_dir,
            create_dir,
            ..
        }
        | OutputPlan::ResumeFile {
            target_dir,
            create_dir,
            ..
        }
        | OutputPlan::UniqueFile {
            target_dir,
            create_dir,
            ..
        } => (target_dir.as_path(), *create_dir),
        OutputPlan::Stdout | OutputPlan::Discard | OutputPlan::SkipExisting { .. } => {
            (effective_cwd, false)
        }
    }
}

fn resolve_glob_base_dir(options: &Options, effective_cwd: &Path) -> (PathBuf, bool) {
    if let Some(prefix) = options
        .directory_prefix
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        let dir = if prefix.is_absolute() || effective_cwd.as_os_str().is_empty() {
            prefix.to_path_buf()
        } else {
            effective_cwd.join(prefix)
        };
        (dir, true)
    } else {
        (effective_cwd.to_path_buf(), false)
    }
}

fn write_listing_file(
    target_dir: &Path,
    create_dir: bool,
    raw_listing: &[u8],
) -> Result<(), RwgetError> {
    let listing_path = verify_child_path_inside_dir(target_dir, ".listing")?;
    let mut staged = StagedFile::open(target_dir, create_dir)?;
    staged.write_all(raw_listing).map_err(|err| {
        RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Failed writing FTP listing file '{}': {err}",
                listing_path.display()
            ),
        )
    })?;
    let _ = staged.commit_replace(&listing_path)?;
    Ok(())
}

fn apply_preserved_permissions(path: &Path, unix_mode: u32) -> Result<(), RwgetError> {
    let meta = fs::metadata(path).map_err(|err| {
        RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Cannot inspect permissions for '{}': {err}",
                path.display()
            ),
        )
    })?;
    let mut perms = meta.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(unix_mode & 0o777);
    }
    #[cfg(windows)]
    {
        // On Windows NTFS, POSIX rwx mode bits do not map 1:1; reflect owner-write (`0o200`)
        // via the NTFS read-only flag.
        perms.set_readonly((unix_mode & 0o200) == 0);
    }
    fs::set_permissions(path, perms).map_err(|err| {
        RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Cannot set permissions on '{}': {err}",
                path.display()
            ),
        )
    })?;
    Ok(())
}

fn classify_control_failure(reply: &FtpReply, context: &str) -> RwgetError {
    if reply.code == 530 || reply.code == 430 {
        return RwgetError::new(
            WgetExitCode::AuthError,
            format!("rwget: FTP authentication failed ({}).", reply.code),
        );
    }
    if reply.is_transient_negative() {
        return RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::TransientNetwork,
            format!("rwget: FTP transient failure ({}): {context}.", reply.code),
        );
    }
    RwgetError::new(
        WgetExitCode::ServerError,
        format!("rwget: {context} (FTP {}).", reply.code),
    )
}

fn classify_transfer_completion_failure(reply: &FtpReply, is_ftps: bool) -> RwgetError {
    if reply.code == 425 && is_ftps {
        return RwgetError::new(
            WgetExitCode::ServerError,
            "rwget: FTPS server rejects new SSL sessions in the data connection (425).",
        );
    }
    if reply.is_transient_negative() {
        return RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::TransientNetwork,
            format!("rwget: FTP data transfer aborted ({}).", reply.code),
        );
    }
    RwgetError::new(
        WgetExitCode::ServerError,
        format!("rwget: FTP data transfer failed ({}).", reply.code),
    )
}

fn log_ftp_server_response<E: Write>(options: &Options, stderr: &mut E, reply: &FtpReply) {
    if options.server_response && options.verbosity != Verbosity::Quiet {
        for line in &reply.lines {
            let _ = writeln!(stderr, "  {line}");
        }
    }
}

async fn connect_tcp_host_via_client(
    client: &TransportClient,
    host: &str,
    port: u16,
    connect_timeout: Option<Duration>,
    cancel: &CancellationToken,
) -> Result<TcpStream, RwgetError> {
    if cancel.is_cancelled() {
        return Err(cancelled_error());
    }

    let addrs = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(cancelled_error()),
        res = client.resolve_host_addrs(host, port) => res?,
    };

    let local_bind_ip = client.config().local_address;
    let mut last_err: Option<RwgetError> = None;
    for addr in addrs {
        match connect_tcp_addr_bound(addr, local_bind_ip, connect_timeout, cancel).await {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                if err.detail() == ErrorDetail::Cancelled {
                    return Err(err);
                }
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::TransientNetwork,
            format!("rwget: failed to connect to '{host}:{port}'"),
        )
    }))
}

async fn connect_tcp_addr_bound(
    addr: SocketAddr,
    local_bind_ip: Option<IpAddr>,
    connect_timeout: Option<Duration>,
    cancel: &CancellationToken,
) -> Result<TcpStream, RwgetError> {
    if let Some(local_ip) = local_bind_ip {
        let socket = match (local_ip, addr) {
            (IpAddr::V4(_), SocketAddr::V4(_)) => TcpSocket::new_v4(),
            (IpAddr::V6(_), SocketAddr::V6(_)) => TcpSocket::new_v6(),
            _ => {
                return Err(RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::General,
                    "rwget: --bind-address IP family does not match remote target address",
                ));
            }
        }
        .map_err(|e| classify_rustls_io_error(&e))?;
        socket
            .bind(SocketAddr::new(local_ip, 0))
            .map_err(|e| classify_rustls_io_error(&e))?;
        await_io_with_timeout(socket.connect(addr), connect_timeout, cancel).await
    } else {
        await_io_with_timeout(TcpStream::connect(addr), connect_timeout, cancel).await
    }
}

async fn await_io_with_timeout<T, Fut>(
    fut: Fut,
    timeout: Option<Duration>,
    cancel: &CancellationToken,
) -> Result<T, RwgetError>
where
    Fut: std::future::Future<Output = io::Result<T>>,
{
    if cancel.is_cancelled() {
        return Err(cancelled_error());
    }

    let res = match timeout {
        Some(limit) => {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(cancelled_error()),
                timed = tokio::time::timeout(limit, fut) => match timed {
                    Ok(io_res) => io_res,
                    Err(_) => {
                        return Err(RwgetError::with_detail(
                            WgetExitCode::NetworkError,
                            ErrorDetail::Timeout,
                            "rwget: network I/O timed out",
                        ));
                    }
                }
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(cancelled_error()),
                io_res = fut => io_res,
            }
        }
    };

    res.map_err(|io_err| {
        if is_timeout_error(&io_err) {
            RwgetError::with_detail(
                WgetExitCode::NetworkError,
                ErrorDetail::Timeout,
                format!("network timeout: {io_err}"),
            )
        } else if is_connection_refused_error(&io_err) {
            RwgetError::with_detail(
                WgetExitCode::NetworkError,
                ErrorDetail::ConnectionRefused,
                format!("network connection refused: {io_err}"),
            )
        } else {
            classify_rustls_io_error(&io_err)
        }
    })
}

fn sanitize_url_for_log(url: &Url) -> String {
    let mut cloned = url.clone();
    if !cloned.username().is_empty() || cloned.password().is_some() {
        let _ = cloned.set_username("<redacted>");
        let _ = cloned.set_password(None);
    }
    cloned.into()
}

fn log_error<E: Write>(verbosity: Verbosity, stderr: &mut E, err: &RwgetError) {
    if verbosity != Verbosity::Quiet {
        let _ = writeln!(stderr, "{err}");
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use url::Url;

    use super::{
        parse_150_expected_bytes, parse_epsv_response, parse_mdtm_213_reply, parse_pasv_response,
        resolve_ftp_credentials, split_ftp_url_path,
    };
    use crate::cli::SecretString;
    use crate::config::Options;
    use crate::error::WgetExitCode;
    use crate::ftp_ls::utc_datetime_to_system_time;

    #[test]
    fn parses_valid_and_rejects_invalid_pasv_and_epsv_responses() {
        assert_eq!(
            parse_pasv_response("227 Entering Passive Mode (127,0,0,1,195,149).").unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 195 * 256 + 149)
        );
        assert_eq!(
            parse_pasv_response("227 Entering Passive Mode 10,0,0,5,1,2").unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 258)
        );

        for bad_pasv in [
            "227 Entering Passive Mode (127,0,0,1,0,0).",
            "227 Entering Passive Mode (999,0,0,1,1,1).",
            "227 garbage without numbers",
            "227 (127,0,0,1,10)",
        ] {
            let err = parse_pasv_response(bad_pasv).unwrap_err();
            assert_eq!(err.exit_code(), WgetExitCode::NetworkError);
        }

        assert_eq!(
            parse_epsv_response("229 Entering Extended Passive Mode (|||49152|)").unwrap(),
            49152
        );
        for bad_epsv in [
            "229 Entering Extended Passive Mode (|||0|)",
            "229 Entering Extended Passive Mode (|||99999|)",
            "229 bad format",
        ] {
            let err = parse_epsv_response(bad_epsv).unwrap_err();
            assert_eq!(err.exit_code(), WgetExitCode::NetworkError);
        }
    }

    #[test]
    fn parses_150_expected_bytes_and_ftp_url_paths() {
        assert_eq!(
            parse_150_expected_bytes(
                "150 Opening BINARY mode data connection for payload.bin (4096 bytes)."
            ),
            Some(4096)
        );
        assert_eq!(
            parse_150_expected_bytes("150 Opening BINARY mode data connection."),
            None
        );

        let u_file = Url::parse("ftp://127.0.0.1/pub/sub/my%20file.bin").unwrap();
        let (dirs, raw, dec) = split_ftp_url_path(&u_file).unwrap();
        assert_eq!(dirs, vec!["pub", "sub"]);
        assert_eq!(raw, "my%20file.bin");
        assert_eq!(dec, "my file.bin");

        let u_dir = Url::parse("ftp://127.0.0.1/pub/").unwrap();
        let (dirs, raw, dec) = split_ftp_url_path(&u_dir).unwrap();
        assert_eq!(dirs, vec!["pub"]);
        assert_eq!(raw, "");
        assert_eq!(dec, "");
    }

    #[test]
    fn resolves_ftp_credential_precedence_correctly() {
        let u_plain = Url::parse("ftp://127.0.0.1/file.bin").unwrap();
        let u_creds = Url::parse("ftp://urluser:urlpass@127.0.0.1/file.bin").unwrap();

        // Anonymous default
        assert_eq!(
            resolve_ftp_credentials(&Options::default(), &u_plain).unwrap(),
            ("anonymous".to_string(), "-wget@".to_string())
        );

        // URL embedded credentials
        assert_eq!(
            resolve_ftp_credentials(&Options::default(), &u_creds).unwrap(),
            ("urluser".to_string(), "urlpass".to_string())
        );

        // --user / --password overrides URL
        let opts_generic = Options {
            user: Some("genuser".to_string()),
            password: Some(SecretString::new("genpass")),
            ..Options::default()
        };
        assert_eq!(
            resolve_ftp_credentials(&opts_generic, &u_creds).unwrap(),
            ("genuser".to_string(), "genpass".to_string())
        );

        // --ftp-user / --ftp-password overrides --user / --password and URL
        let opts_ftp = Options {
            user: Some("genuser".to_string()),
            password: Some(SecretString::new("genpass")),
            ftp_user: Some("ftpuser".to_string()),
            ftp_password: Some(SecretString::new("ftppass")),
            ..Options::default()
        };
        assert_eq!(
            resolve_ftp_credentials(&opts_ftp, &u_creds).unwrap(),
            ("ftpuser".to_string(), "ftppass".to_string())
        );
    }

    #[test]
    fn parses_valid_and_rejects_invalid_mdtm_213_replies() {
        assert_eq!(
            parse_mdtm_213_reply("213 20240615102030"),
            utc_datetime_to_system_time(2024, 6, 15, 10, 20, 30)
        );
        assert_eq!(
            parse_mdtm_213_reply("213 20240615102030.789"),
            utc_datetime_to_system_time(2024, 6, 15, 10, 20, 30)
        );
        for bad in [
            "213 20240230120000",
            "213 20241301000000",
            "213 20240101250000",
            "213 20240101120000.",
            "213 20240101120000.abc",
            "213 20240101",
            "213 garbage",
        ] {
            assert_eq!(
                parse_mdtm_213_reply(bad),
                None,
                "malformed MDTM reply '{bad}' must return None"
            );
        }
    }
}
