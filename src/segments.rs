//! `--segments`: one file fetched as several byte ranges at the same time.
//!
//! The ordinary request loop in [`crate::download`] sends the first request with
//! `Range: bytes=0-0`, so redirects, authentication, cookies and proxies behave as usual. When
//! the answer proves that the server can serve fixed ranges of one exact version, this module
//! fetches those ranges; otherwise the loop continues with a normal download.
//!
//! Every range must come from the version named by one strong `ETag`. Any contradiction fails the
//! file instead of combining bytes of different versions.

use std::ffi::OsString;
use std::fmt::Display;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::header::{
    HeaderMap, HeaderValue, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_RANGE,
    COOKIE, IF_RANGE, RANGE,
};
use http::{Method, StatusCode};
use tokio::sync::mpsc;
use url::Url;

use crate::auth::{self, OriginCredentials};
use crate::cli::{CompressionMode, OutputDocument};
use crate::config::{Options, Verbosity};
use crate::download::{
    commit_staged_for_plan, emit_progress_summary, extract_content_type, log_saved,
    next_chunk_with_timeout, parse_last_modified, resolve_final_output_plan, sanitize_url_for_log,
    send_once_with_timeout, DownloadControls, DownloadOutcome, SessionState,
};
use crate::error::{ErrorDetail, RwgetError, WgetExitCode};
use crate::output::{display_path_relative, OutputPlan, StagedFile};
use crate::proxy;
use crate::resume::{validate_partial_response, ContentRange, ResourceValidator};
use crate::retry::{cancelled_error, RetryPolicy};
use crate::transport::{TransportClient, TransportRequest, TransportResponse};
use crate::url_policy::normalize_target_url;

/// Smaller files are not worth the extra connections.
const MIN_FILE_SIZE: u64 = 8 * 1024 * 1024;
const MIN_SEGMENT_SIZE: u64 = 1024 * 1024;
/// Chunks waiting for the disk. Full queues slow the network down instead of using memory.
const WRITE_QUEUE_CHUNKS: usize = 64;

/// Progress of the segmented attempt within one download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SegmentMode {
    /// Download over a single connection.
    Off,
    /// The next request asks whether the server supports segments.
    Probe,
    /// Segments ran with their own retries, so a failure is final.
    Finished,
}

impl SegmentMode {
    pub(crate) fn for_download(options: &Options, method: &Method, plan: &OutputPlan) -> Self {
        let plain_file = matches!(
            plan,
            OutputPlan::OverwriteFile { .. } | OutputPlan::UniqueFile { .. }
        );
        if options.segments > 1
            && *method == Method::GET
            && plain_file
            && single_stream_reason(options).is_none()
        {
            Self::Probe
        } else {
            Self::Off
        }
    }
}

/// Explains once per batch why `--segments` has no effect with these options and URLs.
pub(crate) fn explain_single_stream<W: Write>(
    options: &Options,
    raw_urls: &[OsString],
    log: &mut W,
) {
    if options.segments < 2 || options.verbosity == Verbosity::Quiet {
        return;
    }
    let reason = single_stream_reason(options).or_else(|| single_stream_batch(options, raw_urls));
    if let Some(reason) = reason {
        let _ = writeln!(
            log,
            "rwget: --segments ignored, using one connection per file: {reason}."
        );
    }
}

fn single_stream_batch(options: &Options, raw_urls: &[OsString]) -> Option<&'static str> {
    if raw_urls.len() > 1 && options.output_document.is_some() {
        return Some("all URLs share the -O output");
    }
    // Invalid URLs report their own error.
    let mut urls = raw_urls
        .iter()
        .filter_map(|raw| normalize_target_url(raw, options.iri).ok())
        .peekable();
    (urls.peek().is_some() && urls.all(|url| matches!(url.scheme(), "ftp" | "ftps")))
        .then_some("FTP files use a single stream")
}

fn single_stream_reason(options: &Options) -> Option<&'static str> {
    let is_get = options.method.as_deref().unwrap_or("GET") == "GET" && !options.has_request_body();
    let wants_encoding = options
        .user_header("accept-encoding")
        .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
    [
        (
            options.spider || !is_get,
            "only GET downloads without a request body can be split",
        ),
        (
            options.output_document == Some(OutputDocument::Stdout),
            "the output is not a file",
        ),
        (options.continue_download, "-c resumes a single stream"),
        (options.timestamping, "-N is enabled"),
        (
            options.start_pos > 0 || options.user_header("range").is_some(),
            "a byte range was requested",
        ),
        (
            options.compression != CompressionMode::None || wants_encoding,
            "compressed transfer was requested",
        ),
        (options.ignore_length, "--ignore-length is enabled"),
        (
            options.save_headers || options.content_on_error,
            "response headers or error pages are saved",
        ),
        (options.warc_file.is_some(), "a WARC archive is written"),
        (
            options.recursive || options.page_requisites,
            "recursive retrieval is enabled",
        ),
    ]
    .into_iter()
    .find_map(|(applies, reason)| applies.then_some(reason))
}

/// Turns a request into the probe for range support.
pub(crate) fn add_probe_headers(headers: &mut HeaderMap) {
    headers.insert(RANGE, HeaderValue::from_static("bytes=0-0"));
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
}

/// What a `206` or `416` answer to the probe says about the file.
pub(crate) enum ProbeResult {
    Segments {
        total: u64,
        validator: ResourceValidator,
    },
    SingleStream(&'static str),
}

/// Judges the probe response, consuming its body so the connection can be reused.
pub(crate) async fn inspect_probe(
    response: &mut TransportResponse,
    options: &Options,
    controls: &DownloadControls,
) -> Result<ProbeResult, RwgetError> {
    let headers = response.headers();
    let ranges: Vec<_> = headers
        .get_all(CONTENT_RANGE)
        .iter()
        .map(|value| ContentRange::parse(value.to_str().unwrap_or("")))
        .collect();
    if response.status() == StatusCode::RANGE_NOT_SATISFIABLE {
        return match ranges[..] {
            [Ok(ContentRange::Unsatisfied { total: Some(0) })] => {
                Ok(ProbeResult::SingleStream("the file is empty"))
            }
            _ => Err(bad_range("the server rejected the first byte (416)")),
        };
    }

    if let [Ok(ContentRange::Satisfied {
        start: 0,
        end: 0,
        total: None,
    })] = ranges[..]
    {
        return Ok(ProbeResult::SingleStream("its size is unknown"));
    }
    let range = validate_partial_response(0, None, headers)?;
    if range.end != 0 {
        return Err(bad_range("the server ignored the requested range end"));
    }
    let is_encoded = is_encoded(headers);
    let validator = ResourceValidator::from_headers(headers);

    let mut received = 0;
    while let Some(chunk) =
        next_chunk_with_timeout(response, options.read_timeout, false, &controls.cancel).await?
    {
        received += chunk.len();
        if received > 1 {
            break;
        }
    }
    if received != 1 {
        return Err(bad_range("the first byte arrived with the wrong length"));
    }

    Ok(if is_encoded {
        ProbeResult::SingleStream("the server encodes the file")
    } else if validator.strong_etag.is_none() {
        ProbeResult::SingleStream("the server sends no strong ETag")
    } else if range.total < MIN_FILE_SIZE {
        ProbeResult::SingleStream("the file is small")
    } else {
        ProbeResult::Segments {
            total: range.total,
            validator,
        }
    })
}

fn is_encoded(headers: &HeaderMap) -> bool {
    headers
        .get_all(CONTENT_ENCODING)
        .iter()
        .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
}

fn bad_range(problem: impl Display) -> RwgetError {
    RwgetError::new(
        WgetExitCode::ServerError,
        format!("rwget: ERROR: cannot download in segments: {problem}."),
    )
}

/// Splits `0..total` into at most `max_segments` contiguous inclusive ranges of at least
/// `min_size` bytes. The first ranges take the remainder.
fn split_ranges(total: u64, max_segments: usize, min_size: u64) -> Vec<(u64, u64)> {
    let count = (total / min_size.max(1)).clamp(1, max_segments.max(1) as u64);
    let (size, remainder) = (total / count, total % count);
    let mut start = 0u64;
    (0..count)
        .map(|index| {
            let end = start + (size - 1) + u64::from(index < remainder);
            let range = (start, end);
            start = end.saturating_add(1);
            range
        })
        .collect()
}

/// Everything the segments of one file share.
pub(crate) struct SegmentedDownload<'a> {
    pub client: &'a TransportClient,
    pub options: &'a Options,
    pub controls: &'a DownloadControls,
    pub session: &'a SessionState,
    pub initial_url: &'a Url,
    /// URL after the probe's redirects; segments never follow another one.
    pub url: &'a Url,
    pub headers: &'a HeaderMap,
    /// `Authorization` value that may be repeated as it is (Basic only).
    pub authorization: Option<HeaderValue>,
    pub credentials: Option<&'a OriginCredentials>,
    pub redirects_followed: usize,
    pub output_plan: &'a OutputPlan,
    pub cwd: &'a Path,
    pub transfer_start: Duration,
}

type WriteQueue = mpsc::Sender<(u64, Bytes)>;

impl SegmentedDownload<'_> {
    /// Fetches, verifies and commits the file described by a successful probe.
    pub(crate) async fn run<E: Write>(
        &self,
        probe_headers: &HeaderMap,
        total: u64,
        validator: &ResourceValidator,
        stderr: &mut E,
    ) -> Result<DownloadOutcome, RwgetError> {
        let options = self.options;
        let content_type = extract_content_type(probe_headers);
        let plan = resolve_final_output_plan(
            options,
            self.output_plan,
            self.initial_url,
            self.url,
            probe_headers,
            content_type.as_deref(),
            self.cwd,
        )?;
        let mut outcome = DownloadOutcome {
            initial_url: self.initial_url.clone(),
            final_url: self.url.clone(),
            redirects_followed: self.redirects_followed,
            status: Some(StatusCode::PARTIAL_CONTENT),
            bytes_written: 0,
            saved_path: None,
            skipped_existing: false,
            content_type,
        };
        let (target_dir, create_dir) = match &plan {
            OutputPlan::OverwriteFile {
                target_dir,
                create_dir,
                ..
            }
            | OutputPlan::UniqueFile {
                target_dir,
                create_dir,
                ..
            } => (target_dir, *create_dir),
            OutputPlan::SkipExisting { path, display_name } => {
                if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(
                        stderr,
                        "File '{display_name}' already there; not retrieving."
                    );
                }
                outcome.saved_path = Some(path.clone());
                outcome.skipped_existing = true;
                return Ok(outcome);
            }
            _ => unreachable!("segments only write plain files"),
        };

        let ranges = split_ranges(total, options.segments, MIN_SEGMENT_SIZE);
        if options.verbosity == Verbosity::Verbose {
            let _ = writeln!(
                stderr,
                "Length: {total} bytes, downloading in {} segments",
                ranges.len()
            );
        }
        let staged = StagedFile::open(target_dir, create_dir)?;
        let mut staged = self
            .fetch_all(staged, &ranges, total, validator, stderr)
            .await?;
        staged
            .verify_sha256(options.expected_sha256, &self.controls.cancel)
            .await?;

        let server_mtime = options
            .use_server_timestamps
            .then(|| parse_last_modified(probe_headers))
            .flatten();
        let saved_path = commit_staged_for_plan(staged, &plan, options, server_mtime)?;
        let display = display_path_relative(&saved_path, self.cwd);
        let elapsed = self
            .controls
            .clock
            .now()
            .saturating_sub(self.transfer_start);
        emit_progress_summary(options, &display, total, Some(total), elapsed, stderr);
        log_saved(
            options.verbosity,
            stderr,
            &sanitize_url_for_log(self.url),
            &display,
            total,
        );
        outcome.bytes_written = total;
        outcome.saved_path = Some(saved_path);
        Ok(outcome)
    }

    /// Runs all ranges at once. The first failure drops the others, which closes their
    /// connections, and the file handle always comes back before the temporary file is removed.
    async fn fetch_all<E: Write>(
        &self,
        mut staged: StagedFile,
        ranges: &[(u64, u64)],
        total: u64,
        validator: &ResourceValidator,
        stderr: &mut E,
    ) -> Result<StagedFile, RwgetError> {
        let controls = self.controls.with_shared_rate(self.options);
        let log = Mutex::new(stderr);
        let (queue, mut queued) = mpsc::channel::<(u64, Bytes)>(WRITE_QUEUE_CHUNKS);
        // Writing past the end of a file makes NTFS fill the gap first, which can take long
        // enough to stall every connection if it happened on the network thread.
        let writer = tokio::task::spawn_blocking(move || {
            while let Some((offset, chunk)) = queued.blocking_recv() {
                if let Err(err) = staged.write_at(offset, &chunk) {
                    return (staged, Err(err));
                }
            }
            (staged, Ok(()))
        });

        let fetched = {
            let mut running: FuturesUnordered<_> = ranges
                .iter()
                .map(|&range| self.fetch_range(range, total, validator, &controls, &queue, &log))
                .collect();
            loop {
                match running.next().await {
                    Some(Ok(())) => {}
                    Some(Err(err)) => break Err(err),
                    None => break Ok(()),
                }
            }
        };
        drop(queue);
        let (staged, written) = writer.await.map_err(|err| write_error(&err))?;
        // A failed write also ends the segments, so report the cause rather than the effect.
        written.map_err(|err| write_error(&err))?;
        fetched.map(|()| staged)
    }

    /// Fetches one range, continuing after the last queued byte when the connection breaks.
    ///
    /// Queued bytes count as received: the queue keeps their order, and a failed write fails the
    /// whole file.
    async fn fetch_range<E: Write>(
        &self,
        (start, end): (u64, u64),
        total: u64,
        validator: &ResourceValidator,
        controls: &DownloadControls,
        queue: &WriteQueue,
        log: &Mutex<&mut E>,
    ) -> Result<(), RwgetError> {
        let policy = RetryPolicy::from_options(self.options);
        let mut cursor = start;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let result = self
                .fetch_range_once(&mut cursor, end, total, validator, controls, queue)
                .await;
            let Err(err) = result else {
                return Ok(());
            };
            if !policy.should_retry(&err, attempt, false) {
                return Err(err);
            }
            let backoff = policy.backoff_for_failed_attempt(attempt);
            if self.options.verbosity == Verbosity::Verbose {
                let _ = writeln!(
                    log.lock().expect("lock segment log"),
                    "{err}\nRetrying bytes {cursor}-{end} (attempt {attempt} failed, waiting {:.2}s)...",
                    backoff.as_secs_f64()
                );
            }
            if !controls.clock.sleep(backoff, &controls.cancel).await {
                return Err(cancelled_error());
            }
        }
    }

    async fn fetch_range_once(
        &self,
        cursor: &mut u64,
        end: u64,
        total: u64,
        validator: &ResourceValidator,
        controls: &DownloadControls,
        queue: &WriteQueue,
    ) -> Result<(), RwgetError> {
        let mut response = self
            .request_range(*cursor, end, validator, controls)
            .await?;
        let range = validate_partial_response(*cursor, Some(total), response.headers())?;
        if range.end != end {
            return Err(bad_range(format_args!(
                "the server answered bytes {}-{} instead of {}-{end}",
                range.start, range.end, range.start
            )));
        }
        if !validator.matches_response(response.headers()) || is_encoded(response.headers()) {
            return Err(bad_range("the file changed during the download"));
        }

        let mut limiter = controls.rate_limiter(self.options);
        while let Some(chunk) = next_chunk_with_timeout(
            &mut response,
            self.options.read_timeout,
            false,
            &controls.cancel,
        )
        .await?
        {
            let len = chunk.len() as u64;
            if len > end + 1 - *cursor {
                return Err(bad_range("the server sent more bytes than requested"));
            }
            queue
                .send((*cursor, chunk))
                .await
                .map_err(|_| write_error(&"the file writer stopped"))?;
            *cursor += len;
            limiter
                .throttle(len, controls.clock.as_ref(), &controls.cancel)
                .await?;
        }
        if *cursor <= end {
            return Err(RwgetError::with_detail(
                WgetExitCode::NetworkError,
                ErrorDetail::TransientNetwork,
                format!("rwget: connection closed prematurely at byte {cursor}/{total}"),
            ));
        }
        Ok(())
    }

    /// Requests one range of the exact version, answering at most one `401` challenge.
    async fn request_range(
        &self,
        start: u64,
        end: u64,
        validator: &ResourceValidator,
        controls: &DownloadControls,
    ) -> Result<TransportResponse, RwgetError> {
        let options = self.options;
        let mut authorization = self.authorization.clone();
        let mut challenged = false;
        loop {
            let mut headers = self.headers.clone();
            let range = format!("bytes={start}-{end}");
            headers.insert(RANGE, HeaderValue::from_str(&range).expect("ASCII range"));
            headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
            if let Some(etag) = validator
                .if_range_value()
                .and_then(|etag| HeaderValue::from_str(etag).ok())
            {
                headers.insert(IF_RANGE, etag);
            }
            let now = controls.wall_clock.now();
            if !options.user_headers.iter().any(|h| h.name() == COOKIE) {
                if let Some(cookie) = self.session.cookie_header_for(self.url, now) {
                    headers.insert(COOKIE, cookie);
                }
            }
            if let Some(value) = &authorization {
                headers.insert(AUTHORIZATION, value.clone());
            }

            let route = proxy::route_for(self.url, options)?;
            let request =
                TransportRequest::new(Method::GET, auth::strip_url_userinfo(self.url), route)
                    .with_headers(headers);
            let response = send_once_with_timeout(
                self.client,
                request,
                options.read_timeout,
                &controls.cancel,
            )
            .await?;
            self.session
                .store_cookies(self.url, response.headers(), controls.wall_clock.now());

            let status = response.status();
            match status {
                StatusCode::PARTIAL_CONTENT => return Ok(response),
                StatusCode::UNAUTHORIZED if !challenged => {
                    let answer = self.credentials.and_then(|credentials| {
                        auth::build_authorization_for_challenge(
                            response.headers(),
                            credentials,
                            &Method::GET,
                            &auth::request_uri_for_digest(self.url),
                            None,
                        )
                    });
                    if let Some((_, value)) = answer {
                        challenged = true;
                        authorization = Some(value);
                        continue;
                    }
                }
                _ => {}
            }
            let code = status.as_u16();
            return Err(match status {
                StatusCode::UNAUTHORIZED => RwgetError::with_detail(
                    WgetExitCode::AuthError,
                    ErrorDetail::HttpStatus(code),
                    format!(
                        "{}: ERROR 401: Unauthorized.",
                        sanitize_url_for_log(self.url)
                    ),
                ),
                // The probe proved range support, so these mean that the file or server changed.
                _ if status.is_success()
                    || status.is_redirection()
                    || status == StatusCode::RANGE_NOT_SATISFIABLE =>
                {
                    bad_range(format_args!(
                        "the server answered bytes {start}-{end} with status {code}"
                    ))
                }
                _ => RwgetError::with_detail(
                    WgetExitCode::ServerError,
                    ErrorDetail::HttpStatus(code),
                    format!(
                        "{}: ERROR {code}: {}.",
                        sanitize_url_for_log(self.url),
                        status.canonical_reason().unwrap_or("Error")
                    ),
                ),
            });
        }
    }
}

fn write_error(err: &impl Display) -> RwgetError {
    RwgetError::new(
        WgetExitCode::FileIoError,
        format!("rwget: failed writing downloaded segments: {err}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::parse_user_header;

    fn notice(options: Options, urls: &[&str]) -> String {
        let urls: Vec<OsString> = urls.iter().map(OsString::from).collect();
        let options = Options {
            segments: 4,
            ..options
        };
        let mut log = Vec::new();
        explain_single_stream(&options, &urls, &mut log);
        String::from_utf8(log).unwrap()
    }

    #[test]
    fn only_batches_without_any_http_file_are_explained() {
        let ftp = "ftp://h/a";
        assert!(notice(Options::default(), &[ftp, "ftps://h/b"]).contains("FTP files"));
        assert_eq!(notice(Options::default(), &[ftp, "http://h/b"]), "");
        assert_eq!(notice(Options::default(), &["http://[::1/bad"]), "");
    }

    #[test]
    fn only_headers_that_are_really_sent_prevent_segments() {
        for (headers, applies) in [
            (&["Accept-Encoding: Identity"][..], true),
            (&["Accept-Encoding: br", "accept-encoding: identity"], true),
            (&["Accept-Encoding: identity", "Accept-Encoding: br"], false),
            (&["Range: bytes=0-1"], false),
            (&["Range: bytes=0-1", "Range:"], true),
        ] {
            let user_headers = headers
                .iter()
                .filter_map(|raw| parse_user_header("--header", raw).unwrap())
                .collect();
            let options = Options {
                user_headers,
                ..Options::default()
            };
            assert_eq!(
                notice(options, &["http://h/a"]).is_empty(),
                applies,
                "{headers:?}"
            );
        }
    }

    #[test]
    fn ranges_are_contiguous_and_respect_both_limits() {
        const MIB: u64 = 1024 * 1024;
        for (total, max, expected) in [
            (8 * MIB, 4, 4),
            (8 * MIB, 16, 8),
            (16 * MIB + 3, 4, 4),
            (3, 4, 1),
            (u64::MAX, 16, 16),
        ] {
            let ranges = split_ranges(total, max, MIB);
            assert_eq!(ranges.len(), expected, "{total} bytes, up to {max}");
            assert_eq!(ranges[0].0, 0);
            assert_eq!(ranges[expected - 1].1, total - 1);
            for pair in ranges.windows(2) {
                assert_eq!(pair[0].1 + 1, pair[1].0);
            }
            let sizes = ranges.iter().map(|(start, end)| end - start);
            assert!(sizes.clone().max().unwrap() - sizes.min().unwrap() <= 1);
        }
    }
}
