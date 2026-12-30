//! Safe HTTP resume support: RFC 9110 validator parsing (`If-Range`), strict
//! `Content-Range` validation, sidecar state persistence (`<target>.rwget.part` and
//! `<target>.rwget.state`), and resume source discovery.
//!
//! Safety invariants:
//! - Weak ETags (`W/"..."`) are NEVER sent in `If-Range` and NEVER treated as strong
//!   validators for `416` confirmation.
//! - Credentials (URL userinfo, `Authorization`, `Proxy-Authorization`, `Cookie`) are
//!   NEVER persisted into `.rwget.state`.
//! - Interrupted `-c` transfers are stored in `<target>.rwget.part` + `<target>.rwget.state`,
//!   leaving `<target>` untouched so an incomplete transfer NEVER masquerades as complete.
//! - `206 Partial Content` responses are strictly validated against expected offset,
//!   known total length, and `Content-Length` before appending a single byte.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use http::header::{HeaderName, CONTENT_LENGTH, CONTENT_RANGE, ETAG, LAST_MODIFIED};
use http::{HeaderMap, HeaderValue};
use url::Url;

use crate::error::{ErrorDetail, RwgetError, WgetExitCode};

const STATE_FORMAT_VERSION: &str = "1";
static STATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Structured reason why HTTP response validator headers conflict with a previously
/// recorded [`ResourceValidator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatorConflict {
    /// Response presented a different strong `ETag` than the recorded strong `ETag`.
    ETagMismatch { expected: String, received: String },
    /// Response presented a weak, malformed, non-ASCII, or duplicate conflicting `ETag`
    /// when a strong `ETag` was recorded.
    ETagInvalidOrWeak { expected: String },
    /// Response presented a different `Last-Modified` value than the recorded value.
    LastModifiedMismatch { expected: String, received: String },
    /// Response presented a malformed, non-ASCII, or duplicate conflicting `Last-Modified`
    /// header when a `Last-Modified` value was recorded.
    LastModifiedInvalid { expected: String },
}

impl fmt::Display for ValidatorConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ETagMismatch { expected, received } => write!(
                f,
                "ETag validator conflict (expected {expected}, server returned {received})"
            ),
            Self::ETagInvalidOrWeak { expected } => write!(
                f,
                "ETag validator conflict (expected strong ETag {expected}, server returned weak, malformed, or conflicting ETag headers)"
            ),
            Self::LastModifiedMismatch { expected, received } => write!(
                f,
                "Last-Modified validator conflict (expected '{expected}', server returned '{received}')"
            ),
            Self::LastModifiedInvalid { expected } => write!(
                f,
                "Last-Modified validator conflict (expected '{expected}', server returned malformed or conflicting Last-Modified headers)"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderValidatorValue {
    Absent,
    Valid(String),
    InvalidOrConflicting,
}

fn extract_header_validator(
    headers: &HeaderMap,
    name: HeaderName,
    parse: fn(&str) -> Option<String>,
) -> HeaderValidatorValue {
    let mut found: Option<String> = None;
    let mut seen_any = false;
    for raw in headers.get_all(name) {
        seen_any = true;
        let Some(parsed) = raw.to_str().ok().and_then(parse) else {
            return HeaderValidatorValue::InvalidOrConflicting;
        };
        if let Some(prev) = &found {
            if prev != &parsed {
                return HeaderValidatorValue::InvalidOrConflicting;
            }
        } else {
            found = Some(parsed);
        }
    }
    if !seen_any {
        HeaderValidatorValue::Absent
    } else {
        match found {
            Some(val) => HeaderValidatorValue::Valid(val),
            None => HeaderValidatorValue::InvalidOrConflicting,
        }
    }
}

/// Strong HTTP resource validators usable for `If-Range`, `206` conflict checks, and `416`
/// identity confirmation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceValidator {
    /// Strong ETag (quoted `"..."`; weak `W/"..."` ETags are strictly excluded).
    pub strong_etag: Option<String>,
    /// Trimmed `Last-Modified` HTTP-date value.
    pub last_modified: Option<String>,
}

impl ResourceValidator {
    /// Extracts strong validators (`ETag` if strong, `Last-Modified`) from HTTP response headers.
    ///
    /// Inspects all header occurrences via `headers.get_all(...)`: duplicate identical values are
    /// accepted, while malformed or duplicate conflicting header values are ignored (`None`).
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let strong_etag = match extract_header_validator(headers, ETAG, parse_strong_etag) {
            HeaderValidatorValue::Valid(val) => Some(val),
            HeaderValidatorValue::Absent | HeaderValidatorValue::InvalidOrConflicting => None,
        };
        let last_modified =
            match extract_header_validator(headers, LAST_MODIFIED, parse_last_modified) {
                HeaderValidatorValue::Valid(val) => Some(val),
                HeaderValidatorValue::Absent | HeaderValidatorValue::InvalidOrConflicting => None,
            };
        Self {
            strong_etag,
            last_modified,
        }
    }

    /// Returns the RFC 9110 `If-Range` header value: prefers strong ETag, falls back to
    /// `Last-Modified`, else `None`. Weak ETags are NEVER returned.
    pub fn if_range_value(&self) -> Option<&str> {
        self.strong_etag
            .as_deref()
            .or(self.last_modified.as_deref())
    }

    /// Returns `true` if at least one usable validator (strong ETag or `Last-Modified`) is present.
    pub fn has_validator(&self) -> bool {
        self.strong_etag.is_some() || self.last_modified.is_some()
    }

    /// Populates empty validator fields from a subsequent response (e.g. a `206` response),
    /// NEVER overwriting an already-recorded validator field.
    pub fn merge_from_headers(&mut self, headers: &HeaderMap) {
        let fresh = Self::from_headers(headers);
        if self.strong_etag.is_none() {
            self.strong_etag = fresh.strong_etag;
        }
        if self.last_modified.is_none() {
            self.last_modified = fresh.last_modified;
        }
    }

    /// Returns `true` ONLY when this validator is non-empty AND `headers` confirm the exact
    /// same resource identity across all occurrences of the checked header:
    /// - When a strong ETag was recorded, `headers` MUST present the identical strong ETag
    ///   (with no conflicting duplicates or weak/malformed values).
    /// - Otherwise, when `Last-Modified` was recorded, `headers` MUST present the identical
    ///   `Last-Modified` header value (with no conflicting duplicates or malformed values).
    pub fn matches_response(&self, headers: &HeaderMap) -> bool {
        if let Some(expected_etag) = self.strong_etag.as_deref() {
            return matches!(
                extract_header_validator(headers, ETAG, parse_strong_etag),
                HeaderValidatorValue::Valid(ref resp_etag) if resp_etag == expected_etag
            );
        }

        if let Some(expected_lm) = self.last_modified.as_deref() {
            return matches!(
                extract_header_validator(headers, LAST_MODIFIED, parse_last_modified),
                HeaderValidatorValue::Valid(ref resp_lm) if resp_lm == expected_lm
            );
        }

        false
    }

    /// Inspects `headers` (via `headers.get_all`) for an explicit validator conflict against
    /// this recorded [`ResourceValidator`]:
    /// - If `self.strong_etag` is `Some`:
    ///   - Matching strong `ETag` -> `None` (no conflict).
    ///   - Different strong `ETag`, weak `ETag`, malformed `ETag`, or conflicting duplicate
    ///     `ETag` headers -> `Some(ValidatorConflict::ETag...)`.
    ///   - Omitted `ETag` -> falls through to check `self.last_modified` if recorded.
    /// - If `self.last_modified` is `Some`:
    ///   - Matching `Last-Modified` or omitted `Last-Modified` -> `None`.
    ///   - Different, malformed, or duplicate conflicting `Last-Modified` ->
    ///     `Some(ValidatorConflict::LastModified...)`.
    pub fn detect_conflict(&self, headers: &HeaderMap) -> Option<ValidatorConflict> {
        if let Some(expected_etag) = self.strong_etag.as_deref() {
            match extract_header_validator(headers, ETAG, parse_strong_etag) {
                HeaderValidatorValue::Valid(resp_etag) => {
                    if resp_etag == expected_etag {
                        return None;
                    }
                    return Some(ValidatorConflict::ETagMismatch {
                        expected: expected_etag.to_string(),
                        received: resp_etag,
                    });
                }
                HeaderValidatorValue::InvalidOrConflicting => {
                    return Some(ValidatorConflict::ETagInvalidOrWeak {
                        expected: expected_etag.to_string(),
                    });
                }
                HeaderValidatorValue::Absent => {
                    // Response omitted ETag; fall through to check Last-Modified if recorded.
                }
            }
        }

        if let Some(expected_lm) = self.last_modified.as_deref() {
            match extract_header_validator(headers, LAST_MODIFIED, parse_last_modified) {
                HeaderValidatorValue::Valid(resp_lm) => {
                    if resp_lm != expected_lm {
                        return Some(ValidatorConflict::LastModifiedMismatch {
                            expected: expected_lm.to_string(),
                            received: resp_lm,
                        });
                    }
                }
                HeaderValidatorValue::InvalidOrConflicting => {
                    return Some(ValidatorConflict::LastModifiedInvalid {
                        expected: expected_lm.to_string(),
                    });
                }
                HeaderValidatorValue::Absent => {}
            }
        }

        None
    }

    /// Returns `true` if `headers` explicitly present a conflicting validator value
    /// (for immediate rejection on `206` or `416` without an extra `HEAD` round-trip).
    pub fn has_conflicting_response(&self, headers: &HeaderMap) -> bool {
        self.detect_conflict(headers).is_some()
    }
}

/// Parses an RFC 9110 strong `ETag` (`"opaque-tag"`), strictly rejecting weak ETags
/// (`W/"..."` / `w/"..."`), unquoted values, embedded quotes, and control/newline characters.
pub fn parse_strong_etag(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.len() < 2 {
        return None;
    }
    if trimmed.starts_with("W/") || trimmed.starts_with("w/") {
        return None;
    }
    if !trimmed.starts_with('"') || !trimmed.ends_with('"') {
        return None;
    }
    let interior = &trimmed[1..trimmed.len() - 1];
    if interior
        .bytes()
        .any(|b| b == b'"' || b == b'\r' || b == b'\n' || b == 0 || b < 0x20 || b == 0x7F)
    {
        return None;
    }
    HeaderValue::from_str(trimmed).ok()?;
    Some(trimmed.to_string())
}

/// Parses a `Last-Modified` header value usable in `If-Range`, rejecting empty values
/// and control/newline characters.
pub fn parse_last_modified(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0 || b < 0x20 || b == 0x7F)
    {
        return None;
    }
    HeaderValue::from_str(trimmed).ok()?;
    Some(trimmed.to_string())
}

/// Parsed RFC 9110 `Content-Range` header for `bytes` ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentRange {
    /// `bytes <start>-<end>/<total>` or `bytes <start>-<end>/*` with `start <= end`
    /// (and `end < total` when `total` is `Some`).
    Satisfied {
        start: u64,
        end: u64,
        total: Option<u64>,
    },
    /// `bytes */<total>` or `bytes */*` (typically sent with `416 Range Not Satisfiable`).
    Unsatisfied { total: Option<u64> },
}

impl ContentRange {
    /// Strictly parses an HTTP `Content-Range` header value (`bytes` unit only).
    ///
    /// Accepts:
    /// - `bytes <start>-<end>/<total>` (`start <= end`, `end < total`)
    /// - `bytes <start>-<end>/*` (`start <= end`)
    /// - `bytes */<total>`
    /// - `bytes */*`
    ///
    /// Rejects malformed syntax, non-`bytes` units, reversed ranges, out-of-bounds
    /// endpoints, and trailing garbage with [`WgetExitCode::ServerError`] (8).
    pub fn parse(raw: &str) -> Result<Self, RwgetError> {
        let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
        let Some((unit, rest_raw)) = split_ascii_ws_once(trimmed) else {
            return Err(bad_content_range(raw));
        };
        if !unit.eq_ignore_ascii_case("bytes") {
            return Err(bad_content_range(raw));
        }

        let spec = rest_raw.trim_start_matches([' ', '\t']);
        let Some((range_part, total_part)) = spec.split_once('/') else {
            return Err(bad_content_range(raw));
        };
        if total_part.contains('/') {
            return Err(bad_content_range(raw));
        }

        let total = if total_part == "*" {
            None
        } else {
            Some(parse_strict_u64(total_part).ok_or_else(|| bad_content_range(raw))?)
        };

        if range_part == "*" {
            return Ok(Self::Unsatisfied { total });
        }

        let Some((start_str, end_str)) = range_part.split_once('-') else {
            return Err(bad_content_range(raw));
        };
        let start = parse_strict_u64(start_str).ok_or_else(|| bad_content_range(raw))?;
        let end = parse_strict_u64(end_str).ok_or_else(|| bad_content_range(raw))?;

        if start > end {
            return Err(bad_content_range(raw));
        }
        if let Some(total_len) = total {
            if end >= total_len {
                return Err(bad_content_range(raw));
            }
        }

        Ok(Self::Satisfied { start, end, total })
    }

    /// Returns the exact number of bytes covered by a satisfied range (`end - start + 1`),
    /// or `None` for unsatisfied ranges or overflow.
    pub fn chunk_len(&self) -> Option<u64> {
        match *self {
            Self::Satisfied { start, end, .. } => end.checked_sub(start)?.checked_add(1),
            Self::Unsatisfied { .. } => None,
        }
    }
}

/// Validated `206 Partial Content` range parameters guaranteed to align with local offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedPartialRange {
    pub start: u64,
    pub end: u64,
    pub total: u64,
    pub expected_chunk_len: u64,
}

impl ValidatedPartialRange {
    /// Called after clean EOF when more resource bytes are needed. A complete
    /// subrange is a valid HTTP message, even though it needs a follow-up GET.
    pub(crate) fn retry_detail(self, received: u64) -> ErrorDetail {
        if received == self.expected_chunk_len {
            ErrorDetail::RangeContinuation
        } else {
            ErrorDetail::TransientNetwork
        }
    }
}

/// Validates a `206 Partial Content` response's `Content-Range` and `Content-Length` headers
/// against `expected_offset` and optional prior `expected_total`.
///
/// Fails with [`WgetExitCode::ServerError`] (8, matching C Wget `RANGEERR`) if:
/// - `Content-Range` is missing, non-UTF-8, malformed, unsatisfied, or lacks a known total length;
/// - `start != expected_offset`;
/// - `expected_total` was known and `total != expected_total`;
/// - `Content-Length` is present and malformed or `!= (end - start + 1)`.
pub fn validate_partial_response(
    expected_offset: u64,
    expected_total: Option<u64>,
    headers: &HeaderMap,
) -> Result<ValidatedPartialRange, RwgetError> {
    let mut raw_cr: Option<&str> = None;
    for header in headers.get_all(CONTENT_RANGE) {
        let text = header.to_str().map_err(|_| {
            RwgetError::new(
                WgetExitCode::ServerError,
                "rwget: ERROR: HTTP 206 response contained non-ASCII Content-Range header.",
            )
        })?;
        let trimmed = text.trim_matches(|c: char| c.is_ascii_whitespace());
        if let Some(prev) = raw_cr {
            if prev != trimmed {
                return Err(RwgetError::new(
                    WgetExitCode::ServerError,
                    "rwget: ERROR: HTTP 206 response contained conflicting Content-Range headers.",
                ));
            }
        } else {
            raw_cr = Some(trimmed);
        }
    }
    let raw_cr = raw_cr.ok_or_else(|| {
        RwgetError::new(
            WgetExitCode::ServerError,
            "rwget: ERROR: HTTP 206 response missing required Content-Range header.",
        )
    })?;

    let parsed = ContentRange::parse(raw_cr)?;
    let (start, end, total) = match parsed {
        ContentRange::Satisfied {
            start,
            end,
            total: Some(total),
        } => (start, end, total),
        ContentRange::Satisfied { total: None, .. } => {
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!(
                    "rwget: ERROR: HTTP 206 Content-Range '{raw_cr}' omitted total resource length; refusing unsafe resume."
                ),
            ));
        }
        ContentRange::Unsatisfied { .. } => {
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!("rwget: ERROR: HTTP 206 returned unsatisfied Content-Range '{raw_cr}'."),
            ));
        }
    };

    if start != expected_offset {
        return Err(RwgetError::new(
            WgetExitCode::ServerError,
            format!(
                "rwget: ERROR: HTTP 206 Content-Range start {start} does not match expected offset {expected_offset}."
            ),
        ));
    }

    if let Some(prior_total) = expected_total {
        if total != prior_total {
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!(
                    "rwget: ERROR: HTTP 206 Content-Range total {total} does not match expected total {prior_total}."
                ),
            ));
        }
    }

    let expected_chunk_len = parsed
        .chunk_len()
        .ok_or_else(|| bad_content_range(raw_cr))?;

    if let Some(content_length) = parse_strict_content_length(headers)? {
        if content_length != expected_chunk_len {
            return Err(RwgetError::new(
                WgetExitCode::ServerError,
                format!(
                    "rwget: ERROR: HTTP 206 Content-Length ({content_length}) does not match Content-Range span ({expected_chunk_len})."
                ),
            ));
        }
    }

    Ok(ValidatedPartialRange {
        start,
        end,
        total,
        expected_chunk_len,
    })
}

/// Strictly parses `Content-Length` from `headers`, rejecting malformed or conflicting values.
pub fn parse_strict_content_length(headers: &HeaderMap) -> Result<Option<u64>, RwgetError> {
    let mut parsed: Option<u64> = None;
    for raw in headers.get_all(CONTENT_LENGTH) {
        let text = raw.to_str().map_err(|_| {
            RwgetError::new(
                WgetExitCode::ServerError,
                "rwget: ERROR: response contained non-ASCII Content-Length header.",
            )
        })?;
        let trimmed = text.trim_matches(|c: char| c.is_ascii_whitespace());
        let val = parse_strict_u64(trimmed).ok_or_else(|| {
            RwgetError::new(
                WgetExitCode::ServerError,
                format!("rwget: ERROR: response contained invalid Content-Length '{text}'."),
            )
        })?;
        if let Some(prev) = parsed {
            if prev != val {
                return Err(RwgetError::new(
                    WgetExitCode::ServerError,
                    "rwget: ERROR: response contained conflicting Content-Length headers.",
                ));
            }
        } else {
            parsed = Some(val);
        }
    }
    Ok(parsed)
}

/// Persisted metadata for an interrupted `-c` download stored in `<target>.rwget.state`.
///
/// Credentials (URL userinfo, `Authorization`, `Cookie`, proxy secrets) are NEVER stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeState {
    /// Sanitized initial URL (with any username/password stripped).
    pub url: String,
    /// Verified byte count flushed to `<target>.rwget.part`.
    pub bytes_written: u64,
    /// Known full resource size from HTTP framing, if available.
    pub expected_total: Option<u64>,
    /// Strong HTTP resource validators (strong ETag and/or `Last-Modified`).
    pub validator: ResourceValidator,
}

impl ResumeState {
    /// A shorter restart can supersede a valid prefix only if it describes
    /// a different resource or conflicts with the recorded version.
    pub(crate) fn prefer_over(&self, incoming: &Self) -> bool {
        fn compatible<T: Eq>(a: &Option<T>, b: &Option<T>) -> bool {
            !matches!((a, b), (Some(a), Some(b)) if a != b)
        }
        self.url == incoming.url
            && self.bytes_written >= incoming.bytes_written
            && self
                .expected_total
                .is_none_or(|total| self.bytes_written <= total)
            && incoming
                .expected_total
                .is_none_or(|total| self.bytes_written <= total)
            && compatible(&self.expected_total, &incoming.expected_total)
            && compatible(&self.validator.strong_etag, &incoming.validator.strong_etag)
            && compatible(
                &self.validator.last_modified,
                &incoming.validator.last_modified,
            )
    }
}

/// Returns the sibling partial-data staging path `<target>.rwget.part` (lossless `OsString`).
pub fn sidecar_part_path(target_path: &Path) -> PathBuf {
    let mut os = target_path.as_os_str().to_os_string();
    os.push(".rwget.part");
    PathBuf::from(os)
}

/// Returns the sibling state-metadata path `<target>.rwget.state` (lossless `OsString`).
pub fn sidecar_state_path(target_path: &Path) -> PathBuf {
    let mut os = target_path.as_os_str().to_os_string();
    os.push(".rwget.state");
    PathBuf::from(os)
}

/// Strips any embedded username/password from `url` before saving to `.rwget.state`.
pub fn sanitize_url_for_state(url: &Url) -> String {
    let mut cloned = url.clone();
    let _ = cloned.set_username("");
    let _ = cloned.set_password(None);
    cloned.into()
}

/// Serializes `state` and writes it atomically to `state_path` via a sibling temp file.
pub fn save_resume_state_atomic(state_path: &Path, state: &ResumeState) -> Result<(), RwgetError> {
    let serialized = serialize_resume_state(state)?;
    let parent = state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let pid = std::process::id();
    let seq = STATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut last_err = None;

    for attempt in 0..128u32 {
        let tmp_path = parent.join(format!(".rwget.state.tmp.{pid}.{seq}.{attempt}"));
        match crate::output::private_file_options()
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(mut file) => {
                let write_res = file
                    .write_all(serialized.as_bytes())
                    .and_then(|()| file.flush());
                // Drop handle explicitly before rename/remove (mandatory on Windows).
                drop(file);
                if let Err(err) = write_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Failed writing resume state '{}': {err}",
                            state_path.display()
                        ),
                    ));
                }
                if let Err(err) = fs::rename(&tmp_path, state_path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Failed committing resume state '{}': {err}",
                            state_path.display()
                        ),
                    ));
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => {
                return Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Failed creating temporary resume state in '{}': {err}",
                        parent.display()
                    ),
                ));
            }
        }
    }

    Err(RwgetError::new(
        WgetExitCode::FileIoError,
        format!(
            "rwget: Failed allocating temporary resume state for '{}': {:?}",
            state_path.display(),
            last_err
        ),
    ))
}

/// Loads and validates a [`ResumeState`] from `state_path`, returning `None` if missing or invalid.
pub fn load_resume_state(state_path: &Path) -> Option<ResumeState> {
    let raw = fs::read_to_string(state_path).ok()?;
    parse_resume_state(&raw)
}

/// Best-effort removal of `<target>.rwget.part` and `<target>.rwget.state`, unless another
/// process is still writing them.
pub fn remove_sidecar_files(target_path: &Path) {
    let part_path = sidecar_part_path(target_path);
    // Keep the old file locked through cleanup. A missing part can also mean
    // another process just committed it, so never unlink a new file by name.
    match lock_existing_part(&part_path) {
        Ok(Some(_guard)) => {
            let _ = fs::remove_file(sidecar_state_path(target_path));
            let _ = fs::remove_file(part_path);
        }
        Ok(None) => {
            let _ = fs::remove_file(sidecar_state_path(target_path));
        }
        Err(_) => {}
    }
}

/// Open an existing part without truncating it. Keep the returned handle alive
/// until both the data and its state have been updated.
pub(crate) fn lock_existing_part(path: &Path) -> io::Result<Option<File>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => return Err(io::Error::other("not a regular partial file")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
        Ok(_) => {}
    }
    let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    file.try_lock().map_err(io::Error::from)?;
    // Another writer could have replaced the path between open and try_lock.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        let current = fs::metadata(path)?;
        if (opened.dev(), opened.ino()) != (current.dev(), current.ino()) {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
    }
    Ok(Some(file))
}

/// Delay before the first on-disk checkpoint, so short downloads never pay for one.
const FIRST_CHECKPOINT_DELAY: Duration = Duration::from_secs(1);
/// Minimum pause between checkpoints; bounds what a killed process can lose.
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(5);

/// Periodically records `-c` progress while a file is being written, so a killed process
/// or a power loss costs at most one interval instead of the whole transfer.
pub(crate) struct ResumeCheckpoint {
    pub(crate) part_path: PathBuf,
    pub(crate) state_path: PathBuf,
    pub(crate) state: ResumeState,
    /// Leave an existing `<target>.rwget.part` alone instead of replacing it.
    pub(crate) keep_existing: bool,
    next_due: Instant,
}

impl ResumeCheckpoint {
    /// `bytes_written` is the length already in the file when streaming starts.
    pub(crate) fn new(
        target_path: &Path,
        initial_url: &Url,
        bytes_written: u64,
        expected_total: Option<u64>,
        validator: ResourceValidator,
    ) -> Self {
        Self {
            part_path: sidecar_part_path(target_path),
            state_path: sidecar_state_path(target_path),
            state: ResumeState {
                url: sanitize_url_for_state(initial_url),
                bytes_written,
                expected_total,
                validator,
            },
            keep_existing: false,
            next_due: Instant::now() + FIRST_CHECKPOINT_DELAY,
        }
    }

    /// With `--sha256`, a file that is still unverified must not replace the progress of an
    /// earlier run: a mismatch could not bring that back.
    pub(crate) fn keeping_existing(mut self, keep: bool) -> Self {
        self.keep_existing = keep;
        self
    }

    /// Counts `written` more bytes and returns `true` when a checkpoint is due.
    pub(crate) fn advance(&mut self, written: usize) -> bool {
        self.state.bytes_written = self.state.bytes_written.saturating_add(written as u64);
        Instant::now() >= self.next_due
    }

    /// Resets the recorded length after the file was truncated back to `len`.
    pub(crate) fn rewind_to(&mut self, len: u64) {
        self.state.bytes_written = len;
    }

    /// Schedules the next checkpoint, measured from now so slow disks are not overloaded.
    pub(crate) fn reschedule(&mut self) {
        self.next_due = Instant::now() + CHECKPOINT_INTERVAL;
    }

    /// Syncs `file` before recording its length, so the state never claims unsaved bytes.
    pub(crate) fn save(&self, file: &File) {
        if file.sync_data().is_ok() {
            let _ = save_resume_state_atomic(&self.state_path, &self.state);
        }
    }
}

/// Existing partial data discovered on disk when starting a `-c` download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeOrigin {
    /// Verified `<target>.rwget.part` + `<target>.rwget.state` matching `initial_url` and byte length.
    Sidecar {
        part_path: PathBuf,
        state_path: PathBuf,
        bytes_written: u64,
        validator: ResourceValidator,
        expected_total: Option<u64>,
    },
    /// Pre-existing regular file at `<target>` with non-zero length and NO validator metadata
    /// (C Wget compatible resume; staged safely into a sibling file so `<target>` is never corrupted).
    ExistingTarget {
        target_path: PathBuf,
        bytes_written: u64,
    },
    /// No valid partial data on disk; start from byte 0.
    Fresh,
}

/// Inspects on-disk sidecar files and existing `<target>` to choose the safest resume origin.
///
/// Priority:
/// 1. `<target>.rwget.part` + valid `<target>.rwget.state` matching sanitized `initial_url`
///    and holding at least the recorded bytes (`N > 0`). A longer file comes from a process
///    killed after its last checkpoint; the unrecorded tail is cut off.
/// 2. Pre-existing regular `<target>` with length `N > 0` (without `If-Range` validator).
/// 3. Fresh download from byte 0.
pub fn inspect_resume_source(target_path: &Path, initial_url: &Url) -> ResumeOrigin {
    let part_path = sidecar_part_path(target_path);
    let state_path = sidecar_state_path(target_path);
    let expected_url = sanitize_url_for_state(initial_url);

    if let Some(state) = inspect_sidecar(&part_path, &state_path, &expected_url) {
        return ResumeOrigin::Sidecar {
            part_path,
            state_path,
            bytes_written: state.bytes_written,
            validator: state.validator,
            expected_total: state.expected_total,
        };
    }

    if let Ok(meta) = fs::metadata(target_path) {
        if meta.is_file() && meta.len() > 0 {
            return ResumeOrigin::ExistingTarget {
                target_path: target_path.to_path_buf(),
                bytes_written: meta.len(),
            };
        }
    }

    ResumeOrigin::Fresh
}

/// Read the state and discard any tail written after the last checkpoint
/// under one lock, so a newer transfer can never be trimmed to an older offset.
fn inspect_sidecar(part_path: &Path, state_path: &Path, url: &str) -> Option<ResumeState> {
    let file = lock_existing_part(part_path).ok()??;
    let state = load_resume_state(state_path)?;
    if state.url != url || state.bytes_written == 0 {
        return None;
    }
    let len = file.metadata().ok()?.len();
    if len < state.bytes_written {
        return None;
    }
    if len > state.bytes_written {
        file.set_len(state.bytes_written).ok()?;
    }
    let _ = file.unlock();
    Some(state)
}

fn serialize_resume_state(state: &ResumeState) -> Result<String, RwgetError> {
    if contains_control_chars(&state.url) {
        return Err(RwgetError::new(
            WgetExitCode::FileIoError,
            "rwget: Refused to serialize resume state with unsafe URL characters",
        ));
    }
    let mut out = String::new();
    out.push_str(&format!("version={STATE_FORMAT_VERSION}\n"));
    out.push_str(&format!("url={}\n", state.url));
    out.push_str(&format!("bytes_written={}\n", state.bytes_written));
    if let Some(total) = state.expected_total {
        out.push_str(&format!("expected_total={total}\n"));
    }
    if let Some(etag) = state.validator.strong_etag.as_deref() {
        if let Some(clean_etag) = parse_strong_etag(etag) {
            out.push_str(&format!("etag={clean_etag}\n"));
        }
    }
    if let Some(lm) = state.validator.last_modified.as_deref() {
        if let Some(clean_lm) = parse_last_modified(lm) {
            out.push_str(&format!("last_modified={clean_lm}\n"));
        }
    }
    Ok(out)
}

fn parse_resume_state(raw: &str) -> Option<ResumeState> {
    let mut version: Option<&str> = None;
    let mut url: Option<String> = None;
    let mut bytes_written: Option<u64> = None;
    let mut expected_total: Option<u64> = None;
    let mut strong_etag: Option<String> = None;
    let mut last_modified: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let (key, val) = trimmed.split_once('=')?;
        match key {
            "version" => version = Some(val),
            "url" => {
                if val.is_empty() || contains_control_chars(val) {
                    return None;
                }
                url = Some(val.to_string());
            }
            "bytes_written" => {
                bytes_written = Some(parse_strict_u64(val)?);
            }
            "expected_total" => {
                expected_total = Some(parse_strict_u64(val)?);
            }
            "etag" => {
                // Only accept valid strong ETags; reject/ignore weak or malformed entries.
                strong_etag = parse_strong_etag(val);
            }
            "last_modified" => {
                last_modified = parse_last_modified(val);
            }
            _ => {}
        }
    }

    if version != Some(STATE_FORMAT_VERSION) {
        return None;
    }

    Some(ResumeState {
        url: url?,
        bytes_written: bytes_written?,
        expected_total,
        validator: ResourceValidator {
            strong_etag,
            last_modified,
        },
    })
}

fn contains_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn split_ascii_ws_once(s: &str) -> Option<(&str, &str)> {
    let idx = s.find([' ', '\t'])?;
    Some((&s[..idx], &s[idx + 1..]))
}

fn parse_strict_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn bad_content_range(raw: &str) -> RwgetError {
    RwgetError::new(
        WgetExitCode::ServerError,
        format!("rwget: ERROR: Invalid HTTP Content-Range header '{raw}'."),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use http::header::{CONTENT_LENGTH, CONTENT_RANGE, ETAG, LAST_MODIFIED};
    use http::{HeaderMap, HeaderValue};
    use url::Url;

    use super::{
        inspect_resume_source, load_resume_state, parse_last_modified, parse_strong_etag,
        sanitize_url_for_state, save_resume_state_atomic, sidecar_part_path, sidecar_state_path,
        validate_partial_response, ContentRange, ResourceValidator, ResumeOrigin, ResumeState,
        ValidatorConflict,
    };
    use crate::error::WgetExitCode;

    static UNIT_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct UnitTempDir(PathBuf);

    impl UnitTempDir {
        fn new(label: &str) -> Self {
            let seq = UNIT_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "rwget-resume-unit-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for UnitTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn validator_prefers_strong_etag_rejects_weak_etag_and_falls_back_to_last_modified() {
        assert_eq!(
            parse_strong_etag("\"v1-abc\""),
            Some("\"v1-abc\"".to_string())
        );
        assert_eq!(parse_strong_etag("  \"v2\"  "), Some("\"v2\"".to_string()));
        assert_eq!(parse_strong_etag("W/\"weak\""), None);
        assert_eq!(parse_strong_etag("w/\"weak\""), None);
        assert_eq!(parse_strong_etag("unquoted"), None);
        assert_eq!(parse_strong_etag("\"bad\"quote\""), None);
        assert_eq!(parse_strong_etag("\"bad\r\n\""), None);

        assert_eq!(
            parse_last_modified("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string())
        );
        assert_eq!(parse_last_modified("   "), None);

        let mut h_both = HeaderMap::new();
        h_both.insert(ETAG, HeaderValue::from_static("\"strong-1\""));
        h_both.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        let v_both = ResourceValidator::from_headers(&h_both);
        assert_eq!(v_both.if_range_value(), Some("\"strong-1\""));
        assert!(v_both.matches_response(&h_both));

        let mut h_weak = HeaderMap::new();
        h_weak.insert(ETAG, HeaderValue::from_static("W/\"weak-1\""));
        h_weak.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        let v_weak = ResourceValidator::from_headers(&h_weak);
        assert_eq!(v_weak.strong_etag, None);
        assert_eq!(
            v_weak.if_range_value(),
            Some("Wed, 21 Oct 2015 07:28:00 GMT")
        );
        assert!(v_weak.matches_response(&h_weak));
        // Strong validator must NOT match weak ETag response!
        assert!(!v_both.matches_response(&h_weak));
        assert!(v_both.has_conflicting_response(&h_weak));
    }

    #[test]
    fn content_range_parser_and_partial_validator_strictly_enforce_rfc9110() {
        assert_eq!(
            ContentRange::parse("bytes 100-199/500").unwrap(),
            ContentRange::Satisfied {
                start: 100,
                end: 199,
                total: Some(500),
            }
        );
        assert_eq!(
            ContentRange::parse("BYTES 0-0/*").unwrap(),
            ContentRange::Satisfied {
                start: 0,
                end: 0,
                total: None,
            }
        );
        assert_eq!(
            ContentRange::parse("bytes */4096").unwrap(),
            ContentRange::Unsatisfied { total: Some(4096) }
        );
        assert_eq!(
            ContentRange::parse("bytes */*").unwrap(),
            ContentRange::Unsatisfied { total: None }
        );

        for bad in [
            "",
            "items 0-10/20",
            "bytes=0-10/20",
            "0-10/20",
            "bytes 20-10/30",
            "bytes 0-30/30",
            "bytes 0-10/0",
            "bytes -5/10",
            "bytes 0-10/20 extra",
            "bytes 0-10/20/30",
        ] {
            assert_eq!(
                ContentRange::parse(bad).unwrap_err().exit_code(),
                WgetExitCode::ServerError,
                "expected ContentRange::parse('{bad}') to fail"
            );
        }

        // Valid 206
        let mut ok_hdrs = HeaderMap::new();
        ok_hdrs.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 100-199/200"));
        ok_hdrs.insert(CONTENT_LENGTH, HeaderValue::from_static("100"));
        let validated = validate_partial_response(100, Some(200), &ok_hdrs).unwrap();
        assert_eq!(validated.start, 100);
        assert_eq!(validated.end, 199);
        assert_eq!(validated.total, 200);
        assert_eq!(validated.expected_chunk_len, 100);

        // Wrong start offset
        assert_eq!(
            validate_partial_response(99, Some(200), &ok_hdrs)
                .unwrap_err()
                .exit_code(),
            WgetExitCode::ServerError
        );
        // Mismatched prior total
        assert_eq!(
            validate_partial_response(100, Some(250), &ok_hdrs)
                .unwrap_err()
                .exit_code(),
            WgetExitCode::ServerError
        );
        // Mismatched Content-Length
        let mut bad_cl = ok_hdrs.clone();
        bad_cl.insert(CONTENT_LENGTH, HeaderValue::from_static("99"));
        assert_eq!(
            validate_partial_response(100, Some(200), &bad_cl)
                .unwrap_err()
                .exit_code(),
            WgetExitCode::ServerError
        );
    }

    #[test]
    fn sidecar_state_roundtrip_strips_credentials_and_validates_part_length() {
        let tmp = UnitTempDir::new("sidecar");
        let target = tmp.0.join("file.bin");
        let part = sidecar_part_path(&target);
        let state_path = sidecar_state_path(&target);

        let url_with_creds =
            Url::parse("http://alice:TopSecret99@127.0.0.1:8080/file.bin").unwrap();
        let clean_url = sanitize_url_for_state(&url_with_creds);
        assert!(!clean_url.contains("alice"));
        assert!(!clean_url.contains("TopSecret99"));
        assert_eq!(clean_url, "http://127.0.0.1:8080/file.bin");

        let state = ResumeState {
            url: clean_url,
            bytes_written: 128,
            expected_total: Some(512),
            validator: ResourceValidator {
                strong_etag: Some("\"etag-1\"".to_string()),
                last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
            },
        };
        save_resume_state_atomic(&state_path, &state).unwrap();
        let raw_on_disk = fs::read_to_string(&state_path).unwrap();
        assert!(!raw_on_disk.contains("TopSecret99"));
        assert_eq!(load_resume_state(&state_path).unwrap(), state);

        // Without matching .part length, inspect_resume_source returns Fresh.
        assert_eq!(
            inspect_resume_source(&target, &url_with_creds),
            ResumeOrigin::Fresh
        );

        // With mismatched .part length (64 != 128), still Fresh.
        fs::write(&part, vec![0u8; 64]).unwrap();
        assert_eq!(
            inspect_resume_source(&target, &url_with_creds),
            ResumeOrigin::Fresh
        );

        // With exact matching .part length (128), selects Sidecar.
        fs::write(&part, vec![0xAB; 128]).unwrap();
        assert!(matches!(
            inspect_resume_source(&target, &url_with_creds),
            ResumeOrigin::Sidecar {
                bytes_written: 128,
                expected_total: Some(512),
                ..
            }
        ));

        // Different URL must NOT match stale sidecar!
        let other_url = Url::parse("http://127.0.0.1:8080/other.bin").unwrap();
        assert_eq!(
            inspect_resume_source(&target, &other_url),
            ResumeOrigin::Fresh
        );

        // Pre-existing target file (without valid sidecar) selects ExistingTarget.
        fs::remove_file(&state_path).unwrap();
        fs::write(&target, vec![0xCD; 256]).unwrap();
        assert_eq!(
            inspect_resume_source(&target, &url_with_creds),
            ResumeOrigin::ExistingTarget {
                target_path: target,
                bytes_written: 256,
            }
        );
    }

    #[test]
    fn validator_truth_table_handles_conflicts_duplicates_omitted_etag_and_non_overwriting_merge() {
        let t1 = "Wed, 21 Oct 2015 07:28:00 GMT";
        let t2 = "Thu, 22 Oct 2015 08:00:00 GMT";

        // 1. Stored strong ETag + Last-Modified
        let v_both = ResourceValidator {
            strong_etag: Some("\"v1\"".to_string()),
            last_modified: Some(t1.to_string()),
        };

        // Matching strong ETag -> matches=true, conflict=None
        let mut h_match = HeaderMap::new();
        h_match.insert(ETAG, HeaderValue::from_static("\"v1\""));
        assert!(v_both.matches_response(&h_match));
        assert_eq!(v_both.detect_conflict(&h_match), None);
        assert!(!v_both.has_conflicting_response(&h_match));

        // Duplicate identical strong ETags -> matches=true, conflict=None
        let mut h_dup_same = HeaderMap::new();
        h_dup_same.append(ETAG, HeaderValue::from_static("\"v1\""));
        h_dup_same.append(ETAG, HeaderValue::from_static(" \"v1\" "));
        assert!(v_both.matches_response(&h_dup_same));
        assert_eq!(v_both.detect_conflict(&h_dup_same), None);
        assert_eq!(
            ResourceValidator::from_headers(&h_dup_same)
                .strong_etag
                .as_deref(),
            Some("\"v1\"")
        );

        // Conflicting strong ETag "v2" -> conflict=ETagMismatch
        let mut h_diff_etag = HeaderMap::new();
        h_diff_etag.insert(ETAG, HeaderValue::from_static("\"v2\""));
        assert!(!v_both.matches_response(&h_diff_etag));
        assert_eq!(
            v_both.detect_conflict(&h_diff_etag),
            Some(ValidatorConflict::ETagMismatch {
                expected: "\"v1\"".to_string(),
                received: "\"v2\"".to_string(),
            })
        );

        // Weak ETag W/"v1", W/"v2", malformed, or duplicate conflicting ETags -> ETagInvalidOrWeak
        for make_hdrs in [
            || {
                let mut h = HeaderMap::new();
                h.insert(ETAG, HeaderValue::from_static("W/\"v1\""));
                h
            },
            || {
                let mut h = HeaderMap::new();
                h.insert(ETAG, HeaderValue::from_static("W/\"v2\""));
                h
            },
            || {
                let mut h = HeaderMap::new();
                h.insert(ETAG, HeaderValue::from_static("unquoted"));
                h
            },
            || {
                let mut h = HeaderMap::new();
                h.append(ETAG, HeaderValue::from_static("\"v1\""));
                h.append(ETAG, HeaderValue::from_static("\"v2\""));
                h
            },
            || {
                let mut h = HeaderMap::new();
                h.append(ETAG, HeaderValue::from_static("\"v1\""));
                h.append(ETAG, HeaderValue::from_static("W/\"v1\""));
                h
            },
        ] {
            let h = make_hdrs();
            assert!(!v_both.matches_response(&h));
            assert_eq!(
                v_both.detect_conflict(&h),
                Some(ValidatorConflict::ETagInvalidOrWeak {
                    expected: "\"v1\"".to_string(),
                })
            );
            assert!(v_both.has_conflicting_response(&h));
            assert_eq!(ResourceValidator::from_headers(&h).strong_etag, None);
        }

        // Response omits ETag: MUST fall through and check stored Last-Modified!
        let h_empty = HeaderMap::new();
        assert!(!v_both.matches_response(&h_empty));
        assert_eq!(v_both.detect_conflict(&h_empty), None);

        let mut h_lm_match = HeaderMap::new();
        h_lm_match.insert(LAST_MODIFIED, HeaderValue::from_static(t1));
        assert!(!v_both.matches_response(&h_lm_match));
        assert_eq!(v_both.detect_conflict(&h_lm_match), None);

        let mut h_lm_diff = HeaderMap::new();
        h_lm_diff.insert(LAST_MODIFIED, HeaderValue::from_static(t2));
        assert!(!v_both.matches_response(&h_lm_diff));
        assert_eq!(
            v_both.detect_conflict(&h_lm_diff),
            Some(ValidatorConflict::LastModifiedMismatch {
                expected: t1.to_string(),
                received: t2.to_string(),
            })
        );

        let mut h_lm_dup_conflict = HeaderMap::new();
        h_lm_dup_conflict.append(LAST_MODIFIED, HeaderValue::from_static(t1));
        h_lm_dup_conflict.append(LAST_MODIFIED, HeaderValue::from_static(t2));
        assert_eq!(
            v_both.detect_conflict(&h_lm_dup_conflict),
            Some(ValidatorConflict::LastModifiedInvalid {
                expected: t1.to_string(),
            })
        );
        assert_eq!(
            ResourceValidator::from_headers(&h_lm_dup_conflict).last_modified,
            None
        );

        // 2. Stored Last-Modified only
        let v_lm = ResourceValidator {
            strong_etag: None,
            last_modified: Some(t1.to_string()),
        };
        let mut h_lm_padded = HeaderMap::new();
        h_lm_padded.insert(
            LAST_MODIFIED,
            HeaderValue::from_str(&format!("  {t1}  ")).unwrap(),
        );
        assert!(v_lm.matches_response(&h_lm_padded));
        assert_eq!(v_lm.detect_conflict(&h_lm_padded), None);
        assert!(!v_lm.matches_response(&h_empty));
        assert_eq!(v_lm.detect_conflict(&h_empty), None);
        assert!(v_lm.has_conflicting_response(&h_lm_diff));
        assert!(v_lm.has_conflicting_response(&h_lm_dup_conflict));

        let mut h_lm_blank = HeaderMap::new();
        h_lm_blank.insert(LAST_MODIFIED, HeaderValue::from_static("   "));
        assert!(!v_lm.matches_response(&h_lm_blank));
        assert_eq!(
            v_lm.detect_conflict(&h_lm_blank),
            Some(ValidatorConflict::LastModifiedInvalid {
                expected: t1.to_string(),
            })
        );

        // 3. Stored (None, None): never conflicts; merge_from_headers only fills None fields!
        let mut v_none = ResourceValidator::default();
        assert_eq!(v_none.detect_conflict(&h_diff_etag), None);
        assert_eq!(v_none.detect_conflict(&h_lm_diff), None);

        let mut h_initial = HeaderMap::new();
        h_initial.insert(ETAG, HeaderValue::from_static("\"v1\""));
        v_none.merge_from_headers(&h_initial);
        assert_eq!(v_none.strong_etag.as_deref(), Some("\"v1\""));
        assert_eq!(v_none.last_modified, None);

        // Subsequent merge with conflicting ETag + new Last-Modified must NOT overwrite ETag,
        // and MUST fill the empty Last-Modified field.
        let mut h_later = HeaderMap::new();
        h_later.insert(ETAG, HeaderValue::from_static("\"v2\""));
        h_later.insert(LAST_MODIFIED, HeaderValue::from_static(t1));
        v_none.merge_from_headers(&h_later);
        assert_eq!(v_none.strong_etag.as_deref(), Some("\"v1\""));
        assert_eq!(v_none.last_modified.as_deref(), Some(t1));

        // Neither field is overwritten once populated.
        let mut h_later2 = HeaderMap::new();
        h_later2.insert(ETAG, HeaderValue::from_static("\"v3\""));
        h_later2.insert(LAST_MODIFIED, HeaderValue::from_static(t2));
        v_none.merge_from_headers(&h_later2);
        assert_eq!(v_none.strong_etag.as_deref(), Some("\"v1\""));
        assert_eq!(v_none.last_modified.as_deref(), Some(t1));
    }
}
