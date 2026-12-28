//! WARC/1.0 (ISO 28500) archiving writer aligned with GNU Wget 1.20.3 (`src/warc.c`).
//!
//! Features:
//! - Uncompressed `.warc` (`--no-warc-compression`) and multi-member GZIP `.warc.gz`
//!   (one independent RFC 1952 GZIP member per WARC record via pure-Rust `flate2`).
//! - Multi-volume rotation (`--warc-max-size`) writing `<base>-00000.warc[.gz]`,
//!   `<base>-00001.warc[.gz]`, ..., and session metadata in `<base>-meta.warc[.gz]`.
//! - SHA-1 RFC 3174 digests encoded with RFC 4648 uppercase base32 (`sha1:<32-chars>`)
//!   for `WARC-Block-Digest` and `WARC-Payload-Digest` (`--warc-digests` / `--no-warc-digests`).
//! - UUID v4 record identifiers via `ring::rand::SystemRandom`.
//! - CDX index output (`--warc-cdx`) and CDX deduplication (`--warc-dedup=FILE`)
//!   emitting `WARC-Type: revisit` with `WARC-Refers-To` and headers-only block.
//! - Redaction of `Authorization`, `Proxy-Authorization`, and CLI/URL credentials in
//!   `warcinfo`, `request`, and `wget_arguments.txt` records.
//! - Automatic temp-file cleanup respecting `--warc-tempdir`.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::write::GzEncoder;
use flate2::Compression;
use http::{HeaderMap, Method, StatusCode, Version};
use ring::digest::{Context as DigestContext, SHA1_FOR_LEGACY_USE_ONLY};
use ring::rand::{SecureRandom, SystemRandom};
use url::Url;

use crate::config::Options;
use crate::error::{RwgetError, WgetExitCode};
use crate::VERSION;

static WARC_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const WARC_STREAM_BUF_SIZE: usize = 32 * 1024;
const RFC4648_BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// ISO 28500 `WARC-Truncated` reason tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarcTruncatedReason {
    /// Truncated for length (e.g., revisit headers-only record).
    Length,
    /// Truncated due to read or request timeout.
    Time,
    /// Truncated due to network disconnect or premature EOF.
    Disconnect,
    /// Truncated for another/unspecified reason (e.g., local I/O error, cancellation, protocol error).
    Unspecified,
}

impl WarcTruncatedReason {
    /// Returns the ISO 28500 lowercase token string for the `WARC-Truncated` header.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Length => "length",
            Self::Time => "time",
            Self::Disconnect => "disconnect",
            Self::Unspecified => "unspecified",
        }
    }
}

/// Exclusive temporary file stored in `--warc-tempdir` (or OS temp dir) and always deleted on drop.
pub struct WarcTempFile {
    file: Option<File>,
    path: PathBuf,
}

impl WarcTempFile {
    /// Creates a new exclusive read/write temp file inside `dir`.
    pub fn create_in(dir: &Path) -> Result<Self, RwgetError> {
        let pid = std::process::id();
        let seq = WARC_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        for attempt in 0..1024u32 {
            let path = dir.join(format!(".rwget.warc.{pid}.{seq}.{attempt}.tmp"));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    return Ok(Self {
                        file: Some(file),
                        path,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Cannot create temporary WARC file in '{}': {err}",
                            dir.display()
                        ),
                    ));
                }
            }
        }
        Err(RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Exhausted temporary WARC filenames in '{}'",
                dir.display()
            ),
        ))
    }

    /// Returns the on-disk path of this temporary file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn file_mut(&mut self) -> Result<&mut File, RwgetError> {
        self.file.as_mut().ok_or_else(|| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                "rwget: WARC temporary file handle is closed",
            )
        })
    }

    /// Returns total length currently written to this temp file.
    pub fn len(&mut self) -> Result<u64, RwgetError> {
        let f = self.file_mut()?;
        f.flush().map_err(warc_io_err)?;
        f.seek(SeekFrom::End(0)).map_err(warc_io_err)
    }

    /// Returns `true` if no bytes have been written to this temp file yet.
    pub fn is_empty(&mut self) -> Result<bool, RwgetError> {
        Ok(self.len()? == 0)
    }
}

impl Write for WarcTempFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("WARC temp file handle closed"))?;
        f.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("WARC temp file handle closed"))?;
        f.flush()
    }
}

impl Drop for WarcTempFile {
    fn drop(&mut self) {
        let _ = self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

/// Active WARC/1.0 session archive writer.
pub struct WarcWriter {
    base_path: PathBuf,
    temp_dir: PathBuf,
    compression: bool,
    digests: bool,
    keep_log: bool,
    max_size: u64,
    robots_enabled: bool,
    user_headers: Vec<String>,
    redacted_args: String,
    rng: SystemRandom,

    current_file: Option<File>,
    current_filename: String,
    current_volume_number: i64,
    current_warcinfo_uuid: String,
    manifest_uuids: Vec<String>,

    cdx_file: Option<File>,
    /// Map `(original_url, uppercase_base32_sha1)` -> original `WARC-Record-ID` (`<urn:uuid:...>`).
    dedup_table: HashMap<(String, String), String>,
}

impl std::fmt::Debug for WarcWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarcWriter")
            .field("base_path", &self.base_path)
            .field("compression", &self.compression)
            .field("digests", &self.digests)
            .field("keep_log", &self.keep_log)
            .field("max_size", &self.max_size)
            .field("current_filename", &self.current_filename)
            .field("dedup_entries", &self.dedup_table.len())
            .finish()
    }
}

impl WarcWriter {
    /// Initializes a WARC session writer when `options.warc_file` is configured.
    ///
    /// - Validates `--warc-tempdir` exists and is a directory (`FileIoError` 3 if not).
    /// - Loads `--warc-dedup=FILE` (`GenericError` 1 if missing/unreadable).
    /// - Opens the initial WARC volume and writes its opening `warcinfo` record.
    /// - Opens `<base>.cdx` with header when `--warc-cdx` is active.
    pub fn init(
        options: &Options,
        cwd: &Path,
        now: SystemTime,
    ) -> Result<Option<Self>, RwgetError> {
        let Some(raw_warc_base) = options.warc_file.as_deref() else {
            return Ok(None);
        };
        if raw_warc_base.as_os_str().is_empty() {
            return Err(RwgetError::new(
                WgetExitCode::FileIoError,
                "rwget: --warc-file path cannot be empty",
            ));
        }

        let effective_cwd = if cwd.as_os_str().is_empty() {
            Path::new(".")
        } else {
            cwd
        };
        let base_path = resolve_against_cwd(effective_cwd, raw_warc_base);

        // Validate `--warc-tempdir` strictly before starting downloads.
        let temp_dir = match options.warc_tempdir.as_deref() {
            Some(raw_dir) => {
                let resolved = resolve_against_cwd(effective_cwd, raw_dir);
                match fs::metadata(&resolved) {
                    Ok(meta) if meta.is_dir() => resolved,
                    Ok(_) => {
                        return Err(RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!(
                                "rwget: --warc-tempdir '{}' is not a directory",
                                resolved.display()
                            ),
                        ));
                    }
                    Err(err) => {
                        return Err(RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!(
                                "rwget: Cannot access --warc-tempdir '{}': {err}",
                                resolved.display()
                            ),
                        ));
                    }
                }
            }
            None => std::env::temp_dir(),
        };

        // Load `--warc-dedup=CDX` before opening output WARC or issuing network traffic.
        let dedup_table = match options.warc_cdx_dedup.as_deref() {
            Some(raw_dedup) => {
                let dedup_path = resolve_against_cwd(effective_cwd, raw_dedup);
                load_cdx_dedup_file(&dedup_path)?
            }
            None => HashMap::new(),
        };

        let mut writer = Self {
            base_path,
            temp_dir,
            compression: options.warc_compression,
            digests: options.warc_digests,
            keep_log: options.warc_keep_log,
            max_size: options.warc_max_size,
            robots_enabled: options.robots,
            user_headers: options.warc_headers.clone(),
            redacted_args: options.redacted_cli_args.clone(),
            rng: SystemRandom::new(),
            current_file: None,
            current_filename: String::new(),
            current_volume_number: -1,
            current_warcinfo_uuid: String::new(),
            manifest_uuids: Vec::new(),
            cdx_file: None,
            dedup_table,
        };

        writer.start_new_volume(false, now)?;

        if options.warc_cdx {
            let cdx_path = append_os_suffix(&writer.base_path, ".cdx");
            let mut cdx = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&cdx_path)
                .map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Could not open CDX file '{}' for output: {err}",
                            cdx_path.display()
                        ),
                    )
                })?;
            // Match GNU Wget 1.20.3 `src/warc.c:934` header so columns align 1:1 with CDX rows
            // (`url timestamp_14 url mime status sha1_base32 redirect - offset warc_filename uuid`).
            cdx.write_all(b" CDX a b a m s k r M V g u\n")
                .map_err(warc_io_err)?;
            cdx.flush().map_err(warc_io_err)?;
            writer.cdx_file = Some(cdx);
        }

        Ok(Some(writer))
    }

    /// Creates a new temporary file in the configured WARC temp directory.
    pub fn create_temp_file(&self) -> Result<WarcTempFile, RwgetError> {
        WarcTempFile::create_in(&self.temp_dir)
    }

    /// Writes a `WARC-Type: request` record for an HTTP/HTTPS transaction and returns its UUID.
    ///
    /// Sensitive headers (`Authorization` and `Proxy-Authorization`) are strictly redacted.
    pub fn write_http_request(
        &mut self,
        target_url: &Url,
        method: &Method,
        headers: &HeaderMap,
        body: Option<&[u8]>,
        now: SystemTime,
    ) -> Result<String, RwgetError> {
        let mut temp = self.create_temp_file()?;
        let safe_target_uri = sanitize_warc_uri(target_url);

        let req_target = match target_url.query() {
            Some(q) => format!("{}?{q}", target_url.path()),
            None => target_url.path().to_string(),
        };
        let mut head = format!("{method} {req_target} HTTP/1.1\r\n");

        if !headers.contains_key(http::header::HOST) {
            let host_header = format_http_host_header(target_url);
            head.push_str(&format!("Host: {host_header}\r\n"));
        }

        for (name, val) in headers {
            let name_str = name.as_str();
            if name_str.eq_ignore_ascii_case("authorization")
                || name_str.eq_ignore_ascii_case("proxy-authorization")
            {
                head.push_str(&format!("{name_str}: <redacted>\r\n"));
            } else {
                head.push_str(&format!(
                    "{name_str}: {}\r\n",
                    String::from_utf8_lossy(val.as_bytes())
                ));
            }
        }
        if let Some(body_bytes) = body {
            if !headers.contains_key(http::header::CONTENT_LENGTH) {
                head.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
            }
        }
        head.push_str("\r\n");

        let payload_offset = head.len() as u64;
        temp.write_all(head.as_bytes()).map_err(warc_io_err)?;
        if let Some(body_bytes) = body {
            if !body_bytes.is_empty() {
                temp.write_all(body_bytes).map_err(warc_io_err)?;
            }
        }
        temp.flush().map_err(warc_io_err)?;

        let req_uuid = generate_uuid_v4(&self.rng)?;
        let ts = format_warc_timestamp(now);
        let has_body = body.is_some_and(|b| !b.is_empty());

        let (block_digest, payload_digest) = if self.digests {
            let (blk, pay) = compute_sha1_digests(
                &mut temp,
                if has_body { Some(payload_offset) } else { None },
            )?;
            (Some(blk), pay)
        } else {
            (None, None)
        };

        self.maybe_rotate(now)?;

        let mut warc_headers: Vec<(&str, String)> = vec![
            ("WARC-Type", "request".to_string()),
            ("WARC-Target-URI", format!("<{safe_target_uri}>")),
            (
                "Content-Type",
                "application/http;msgtype=request".to_string(),
            ),
            ("WARC-Date", ts),
            ("WARC-Record-ID", req_uuid.clone()),
            ("WARC-Warcinfo-ID", self.current_warcinfo_uuid.clone()),
        ];
        if let Some(bd) = block_digest {
            warc_headers.push(("WARC-Block-Digest", format!("sha1:{bd}")));
        }
        if let Some(pd) = payload_digest {
            warc_headers.push(("WARC-Payload-Digest", format!("sha1:{pd}")));
        }

        let _offset = self.write_record_from_file(&warc_headers, &mut temp, None)?;
        Ok(req_uuid)
    }

    /// Writes a `WARC-Type: response` (or `WARC-Type: revisit` when matched in `--warc-dedup`
    /// and the response is complete, carries a body, and is not `206 Partial Content`) record
    /// from a temp file containing serialized HTTP response headers (`0..payload_offset`)
    /// followed by raw response body bytes (`payload_offset..`), and appends a CDX row if enabled.
    ///
    /// - When `!has_body` (e.g. `HEAD`, `204`, `304`, `1xx`): NO `WARC-Payload-Digest` is
    ///   emitted, CDX emits `"-"` in checksum column `k`, and `WARC-Type: revisit` is never used.
    /// - When `status == 206 Partial Content`: CDX emits `"-"` in checksum column `k` and
    ///   `WARC-Type: revisit` is never used so partial slices cannot poison deduplication.
    /// - When `truncated` is `Some(reason)`: `WARC-Type: revisit` is never used,
    ///   `WARC-Truncated: <reason>` is appended, and CDX emits `"-"` in checksum column `k`.
    /// - Never rotates WARC volumes here so a request and its `WARC-Concurrent-To` response
    ///   always remain in the exact same volume (matching GNU Wget 1.20.3).
    #[allow(clippy::too_many_arguments)]
    pub fn write_http_response(
        &mut self,
        target_url: &Url,
        concurrent_to_req_uuid: &str,
        status: StatusCode,
        mime_type: Option<&str>,
        redirect_location: Option<&str>,
        temp: &mut WarcTempFile,
        payload_offset: u64,
        has_body: bool,
        truncated: Option<WarcTruncatedReason>,
        now: SystemTime,
    ) -> Result<(), RwgetError> {
        let safe_target_uri = sanitize_warc_uri(target_url);
        let cdx_target_uri = cdx_escape_field(&safe_target_uri);
        let ts = format_warc_timestamp(now);

        let effective_has_body = has_body
            && status != StatusCode::NO_CONTENT
            && status != StatusCode::NOT_MODIFIED
            && !status.is_informational();
        let can_dedup =
            effective_has_body && truncated.is_none() && status != StatusCode::PARTIAL_CONTENT;

        // Compute block & (when response has a body) payload SHA-1 digests when digests or dedup are active.
        let need_digests = self.digests || (can_dedup && !self.dedup_table.is_empty());
        let (block_sha1, payload_sha1) = if need_digests {
            let (blk, pay) = compute_sha1_digests(
                temp,
                if effective_has_body {
                    Some(payload_offset)
                } else {
                    None
                },
            )?;
            (Some(blk), pay)
        } else {
            (None, None)
        };

        // Check CDX deduplication table for exact `(url, payload_sha1_base32)` match ONLY when
        // the captured response is complete, has a body, and is not `206 Partial Content`.
        if can_dedup {
            if let Some(ref pay_b32) = payload_sha1 {
                if let Some(orig_uuid) = self
                    .dedup_table
                    .get(&(cdx_target_uri.clone(), pay_b32.clone()))
                    .cloned()
                {
                    let revisit_uuid = generate_uuid_v4(&self.rng)?;
                    let headers_only_digest = if self.digests {
                        Some(compute_sha1_prefix(temp, payload_offset)?)
                    } else {
                        None
                    };

                    let mut warc_headers: Vec<(&str, String)> = vec![
                        ("WARC-Type", "revisit".to_string()),
                        ("WARC-Record-ID", revisit_uuid),
                        ("WARC-Warcinfo-ID", self.current_warcinfo_uuid.clone()),
                        ("WARC-Concurrent-To", concurrent_to_req_uuid.to_string()),
                        ("WARC-Refers-To", orig_uuid),
                        (
                            "WARC-Profile",
                            "http://netpreserve.org/warc/1.0/revisit/identical-payload-digest"
                                .to_string(),
                        ),
                        (
                            "WARC-Truncated",
                            WarcTruncatedReason::Length.as_str().to_string(),
                        ),
                        ("WARC-Target-URI", format!("<{safe_target_uri}>")),
                        ("WARC-Date", ts),
                        (
                            "Content-Type",
                            "application/http;msgtype=response".to_string(),
                        ),
                    ];
                    if let Some(hd) = headers_only_digest {
                        warc_headers.push(("WARC-Block-Digest", format!("sha1:{hd}")));
                    }
                    warc_headers.push(("WARC-Payload-Digest", format!("sha1:{pay_b32}")));

                    let _offset =
                        self.write_record_from_file(&warc_headers, temp, Some(payload_offset))?;
                    return Ok(());
                }
            }
        }

        let resp_uuid = generate_uuid_v4(&self.rng)?;

        let mut warc_headers: Vec<(&str, String)> = vec![
            ("WARC-Type", "response".to_string()),
            ("WARC-Record-ID", resp_uuid.clone()),
            ("WARC-Warcinfo-ID", self.current_warcinfo_uuid.clone()),
            ("WARC-Concurrent-To", concurrent_to_req_uuid.to_string()),
            ("WARC-Target-URI", format!("<{safe_target_uri}>")),
            ("WARC-Date", ts.clone()),
        ];
        if let Some(reason) = truncated {
            warc_headers.push(("WARC-Truncated", reason.as_str().to_string()));
        }
        if self.digests {
            if let Some(ref bd) = block_sha1 {
                warc_headers.push(("WARC-Block-Digest", format!("sha1:{bd}")));
            }
            if let Some(ref pd) = payload_sha1 {
                warc_headers.push(("WARC-Payload-Digest", format!("sha1:{pd}")));
            }
        }
        warc_headers.push((
            "Content-Type",
            "application/http;msgtype=response".to_string(),
        ));

        let offset = self.write_record_from_file(&warc_headers, temp, None)?;

        if let Some(cdx) = self.cdx_file.as_mut() {
            let ts14 = warc_timestamp_to_cdx_14(&ts);
            let mime = mime_type
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(cdx_escape_field)
                .unwrap_or_else(|| "-".to_string());
            let checksum = if self.digests && can_dedup {
                payload_sha1.as_deref().unwrap_or("-")
            } else {
                "-"
            };
            let redirect = redirect_location
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|loc| cdx_escape_field(&sanitize_redirect_location(loc)))
                .unwrap_or_else(|| "-".to_string());
            let escaped_filename = cdx_escape_field(&self.current_filename);
            let cdx_line = format!(
                "{cdx_target_uri} {ts14} {cdx_target_uri} {mime} {} {checksum} {redirect} - {offset} {escaped_filename} {resp_uuid}\n",
                status.as_u16()
            );
            cdx.write_all(cdx_line.as_bytes()).map_err(warc_io_err)?;
            cdx.flush().map_err(warc_io_err)?;
        }

        Ok(())
    }

    /// Writes a `WARC-Type: resource` record (used for FTP downloads and metadata resources).
    pub fn write_resource_from_temp(
        &mut self,
        target_uri: &str,
        content_type: &str,
        concurrent_to: Option<&str>,
        temp: &mut WarcTempFile,
        truncated: Option<WarcTruncatedReason>,
        now: SystemTime,
    ) -> Result<String, RwgetError> {
        let src = temp.file_mut()?;
        self.write_resource_from_raw_file(
            target_uri,
            content_type,
            concurrent_to,
            src,
            truncated,
            now,
        )
    }

    /// Writes a `WARC-Type: resource` record directly from an existing on-disk file
    /// without duplicating its contents into a secondary temporary file.
    pub fn write_resource_from_file(
        &mut self,
        target_uri: &str,
        content_type: &str,
        concurrent_to: Option<&str>,
        path: &Path,
        truncated: Option<WarcTruncatedReason>,
        now: SystemTime,
    ) -> Result<String, RwgetError> {
        let mut file = File::open(path).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Cannot open '{}' for WARC resource archiving: {err}",
                    path.display()
                ),
            )
        })?;
        self.write_resource_from_raw_file(
            target_uri,
            content_type,
            concurrent_to,
            &mut file,
            truncated,
            now,
        )
    }

    fn write_resource_from_raw_file(
        &mut self,
        target_uri: &str,
        content_type: &str,
        concurrent_to: Option<&str>,
        src: &mut File,
        truncated: Option<WarcTruncatedReason>,
        now: SystemTime,
    ) -> Result<String, RwgetError> {
        let uuid = generate_uuid_v4(&self.rng)?;
        let ts = format_warc_timestamp(now);
        let block_digest = if self.digests {
            Some(compute_file_sha1_digests(src, None)?.0)
        } else {
            None
        };

        self.maybe_rotate(now)?;

        let mut warc_headers: Vec<(&str, String)> = vec![
            ("WARC-Type", "resource".to_string()),
            ("WARC-Record-ID", uuid.clone()),
            ("WARC-Warcinfo-ID", self.current_warcinfo_uuid.clone()),
        ];
        if let Some(ct) = concurrent_to {
            warc_headers.push(("WARC-Concurrent-To", ct.to_string()));
        }
        warc_headers.push(("WARC-Target-URI", format!("<{target_uri}>")));
        warc_headers.push(("WARC-Date", ts));
        if let Some(reason) = truncated {
            warc_headers.push(("WARC-Truncated", reason.as_str().to_string()));
        }
        if let Some(bd) = block_digest {
            warc_headers.push(("WARC-Block-Digest", format!("sha1:{bd}")));
        }
        warc_headers.push(("Content-Type", content_type.to_string()));

        let _offset = self.write_record_from_raw_file(&warc_headers, src, None)?;
        Ok(uuid)
    }

    /// Finalizes the WARC session by writing `MANIFEST.txt` (`metadata`),
    /// `wget_arguments.txt` (`resource`), and (unless `--no-warc-keep-log`) `wget.log`
    /// (`resource`), rotating to `<base>-meta.warc[.gz]` when `--warc-max-size > 0`.
    pub fn close(mut self, now: SystemTime, session_log: Option<&[u8]>) -> Result<(), RwgetError> {
        if self.current_file.is_none() {
            return Ok(());
        }

        if self.max_size > 0 {
            self.start_new_volume(true, now)?;
        }

        let manifest_uuid = generate_uuid_v4(&self.rng)?;
        let ts = format_warc_timestamp(now);

        // 1. MANIFEST.txt (WARC-Type: metadata)
        let mut manifest_tmp = self.create_temp_file()?;
        for id in &self.manifest_uuids {
            manifest_tmp
                .write_all(format!("{id}\n").as_bytes())
                .map_err(warc_io_err)?;
        }
        manifest_tmp.flush().map_err(warc_io_err)?;
        let manifest_digest = if self.digests {
            Some(compute_sha1_digests(&mut manifest_tmp, None)?.0)
        } else {
            None
        };
        let mut manifest_headers = vec![
            ("WARC-Type", "metadata".to_string()),
            ("WARC-Record-ID", manifest_uuid.clone()),
            ("WARC-Warcinfo-ID", self.current_warcinfo_uuid.clone()),
            (
                "WARC-Target-URI",
                "<metadata://gnu.org/software/wget/warc/MANIFEST.txt>".to_string(),
            ),
            ("WARC-Date", ts.clone()),
        ];
        if let Some(bd) = manifest_digest {
            manifest_headers.push(("WARC-Block-Digest", format!("sha1:{bd}")));
        }
        manifest_headers.push(("Content-Type", "text/plain".to_string()));
        let _ = self.write_record_from_file(&manifest_headers, &mut manifest_tmp, None)?;

        // 2. wget_arguments.txt (WARC-Type: resource, redacted!)
        let mut args_tmp = self.create_temp_file()?;
        args_tmp
            .write_all(format!("{}\n", self.redacted_args).as_bytes())
            .map_err(warc_io_err)?;
        args_tmp.flush().map_err(warc_io_err)?;
        self.write_meta_resource(
            "metadata://gnu.org/software/wget/warc/wget_arguments.txt",
            &manifest_uuid,
            &ts,
            &mut args_tmp,
        )?;

        // 3. wget.log (WARC-Type: resource, unless `--no-warc-keep-log`)
        if self.keep_log {
            let mut log_tmp = self.create_temp_file()?;
            if let Some(log_bytes) = session_log {
                log_tmp.write_all(log_bytes).map_err(warc_io_err)?;
            }
            log_tmp.flush().map_err(warc_io_err)?;
            self.write_meta_resource(
                "metadata://gnu.org/software/wget/warc/wget.log",
                &manifest_uuid,
                &ts,
                &mut log_tmp,
            )?;
        }

        if let Some(mut f) = self.current_file.take() {
            f.flush().map_err(warc_io_err)?;
        }
        if let Some(mut cdx) = self.cdx_file.take() {
            cdx.flush().map_err(warc_io_err)?;
        }

        Ok(())
    }

    fn write_meta_resource(
        &mut self,
        target_uri: &str,
        concurrent_to: &str,
        ts: &str,
        temp: &mut WarcTempFile,
    ) -> Result<(), RwgetError> {
        let uuid = generate_uuid_v4(&self.rng)?;
        let block_digest = if self.digests {
            Some(compute_sha1_digests(temp, None)?.0)
        } else {
            None
        };
        let mut headers = vec![
            ("WARC-Type", "resource".to_string()),
            ("WARC-Record-ID", uuid),
            ("WARC-Warcinfo-ID", self.current_warcinfo_uuid.clone()),
            ("WARC-Concurrent-To", concurrent_to.to_string()),
            ("WARC-Target-URI", format!("<{target_uri}>")),
            ("WARC-Date", ts.to_string()),
        ];
        if let Some(bd) = block_digest {
            headers.push(("WARC-Block-Digest", format!("sha1:{bd}")));
        }
        headers.push(("Content-Type", "text/plain".to_string()));
        let _ = self.write_record_from_file(&headers, temp, None)?;
        Ok(())
    }

    fn maybe_rotate(&mut self, now: SystemTime) -> Result<(), RwgetError> {
        if self.max_size == 0 {
            return Ok(());
        }
        let current_len = if let Some(f) = self.current_file.as_mut() {
            f.flush().map_err(warc_io_err)?;
            f.seek(SeekFrom::End(0)).map_err(warc_io_err)?
        } else {
            return Ok(());
        };
        if current_len >= self.max_size {
            self.start_new_volume(false, now)?;
        }
        Ok(())
    }

    fn start_new_volume(&mut self, is_meta: bool, now: SystemTime) -> Result<(), RwgetError> {
        if let Some(mut prev) = self.current_file.take() {
            prev.flush().map_err(warc_io_err)?;
        }

        let ext = if self.compression { "warc.gz" } else { "warc" };
        let volume_path = if is_meta {
            append_os_suffix(&self.base_path, &format!("-meta.{ext}"))
        } else if self.max_size > 0 {
            self.current_volume_number += 1;
            append_os_suffix(
                &self.base_path,
                &format!("-{:05}.{ext}", self.current_volume_number),
            )
        } else {
            append_os_suffix(&self.base_path, &format!(".{ext}"))
        };

        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&volume_path)
            .map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Error opening WARC file '{}': {err}",
                        volume_path.display()
                    ),
                )
            })?;

        let basename = volume_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| volume_path.display().to_string());

        self.current_file = Some(file);
        self.current_filename = basename.clone();

        // Write opening `warcinfo` record.
        let warcinfo_uuid = generate_uuid_v4(&self.rng)?;
        self.current_warcinfo_uuid = warcinfo_uuid.clone();
        let ts = format_warc_timestamp(now);

        let mut info_tmp = self.create_temp_file()?;
        let robots_val = if self.robots_enabled {
            "classic"
        } else {
            "off"
        };
        let mut body = format!(
            "software: rwget/{VERSION} (windows-x86_64)\r\n\
             format: WARC File Format 1.0\r\n\
             conformsTo: http://bibnum.bnf.fr/WARC/WARC_ISO_28500_version1_latestdraft.pdf\r\n\
             robots: {robots_val}\r\n\
             wget-arguments: {}\r\n",
            self.redacted_args
        );
        for hdr in &self.user_headers {
            body.push_str(hdr);
            body.push_str("\r\n");
        }
        body.push_str("\r\n");
        info_tmp.write_all(body.as_bytes()).map_err(warc_io_err)?;
        info_tmp.flush().map_err(warc_io_err)?;

        let block_digest = if self.digests {
            Some(compute_sha1_digests(&mut info_tmp, None)?.0)
        } else {
            None
        };

        let mut warc_headers = vec![
            ("WARC-Type", "warcinfo".to_string()),
            ("Content-Type", "application/warc-fields".to_string()),
            ("WARC-Date", ts),
            ("WARC-Record-ID", warcinfo_uuid.clone()),
            ("WARC-Filename", basename),
        ];
        if let Some(bd) = block_digest {
            warc_headers.push(("WARC-Block-Digest", format!("sha1:{bd}")));
        }

        let _ = self.write_record_from_file(&warc_headers, &mut info_tmp, None)?;
        self.manifest_uuids.push(warcinfo_uuid);
        Ok(())
    }

    fn write_record_from_file(
        &mut self,
        headers: &[(&str, String)],
        body_temp: &mut WarcTempFile,
        limit_bytes: Option<u64>,
    ) -> Result<u64, RwgetError> {
        let src = body_temp.file_mut()?;
        self.write_record_from_raw_file(headers, src, limit_bytes)
    }

    fn write_record_from_raw_file(
        &mut self,
        headers: &[(&str, String)],
        src: &mut File,
        limit_bytes: Option<u64>,
    ) -> Result<u64, RwgetError> {
        src.flush().map_err(warc_io_err)?;
        let full_len = src.seek(SeekFrom::End(0)).map_err(warc_io_err)?;
        let content_len = match limit_bytes {
            Some(lim) => {
                if lim > full_len {
                    return Err(warc_io_err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("WARC temp file shorter than expected ({full_len} < {lim} bytes)"),
                    )));
                }
                lim
            }
            None => full_len,
        };

        src.seek(SeekFrom::Start(0)).map_err(warc_io_err)?;

        let out = self.current_file.as_mut().ok_or_else(|| {
            RwgetError::new(WgetExitCode::FileIoError, "rwget: WARC output file closed")
        })?;
        out.flush().map_err(warc_io_err)?;
        let record_offset = out.seek(SeekFrom::End(0)).map_err(warc_io_err)?;

        if self.compression {
            // One independent RFC 1952 GZIP member per WARC record!
            let mut gz = GzEncoder::new(out, Compression::default());
            write_warc_record_stream(&mut gz, headers, content_len, src)?;
            let out_inner = gz.finish().map_err(warc_io_err)?;
            out_inner.flush().map_err(warc_io_err)?;
        } else {
            write_warc_record_stream(out, headers, content_len, src)?;
            out.flush().map_err(warc_io_err)?;
        }

        Ok(record_offset)
    }
}

fn write_warc_record_stream<W: Write>(
    writer: &mut W,
    headers: &[(&str, String)],
    content_len: u64,
    src: &mut File,
) -> Result<(), RwgetError> {
    writer.write_all(b"WARC/1.0\r\n").map_err(warc_io_err)?;
    for (k, v) in headers {
        writer
            .write_all(format!("{k}: {v}\r\n").as_bytes())
            .map_err(warc_io_err)?;
    }
    writer
        .write_all(format!("Content-Length: {content_len}\r\n\r\n").as_bytes())
        .map_err(warc_io_err)?;

    let mut remaining = content_len;
    let mut buf = [0u8; WARC_STREAM_BUF_SIZE];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = src.read(&mut buf[..want]).map_err(warc_io_err)?;
        if n == 0 {
            return Err(warc_io_err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("unexpected EOF reading WARC temp file ({remaining} bytes remaining)"),
            )));
        }
        writer.write_all(&buf[..n]).map_err(warc_io_err)?;
        remaining -= n as u64;
    }

    writer.write_all(b"\r\n\r\n").map_err(warc_io_err)?;
    Ok(())
}

/// Formats an HTTP response status line and header block (`HTTP/1.1 200 OK\r\n...\r\n\r\n`),
/// used by `--save-headers` and `-S` / `--server-response`.
pub fn format_http_response_head(
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
) -> Vec<u8> {
    format_http_response_head_inner(version, status, headers, false)
}

/// Formats an HTTP response status line and header block for WARC archiving.
///
/// Omits hop-by-hop `Transfer-Encoding` headers because `reqwest`/Hyper already decodes
/// chunked transfer framing before streaming entity payload bytes into `WarcTempFile`,
/// keeping archived HTTP headers strictly consistent with the stored dechunked payload.
pub fn format_warc_http_response_head(
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
) -> Vec<u8> {
    format_http_response_head_inner(version, status, headers, true)
}

fn format_http_response_head_inner(
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    for_warc: bool,
) -> Vec<u8> {
    let ver_str = match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    };
    let reason = status.canonical_reason().unwrap_or("");
    let mut out = Vec::with_capacity(256);
    if reason.is_empty() {
        let _ = write!(out, "{ver_str} {}\r\n", status.as_u16());
    } else {
        let _ = write!(out, "{ver_str} {} {reason}\r\n", status.as_u16());
    }
    for (name, val) in headers {
        if for_warc && name == http::header::TRANSFER_ENCODING {
            continue;
        }
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        if for_warc && name == http::header::LOCATION {
            let location = sanitize_redirect_location(&String::from_utf8_lossy(val.as_bytes()));
            out.extend_from_slice(location.as_bytes());
        } else {
            out.extend_from_slice(val.as_bytes());
        }
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Sanitizes a URL for `WARC-Target-URI` / CDX by stripping embedded userinfo and fragment.
pub fn sanitize_warc_uri(url: &Url) -> String {
    let mut cleaned = url.clone();
    if !cleaned.username().is_empty() || cleaned.password().is_some() {
        let _ = cleaned.set_username("");
        let _ = cleaned.set_password(None);
    }
    cleaned.set_fragment(None);
    cleaned.into()
}

/// Sanitizes a redirect `Location` value for logs, WARC and CDX column `r`, stripping embedded userinfo
/// from both absolute URLs (`http://user:pass@host/path`) and protocol-relative URLs
/// (`//user:pass@host/path`).
pub(crate) fn sanitize_redirect_location(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(parsed) = Url::parse(trimmed) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return sanitize_warc_uri(&parsed);
        }
        return trimmed.to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("//") {
        if let Ok(parsed) = Url::parse(&format!("http://{rest}")) {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let cleaned = sanitize_warc_uri(&parsed);
                if let Some(stripped) = cleaned.strip_prefix("http:") {
                    return stripped.to_string();
                }
            }
        }
    }
    // A malformed authority (for example an invalid port) must not turn
    // a redirect error into a cleartext password in diagnostics.
    if let Some((_, authority)) = trimmed.split_once("//") {
        if authority
            .split(['/', '?', '#'])
            .next()
            .is_some_and(|a| a.contains('@'))
        {
            return "<redacted>".to_string();
        }
    }
    trimmed.to_string()
}

fn format_http_host_header(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    let default_port = match url.scheme() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    match url.port() {
        Some(p) if Some(p) != default_port => format!("{host}:{p}"),
        _ => host.to_string(),
    }
}

fn cdx_escape_field(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        if ch.is_whitespace() || ch.is_control() {
            let mut buf = [0u8; 4];
            for b in ch.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Loads a CDX deduplication index file (`--warc-dedup=FILE`), parsing the ` CDX ...`
/// header dynamically for columns `a` (original URL), `s` (optional HTTP status),
/// `k` (SHA-1 base32 checksum), and `u` (WARC record UUID).
///
/// Skips rows whose status `s` is `206`, `204`, `304`, or `1xx`, or whose checksum `k`
/// is `"-"`.
///
/// Missing or unreadable files fail with [`WgetExitCode::GenericError`] (1), matching C Wget.
fn load_cdx_dedup_file(path: &Path) -> Result<HashMap<(String, String), String>, RwgetError> {
    let content = fs::read_to_string(path).map_err(|err| {
        RwgetError::new(
            WgetExitCode::GenericError,
            format!(
                "rwget: Could not read CDX file '{}' for deduplication: {err}",
                path.display()
            ),
        )
    })?;

    let mut lines = content.lines();
    let Some(header_line) = lines.next() else {
        return Ok(HashMap::new());
    };

    let header_tokens: Vec<&str> = header_line.split_whitespace().collect();
    if header_tokens.first().copied() != Some("CDX") {
        return Ok(HashMap::new());
    }

    let mut col_a: Option<usize> = None;
    let mut col_s: Option<usize> = None;
    let mut col_k: Option<usize> = None;
    let mut col_u: Option<usize> = None;
    for (idx, tok) in header_tokens.iter().skip(1).enumerate() {
        match tok.as_bytes().first().copied() {
            Some(b'a') => col_a = Some(idx),
            Some(b's') => col_s = Some(idx),
            Some(b'k') => col_k = Some(idx),
            Some(b'u') => col_u = Some(idx),
            _ => {}
        }
    }

    let (Some(idx_a), Some(idx_k), Some(idx_u)) = (col_a, col_k, col_u) else {
        return Ok(HashMap::new());
    };

    let mut map = HashMap::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if let Some(idx_s) = col_s {
            let Some(&status_str) = cols.get(idx_s) else {
                continue;
            };
            if matches!(status_str, "206" | "204" | "304")
                || (status_str.len() == 3
                    && status_str.starts_with('1')
                    && status_str.bytes().all(|b| b.is_ascii_digit()))
            {
                continue;
            }
        }
        let (Some(&url), Some(&raw_checksum), Some(&uuid)) =
            (cols.get(idx_a), cols.get(idx_k), cols.get(idx_u))
        else {
            continue;
        };
        if raw_checksum == "-" {
            continue;
        }
        let stripped = raw_checksum
            .strip_prefix("sha1:")
            .or_else(|| raw_checksum.strip_prefix("SHA1:"))
            .unwrap_or(raw_checksum);
        if let Some(decoded) = base32_decode(stripped) {
            if decoded.len() == 20 {
                let normalized_b32 = base32_encode(&decoded);
                map.insert((url.to_string(), normalized_b32), uuid.to_string());
            }
        }
    }

    Ok(map)
}

/// Computes `(block_sha1_base32, optional_payload_sha1_base32)` in a single streaming pass.
fn compute_sha1_digests(
    temp: &mut WarcTempFile,
    payload_offset: Option<u64>,
) -> Result<(String, Option<String>), RwgetError> {
    let f = temp.file_mut()?;
    compute_file_sha1_digests(f, payload_offset)
}

fn compute_file_sha1_digests(
    f: &mut File,
    payload_offset: Option<u64>,
) -> Result<(String, Option<String>), RwgetError> {
    f.flush().map_err(warc_io_err)?;
    f.seek(SeekFrom::Start(0)).map_err(warc_io_err)?;

    let mut block_ctx = DigestContext::new(&SHA1_FOR_LEGACY_USE_ONLY);
    let mut payload_ctx = payload_offset.map(|_| DigestContext::new(&SHA1_FOR_LEGACY_USE_ONLY));
    let mut pos: u64 = 0;
    let mut buf = [0u8; WARC_STREAM_BUF_SIZE];

    loop {
        let n = f.read(&mut buf).map_err(warc_io_err)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        block_ctx.update(chunk);

        if let (Some(p_off), Some(p_ctx)) = (payload_offset, payload_ctx.as_mut()) {
            let chunk_end = pos + n as u64;
            if chunk_end > p_off {
                let start_in_chunk = p_off.saturating_sub(pos) as usize;
                p_ctx.update(&chunk[start_in_chunk..]);
            }
        }
        pos += n as u64;
    }

    if let Some(p_off) = payload_offset {
        if pos < p_off {
            return Err(warc_io_err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "unexpected EOF hashing WARC temp file payload (file length {pos} < payload offset {p_off})"
                ),
            )));
        }
    }

    let block_b32 = base32_encode(block_ctx.finish().as_ref());
    let payload_b32 = payload_ctx.map(|ctx| base32_encode(ctx.finish().as_ref()));
    Ok((block_b32, payload_b32))
}

/// Computes SHA-1 base32 of the first `limit` bytes of `temp` (used for revisit headers-only block).
fn compute_sha1_prefix(temp: &mut WarcTempFile, limit: u64) -> Result<String, RwgetError> {
    let f = temp.file_mut()?;
    f.flush().map_err(warc_io_err)?;
    f.seek(SeekFrom::Start(0)).map_err(warc_io_err)?;

    let mut ctx = DigestContext::new(&SHA1_FOR_LEGACY_USE_ONLY);
    let mut remaining = limit;
    let mut buf = [0u8; WARC_STREAM_BUF_SIZE];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = f.read(&mut buf[..want]).map_err(warc_io_err)?;
        if n == 0 {
            return Err(warc_io_err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "unexpected EOF hashing WARC temp file prefix ({remaining} bytes remaining)"
                ),
            )));
        }
        ctx.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(base32_encode(ctx.finish().as_ref()))
}

/// Computes `sha1:<32-char-RFC4648-base32>` directly for an in-memory byte slice.
pub fn sha1_base32(bytes: &[u8]) -> String {
    let mut ctx = DigestContext::new(&SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(bytes);
    base32_encode(ctx.finish().as_ref())
}

/// Encodes `input` using RFC 4648 uppercase Base32 (`A-Z`, `2-7`, with `=` padding when needed).
pub fn base32_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(5) * 8);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let b3 = if i + 3 < input.len() { input[i + 3] } else { 0 };
        let b4 = if i + 4 < input.len() { input[i + 4] } else { 0 };
        let chunk_len = (input.len() - i).min(5);

        let c0 = (b0 >> 3) & 0x1F;
        let c1 = ((b0 & 0x07) << 2) | (b1 >> 6);
        let c2 = (b1 >> 1) & 0x1F;
        let c3 = ((b1 & 0x01) << 4) | (b2 >> 4);
        let c4 = ((b2 & 0x0F) << 1) | (b3 >> 7);
        let c5 = (b3 >> 2) & 0x1F;
        let c6 = ((b3 & 0x03) << 3) | (b4 >> 5);
        let c7 = b4 & 0x1F;

        out.push(RFC4648_BASE32_ALPHABET[c0 as usize] as char);
        out.push(RFC4648_BASE32_ALPHABET[c1 as usize] as char);
        out.push(if chunk_len >= 2 {
            RFC4648_BASE32_ALPHABET[c2 as usize] as char
        } else {
            '='
        });
        out.push(if chunk_len >= 2 {
            RFC4648_BASE32_ALPHABET[c3 as usize] as char
        } else {
            '='
        });
        out.push(if chunk_len >= 3 {
            RFC4648_BASE32_ALPHABET[c4 as usize] as char
        } else {
            '='
        });
        out.push(if chunk_len >= 4 {
            RFC4648_BASE32_ALPHABET[c5 as usize] as char
        } else {
            '='
        });
        out.push(if chunk_len >= 4 {
            RFC4648_BASE32_ALPHABET[c6 as usize] as char
        } else {
            '='
        });
        out.push(if chunk_len >= 5 {
            RFC4648_BASE32_ALPHABET[c7 as usize] as char
        } else {
            '='
        });

        i += 5;
    }
    out
}

/// Decodes RFC 4648 Base32 (case-insensitive, optional `=` padding).
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim_end_matches('=');
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut out = Vec::with_capacity((trimmed.len() * 5) / 8);

    for b in trimmed.bytes() {
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a'),
            b'2'..=b'7' => u32::from(b - b'2' + 26),
            _ => return None,
        };
        bits = (bits << 5) | val;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xFF) as u8);
        }
    }

    Some(out)
}

/// Generates an RFC 4122 UUID v4 formatted as `<urn:uuid:...>`.
pub fn generate_uuid_v4(rng: &SystemRandom) -> Result<String, RwgetError> {
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).map_err(|_| {
        RwgetError::new(
            WgetExitCode::GenericError,
            "rwget: OS CSPRNG failed while generating WARC UUID",
        )
    })?;
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;

    Ok(format!(
        "<urn:uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}>",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

/// Formats `SystemTime` as UTC ISO 8601 `YYYY-MM-DDTHH:MM:SSZ` for `WARC-Date`.
pub fn format_warc_timestamp(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Converts `YYYY-MM-DDTHH:MM:SSZ` to 14-digit CDX timestamp `YYYYMMDDHHMMSS`.
pub fn warc_timestamp_to_cdx_14(iso: &str) -> String {
    iso.chars()
        .filter(|c| c.is_ascii_digit())
        .take(14)
        .collect()
}

/// Howard Hinnant's exact civil-from-days algorithm converting Unix epoch days to `(Y, M, D)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn append_os_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut s = OsString::from(base.as_os_str());
    s.push(suffix);
    PathBuf::from(s)
}

fn resolve_against_cwd(cwd: &Path, candidate: &Path) -> PathBuf {
    if candidate.is_absolute() || cwd.as_os_str().is_empty() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    }
}

fn warc_io_err(err: io::Error) -> RwgetError {
    RwgetError::new(
        WgetExitCode::FileIoError,
        format!("rwget: WARC I/O error: {err}"),
    )
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use ring::rand::SystemRandom;

    use super::{
        base32_decode, base32_encode, format_warc_timestamp, generate_uuid_v4, sha1_base32,
        warc_timestamp_to_cdx_14,
    };

    #[test]
    fn base32_and_sha1_match_rfc4648_and_iso28500_vectors() {
        // RFC 4648 test vectors
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY======");
        assert_eq!(base32_encode(b"fo"), "MZXQ====");
        assert_eq!(base32_encode(b"foo"), "MZXW6===");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ=");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI======");

        assert_eq!(base32_decode("MZXW6YTBOI======").unwrap(), b"foobar");

        // SHA-1("") = da39a3ee5e6b4b0d3255bfef95601890afd80709 -> 3I42H3S6NNFQ2MSVX7XZKYAYSCX5QBYJ
        assert_eq!(sha1_base32(b""), "3I42H3S6NNFQ2MSVX7XZKYAYSCX5QBYJ");
        assert_eq!(base32_decode(&sha1_base32(b"")).unwrap().len(), 20);
    }

    #[test]
    fn formats_iso8601_utc_and_uuid_v4_correctly() {
        assert_eq!(format_warc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        // 2024-02-29T12:34:56Z (leap day) = 1709210096
        let leap = UNIX_EPOCH + Duration::from_secs(1_709_210_096);
        let iso = format_warc_timestamp(leap);
        assert_eq!(iso, "2024-02-29T12:34:56Z");
        assert_eq!(warc_timestamp_to_cdx_14(&iso), "20240229123456");

        let rng = SystemRandom::new();
        let uuid = generate_uuid_v4(&rng).unwrap();
        assert!(uuid.starts_with("<urn:uuid:"));
        assert!(uuid.ends_with('>'));
        assert_eq!(uuid.len(), 47);
        assert_eq!(uuid.as_bytes()[24], b'4'); // version 4 nibble
    }

    #[test]
    fn warc_cdx_truncates_on_rerun_without_duplicate_headers() {
        use std::fs;
        use std::io::Write as _;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        use http::StatusCode;
        use url::Url;

        use super::WarcWriter;
        use crate::config::Options;

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rwget-warc-cdx-trunc-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp warc dir");

        let opts = Options {
            warc_file: Some(PathBuf::from("rerun_arch")),
            warc_compression: false,
            warc_cdx: true,
            warc_keep_log: false,
            ..Options::default()
        };

        let url1 = Url::parse("http://127.0.0.1/first.txt").unwrap();
        let url2 = Url::parse("http://127.0.0.1/second.txt").unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        // Run 1: writes CDX header + 1 row for /first.txt.
        {
            let mut w = WarcWriter::init(&opts, &dir, now)
                .expect("init run 1")
                .expect("warc enabled");
            let mut resp_tmp = w.create_temp_file().unwrap();
            let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
            resp_tmp.write_all(head).unwrap();
            resp_tmp.write_all(b"first").unwrap();
            resp_tmp.flush().unwrap();
            w.write_http_response(
                &url1,
                "<urn:uuid:00000000-0000-4000-8000-000000000001>",
                StatusCode::OK,
                Some("text/plain"),
                None,
                &mut resp_tmp,
                head.len() as u64,
                true,
                None,
                now,
            )
            .unwrap();
            w.close(now, None).unwrap();
        }

        // Run 2 with the exact same `--warc-file` prefix: must truncate `.cdx` instead of appending.
        {
            let mut w = WarcWriter::init(&opts, &dir, now)
                .expect("init run 2")
                .expect("warc enabled");
            let mut resp_tmp = w.create_temp_file().unwrap();
            let head = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n";
            resp_tmp.write_all(head).unwrap();
            resp_tmp.write_all(b"second").unwrap();
            resp_tmp.flush().unwrap();
            w.write_http_response(
                &url2,
                "<urn:uuid:00000000-0000-4000-8000-000000000002>",
                StatusCode::OK,
                Some("text/plain"),
                None,
                &mut resp_tmp,
                head.len() as u64,
                true,
                None,
                now,
            )
            .unwrap();
            w.close(now, None).unwrap();
        }

        let cdx = fs::read_to_string(dir.join("rerun_arch.cdx")).expect("read cdx");
        let lines: Vec<&str> = cdx.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "expected exactly 1 CDX header + 1 row after rerun truncation, got: {cdx}"
        );
        assert_eq!(lines[0], " CDX a b a m s k r M V g u");
        assert!(lines[1].contains("http://127.0.0.1/second.txt"));
        assert!(!cdx.contains("http://127.0.0.1/first.txt"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn warc_temp_file_short_read_and_write_io_errors_propagate_as_file_io_error() {
        use std::fs;
        use std::io::{self, Seek, SeekFrom, Write};
        use std::sync::atomic::{AtomicU64, Ordering};

        use super::{
            compute_sha1_digests, compute_sha1_prefix, write_warc_record_stream, WarcTempFile,
        };
        use crate::error::WgetExitCode;

        struct FailingWriter;
        impl Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "simulated disk full",
                ))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rwget-warc-eof-err-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        let mut tmp = WarcTempFile::create_in(&dir).expect("create temp");
        tmp.write_all(b"short-payload").unwrap();
        tmp.flush().unwrap();

        // 1. `write_warc_record_stream` requesting more bytes than temp file contains -> FileIoError.
        let mut sink = Vec::new();
        {
            let src = tmp.file_mut().unwrap();
            src.seek(SeekFrom::Start(0)).unwrap();
            let err =
                write_warc_record_stream(&mut sink, &[("WARC-Type", "response".into())], 100, src)
                    .unwrap_err();
            assert_eq!(err.exit_code(), WgetExitCode::FileIoError);
            assert!(err.message().contains("unexpected EOF"), "got: {err}");
        }

        // 2. `compute_sha1_prefix` requesting more bytes than temp file contains -> FileIoError.
        let err = compute_sha1_prefix(&mut tmp, 100).unwrap_err();
        assert_eq!(err.exit_code(), WgetExitCode::FileIoError);
        assert!(err.message().contains("unexpected EOF"), "got: {err}");

        // 3. `compute_sha1_digests` with payload_offset past EOF -> FileIoError.
        let err = compute_sha1_digests(&mut tmp, Some(100)).unwrap_err();
        assert_eq!(err.exit_code(), WgetExitCode::FileIoError);
        assert!(err.message().contains("unexpected EOF"), "got: {err}");

        // 4. `write_warc_record_stream` into failing writer -> FileIoError.
        {
            let src = tmp.file_mut().unwrap();
            src.seek(SeekFrom::Start(0)).unwrap();
            let err = write_warc_record_stream(
                &mut FailingWriter,
                &[("WARC-Type", "response".into())],
                13,
                src,
            )
            .unwrap_err();
            assert_eq!(err.exit_code(), WgetExitCode::FileIoError);
        }

        drop(tmp);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn warc_truncated_response_skips_revisit_emits_header_dash_cdx_and_redacts_redirect() {
        use std::fs;
        use std::io::Write as _;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        use http::StatusCode;
        use url::Url;

        use super::{sanitize_redirect_location, WarcTruncatedReason, WarcWriter};
        use crate::config::Options;

        assert_eq!(WarcTruncatedReason::Length.as_str(), "length");
        assert_eq!(WarcTruncatedReason::Time.as_str(), "time");
        assert_eq!(WarcTruncatedReason::Disconnect.as_str(), "disconnect");
        assert_eq!(WarcTruncatedReason::Unspecified.as_str(), "unspecified");

        assert_eq!(
            sanitize_redirect_location("http://alice:s3cr3t@example.invalid:8080/next#frag"),
            "http://example.invalid:8080/next"
        );
        assert_eq!(
            sanitize_redirect_location("//alice:s3cr3t@example.invalid/next"),
            "//example.invalid/next"
        );
        assert_eq!(
            sanitize_redirect_location("http://alice:s3cr3t@example.invalid:bad-port/next"),
            "<redacted>"
        );
        assert_eq!(
            sanitize_redirect_location("/relative/path?x=1"),
            "/relative/path?x=1"
        );

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rwget-warc-trunc-unit-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp warc dir");

        let url = Url::parse("http://127.0.0.1/redir").unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let prefix = b"partial-prefix-bytes";

        // Seed a valid CDX containing exact SHA-1 of `prefix`.
        let seed_cdx = dir.join("seed.cdx");
        fs::write(
            &seed_cdx,
            format!(
                " CDX a b a m s k r M V g u\n\
                 http://127.0.0.1/redir 20231114221320 http://127.0.0.1/redir text/html 302 {} /next - 0 seed.warc <urn:uuid:00000000-0000-4000-8000-000000000099>\n",
                sha1_base32(prefix)
            ),
        )
        .unwrap();

        let opts = Options {
            warc_file: Some(PathBuf::from("trunc_out")),
            warc_compression: false,
            warc_cdx: true,
            warc_cdx_dedup: Some(seed_cdx),
            warc_keep_log: false,
            ..Options::default()
        };

        let mut w = WarcWriter::init(&opts, &dir, now).unwrap().unwrap();
        let mut resp_tmp = w.create_temp_file().unwrap();
        let head = b"HTTP/1.1 302 Found\r\nLocation: http://bob:Secret99@127.0.0.1/next\r\n\r\n";
        resp_tmp.write_all(head).unwrap();
        resp_tmp.write_all(prefix).unwrap();
        resp_tmp.flush().unwrap();

        w.write_http_response(
            &url,
            "<urn:uuid:00000000-0000-4000-8000-000000000010>",
            StatusCode::FOUND,
            Some("text/html"),
            Some("http://bob:Secret99@127.0.0.1/next"),
            &mut resp_tmp,
            head.len() as u64,
            true,
            Some(WarcTruncatedReason::Disconnect),
            now,
        )
        .unwrap();
        w.close(now, None).unwrap();

        let warc = fs::read_to_string(dir.join("trunc_out.warc")).unwrap();
        assert!(warc.contains("WARC-Type: response\r\n"));
        assert!(!warc.contains("WARC-Type: revisit\r\n"));
        assert!(warc.contains("WARC-Truncated: disconnect\r\n"));

        let cdx = fs::read_to_string(dir.join("trunc_out.cdx")).unwrap();
        assert!(!cdx.contains("Secret99"));
        assert!(!cdx.contains("bob:"));
        let cols: Vec<&str> = cdx.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(cols[4], "302");
        assert_eq!(cols[5], "-");
        assert_eq!(cols[6], "http://127.0.0.1/next");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_cdx_dedup_file_skips_206_204_304_and_dash_checksum_rows() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        use super::load_cdx_dedup_file;

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rwget-cdx-skip-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        let sha_ok = sha1_base32(b"full-200-payload");
        let sha_206 = sha1_base32(b"partial-206-slice");
        let sha_empty = sha1_base32(b"");

        let cdx_path = dir.join("mixed.cdx");
        fs::write(
            &cdx_path,
            format!(
                " CDX a b a m s k r M V g u\n\
                 http://127.0.0.1/ok 20231114221320 http://127.0.0.1/ok text/plain 200 {sha_ok} - - 0 a.warc <urn:uuid:00000000-0000-4000-8000-000000000200>\n\
                 http://127.0.0.1/part 20231114221320 http://127.0.0.1/part text/plain 206 {sha_206} - - 0 a.warc <urn:uuid:00000000-0000-4000-8000-000000000206>\n\
                 http://127.0.0.1/nocontent 20231114221320 http://127.0.0.1/nocontent - 204 {sha_empty} - - 0 a.warc <urn:uuid:00000000-0000-4000-8000-000000000204>\n\
                 http://127.0.0.1/notmod 20231114221320 http://127.0.0.1/notmod - 304 {sha_empty} - - 0 a.warc <urn:uuid:00000000-0000-4000-8000-000000000304>\n\
                 http://127.0.0.1/dash 20231114221320 http://127.0.0.1/dash text/plain 200 - - - 0 a.warc <urn:uuid:00000000-0000-4000-8000-000000000999>\n"
            ),
        )
        .unwrap();

        let table = load_cdx_dedup_file(&cdx_path).unwrap();
        assert_eq!(
            table.get(&("http://127.0.0.1/ok".to_string(), sha_ok)),
            Some(&"<urn:uuid:00000000-0000-4000-8000-000000000200>".to_string())
        );
        assert!(
            !table.contains_key(&("http://127.0.0.1/part".to_string(), sha_206)),
            "206 Partial Content CDX row MUST NOT be loaded into dedup table"
        );
        assert!(
            !table.contains_key(&("http://127.0.0.1/nocontent".to_string(), sha_empty.clone())),
            "204 No Content CDX row MUST NOT be loaded into dedup table"
        );
        assert!(
            !table.contains_key(&("http://127.0.0.1/notmod".to_string(), sha_empty)),
            "304 Not Modified CDX row MUST NOT be loaded into dedup table"
        );
        assert_eq!(
            table.len(),
            1,
            "only valid complete 200 row should remain in dedup table: {table:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
