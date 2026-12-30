//! Safe Windows filename derivation, path containment verification, and atomic
//! exclusive sibling temp-file staging for streaming downloads.
//!
//! Security and atomicity guarantees:
//! - Default filenames derived from URLs can NEVER escape the target directory (`cwd`
//!   or `-P PREFIX`), NEVER contain Windows-illegal characters or trailing dots/spaces,
//!   and NEVER target Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`,
//!   `COM1`..`COM9`, `LPT1`..`LPT9`, bare or before the first `.`).
//! - Regular file downloads always stream into an exclusive (`create_new(true)`) sibling
//!   temp file in the same directory and commit ONLY after the HTTP response succeeds
//!   completely. Any HTTP error, network failure, or I/O error removes the temp file
//!   and leaves any pre-existing target file untouched.
//! - Default numbered filenames (`name`, `name.1`, `name.2`, ...) commit atomically via
//!   `hard_link` + unlink (with safe fallback on non-hardlink filesystems) so existing
//!   files are never clobbered.

use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use url::Url;

use crate::checksum::{self, ExpectedSha256};
use crate::cli::{OutputDocument, RestrictFileNames};
use crate::config::Options;
use crate::error::{RwgetError, WgetExitCode};
use crate::resume::{
    load_resume_state, lock_existing_part, save_resume_state_atomic, ResumeCheckpoint, ResumeState,
};
use crate::retry::CancellationToken;

/// Default fallback filename when a URL has an empty path or trailing `/`.
pub const DEFAULT_INDEX_FILENAME: &str = "index.html";

/// Maximum filename length in Windows UTF-16 units or Unix UTF-8 bytes.
/// Leave room for sidecars and numeric suffixes (`.1`, `.2`, ...) and Windows MAX_PATH margins.
const MAX_COMPONENT_UNITS: usize = 200;

/// Maximum attempts to create a unique sibling temp file before failing.
const MAX_TEMP_CREATE_ATTEMPTS: u32 = 1024;

/// Maximum numbered duplicate suffixes (`name.1` .. `name.999999`) to try.
const MAX_UNIQUE_SUFFIX_ATTEMPTS: u64 = 1_000_000;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Planned output strategy determined before sending network requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputPlan {
    /// `--spider`: perform HTTP check without opening any output or temp files.
    Discard,
    /// `-O -`: stream raw response bytes directly to standard output.
    Stdout,
    /// `-nc` (`--no-clobber`): target file already exists; skip download cleanly.
    SkipExisting { path: PathBuf, display_name: String },
    /// `-O FILE` or hierarchical `dirstruct` file: stream to sibling temp file and
    /// atomically replace `target_path` on success.
    OverwriteFile {
        target_path: PathBuf,
        target_dir: PathBuf,
        display_name: String,
        create_dir: bool,
    },
    /// `-c` (`--continue`): resume into `target_path` using safe sibling staging and
    /// `<target>.rwget.part` / `<target>.rwget.state` sidecar persistence on interruption.
    ResumeFile {
        target_path: PathBuf,
        target_dir: PathBuf,
        display_name: String,
        create_dir: bool,
    },
    /// Default auto-named file (in `cwd` or `-P`): stream to sibling temp file and
    /// commit atomically to `base_name`, `base_name.1`, `base_name.2`, ...
    UniqueFile {
        target_dir: PathBuf,
        base_name: String,
        create_dir: bool,
    },
}

/// Derives a safe, flat Windows filename from a URL's path component.
///
/// Matching C Wget 1.20.3 (`src/http.c:4502`), callers pass the **initial** URL by default
/// (prior to redirects) unless server-name trusting is explicitly enabled in a later milestone.
///
/// Guarantees:
/// - Empty path or trailing `/` produces `"index.html"`.
/// - Query string and fragment are stripped (only `url.path()` is inspected).
/// - Valid UTF-8 percent-encoded sequences are decoded (preserving Unicode/Chinese filenames).
/// - Path separators (`/` and `\`), Windows illegal characters (`< > : " | ? *`),
///   and ASCII control characters (`0x00..=0x1F`, `0x7F`) are replaced with `'_'`.
/// - Trailing dots and spaces are stripped; empty / `.` / `..` collapse to `"index.html"`.
/// - Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`,
///   `LPT1`..`LPT9`, case-insensitive, bare or before the first `.`) are prefixed with `'_'`.
pub fn derive_safe_filename(url: &Url) -> String {
    let path = url.path();
    if path.is_empty() || path.ends_with('/') {
        return DEFAULT_INDEX_FILENAME.to_string();
    }

    let raw_segment = path.rsplit('/').next().unwrap_or("");
    if raw_segment.is_empty() {
        return DEFAULT_INDEX_FILENAME.to_string();
    }

    let decoded = percent_decode_segment_utf8(raw_segment);
    sanitize_windows_filename(&decoded)
}

/// Returns the effective sanitized default index page name (`--default-page` or `"index.html"`).
pub fn default_page_for_options(options: &Options) -> String {
    let raw = options
        .default_page
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_INDEX_FILENAME);
    sanitize_filename_with_options(raw, options)
}

/// Applies `--restrict-file-names` transformations (`lowercase`/`uppercase`/`ascii`) while
/// ALWAYS enforcing Windows illegal-character, traversal, and reserved-device-name protection.
pub fn apply_restrict_file_names(candidate: &str, modes: RestrictFileNames) -> String {
    let cased = if modes.lowercase {
        candidate.to_lowercase()
    } else if modes.uppercase {
        candidate.to_uppercase()
    } else {
        candidate.to_string()
    };

    if modes.ascii {
        let mut out = String::with_capacity(cased.len());
        for ch in cased.chars() {
            if ch.is_ascii() {
                out.push(ch);
            } else {
                let mut utf8_buf = [0u8; 4];
                for &b in ch.encode_utf8(&mut utf8_buf).as_bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
        }
        out
    } else {
        cased
    }
}

/// Sanitizes `candidate` honoring `--restrict-file-names` and strict Windows filename safety.
pub fn sanitize_filename_with_options(candidate: &str, options: &Options) -> String {
    let restricted = apply_restrict_file_names(candidate, options.restrict_file_names);
    let sanitized = sanitize_windows_filename(&restricted);
    // If case folding turned the fallback `"index.html"` back into default, honor case mode on fallback too.
    if sanitized == DEFAULT_INDEX_FILENAME && candidate != DEFAULT_INDEX_FILENAME {
        let fallback_raw = options
            .default_page
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_INDEX_FILENAME);
        let fallback_restricted =
            apply_restrict_file_names(fallback_raw, options.restrict_file_names);
        return sanitize_windows_filename(&fallback_restricted);
    }
    sanitized
}

/// Derives a safe flat Windows filename from `url` honoring `--default-page` and `--restrict-file-names`.
pub fn derive_safe_filename_with_options(options: &Options, url: &Url) -> String {
    let path = url.path();
    if path.is_empty() || path.ends_with('/') {
        return default_page_for_options(options);
    }

    let raw_segment = path.rsplit('/').next().unwrap_or("");
    if raw_segment.is_empty() {
        return default_page_for_options(options);
    }

    let decoded = percent_decode_segment_utf8(raw_segment);
    sanitize_filename_with_options(&decoded, options)
}

/// Parses an RFC 6266 / RFC 5987 `Content-Disposition` header value and extracts a raw
/// filename (preferring `filename*=` over `filename=`) with any server-supplied directory
/// path prefixes (`/`, `\`) stripped.
///
/// Callers MUST STILL pass the returned filename through `sanitize_filename_with_options`
/// and `verify_child_path_inside_dir` before touching the filesystem!
pub fn parse_content_disposition(header_val: &str) -> Option<String> {
    let params = split_semicolon_params(header_val);
    let mut encoded_filename: Option<String> = None;
    let mut plain_filename: Option<String> = None;

    for raw_param in params {
        let trimmed = raw_param.trim();
        let Some((raw_name, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let name = raw_name.trim();
        let val_trimmed = raw_val.trim();

        if name.eq_ignore_ascii_case("filename*") {
            let unquoted = unquote_http_param(val_trimmed);
            let decoded = decode_rfc5987_ext_value(&unquoted).unwrap_or(unquoted);
            if let Some(leaf) = strip_server_path_prefix(&decoded) {
                encoded_filename = Some(leaf);
            }
        } else if name.eq_ignore_ascii_case("filename") {
            let unquoted = unquote_http_param(val_trimmed);
            if let Some(leaf) = strip_server_path_prefix(&unquoted) {
                plain_filename = Some(leaf);
            }
        }
    }

    encoded_filename.or(plain_filename)
}

fn split_semicolon_params(input: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ';' {
            out.push(&input[start..idx]);
            start = idx + 1;
        }
    }
    if start <= input.len() {
        out.push(&input[start..]);
    }
    out
}

fn unquote_http_param(val: &str) -> String {
    if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        val.to_string()
    }
}

fn decode_rfc5987_ext_value(raw: &str) -> Option<String> {
    let first_quote = raw.find('\'')?;
    let rest = &raw[first_quote + 1..];
    let second_quote = rest.find('\'')?;
    let encoded_value = &rest[second_quote + 1..];
    Some(percent_decode_segment_utf8(encoded_value))
}

fn strip_server_path_prefix(raw: &str) -> Option<String> {
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if leaf.is_empty() || leaf == "." || leaf == ".." {
        None
    } else {
        Some(leaf.to_string())
    }
}

/// Rotates pre-existing backups `X.(N-1) -> X.N`, ..., `X.1 -> X.2`, `X -> X.1`
/// before committing a replacement at `target_path`.
pub fn rotate_backups(target_path: &Path, backups: usize) -> Result<(), RwgetError> {
    if backups == 0 || fs::symlink_metadata(target_path).is_err() {
        return Ok(());
    }
    for idx in (1..=backups).rev() {
        let dst = append_backup_suffix(target_path, idx);
        let src = if idx == 1 {
            target_path.to_path_buf()
        } else {
            append_backup_suffix(target_path, idx - 1)
        };
        if fs::symlink_metadata(&src).is_ok() {
            if fs::symlink_metadata(&dst).is_ok() {
                let _ = fs::remove_file(&dst);
            }
            fs::rename(&src, &dst).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot rotate backup '{}' -> '{}': {err}",
                        src.display(),
                        dst.display()
                    ),
                )
            })?;
        }
    }
    Ok(())
}

/// Prepares `target_path` for replacement according to `--backups` and `--unlink`.
pub fn prepare_replace_destination(
    target_path: &Path,
    backups: usize,
    unlink: bool,
) -> Result<(), RwgetError> {
    #[cfg(unix)]
    reject_special_target(target_path)?;
    if backups > 0 {
        rotate_backups(target_path, backups)?;
    } else if unlink {
        if let Ok(meta) = fs::symlink_metadata(target_path) {
            if !meta.is_dir() {
                fs::remove_file(target_path).map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Cannot unlink existing file '{}': {err}",
                            target_path.display()
                        ),
                    )
                })?;
            }
        }
    }
    Ok(())
}

fn append_backup_suffix(base: &Path, idx: usize) -> PathBuf {
    let mut os = OsString::from(base.as_os_str());
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}

/// Sanitizes an arbitrary candidate filename into a single safe flat Windows filename.
pub fn sanitize_windows_filename(candidate: &str) -> String {
    let mut cleaned = String::with_capacity(candidate.len());
    for ch in candidate.chars() {
        if is_windows_illegal_char(ch) {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }

    let mut sanitized = trim_trailing_dots_and_spaces(&cleaned).to_string();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        return DEFAULT_INDEX_FILENAME.to_string();
    }

    if is_windows_reserved_device_name(&sanitized) {
        sanitized.insert(0, '_');
    }

    if component_units(&sanitized) > MAX_COMPONENT_UNITS {
        sanitized = truncate_component_preserving_ext(&sanitized, MAX_COMPONENT_UNITS);
        sanitized = trim_trailing_dots_and_spaces(&sanitized).to_string();
        if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
            return DEFAULT_INDEX_FILENAME.to_string();
        }
        if is_windows_reserved_device_name(&sanitized) {
            sanitized.insert(0, '_');
        }
    }

    sanitized
}

/// Sanitizes a single directory path component safely for Windows.
///
/// Neutralizes `.` and `..`, replaces illegal Windows characters, trims trailing dots/spaces,
/// prefixes Windows reserved DOS device names with `'_'`, and enforces UTF-16 length limits.
pub fn sanitize_windows_dir_component(candidate: &str) -> String {
    if candidate == ".." {
        return "%2E%2E".to_string();
    }
    if candidate == "." {
        return "%2E".to_string();
    }

    let mut cleaned = String::with_capacity(candidate.len());
    for ch in candidate.chars() {
        if is_windows_illegal_char(ch) {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }

    let mut sanitized = trim_trailing_dots_and_spaces(&cleaned).to_string();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        return "_".to_string();
    }

    if is_windows_reserved_device_name(&sanitized) {
        sanitized.insert(0, '_');
    }

    if component_units(&sanitized) > MAX_COMPONENT_UNITS {
        sanitized = truncate_component_prefix(&sanitized, MAX_COMPONENT_UNITS);
        sanitized = trim_trailing_dots_and_spaces(&sanitized).to_string();
        if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
            return "_".to_string();
        }
        if is_windows_reserved_device_name(&sanitized) {
            sanitized.insert(0, '_');
        }
    }

    sanitized
}

/// Derives safe hierarchical directory components and filename for `url` honoring
/// `dirstruct`, `protocol_directories`, `add_hostdir`, `cut_dirs`, and query disambiguation.
///
/// Every returned directory component and filename is sanitized for Windows safety.
pub fn derive_hierarchical_relative_path(options: &Options, url: &Url) -> (Vec<String>, String) {
    let path = url.path();
    let (raw_dir_segments, raw_file): (Vec<&str>, &str) = if path.is_empty() || path == "/" {
        (Vec::new(), "")
    } else if path.ends_with('/') {
        let segs = path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        (segs, "")
    } else {
        let trimmed = path.strip_prefix('/').unwrap_or(path);
        let parts: Vec<&str> = trimmed.split('/').collect();
        let file = *parts.last().unwrap_or(&"");
        let dirs = parts[..parts.len().saturating_sub(1)]
            .iter()
            .copied()
            .filter(|s| !s.is_empty())
            .collect();
        (dirs, file)
    };

    let mut dir_components = Vec::new();
    if options.dirstruct {
        if options.protocol_directories {
            dir_components.push(sanitize_windows_dir_component(url.scheme()));
        }
        if options.add_hostdir {
            let raw_host = url
                .host_str()
                .unwrap_or("localhost")
                .trim_start_matches('[')
                .trim_end_matches(']');
            let default_port = match url.scheme() {
                "http" => Some(80),
                "https" => Some(443),
                "ftp" => Some(21),
                "ftps" => Some(if options.ftps_implicit { 990 } else { 21 }),
                _ => None,
            };
            let host_dir = match url.port() {
                Some(p) if Some(p) != default_port => format!("{raw_host}+{p}"),
                _ => raw_host.to_string(),
            };
            dir_components.push(sanitize_windows_dir_component(&host_dir));
        }

        for seg in raw_dir_segments.into_iter().skip(options.cut_dirs) {
            let decoded = percent_decode_segment_utf8(seg);
            let restricted = apply_restrict_file_names(&decoded, options.restrict_file_names);
            dir_components.push(sanitize_windows_dir_component(&restricted));
        }
    }

    let base_part = if raw_file.is_empty() {
        options
            .default_page
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_INDEX_FILENAME)
            .to_string()
    } else {
        percent_decode_segment_utf8(raw_file)
    };

    let include_query = options.dirstruct || options.recursive || options.page_requisites;
    let file_name = if include_query {
        if let Some(query) = url.query() {
            let decoded_q = percent_decode_segment_utf8(query);
            sanitize_filename_with_options(&format!("{base_part}@{decoded_q}"), options)
        } else {
            sanitize_filename_with_options(&base_part, options)
        }
    } else {
        sanitize_filename_with_options(&base_part, options)
    };

    (dir_components, file_name)
}

/// Verifies that every directory component and `filename` is a single normal path component
/// and resolves strictly inside `root`, returning `(target_dir, target_path)`.
pub fn verify_relative_path_inside_root(
    root: &Path,
    dir_components: &[String],
    filename: &str,
) -> Result<(PathBuf, PathBuf), RwgetError> {
    let mut cur_dir = root.to_path_buf();
    for seg in dir_components {
        cur_dir = verify_child_path_inside_dir(&cur_dir, seg)?;
    }
    let target_path = verify_child_path_inside_dir(&cur_dir, filename)?;

    if !target_path.starts_with(root) {
        return Err(RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: output path '{}' escaped output root '{}'",
                target_path.display(),
                root.display()
            ),
        ));
    }

    if let Ok(rel) = target_path.strip_prefix(root) {
        for comp in rel.components() {
            if !matches!(comp, Component::Normal(_)) {
                return Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: refused non-normal path component in '{}'",
                        rel.display()
                    ),
                ));
            }
        }
    }

    Ok((cur_dir, target_path))
}

/// Resolves the root output directory (`-P PREFIX` or `cwd`) and whether it may be auto-created.
pub fn resolve_output_root(options: &Options, cwd: &Path) -> Result<(PathBuf, bool), RwgetError> {
    let effective_cwd = if cwd.as_os_str().is_empty() {
        Path::new(".")
    } else {
        cwd
    };

    match options
        .directory_prefix
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        Some(prefix) => {
            let dir = resolve_against_cwd(effective_cwd, prefix);
            validate_creatable_directory(&dir, effective_cwd)?;
            Ok((dir, true))
        }
        None => {
            match fs::metadata(effective_cwd) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => {
                    return Err(RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Working directory '{}' is not a directory",
                            effective_cwd.display()
                        ),
                    ));
                }
                Err(err) => {
                    return Err(RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Cannot access working directory '{}': {err}",
                            effective_cwd.display()
                        ),
                    ));
                }
            }
            Ok((effective_cwd.to_path_buf(), false))
        }
    }
}

/// Resolves the target local directory for a URL (used for FTP `.listing` persistence
/// under `--no-remove-listing`), honoring `-P`, `-nd`, `-nH`, `--protocol-directories`,
/// and `--cut-dirs`, strictly contained inside the output root.
pub fn plan_directory_for_url(
    options: &Options,
    url: &Url,
    cwd: &Path,
) -> Result<(PathBuf, bool), RwgetError> {
    let (root, root_create) = resolve_output_root(options, cwd)?;
    if !options.dirstruct {
        return Ok((root, root_create));
    }
    let (dir_components, _) = derive_hierarchical_relative_path(options, url);
    let mut cur_dir = root.clone();
    for seg in &dir_components {
        cur_dir = verify_child_path_inside_dir(&cur_dir, seg)?;
    }
    if !cur_dir.starts_with(&root) {
        return Err(RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: directory '{}' escaped output root '{}'",
                cur_dir.display(),
                root.display()
            ),
        ));
    }
    Ok((cur_dir, true))
}

/// Computes an adjusted Windows-safe filename for `-E` / `--adjust-extension` given a
/// normalized lowercase MIME media type (e.g. `"text/html"`, `"application/xhtml+xml"`,
/// `"text/css"`). Returns `None` if no extension needs to be added.
pub fn adjust_filename_for_content_type(
    filename: &str,
    content_type: Option<&str>,
) -> Option<String> {
    let raw_ct = content_type?;
    let media = raw_ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let lower_name = filename.to_ascii_lowercase();
    match media.as_str() {
        "text/html" | "application/xhtml+xml" => {
            if lower_name.ends_with(".html") || lower_name.ends_with(".htm") {
                None
            } else {
                Some(sanitize_windows_filename(&format!("{filename}.html")))
            }
        }
        "text/css" => {
            if lower_name.ends_with(".css") {
                None
            } else {
                Some(sanitize_windows_filename(&format!("{filename}.css")))
            }
        }
        _ => None,
    }
}

tokio::task_local! {
    // Scope ownership to the current batch, even if multiple batches share a runtime.
    pub(crate) static CREATED_DIRS: RefCell<HashSet<PathBuf>>;
}

fn create_output_dirs(dir: &Path) -> io::Result<()> {
    CREATED_DIRS
        .try_with(|created| {
            // Only a successful mkdir proves ownership. Another process can win
            // the race between checking for missing ancestors and creating them.
            let missing: Vec<_> = dir
                .ancestors()
                .take_while(|p| !p.as_os_str().is_empty() && !p.is_dir())
                .collect();
            for path in missing.into_iter().rev() {
                match fs::create_dir(path) {
                    Ok(()) => {
                        created.borrow_mut().insert(path.to_owned());
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        })
        .unwrap_or_else(|_| fs::create_dir_all(dir))
}

/// Only remove empty directories created by this batch, strictly below the output root.
/// Without a batch scope we have no proof of ownership, so leave directories alone.
pub fn prune_empty_dirs_up_to(file_path: &Path, stop_root: &Path) {
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if dir == stop_root || !dir.starts_with(stop_root) || dir.as_os_str().is_empty() {
            break;
        }
        let owned = CREATED_DIRS
            .try_with(|dirs| dirs.borrow_mut().remove(dir))
            .unwrap_or(false);
        if !owned || fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

/// Verifies that `filename` is a single normal path component and resolves strictly inside
/// `target_dir`, preventing any directory traversal or drive-prefix escape.
pub fn verify_child_path_inside_dir(
    target_dir: &Path,
    filename: &str,
) -> Result<PathBuf, RwgetError> {
    // Unix Path accepts drive prefixes as ordinary names. Keep derived
    // components portable when mirrors are copied between operating systems.
    if filename.is_empty() || filename.contains(['/', '\\', ':', '\0']) {
        return Err(RwgetError::new(
            WgetExitCode::FileIoError,
            format!("rwget: refused unsafe output filename '{filename}'"),
        ));
    }

    let mut components = Path::new(filename).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(single)), None) if single == OsStr::new(filename) => {}
        _ => {
            return Err(RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: refused non-local output filename '{filename}'"),
            ));
        }
    }

    let joined = target_dir.join(filename);
    if joined.parent() != Some(target_dir) || joined.file_name() != Some(OsStr::new(filename)) {
        return Err(RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: output filename '{filename}' escaped target directory '{}'",
                target_dir.display()
            ),
        ));
    }

    Ok(joined)
}

/// An atomic rename must never replace a device, FIFO or socket.
#[cfg(unix)]
fn reject_special_target(path: &Path) -> Result<(), RwgetError> {
    if let Ok(meta) = fs::metadata(path) {
        if !meta.is_file() && !meta.is_dir() {
            return Err(RwgetError::new(
                WgetExitCode::FileIoError,
                format!("rwget: Cannot replace special file '{}'", path.display()),
            ));
        }
    }
    Ok(())
}

/// Resolves and validates the output plan before any network request is made.
///
/// - Fails early with [`WgetExitCode::FileIoError`] (3) if `-O FILE` points to an existing
///   directory, an empty path, or a missing/non-directory parent, or if `-P PREFIX` conflicts
///   with an existing regular file.
/// - Returns [`OutputPlan::SkipExisting`] when `-nc` (`--no-clobber`) is active and the
///   target file already exists (zero network traffic, existing file preserved verbatim).
pub fn plan_output(
    options: &Options,
    initial_url: &Url,
    cwd: &Path,
) -> Result<OutputPlan, RwgetError> {
    if options.spider {
        return Ok(OutputPlan::Discard);
    }

    let effective_cwd = if cwd.as_os_str().is_empty() {
        Path::new(".")
    } else {
        cwd
    };

    if let Some(doc) = &options.output_document {
        return match doc {
            OutputDocument::Stdout => Ok(OutputPlan::Stdout),
            OutputDocument::File(raw_path) => {
                if raw_path.as_os_str().is_empty() {
                    return Err(RwgetError::new(
                        WgetExitCode::FileIoError,
                        "rwget: output document path cannot be empty",
                    ));
                }

                let target_path = resolve_against_cwd(effective_cwd, raw_path);
                #[cfg(unix)]
                reject_special_target(&target_path)?;
                let display_name = display_path_relative(&target_path, effective_cwd);

                // Reject existing directories immediately before touching the network.
                if let Ok(meta) = fs::metadata(&target_path) {
                    if meta.is_dir() {
                        return Err(RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!("rwget: Cannot write to '{display_name}': is a directory"),
                        ));
                    }
                }

                // Target must have a concrete filename component (rejects e.g. `C:\` or `..`).
                if target_path.file_name().is_none() {
                    return Err(RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: Invalid output file path '{display_name}'"),
                    ));
                }

                // Honor `-nc` (`--no-clobber`) for explicit `-O FILE` without overwriting.
                if options.no_clobber && fs::symlink_metadata(&target_path).is_ok() {
                    return Ok(OutputPlan::SkipExisting {
                        path: target_path,
                        display_name,
                    });
                }

                // Pre-flight check: reject read-only existing target file before network I/O.
                if let Ok(meta) = fs::metadata(&target_path) {
                    if meta.permissions().readonly() {
                        return Err(RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!(
                                "rwget: Cannot write to '{display_name}': target file is read-only"
                            ),
                        ));
                    }
                }

                // Explicit `-O FILE` does NOT auto-create missing parent directories.
                let target_dir = target_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(effective_cwd)
                    .to_path_buf();

                match fs::metadata(&target_dir) {
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => {
                        return Err(RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!(
                                "rwget: Cannot write to '{display_name}': parent '{}' is not a directory",
                                display_path_relative(&target_dir, effective_cwd)
                            ),
                        ));
                    }
                    Err(err) => {
                        return Err(RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!("rwget: Cannot write to '{display_name}': {err}"),
                        ));
                    }
                }

                if options.continue_download {
                    Ok(OutputPlan::ResumeFile {
                        target_path,
                        target_dir,
                        display_name,
                        create_dir: false,
                    })
                } else {
                    Ok(OutputPlan::OverwriteFile {
                        target_path,
                        target_dir,
                        display_name,
                        create_dir: false,
                    })
                }
            }
        };
    }

    // Auto-named file under `-P PREFIX` (if set) or `cwd`.
    let (root_dir, root_create_dir) = resolve_output_root(options, effective_cwd)?;

    if options.dirstruct {
        let (dir_components, base_name) = derive_hierarchical_relative_path(options, initial_url);
        let (mut target_dir, mut target_path) =
            verify_relative_path_inside_root(&root_dir, &dir_components, &base_name)?;

        // Handle file-vs-directory collision gracefully if a previous URL created a directory
        // at `target_path` (e.g. `/docs/a.html` followed by `/docs` without trailing slash).
        if fs::metadata(&target_path).is_ok_and(|m| m.is_dir()) {
            target_dir = target_path;
            target_path =
                verify_child_path_inside_dir(&target_dir, &default_page_for_options(options))?;
        }

        validate_creatable_directory(&target_dir, effective_cwd)?;
        let display_name = display_path_relative(&target_path, effective_cwd);

        if options.no_clobber && fs::symlink_metadata(&target_path).is_ok() {
            return Ok(OutputPlan::SkipExisting {
                path: target_path,
                display_name,
            });
        }

        if let Ok(meta) = fs::metadata(&target_path) {
            if meta.is_dir() {
                return Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: Cannot write to '{display_name}': is a directory"),
                ));
            }
            if !options.timestamping && meta.permissions().readonly() {
                return Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: Cannot write to '{display_name}': target file is read-only"),
                ));
            }
        }

        if options.continue_download {
            return Ok(OutputPlan::ResumeFile {
                target_path,
                target_dir,
                display_name,
                create_dir: true,
            });
        }

        return Ok(OutputPlan::OverwriteFile {
            target_path,
            target_dir,
            display_name,
            create_dir: true,
        });
    }

    let target_dir = root_dir;
    let create_dir = root_create_dir;
    let base_name = if options.recursive || options.page_requisites {
        derive_hierarchical_relative_path(options, initial_url).1
    } else {
        derive_safe_filename_with_options(options, initial_url)
    };
    let base_path = verify_child_path_inside_dir(&target_dir, &base_name)?;

    if options.no_clobber && fs::symlink_metadata(&base_path).is_ok() {
        let display_name = display_path_relative(&base_path, effective_cwd);
        return Ok(OutputPlan::SkipExisting {
            path: base_path,
            display_name,
        });
    }

    if options.continue_download {
        let display_name = display_path_relative(&base_path, effective_cwd);
        if let Ok(meta) = fs::metadata(&base_path) {
            if meta.is_dir() {
                return Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: Cannot write to '{display_name}': is a directory"),
                ));
            }
            if !options.timestamping && meta.permissions().readonly() {
                return Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: Cannot write to '{display_name}': target file is read-only"),
                ));
            }
        }
        return Ok(OutputPlan::ResumeFile {
            target_path: base_path,
            target_dir,
            display_name,
            create_dir,
        });
    }

    if options.timestamping || options.backups > 0 || options.unlink {
        let display_name = display_path_relative(&base_path, effective_cwd);
        if let Ok(meta) = fs::metadata(&base_path) {
            if meta.is_dir() {
                return Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: Cannot write to '{display_name}': is a directory"),
                ));
            }
        }
        return Ok(OutputPlan::OverwriteFile {
            target_path: base_path,
            target_dir,
            display_name,
            create_dir,
        });
    }

    Ok(OutputPlan::UniqueFile {
        target_dir,
        base_name,
        create_dir,
    })
}

/// Inspects an existing regular file targeted by `plan`, returning `(path, mtime, len)`
/// when the file already exists on disk (used for `-N` / `--timestamping`).
pub(crate) fn existing_target_metadata(plan: &OutputPlan) -> Option<(PathBuf, SystemTime, u64)> {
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

/// Exclusive sibling temporary file created in the same directory as the final destination.
///
/// Dropping an uncommitted `StagedFile` automatically closes the Windows file handle
/// and removes the temp file so failed downloads never leave stray artifacts or corrupt
/// existing target files.
pub struct StagedFile {
    file: Option<File>,
    temp_path: PathBuf,
    committed: bool,
    checkpoint: Option<ResumeCheckpoint>,
}

async fn verify_handle(
    handle: &mut Option<File>,
    expected: Option<ExpectedSha256>,
    cancel: &CancellationToken,
) -> Result<(), RwgetError> {
    let (Some(expected), true) = (expected, handle.is_some()) else {
        return Ok(());
    };
    let file = handle.take().expect("checked above");
    let (file, verdict) = checksum::verify_open_file(file, expected, cancel).await;
    *handle = file;
    verdict
}

/// Create sensitive files owner-only on Unix, before writing any data.
pub(crate) fn private_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Publish a staged prefix with its lock already held. Keep any previous
/// file locked until the new one has taken its place, or untouched with `keep_existing`.
fn publish_part(
    file: &File,
    temp: &Path,
    part: &Path,
    state_path: &Path,
    state: &ResumeState,
    keep_existing: bool,
) -> io::Result<bool> {
    if temp == part {
        return Ok(true);
    }
    let previous = match lock_existing_part(part) {
        Ok(Some(_)) if keep_existing => return Ok(false),
        Ok(Some(old)) => old,
        Ok(None) => {
            // Reserve the name exclusively even on filesystems without hard links.
            let reserved = match private_file_options().create_new(true).open(part) {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
                Err(err) => return Err(err),
            };
            reserved.try_lock().map_err(io::Error::from)?;
            reserved
        }
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(false),
        Err(err) => return Err(err),
    };
    if load_resume_state(state_path).is_some_and(|saved| {
        saved.prefer_over(state)
            && previous
                .metadata()
                .is_ok_and(|m| m.len() >= saved.bytes_written)
    }) {
        return Ok(false);
    }
    file.try_lock().map_err(io::Error::from)?;
    // Invalidate the old metadata before exposing different bytes at this path.
    let result = match fs::remove_file(state_path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => fs::rename(temp, part).map(|()| true),
    };
    if result.is_err() {
        let _ = file.unlock();
    }
    result
}

impl StagedFile {
    /// Creates a new exclusive (`create_new(true)`) sibling temporary file in `target_dir`.
    ///
    /// When `create_dir` is `true` (for `-P PREFIX`), creates `target_dir` and any missing
    /// parent directories first.
    pub fn open(target_dir: &Path, create_dir: bool) -> Result<Self, RwgetError> {
        Self::open_with_options(target_dir, create_dir, OpenOptions::new())
    }

    pub(crate) fn open_private(target_dir: &Path) -> Result<Self, RwgetError> {
        Self::open_with_options(target_dir, false, private_file_options())
    }

    fn open_with_options(
        target_dir: &Path,
        create_dir: bool,
        mut options: OpenOptions,
    ) -> Result<Self, RwgetError> {
        let dir = if target_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            target_dir
        };

        if create_dir {
            create_output_dirs(dir).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("rwget: Cannot create directory '{}': {err}", dir.display()),
                )
            })?;
        }

        let pid = std::process::id();
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);

        for attempt in 0..MAX_TEMP_CREATE_ATTEMPTS {
            let name = format!(".rwget.tmp.{pid}.{seq}.{attempt}");
            let temp_path = dir.join(&name);
            match options
                .read(true)
                .write(true)
                .create_new(true)
                .open(&temp_path)
            {
                Ok(file) => {
                    return Ok(Self {
                        file: Some(file),
                        temp_path,
                        committed: false,
                        checkpoint: None,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Cannot create temporary file in '{}': {err}",
                            dir.display()
                        ),
                    ));
                }
            }
        }

        Err(RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Failed to allocate unique temporary file in '{}'",
                dir.display()
            ),
        ))
    }

    /// Creates a new exclusive sibling temp file and seeds it by copying exact `expected_len`
    /// bytes from `source_file` (closing `source_file` immediately so the original target is
    /// never modified or held open).
    pub fn open_seeded_from(
        target_dir: &Path,
        create_dir: bool,
        source_file: &Path,
        expected_len: u64,
    ) -> Result<Self, RwgetError> {
        let mut staged = Self::open(target_dir, create_dir)?;
        let mut src = File::open(source_file).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Cannot open existing file '{}' for resume: {err}",
                    source_file.display()
                ),
            )
        })?;
        let copied = io::copy(&mut src, &mut staged).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Failed copying existing file '{}' into resume staging: {err}",
                    source_file.display()
                ),
            )
        })?;
        drop(src);

        if copied != expected_len {
            return Err(RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Existing file '{}' size changed during resume staging (expected {expected_len}, copied {copied})",
                    source_file.display()
                ),
            ));
        }

        staged.flush().map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Failed flushing staged resume file '{}': {err}",
                    staged.temp_path.display()
                ),
            )
        })?;
        Ok(staged)
    }

    /// Writes `buf` at an absolute offset, which may lie beyond the current end.
    pub(crate) fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("staged file handle already closed"))?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(buf)
    }

    /// Compares the finished content with `expected`; without one this does nothing.
    pub(crate) async fn verify_sha256(
        &mut self,
        expected: Option<ExpectedSha256>,
        cancel: &CancellationToken,
    ) -> Result<(), RwgetError> {
        self.flush_with_mtime(None)?;
        verify_handle(&mut self.file, expected, cancel).await
    }

    /// Returns the on-disk path of the temporary file.
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    /// Records `-c` progress on disk from now on: the temp file becomes
    /// `<target>.rwget.part` at the first checkpoint.
    pub(crate) fn enable_checkpoint(&mut self, checkpoint: ResumeCheckpoint) {
        self.checkpoint = Some(checkpoint);
    }

    /// Best effort: a failed checkpoint never fails the download.
    fn run_checkpoint(&mut self) {
        let (Some(checkpoint), Some(file)) = (self.checkpoint.as_mut(), self.file.as_ref()) else {
            return;
        };
        if !matches!(
            publish_part(
                file,
                &self.temp_path,
                &checkpoint.part_path,
                &checkpoint.state_path,
                &checkpoint.state,
                checkpoint.keep_existing,
            ),
            Ok(true)
        ) {
            checkpoint.reschedule();
            return;
        }
        if self.temp_path != checkpoint.part_path {
            self.temp_path.clone_from(&checkpoint.part_path);
        }
        checkpoint.save(file);
        checkpoint.reschedule();
    }

    /// Final failure save. Replaces an earlier part unless that holds more of the same version.
    pub(crate) fn persist_resume(
        mut self,
        part: &Path,
        state_path: &Path,
        state: &ResumeState,
    ) -> Result<(), RwgetError> {
        self.flush_with_mtime(None)?;
        let file = self.file.as_ref().expect("open staged file");
        let saved =
            publish_part(file, &self.temp_path, part, state_path, state, false).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot persist partial file '{}': {err}",
                        part.display()
                    ),
                )
            })?;
        if saved {
            self.committed = true;
            save_resume_state_atomic(state_path, state)?;
        }
        Ok(())
    }

    /// Flushes, closes the handle, and atomically moves the temporary file to `dest_path`
    /// (used to persist partial `-c` progress into `<target>.rwget.part`).
    ///
    /// Does nothing when another process is writing `dest_path`; returns whether it was saved.
    pub fn persist_to(mut self, dest_path: &Path) -> Result<bool, RwgetError> {
        self.flush_and_close()?;
        let Ok(_guard) = lock_existing_part(dest_path) else {
            return Ok(false);
        };
        if self.temp_path == dest_path {
            self.committed = true;
            return Ok(true);
        }

        fs::rename(&self.temp_path, dest_path).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Cannot persist partial file '{}': {err}",
                    dest_path.display()
                ),
            )
        })?;

        self.committed = true;
        Ok(true)
    }

    /// Flushes, closes the handle, and atomically replaces `target_path` (used for `-O FILE`).
    pub fn commit_replace(self, target_path: &Path) -> Result<PathBuf, RwgetError> {
        self.commit_replace_with_options(target_path, 0, false, None)
    }

    /// Flushes, applies optional `mtime`, rotates backups / unlinks existing target, closes the
    /// handle, and atomically replaces `target_path`.
    pub fn commit_replace_with_options(
        mut self,
        target_path: &Path,
        backups: usize,
        unlink: bool,
        mtime: Option<SystemTime>,
    ) -> Result<PathBuf, RwgetError> {
        if self
            .checkpoint
            .as_ref()
            .is_some_and(|cp| cp.part_path == self.temp_path)
        {
            // Keep the shared part locked until the rename completes.
            self.flush_with_mtime(mtime)?;
        } else {
            self.flush_and_close_with_mtime(mtime)?;
        }
        prepare_replace_destination(target_path, backups, unlink)?;

        fs::rename(&self.temp_path, target_path).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Cannot commit output file '{}': {err}",
                    target_path.display()
                ),
            )
        })?;

        self.committed = true;
        Ok(target_path.to_path_buf())
    }

    /// Flushes, closes the handle, and atomically commits to `base_name`, `base_name.1`,
    /// `base_name.2`, ... without ever clobbering an existing file or directory.
    pub fn commit_unique(self, target_dir: &Path, base_name: &str) -> Result<PathBuf, RwgetError> {
        self.commit_unique_with_mtime(target_dir, base_name, None)
    }

    /// Flushes, applies optional `mtime`, closes the handle, and atomically commits to
    /// `base_name`, `base_name.1`, `base_name.2`, ...
    pub fn commit_unique_with_mtime(
        mut self,
        target_dir: &Path,
        base_name: &str,
        mtime: Option<SystemTime>,
    ) -> Result<PathBuf, RwgetError> {
        self.flush_and_close_with_mtime(mtime)?;

        for suffix in 0..MAX_UNIQUE_SUFFIX_ATTEMPTS {
            let candidate_name = if suffix == 0 {
                base_name.to_string()
            } else {
                format!("{base_name}.{suffix}")
            };
            let candidate_path = verify_child_path_inside_dir(target_dir, &candidate_name)?;

            if fs::symlink_metadata(&candidate_path).is_ok() {
                continue;
            }

            // Use `hard_link` first for truly atomic non-clobbering commit on NTFS.
            match fs::hard_link(&self.temp_path, &candidate_path) {
                Ok(()) => {
                    self.committed = true;
                    let _ = fs::remove_file(&self.temp_path);
                    return Ok(candidate_path);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => {
                    if fs::symlink_metadata(&candidate_path).is_ok() {
                        continue;
                    }
                    // Fallback for filesystems without hard-link support (e.g., FAT32/exFAT).
                    match fs::rename(&self.temp_path, &candidate_path) {
                        Ok(()) => {
                            self.committed = true;
                            return Ok(candidate_path);
                        }
                        Err(ren_err) => {
                            return Err(RwgetError::new(
                                WgetExitCode::FileIoError,
                                format!(
                                    "rwget: Cannot commit output file '{}': {ren_err}",
                                    candidate_path.display()
                                ),
                            ));
                        }
                    }
                }
            }
        }

        Err(RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Exhausted unique filename suffixes for '{base_name}' in '{}'",
                target_dir.display()
            ),
        ))
    }

    fn flush_and_close(&mut self) -> Result<(), RwgetError> {
        self.flush_and_close_with_mtime(None)
    }

    fn flush_and_close_with_mtime(&mut self, mtime: Option<SystemTime>) -> Result<(), RwgetError> {
        self.flush_with_mtime(mtime)?;
        if let Some(file) = self.file.take() {
            let _ = file.unlock();
        }
        Ok(())
    }

    fn flush_with_mtime(&mut self, mtime: Option<SystemTime>) -> Result<(), RwgetError> {
        if let Some(file) = self.file.as_mut() {
            file.flush().map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Failed flushing temporary file '{}': {err}",
                        self.temp_path.display()
                    ),
                )
            })?;
            if let Some(ts) = mtime {
                let _ = file.set_modified(ts);
            }
        }
        Ok(())
    }
}

impl Write for StagedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("staged file handle already closed"))?;
        let written = file.write(buf)?;
        if self
            .checkpoint
            .as_mut()
            .is_some_and(|checkpoint| checkpoint.advance(written))
        {
            self.run_checkpoint();
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("staged file handle already closed"))?;
        file.flush()
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.committed {
            if let Some(checkpoint) = &self.checkpoint {
                if self.temp_path == checkpoint.part_path {
                    let _ = fs::remove_file(&checkpoint.state_path);
                }
            }
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

/// Append handle for an existing verified `<target>.rwget.part` sidecar file.
///
/// Unlike [`StagedFile`], dropping a [`PartFile`] closes the Windows file handle
/// WITHOUT deleting the partial file so verified partial progress is preserved across
/// retries and restarts.
pub struct PartFile {
    file: Option<File>,
    part_path: PathBuf,
    checkpoint: Option<ResumeCheckpoint>,
}

impl PartFile {
    /// Opens an existing `<target>.rwget.part` for appending AFTER verifying its on-disk
    /// length matches `expected_len` exactly.
    pub fn open_append(part_path: &Path, expected_len: u64) -> Result<Self, RwgetError> {
        let mut file = lock_existing_part(part_path)
            .and_then(|file| file.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound)))
            .map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot lock partial file '{}' for resume: {err}",
                        part_path.display()
                    ),
                )
            })?;

        let actual_len = file
            .metadata()
            .map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot inspect partial file '{}': {err}",
                        part_path.display()
                    ),
                )
            })?
            .len();

        if actual_len != expected_len {
            return Err(RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Partial file '{}' length mismatch (expected {expected_len}, found {actual_len})",
                    part_path.display()
                ),
            ));
        }

        file.seek(SeekFrom::End(0)).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Cannot seek partial file '{}': {err}",
                    part_path.display()
                ),
            )
        })?;

        Ok(Self {
            file: Some(file),
            part_path: part_path.to_path_buf(),
            checkpoint: None,
        })
    }

    /// Recheck identity under the same lock used for writing and committing.
    pub(crate) fn open_verified(
        part_path: &Path,
        state_path: &Path,
        expected: &ResumeState,
    ) -> Result<Self, RwgetError> {
        let part = Self::open_append(part_path, expected.bytes_written)?;
        if load_resume_state(state_path).as_ref() != Some(expected) {
            return Err(RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Resume state '{}' changed during download",
                    state_path.display()
                ),
            ));
        }
        Ok(part)
    }

    /// Updates `<target>.rwget.state` periodically while appending.
    pub(crate) fn enable_checkpoint(&mut self, checkpoint: ResumeCheckpoint) {
        self.checkpoint = Some(checkpoint);
    }

    /// Flushes and closes the file handle while keeping `<target>.rwget.part` intact on disk.
    pub fn flush_and_close(mut self) -> Result<(), RwgetError> {
        self.flush_partial()?;
        if let Some(file) = self.file.take() {
            let _ = file.unlock();
        }
        Ok(())
    }

    /// Best-effort rollback truncating `<target>.rwget.part` back to `original_len` and
    /// closing the handle (used when a server violates `REST` and over-delivers).
    pub fn truncate_and_close(mut self, original_len: u64) {
        if let Some(mut file) = self.file.take() {
            let _ = file.flush();
            let _ = file.set_len(original_len);
            let _ = file.flush();
            if let Some(checkpoint) = self.checkpoint.as_mut() {
                checkpoint.rewind_to(original_len);
                checkpoint.save(&file);
            }
            let _ = file.unlock();
            drop(file);
        }
    }

    /// Compares the finished content with `expected`; without one this does nothing.
    pub(crate) async fn verify_sha256(
        &mut self,
        expected: Option<ExpectedSha256>,
        cancel: &CancellationToken,
    ) -> Result<(), RwgetError> {
        self.flush_partial()?;
        verify_handle(&mut self.file, expected, cancel).await
    }

    /// Puts the part and its state back to `before`, discarding what was appended since.
    ///
    /// The state is written first: a part longer than its state is trimmed on the next run.
    pub(crate) fn restore(self, state_path: &Path, before: &ResumeState) -> Result<(), RwgetError> {
        let result = save_resume_state_atomic(state_path, before);
        if result.is_err() {
            let _ = fs::remove_file(state_path);
        }
        result?;
        let Some(file) = &self.file else {
            return Ok(());
        };
        file.set_len(before.bytes_written)
            .and_then(|()| file.sync_data())
            .map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot restore partial file '{}': {err}",
                        self.part_path.display()
                    ),
                )
            })
    }

    /// Flushes, closes the handle, and atomically commits `<target>.rwget.part` onto `target_path`.
    pub fn commit_replace(self, target_path: &Path) -> Result<PathBuf, RwgetError> {
        self.commit_replace_with_options(target_path, 0, false, None)
    }

    /// Flushes, applies optional `mtime`, rotates backups / unlinks destination, closes the
    /// handle, and atomically commits `<target>.rwget.part` onto `target_path`.
    pub fn commit_replace_with_options(
        mut self,
        target_path: &Path,
        backups: usize,
        unlink: bool,
        mtime: Option<SystemTime>,
    ) -> Result<PathBuf, RwgetError> {
        self.flush_partial()?;
        if let (Some(file), Some(ts)) = (&self.file, mtime) {
            let _ = file.set_modified(ts);
        }
        // Hold the lock through the rename. Rust opens Windows files with delete sharing.
        prepare_replace_destination(target_path, backups, unlink)?;
        fs::rename(&self.part_path, target_path).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Cannot commit resumed file '{}': {err}",
                    target_path.display()
                ),
            )
        })?;
        Ok(target_path.to_path_buf())
    }

    pub(crate) fn flush_partial(&mut self) -> Result<(), RwgetError> {
        self.flush().map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Failed flushing partial file '{}': {err}",
                    self.part_path.display()
                ),
            )
        })
    }
}

impl Write for PartFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("part file handle already closed"))?;
        let written = file.write(buf)?;
        if let Some(checkpoint) = self.checkpoint.as_mut() {
            if checkpoint.advance(written) {
                checkpoint.save(file);
                checkpoint.reschedule();
            }
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("part file handle already closed"))?;
        file.flush()
    }
}

impl Drop for PartFile {
    fn drop(&mut self) {
        let _ = self.file.take();
    }
}

/// `-c` progress of an earlier run as this command found it.
///
/// Several attempts may append to it before `--sha256` rejects the finished file, so undoing
/// only the last attempt would keep bytes that were never verified.
pub(crate) struct EarlierProgress {
    part_path: PathBuf,
    state_path: PathBuf,
    state: ResumeState,
    /// Longest length this command saved; a longer part belongs to another process.
    reached: u64,
}

impl EarlierProgress {
    pub(crate) fn new(part_path: &Path, state_path: &Path, state: ResumeState) -> Self {
        Self {
            part_path: part_path.to_path_buf(),
            state_path: state_path.to_path_buf(),
            reached: state.bytes_written,
            state,
        }
    }

    /// Notes that a failed attempt left `bytes_written` bytes in the part.
    pub(crate) fn note_length(&mut self, bytes_written: u64) {
        self.reached = self.reached.max(bytes_written);
    }

    /// Removes everything this command appended. The part must not be open any more.
    pub(crate) fn restore(&self) -> Result<(), RwgetError> {
        if self.reached == self.state.bytes_written {
            return Ok(());
        }
        let file = match lock_existing_part(&self.part_path) {
            Ok(Some(file)) => file,
            Ok(None) => return Ok(()),
            // Another process continues from here and is responsible for the file now.
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(err) => {
                return Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot restore partial file '{}': {err}",
                        self.part_path.display()
                    ),
                ));
            }
        };
        let is_ours = load_resume_state(&self.state_path).is_some_and(|saved| {
            saved.prefer_over(&self.state) && saved.bytes_written <= self.reached
        }) && file
            .metadata()
            .is_ok_and(|meta| meta.len() >= self.state.bytes_written && meta.len() <= self.reached);
        if !is_ours {
            return Ok(());
        }
        let part = PartFile {
            file: Some(file),
            part_path: self.part_path.clone(),
            checkpoint: None,
        };
        part.restore(&self.state_path, &self.state)
    }
}

/// Formats `path` relative to `cwd` when possible for concise, host-path-free diagnostics.
pub fn display_path_relative(path: &Path, cwd: &Path) -> String {
    if !cwd.as_os_str().is_empty() {
        if let Ok(rel) = path.strip_prefix(cwd) {
            if !rel.as_os_str().is_empty() {
                return rel.display().to_string();
            }
        }
    }
    path.display().to_string()
}

fn resolve_against_cwd(cwd: &Path, candidate: &Path) -> PathBuf {
    if candidate.is_absolute() || cwd.as_os_str().is_empty() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    }
}

fn validate_creatable_directory(dir: &Path, cwd: &Path) -> Result<(), RwgetError> {
    let mut cursor: Option<&Path> = Some(dir);
    while let Some(ancestor) = cursor {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = fs::metadata(ancestor) {
            if !meta.is_dir() {
                return Err(RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot use directory prefix '{}': '{}' is not a directory",
                        display_path_relative(dir, cwd),
                        display_path_relative(ancestor, cwd)
                    ),
                ));
            }
            return Ok(());
        }
        cursor = ancestor.parent();
    }
    Ok(())
}

fn is_windows_illegal_char(ch: char) -> bool {
    let code = ch as u32;
    code <= 0x1F
        || code == 0x7F
        || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
}

fn trim_trailing_dots_and_spaces(s: &str) -> &str {
    s.trim_end_matches([' ', '.'])
}

/// Returns `true` if `filename` matches a Windows reserved DOS device name
/// (case-insensitive, either bare or before the first `.`, ignoring spaces before `.`).
pub fn is_windows_reserved_device_name(filename: &str) -> bool {
    let stem = filename
        .split('.')
        .next()
        .unwrap_or(filename)
        .trim_end_matches(' ');
    if stem.is_empty() {
        return false;
    }
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn percent_decode_segment_utf8(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded_bytes = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                decoded_bytes.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        decoded_bytes.push(bytes[i]);
        i += 1;
    }

    match String::from_utf8(decoded_bytes) {
        Ok(valid) => valid,
        Err(err) => {
            // Preserve valid UTF-8 runs and re-escape only invalid byte sequences.
            let invalid_buf = err.into_bytes();
            let mut out = String::with_capacity(invalid_buf.len());
            let mut slice = invalid_buf.as_slice();
            while !slice.is_empty() {
                match std::str::from_utf8(slice) {
                    Ok(valid) => {
                        out.push_str(valid);
                        break;
                    }
                    Err(e) => {
                        let (valid, rest) = slice.split_at(e.valid_up_to());
                        out.push_str(std::str::from_utf8(valid).expect("validated prefix"));
                        let bad_len = e.error_len().unwrap_or(rest.len());
                        for &b in &rest[..bad_len] {
                            out.push_str(&format!("%{b:02X}"));
                        }
                        slice = &rest[bad_len..];
                    }
                }
            }
            out
        }
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn component_units(s: &str) -> usize {
    if cfg!(windows) {
        s.encode_utf16().count()
    } else {
        s.len()
    }
}

fn truncate_component_preserving_ext(name: &str, max_units: usize) -> String {
    if let Some(dot_idx) = name.rfind('.') {
        let ext = &name[dot_idx..];
        let ext_units = component_units(ext);
        if dot_idx > 0 && ext_units <= 32 && ext_units < max_units {
            let stem_budget = max_units - ext_units;
            let mut stem = truncate_component_prefix(&name[..dot_idx], stem_budget);
            stem.push_str(ext);
            return stem;
        }
    }
    truncate_component_prefix(name, max_units)
}

fn truncate_component_prefix(s: &str, max_units: usize) -> String {
    let mut out = String::new();
    let mut units = 0usize;
    for ch in s.chars() {
        let len = if cfg!(windows) {
            ch.len_utf16()
        } else {
            ch.len_utf8()
        };
        if units + len > max_units {
            break;
        }
        out.push(ch);
        units += len;
    }
    out
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use url::Url;

    use super::{
        derive_safe_filename, is_windows_reserved_device_name, sanitize_windows_filename,
        verify_child_path_inside_dir, EarlierProgress, StagedFile, DEFAULT_INDEX_FILENAME,
    };
    use crate::error::WgetExitCode;
    use crate::resume::{load_resume_state, save_resume_state_atomic, ResumeState};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "rwget-out-unit-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn restore_leaves_bytes_appended_beyond_our_last_checkpoint() {
        let dir = TempDir::new("restore");
        let part = dir.path.join("file.rwget.part");
        let state = dir.path.join("file.rwget.state");
        let mut saved = ResumeState {
            url: "https://example.org/file".to_string(),
            bytes_written: 3,
            expected_total: Some(9),
            validator: Default::default(),
        };
        let mut earlier = EarlierProgress::new(&part, &state, saved.clone());
        saved.bytes_written = 6;
        earlier.note_length(saved.bytes_written);
        save_resume_state_atomic(&state, &saved).unwrap();
        fs::write(&part, b"abcdefg").unwrap();

        earlier.restore().unwrap();
        assert_eq!(fs::read(part).unwrap(), b"abcdefg");
        assert_eq!(load_resume_state(&state), Some(saved));
    }

    #[test]
    fn derives_index_html_and_strips_query_and_fragment() {
        assert_eq!(
            derive_safe_filename(&Url::parse("http://127.0.0.1").unwrap()),
            DEFAULT_INDEX_FILENAME
        );
        assert_eq!(
            derive_safe_filename(&Url::parse("http://127.0.0.1/").unwrap()),
            DEFAULT_INDEX_FILENAME
        );
        assert_eq!(
            derive_safe_filename(&Url::parse("http://127.0.0.1/dir/sub/").unwrap()),
            DEFAULT_INDEX_FILENAME
        );
        assert_eq!(
            derive_safe_filename(&Url::parse("http://127.0.0.1/dir/file.bin?x=1&y=2#top").unwrap()),
            "file.bin"
        );
    }

    #[test]
    fn preserves_unicode_chinese_filenames_and_sanitizes_traversal_and_illegal_chars() {
        let zh = Url::parse("http://127.0.0.1/%E6%B5%8B%E8%AF%95-%E4%B8%AD%E6%96%87.bin").unwrap();
        assert_eq!(derive_safe_filename(&zh), "测试-中文.bin");

        let trav1 = Url::parse("http://127.0.0.1/a/..%2f..%2fevil.txt").unwrap();
        let name1 = derive_safe_filename(&trav1);
        assert!(!name1.contains('/') && !name1.contains('\\'));
        assert_eq!(name1, ".._.._evil.txt");

        let trav2 = Url::parse("http://127.0.0.1/..%5C..%5CWindows%5Cwin.ini").unwrap();
        let name2 = derive_safe_filename(&trav2);
        assert!(!name2.contains('\\') && !name2.contains('/'));
        assert_eq!(name2, ".._.._Windows_win.ini");

        let drive = Url::parse("http://127.0.0.1/C:%5Cevil.bin").unwrap();
        let name3 = derive_safe_filename(&drive);
        assert!(!name3.contains(':') && !name3.contains('\\'));
        assert_eq!(name3, "C__evil.bin");

        let dots = sanitize_windows_filename("...");
        assert_eq!(dots, DEFAULT_INDEX_FILENAME);
        assert_eq!(sanitize_windows_filename("file.txt...   "), "file.txt");
        assert_eq!(
            sanitize_windows_filename("a<b>c:d\"e|f?g*h\x01"),
            "a_b_c_d_e_f_g_h_"
        );
    }

    #[test]
    fn neutralizes_windows_reserved_device_names() {
        for reserved in [
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "COM1",
            "com9",
            "LPT1",
            "lpt9",
            "CON.txt",
            "NUL.tar.gz",
            "CON .txt",
            "lpt1.bin...",
        ] {
            assert!(is_windows_reserved_device_name(reserved), "{reserved}");
            let safe = sanitize_windows_filename(reserved);
            assert!(
                safe.starts_with('_'),
                "expected reserved name {reserved:?} to be prefixed with '_', got {safe:?}"
            );
            assert!(
                !is_windows_reserved_device_name(&safe),
                "sanitized name {safe:?} must no longer be reserved"
            );
        }

        // Non-reserved names starting with similar letters remain untouched.
        assert_eq!(sanitize_windows_filename("console.log"), "console.log");
        assert_eq!(sanitize_windows_filename("COM10.txt"), "COM10.txt");
        assert_eq!(sanitize_windows_filename("null.bin"), "null.bin");
    }

    #[cfg(unix)]
    #[test]
    fn unicode_components_leave_space_for_sidecars_in_bytes() {
        let dir = TempDir::new("unicode");
        let long = "文件".repeat(110);
        let folder = super::sanitize_windows_dir_component(&long);
        let name = sanitize_windows_filename(&format!("{long}.bin"));
        assert!(name.ends_with(".bin"));
        assert!(folder.len() <= super::MAX_COMPONENT_UNITS);
        assert!(name.len() <= super::MAX_COMPONENT_UNITS);
        let child = dir.path.join(folder);
        fs::create_dir(&child).unwrap();
        fs::write(child.join(format!("{name}.rwget.state")), b"state").unwrap();
    }

    #[test]
    fn verify_child_path_blocks_traversal_and_drive_escapes() {
        let dir = TempDir::new("contain");
        assert!(verify_child_path_inside_dir(&dir.path, "ok.bin").is_ok());
        for bad in [
            "", ".", "..", "../evil", "a/b", "a\\b", "C:evil", "C:\\evil",
        ] {
            let err = verify_child_path_inside_dir(&dir.path, bad).unwrap_err();
            assert_eq!(err.exit_code(), WgetExitCode::FileIoError, "for {bad:?}");
        }
    }

    #[test]
    fn staged_file_cleans_up_on_drop_and_commits_uniquely_without_clobber() {
        let dir = TempDir::new("staged");

        // Uncommitted staged file is removed on Drop.
        let abandoned_path = {
            let mut staged = StagedFile::open(&dir.path, false).unwrap();
            staged.write_all(b"partial").unwrap();
            let p = staged.temp_path().to_path_buf();
            assert!(p.exists());
            p
        };
        assert!(
            !abandoned_path.exists(),
            "abandoned temp file must be deleted on Drop"
        );

        // Unique commit produces payload.bin, payload.bin.1, payload.bin.2 without clobbering.
        for (idx, body) in [b"first".as_slice(), b"second", b"third"]
            .iter()
            .enumerate()
        {
            let mut staged = StagedFile::open(&dir.path, false).unwrap();
            staged.write_all(body).unwrap();
            let committed = staged.commit_unique(&dir.path, "payload.bin").unwrap();
            let expected_name = if idx == 0 {
                "payload.bin".to_string()
            } else {
                format!("payload.bin.{idx}")
            };
            assert_eq!(committed, dir.path.join(expected_name));
        }

        assert_eq!(fs::read(dir.path.join("payload.bin")).unwrap(), b"first");
        assert_eq!(fs::read(dir.path.join("payload.bin.1")).unwrap(), b"second");
        assert_eq!(fs::read(dir.path.join("payload.bin.2")).unwrap(), b"third");
    }

    #[test]
    fn hierarchical_mapping_cut_dirs_query_adjust_ext_and_windows_safety() {
        use super::{
            adjust_filename_for_content_type, derive_hierarchical_relative_path,
            verify_relative_path_inside_root,
        };
        use crate::config::Options;

        let dir = TempDir::new("hier");
        let opts = Options {
            dirstruct: true,
            protocol_directories: true,
            add_hostdir: true,
            cut_dirs: 1,
            ..Options::default()
        };

        let u1 = Url::parse("http://127.0.0.1:8080/skip/sub/page?id=1").unwrap();
        let (dirs1, file1) = derive_hierarchical_relative_path(&opts, &u1);
        assert_eq!(dirs1, vec!["http", "127.0.0.1+8080", "sub"]);
        assert_eq!(file1, "page@id=1");
        let (_, full1) = verify_relative_path_inside_root(&dir.path, &dirs1, &file1).unwrap();
        assert!(full1.starts_with(&dir.path));

        // Reserved Windows names in directories and files are neutralized.
        let u_res = Url::parse("http://127.0.0.1:80/skip/COM1/CON.html").unwrap();
        let (dirs_r, file_r) = derive_hierarchical_relative_path(&opts, &u_res);
        assert_eq!(dirs_r, vec!["http", "127.0.0.1", "_COM1"]);
        assert_eq!(file_r, "_CON.html");

        // `-E` (`--adjust-extension`)
        assert_eq!(
            adjust_filename_for_content_type("page", Some("text/html; charset=utf-8")),
            Some("page.html".to_string())
        );
        assert_eq!(
            adjust_filename_for_content_type("page.HTM", Some("text/html")),
            None
        );
        assert_eq!(
            adjust_filename_for_content_type("style@v=2", Some("text/css")),
            Some("style@v=2.css".to_string())
        );
        assert_eq!(
            adjust_filename_for_content_type("data.bin", Some("application/octet-stream")),
            None
        );
    }

    #[test]
    fn dirstruct_file_dir_collision_honors_default_page() {
        use super::{plan_output, OutputPlan};
        use crate::config::Options;

        let dir = TempDir::new("default-page-collision");
        let existing_subdir = dir.path.join("127.0.0.1").join("docs");
        fs::create_dir_all(&existing_subdir).unwrap();

        let opts = Options {
            dirstruct: true,
            add_hostdir: true,
            default_page: Some("home.html".to_string()),
            ..Options::default()
        };
        let url = Url::parse("http://127.0.0.1/docs").unwrap();
        let plan = plan_output(&opts, &url, &dir.path).unwrap();
        match plan {
            OutputPlan::OverwriteFile { target_path, .. } => {
                assert_eq!(
                    target_path,
                    existing_subdir.join("home.html"),
                    "directory collision must use --default-page instead of hardcoded index.html"
                );
            }
            other => panic!("expected OverwriteFile, got {other:?}"),
        }
    }
}
