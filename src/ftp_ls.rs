//! FTP directory listing parser (Unix `ls -l` and DOS/Windows NT formats),
//! glob pattern matching (`*`, `?`, `[...]`), and safe HTML index generation.
//!
//! Security invariants (aligned with GNU Wget `src/ftp.c` / `src/ftp-ls.c`):
//! - Rejects unsafe entry names containing path separators (`/` or `\`), traversal
//!   (`.`), parent traversal (`..`), Windows drive prefixes (`C:`), NUL bytes, or
//!   ASCII control characters before entries ever reach callers.
//! - Rejects duplicate entry names.
//! - HTML-escapes all server-provided names, timestamps, and symlink targets when
//!   rendering HTML directory indexes, and strips URL credentials from headings.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use url::Url;

use crate::retry::system_time_to_unix_secs;

/// Granularity of a structured UTC timestamp parsed from an FTP `LIST` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FtpTimestampPrecision {
    /// Date-only listing (e.g. `Jan  1  2024`), anchored at `00:00:00Z`.
    Day,
    /// Minute-resolution listing (e.g. `Dec 28 02:24`, `2024-06-01 12:34`, DOS `01-05-25 11:30PM`).
    Minute,
    /// Second-resolution listing (e.g. `Dec 28 02:24:59`, `2024-06-01 12:34:56`).
    Second,
}

/// Structured UTC timestamp parsed from an FTP `LIST` entry along with its resolution granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FtpTimestamp {
    /// Parsed UTC timestamp (floored to the start of its precision window).
    pub system_time: SystemTime,
    /// Resolution granularity of the parsed listing field.
    pub precision: FtpTimestampPrecision,
}

impl FtpTimestamp {
    /// Maximum possible UTC timezone offset (`UTC-12` to `UTC+14`, 14 hours = 50400s),
    /// used as safety slack when fast-skipping from `LIST` before probing `MDTM`.
    pub const MAX_TZ_OFFSET_SECS: i64 = 14 * 3600;

    /// Returns the exclusive upper bound in Unix seconds accounting for listing precision
    /// (`Day`: +86400s, `Minute`: +60s, `Second`: +1s).
    pub fn upper_bound_secs(&self) -> i64 {
        let base = system_time_to_unix_secs(self.system_time);
        let slack = match self.precision {
            FtpTimestampPrecision::Day => 86_400,
            FtpTimestampPrecision::Minute => 60,
            FtpTimestampPrecision::Second => 1,
        };
        base.saturating_add(slack)
    }

    /// Returns the conservative fast-skip threshold in Unix seconds (`upper_bound_secs + 14h`),
    /// strictly above any possible real remote mtime regardless of server timezone.
    pub fn fast_skip_threshold_secs(&self) -> i64 {
        self.upper_bound_secs()
            .saturating_add(Self::MAX_TZ_OFFSET_SECS)
    }
}

/// Entry kind parsed from an FTP `LIST` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FtpEntryType {
    /// Regular file (`-` in Unix, numeric size in DOS).
    File,
    /// Directory (`d` in Unix, `<DIR>` in DOS).
    Directory,
    /// Symbolic link (`l` in Unix).
    Symlink,
    /// Other device/FIFO/socket entry.
    Unknown,
}

/// A single validated entry from an FTP directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtpFileEntry {
    /// Entry kind (file, directory, symlink, or unknown).
    pub entry_type: FtpEntryType,
    /// Validated single-component entry name (guaranteed free of `/` / `\` / `..`).
    pub name: String,
    /// File size in bytes when present in the listing.
    pub size: Option<u64>,
    /// Unix permission mode bits (`0o000..=0o7777`) when present in the listing.
    pub permissions: Option<u32>,
    /// Raw listing timestamp text for HTML index presentation.
    pub timestamp: Option<String>,
    /// Structured UTC timestamp parsed from the listing (`None` if unparseable/invalid).
    pub parsed_timestamp: Option<FtpTimestamp>,
    /// Symlink target display string (`name -> target`), NEVER treated as a local path.
    pub link_target: Option<String>,
}

/// Parses an FTP `LIST` response supporting standard Unix `ls -l` and DOS/Windows NT
/// listing formats, filtering out unsafe entry names and duplicates.
pub fn parse_listing(raw: &[u8]) -> Vec<FtpFileEntry> {
    parse_listing_at(raw, SystemTime::now())
}

/// Parses an FTP `LIST` response using an explicit UTC reference time `now` for resolving
/// yearless Unix `Mon DD HH:MM[:SS]` timestamps deterministically.
pub fn parse_listing_at(raw: &[u8], now: SystemTime) -> Vec<FtpFileEntry> {
    let text = String::from_utf8_lossy(raw);
    let mut entries = Vec::new();
    let mut seen_names = HashSet::new();

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || is_unix_total_header(trimmed) {
            continue;
        }

        let parsed = parse_unix_line(line, now).or_else(|| parse_dos_line(line));
        let Some(entry) = parsed else {
            continue;
        };

        if !is_safe_entry_name(&entry.name) {
            continue;
        }

        if !seen_names.insert(entry.name.clone()) {
            continue;
        }

        entries.push(entry);
    }

    entries
}

/// Returns `true` if `name` is a single safe remote entry name without path traversal,
/// directory separators, drive prefixes, or control characters.
pub fn is_safe_entry_name(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return false;
    }
    if name.contains('/') || name.contains('\\') {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7F) {
        return false;
    }
    true
}

/// Returns `true` if `raw_name` contains an unescaped FTP glob wildcard (`*`, `?`, or `[`).
pub fn has_glob_wildcard(raw_name: &str) -> bool {
    let mut escaped = false;
    for ch in raw_name.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '*' | '?' | '[' => return true,
            _ => {}
        }
    }
    false
}

/// Matches `text` against a glob `pattern` supporting `*`, `?`, `[abc]`/`[a-z]`/`[!abc]`/`[^abc]`,
/// and `\` escaping in polynomial `O(P * T)` time (no catastrophic backtracking).
pub fn ftp_glob_match(pattern: &str, text: &str) -> bool {
    ftp_glob_match_opts(pattern, text, false)
}

/// Matches `text` against a glob `pattern` with optional ASCII case-insensitivity (`--ignore-case`).
pub fn ftp_glob_match_opts(pattern: &str, text: &str, ignore_case: bool) -> bool {
    let fold = |c: char| -> char {
        if ignore_case {
            c.to_ascii_lowercase()
        } else {
            c
        }
    };
    let tokens = compile_glob(pattern, ignore_case);
    let chars: Vec<char> = text.chars().map(fold).collect();
    let p_len = tokens.len();
    let t_len = chars.len();

    let mut dp = vec![false; t_len + 1];
    dp[0] = true;

    for token in &tokens {
        let mut next = vec![false; t_len + 1];
        match token {
            GlobToken::Star => {
                let mut seen_true = false;
                for i in 0..=t_len {
                    if dp[i] {
                        seen_true = true;
                    }
                    next[i] = seen_true;
                }
            }
            GlobToken::Question => {
                for i in 0..t_len {
                    if dp[i] {
                        next[i + 1] = true;
                    }
                }
            }
            GlobToken::Literal(expected) => {
                for i in 0..t_len {
                    if dp[i] && chars[i] == *expected {
                        next[i + 1] = true;
                    }
                }
            }
            GlobToken::Class { negated, ranges } => {
                for i in 0..t_len {
                    if dp[i] {
                        let c = chars[i];
                        let in_set = ranges.iter().any(|&(lo, hi)| c >= lo && c <= hi);
                        let matched = if *negated { !in_set } else { in_set };
                        if matched {
                            next[i + 1] = true;
                        }
                    }
                }
            }
        }
        dp = next;
    }

    let _ = p_len;
    dp[t_len]
}

#[derive(Debug, Clone)]
enum GlobToken {
    Star,
    Question,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

fn compile_glob(pattern: &str, ignore_case: bool) -> Vec<GlobToken> {
    let fold = |c: char| -> char {
        if ignore_case {
            c.to_ascii_lowercase()
        } else {
            c
        }
    };
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = Vec::with_capacity(chars.len());
    let mut i = 0usize;

    while i < chars.len() {
        match chars[i] {
            '\\' => {
                if i + 1 < chars.len() {
                    out.push(GlobToken::Literal(fold(chars[i + 1])));
                    i += 2;
                } else {
                    out.push(GlobToken::Literal('\\'));
                    i += 1;
                }
            }
            '*' => {
                if !matches!(out.last(), Some(GlobToken::Star)) {
                    out.push(GlobToken::Star);
                }
                i += 1;
            }
            '?' => {
                out.push(GlobToken::Question);
                i += 1;
            }
            '[' => {
                if let Some((token, next_i)) = parse_char_class(&chars, i, ignore_case) {
                    out.push(token);
                    i = next_i;
                } else {
                    out.push(GlobToken::Literal('['));
                    i += 1;
                }
            }
            ch => {
                out.push(GlobToken::Literal(fold(ch)));
                i += 1;
            }
        }
    }

    out
}

fn parse_char_class(chars: &[char], start: usize, ignore_case: bool) -> Option<(GlobToken, usize)> {
    let fold = |c: char| -> char {
        if ignore_case {
            c.to_ascii_lowercase()
        } else {
            c
        }
    };
    let mut i = start + 1;
    if i >= chars.len() {
        return None;
    }

    let negated = if matches!(chars[i], '!' | '^') {
        i += 1;
        true
    } else {
        false
    };

    let mut ranges = Vec::new();
    let first_item_idx = i;

    while i < chars.len() {
        if chars[i] == ']' && i > first_item_idx {
            return Some((GlobToken::Class { negated, ranges }, i + 1));
        }

        let lo = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            fold(chars[i])
        } else {
            fold(chars[i])
        };
        i += 1;

        if i + 1 < chars.len() && chars[i] == '-' && chars[i + 1] != ']' {
            i += 1; // skip '-'
            let hi = if chars[i] == '\\' && i + 1 < chars.len() {
                i += 1;
                fold(chars[i])
            } else {
                fold(chars[i])
            };
            i += 1;
            if lo <= hi {
                ranges.push((lo, hi));
            } else {
                ranges.push((hi, lo));
            }
        } else {
            ranges.push((lo, lo));
        }
    }

    None
}

/// Generates a clean, properly HTML-escaped HTML index page for an FTP directory listing.
pub fn generate_html_index(url: &Url, entries: &[FtpFileEntry]) -> String {
    let mut sanitized_url = url.clone();
    let _ = sanitized_url.set_username("");
    let _ = sanitized_url.set_password(None);

    let title_url = html_escape(sanitized_url.as_str());
    let mut html = String::with_capacity(512 + entries.len() * 128);

    html.push_str("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n");
    html.push_str("<html>\n<head>\n<meta charset=\"utf-8\">\n");
    let _ = writeln!(html, "<title>Index of {title_url}</title>");
    html.push_str("</head>\n<body>\n");
    let _ = writeln!(html, "<h2>Index of {title_url}</h2>");
    html.push_str("<hr>\n<pre>\n");

    for entry in entries {
        let escaped_name = html_escape(&entry.name);
        let href_base = percent_encode_href_segment(&entry.name);
        let (href, display_name, kind_label) = match entry.entry_type {
            FtpEntryType::Directory => (
                format!("{href_base}/"),
                format!("{escaped_name}/"),
                "Directory",
            ),
            FtpEntryType::File => (href_base, escaped_name, "File"),
            FtpEntryType::Symlink => (href_base, escaped_name, "Symbolic link"),
            FtpEntryType::Unknown => (href_base, escaped_name, "Entry"),
        };

        let ts = entry
            .timestamp
            .as_deref()
            .map(html_escape)
            .unwrap_or_else(|| "-".to_string());

        let _ = write!(html, "  {ts:<16} {kind_label:<13} ");
        let _ = write!(html, "<a href=\"{href}\">{display_name}</a>");

        if let Some(size) = entry.size {
            let _ = write!(html, " ({size} bytes)");
        }
        if let Some(target) = &entry.link_target {
            let _ = write!(html, " -&gt; {}", html_escape(target));
        }
        html.push('\n');
    }

    html.push_str("</pre>\n<hr>\n</body>\n</html>\n");
    html
}

fn is_unix_total_header(trimmed: &str) -> bool {
    let Some(rest) = trimmed
        .strip_prefix("total ")
        .or_else(|| trimmed.strip_prefix("TOTAL "))
    else {
        return false;
    };
    let rest = rest.trim();
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

fn scan_tokens(line: &str) -> Vec<(&str, usize, usize)> {
    let bytes = line.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\t' {
            i += 1;
        }
        tokens.push((&line[start..i], start, i));
    }
    tokens
}

fn parse_unix_line(line: &str, now: SystemTime) -> Option<FtpFileEntry> {
    let tokens = scan_tokens(line);
    if tokens.len() < 7 {
        return None;
    }

    let perms_tok = tokens[0].0;
    let (entry_type, permissions) = parse_unix_permissions(perms_tok)?;

    // Locate the date/time tokens starting after permissions + links + owner.
    let mut found_date: Option<(usize, usize, String, Option<FtpTimestamp>)> = None;
    for idx in 3..tokens.len() {
        // Standard `Mon DD YYYY`, `Mon DD HH:MM`, or `Mon DD HH:MM:SS`
        // (matching token shape leniently so invalid dates like `Feb 30 2024` or `Jan 00 2024`
        // still extract the entry with `parsed_timestamp: None` for conservative fallback).
        if idx + 2 < tokens.len()
            && is_english_month(tokens[idx].0)
            && is_day_token_shape(tokens[idx + 1].0)
            && is_time_or_year_shape(tokens[idx + 2].0)
        {
            let ts = format!(
                "{} {} {}",
                tokens[idx].0,
                tokens[idx + 1].0,
                tokens[idx + 2].0
            );
            let parsed_ts =
                parse_unix_mon_timestamp(tokens[idx].0, tokens[idx + 1].0, tokens[idx + 2].0, now);
            found_date = Some((idx, idx + 2, ts, parsed_ts));
            break;
        }
        // ISO `YYYY-MM-DD HH:MM` or `YYYY-MM-DD HH:MM:SS`
        if idx + 1 < tokens.len()
            && is_iso_date(tokens[idx].0)
            && is_time_token_shape(tokens[idx + 1].0)
        {
            let ts = format!("{} {}", tokens[idx].0, tokens[idx + 1].0);
            let parsed_ts = parse_iso_timestamp(tokens[idx].0, tokens[idx + 1].0);
            found_date = Some((idx, idx + 1, ts, parsed_ts));
            break;
        }
    }

    // Fallback for standard 9+ column Unix `ls -l` lines with non-English or unparseable
    // 3-token dates (`perms links owner group size <d1> <d2> <d3> name...`).
    if found_date.is_none()
        && tokens.len() >= 9
        && tokens[1].0.bytes().all(|b| b.is_ascii_digit())
        && tokens[4].0.parse::<u64>().is_ok()
    {
        let ts = format!("{} {} {}", tokens[5].0, tokens[6].0, tokens[7].0);
        found_date = Some((5, 7, ts, None));
    }

    let (date_start_idx, date_end_idx, timestamp, parsed_timestamp) = found_date?;
    if date_end_idx + 1 >= tokens.len() {
        return None;
    }

    let size = tokens[date_start_idx - 1].0.parse::<u64>().ok();
    let after_date_end = tokens[date_end_idx].2;
    let raw_name = line[after_date_end..].trim_start_matches([' ', '\t']);
    if raw_name.is_empty() {
        return None;
    }

    let (name, link_target) = if entry_type == FtpEntryType::Symlink {
        if let Some((left, right)) = raw_name.split_once(" -> ") {
            (left.to_string(), Some(right.to_string()))
        } else {
            (raw_name.to_string(), None)
        }
    } else {
        (raw_name.to_string(), None)
    };

    Some(FtpFileEntry {
        entry_type,
        name,
        size,
        permissions: Some(permissions),
        timestamp: Some(timestamp),
        parsed_timestamp,
        link_target,
    })
}

fn parse_unix_permissions(tok: &str) -> Option<(FtpEntryType, u32)> {
    let bytes = tok.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    // Allow trailing ACL/SELinux indicators (`+`, `@`, `.`) after the 10-char mode string.
    if bytes.len() > 11 || (bytes.len() == 11 && !matches!(bytes[10], b'+' | b'@' | b'.')) {
        return None;
    }

    let entry_type = match bytes[0] {
        b'-' => FtpEntryType::File,
        b'd' => FtpEntryType::Directory,
        b'l' => FtpEntryType::Symlink,
        b'b' | b'c' | b'p' | b's' => FtpEntryType::Unknown,
        _ => return None,
    };

    let mut mode: u32 = 0;

    // Owner bits
    match bytes[1] {
        b'r' => mode |= 0o400,
        b'-' => {}
        _ => return None,
    }
    match bytes[2] {
        b'w' => mode |= 0o200,
        b'-' => {}
        _ => return None,
    }
    match bytes[3] {
        b'x' => mode |= 0o100,
        b's' => mode |= 0o4100,
        b'S' => mode |= 0o4000,
        b'-' => {}
        _ => return None,
    }

    // Group bits
    match bytes[4] {
        b'r' => mode |= 0o040,
        b'-' => {}
        _ => return None,
    }
    match bytes[5] {
        b'w' => mode |= 0o020,
        b'-' => {}
        _ => return None,
    }
    match bytes[6] {
        b'x' => mode |= 0o010,
        b's' => mode |= 0o2010,
        b'S' => mode |= 0o2000,
        b'-' => {}
        _ => return None,
    }

    // Other bits
    match bytes[7] {
        b'r' => mode |= 0o004,
        b'-' => {}
        _ => return None,
    }
    match bytes[8] {
        b'w' => mode |= 0o002,
        b'-' => {}
        _ => return None,
    }
    match bytes[9] {
        b'x' => mode |= 0o001,
        b't' => mode |= 0o1001,
        b'T' => mode |= 0o1000,
        b'-' => {}
        _ => return None,
    }

    Some((entry_type, mode))
}

fn parse_dos_line(line: &str) -> Option<FtpFileEntry> {
    let tokens = scan_tokens(line);
    if tokens.len() < 4 {
        return None;
    }

    if !is_dos_date(tokens[0].0) || !is_dos_time(tokens[1].0) {
        return None;
    }

    let (entry_type, size) = if tokens[2].0.eq_ignore_ascii_case("<DIR>") {
        (FtpEntryType::Directory, None)
    } else {
        let parsed_size = tokens[2].0.parse::<u64>().ok()?;
        (FtpEntryType::File, Some(parsed_size))
    };

    let after_size_end = tokens[2].2;
    let raw_name = line[after_size_end..].trim_start_matches([' ', '\t']);
    if raw_name.is_empty() {
        return None;
    }

    let parsed_timestamp = parse_dos_timestamp(tokens[0].0, tokens[1].0);

    Some(FtpFileEntry {
        entry_type,
        name: raw_name.to_string(),
        size,
        permissions: None,
        timestamp: Some(format!("{} {}", tokens[0].0, tokens[1].0)),
        parsed_timestamp,
        link_target: None,
    })
}

fn parse_english_month(tok: &str) -> Option<u32> {
    if tok.len() != 3 {
        return None;
    }
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    MONTHS
        .iter()
        .position(|m| tok.eq_ignore_ascii_case(m))
        .map(|idx| (idx as u32) + 1)
}

fn is_english_month(tok: &str) -> bool {
    parse_english_month(tok).is_some()
}

fn is_day_token_shape(tok: &str) -> bool {
    !tok.is_empty() && tok.len() <= 2 && tok.bytes().all(|b| b.is_ascii_digit())
}

fn is_time_or_year_shape(tok: &str) -> bool {
    if tok.len() == 4 && tok.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    is_time_token_shape(tok)
}

fn is_time_token_shape(tok: &str) -> bool {
    let mut parts = tok.split(':');
    let (Some(h), Some(m)) = (parts.next(), parts.next()) else {
        return false;
    };
    let s_opt = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let h_ok = !h.is_empty() && h.len() <= 2 && h.bytes().all(|b| b.is_ascii_digit());
    let m_ok = m.len() == 2 && m.bytes().all(|b| b.is_ascii_digit());
    let s_ok = s_opt.is_none_or(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()));
    h_ok && m_ok && s_ok
}

fn is_iso_date(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_dos_date(tok: &str) -> bool {
    let parts: Vec<&str> = tok.split(['-', '/']).collect();
    if parts.len() != 3 {
        return false;
    }
    let a = parts[0];
    let b = parts[1];
    let c = parts[2];
    (a.len() == 1 || a.len() == 2 || a.len() == 4)
        && (b.len() == 1 || b.len() == 2)
        && (c.len() == 1 || c.len() == 2 || c.len() == 4)
        && a.bytes().all(|x| x.is_ascii_digit())
        && b.bytes().all(|x| x.is_ascii_digit())
        && c.bytes().all(|x| x.is_ascii_digit())
}

fn is_dos_time(tok: &str) -> bool {
    let upper = tok.to_ascii_uppercase();
    let core = upper
        .strip_suffix("AM")
        .or_else(|| upper.strip_suffix("PM"))
        .unwrap_or(&upper);
    is_time_token_shape(core)
}

fn parse_hms_strict(tok: &str) -> Option<(u32, u32, u32, FtpTimestampPrecision)> {
    let mut parts = tok.split(':');
    let h = parts.next()?.parse::<u32>().ok()?;
    let m = parts.next()?.parse::<u32>().ok()?;
    let (s, precision) = match parts.next() {
        Some(sec_str) => (sec_str.parse::<u32>().ok()?, FtpTimestampPrecision::Second),
        None => (0, FtpTimestampPrecision::Minute),
    };
    if parts.next().is_some() || h > 23 || m > 59 || s > 59 {
        return None;
    }
    Some((h, m, s, precision))
}

fn parse_unix_mon_timestamp(
    mon_tok: &str,
    day_tok: &str,
    year_or_time_tok: &str,
    now: SystemTime,
) -> Option<FtpTimestamp> {
    let month = parse_english_month(mon_tok)?;
    let day = day_tok.parse::<u32>().ok()?;

    if year_or_time_tok.len() == 4 && year_or_time_tok.bytes().all(|b| b.is_ascii_digit()) {
        let year = year_or_time_tok.parse::<i64>().ok()?;
        let system_time = utc_datetime_to_system_time(year, month, day, 0, 0, 0)?;
        return Some(FtpTimestamp {
            system_time,
            precision: FtpTimestampPrecision::Day,
        });
    }

    let (hour, min, sec, precision) = parse_hms_strict(year_or_time_tok)?;
    let now_secs = system_time_to_unix_secs(now);
    let now_days = now_secs.div_euclid(86_400);
    // Use civil date of `now + 1 day` as the forward tolerance boundary so month-end and
    // year-end UTC+ servers (e.g. Jan 31 22:00Z -> Feb 1, Dec 31 22:00Z -> Jan 1) roll
    // cleanly into the right year without off-by-one-year wraparound.
    let (tol_year, tol_month, tol_day) = civil_from_days(now_days.checked_add(1)?);

    let year = if (month, day) <= (tol_month, tol_day) {
        tol_year
    } else {
        tol_year.checked_sub(1)?
    };

    let system_time = utc_datetime_to_system_time(year, month, day, hour, min, sec)?;
    Some(FtpTimestamp {
        system_time,
        precision,
    })
}

fn parse_iso_timestamp(date_tok: &str, time_tok: &str) -> Option<FtpTimestamp> {
    if !is_iso_date(date_tok) {
        return None;
    }
    let year = date_tok[0..4].parse::<i64>().ok()?;
    let month = date_tok[5..7].parse::<u32>().ok()?;
    let day = date_tok[8..10].parse::<u32>().ok()?;
    let (hour, min, sec, precision) = parse_hms_strict(time_tok)?;
    let system_time = utc_datetime_to_system_time(year, month, day, hour, min, sec)?;
    Some(FtpTimestamp {
        system_time,
        precision,
    })
}

fn parse_dos_timestamp(date_tok: &str, time_tok: &str) -> Option<FtpTimestamp> {
    let parts: Vec<&str> = date_tok.split(['-', '/']).collect();
    if parts.len() != 3 {
        return None;
    }
    let (year, month, day) = if parts[0].len() == 4 {
        // `YYYY-MM-DD` or `YYYY/MM/DD`
        if parts[2].len() > 2 {
            return None;
        }
        let y = parts[0].parse::<i64>().ok()?;
        let m = parts[1].parse::<u32>().ok()?;
        let d = parts[2].parse::<u32>().ok()?;
        (y, m, d)
    } else {
        // `MM-DD-YY[YY]` or `MM/DD/YY[YY]`
        let m = parts[0].parse::<u32>().ok()?;
        let d = parts[1].parse::<u32>().ok()?;
        let raw_y = parts[2].parse::<i64>().ok()?;
        let y = match parts[2].len() {
            2 => {
                if raw_y < 70 {
                    2000 + raw_y
                } else {
                    1900 + raw_y
                }
            }
            4 => raw_y,
            _ => return None,
        };
        (y, m, d)
    };

    let upper = time_tok.to_ascii_uppercase();
    let (core, am_pm) = if let Some(c) = upper.strip_suffix("AM") {
        (c, Some(false))
    } else if let Some(c) = upper.strip_suffix("PM") {
        (c, Some(true))
    } else {
        (upper.as_str(), None)
    };

    let mut tparts = core.split(':');
    let raw_hour = tparts.next()?.parse::<u32>().ok()?;
    let min = tparts.next()?.parse::<u32>().ok()?;
    let (sec, precision) = match tparts.next() {
        Some(sec_str) => (sec_str.parse::<u32>().ok()?, FtpTimestampPrecision::Second),
        None => (0, FtpTimestampPrecision::Minute),
    };
    if tparts.next().is_some() || min > 59 || sec > 59 {
        return None;
    }

    let hour = match am_pm {
        Some(is_pm) => {
            if raw_hour == 0 || raw_hour > 12 {
                return None;
            }
            if is_pm {
                if raw_hour == 12 {
                    12
                } else {
                    raw_hour + 12
                }
            } else if raw_hour == 12 {
                0
            } else {
                raw_hour
            }
        }
        None => {
            if raw_hour > 23 {
                return None;
            }
            raw_hour
        }
    };

    let system_time = utc_datetime_to_system_time(year, month, day, hour, min, sec)?;
    Some(FtpTimestamp {
        system_time,
        precision,
    })
}

/// Strictly validates UTC calendar fields and converts `(year, month, day, hour, min, sec)`
/// into a [`SystemTime`], returning `None` for any out-of-range or impossible calendar date.
pub(crate) fn utc_datetime_to_system_time(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<SystemTime> {
    if !(1900..=9999).contains(&year) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))?;
    if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Howard Hinnant's proleptic Gregorian `days_from_civil` (days since `1970-01-01`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's proleptic Gregorian `civil_from_days` converting Unix days to `(Y, M, D)`.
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

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn percent_encode_href_segment(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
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

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{
        ftp_glob_match, generate_html_index, has_glob_wildcard, parse_listing, parse_listing_at,
        utc_datetime_to_system_time, FtpEntryType, FtpTimestamp, FtpTimestampPrecision,
    };
    use crate::retry::system_time_to_unix_secs;

    #[test]
    fn parses_unix_listing_with_files_dirs_symlinks_permissions_and_filters_unsafe() {
        let listing = concat!(
            "total 48\r\n",
            "-rw-r--r-- 1 ftp ftp 4096 Dec 28 02:24 payload.bin\r\n",
            "-r--r--r-- 1 ftp ftp  128 Jan  1  2025 read only.txt\r\n",
            "drwxr-xr-x 2 ftp ftp 4096 May 12 10:30 subdir\r\n",
            "lrwxrwxrwx 1 ftp ftp   11 Dec 28 02:24 alias.bin -> payload.bin\r\n",
            "-rw-r--r-- 1 ftp ftp  999 Dec 28 02:24 ../escape.bin\r\n",
            "-rw-r--r-- 1 ftp ftp  999 Dec 28 02:24 /etc/passwd\r\n",
            "-rw-r--r-- 1 ftp ftp  999 Dec 28 02:24 sub\\evil.bin\r\n",
            "-rw-r--r-- 1 ftp ftp  999 Dec 28 02:24 C:drive.bin\r\n",
            "-rw-r--r-- 1 ftp ftp  999 Dec 28 02:24 ..\r\n",
            "-rw-r--r-- 1 ftp ftp  999 Dec 28 02:24 .\r\n",
            "-rw-r--r-- 1 ftp ftp  111 Dec 28 02:24 payload.bin\r\n",
        );

        let entries = parse_listing(listing.as_bytes());
        assert_eq!(entries.len(), 4);

        assert_eq!(entries[0].entry_type, FtpEntryType::File);
        assert_eq!(entries[0].name, "payload.bin");
        assert_eq!(entries[0].size, Some(4096));
        assert_eq!(entries[0].permissions, Some(0o644));

        assert_eq!(entries[1].entry_type, FtpEntryType::File);
        assert_eq!(entries[1].name, "read only.txt");
        assert_eq!(entries[1].size, Some(128));
        assert_eq!(entries[1].permissions, Some(0o444));

        assert_eq!(entries[2].entry_type, FtpEntryType::Directory);
        assert_eq!(entries[2].name, "subdir");

        assert_eq!(entries[3].entry_type, FtpEntryType::Symlink);
        assert_eq!(entries[3].name, "alias.bin");
        assert_eq!(entries[3].link_target.as_deref(), Some("payload.bin"));
    }

    #[test]
    fn parses_dos_windows_listing_format_and_rejects_traversal() {
        let listing = concat!(
            "12-28-26  02:24AM                 4096 payload.bin\r\n",
            "01-05-2025  11:30PM       <DIR>          docs\r\n",
            "12-28-26  02:24AM                   12 my report.txt\r\n",
            "12-28-26  02:24AM                   99 ..\\escape.bin\r\n",
        );

        let entries = parse_listing(listing.as_bytes());
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].entry_type, FtpEntryType::File);
        assert_eq!(entries[0].name, "payload.bin");
        assert_eq!(entries[0].size, Some(4096));
        assert_eq!(entries[1].entry_type, FtpEntryType::Directory);
        assert_eq!(entries[1].name, "docs");
        assert_eq!(entries[1].size, None);
        assert_eq!(entries[2].name, "my report.txt");
        assert_eq!(entries[2].size, Some(12));
    }

    #[test]
    fn glob_matcher_handles_wildcards_char_classes_and_escapes() {
        assert!(has_glob_wildcard("*.bin"));
        assert!(has_glob_wildcard("file?.txt"));
        assert!(has_glob_wildcard("file[0-9].bin"));
        assert!(!has_glob_wildcard("plain.bin"));
        assert!(!has_glob_wildcard(r"literal\*.bin"));

        assert!(ftp_glob_match("*.bin", "payload.bin"));
        assert!(!ftp_glob_match("*.bin", "readme.txt"));
        assert!(ftp_glob_match("a?c.bin", "abc.bin"));
        assert!(!ftp_glob_match("a?c.bin", "ac.bin"));
        assert!(ftp_glob_match("file[0-9].bin", "file7.bin"));
        assert!(!ftp_glob_match("file[0-9].bin", "fileA.bin"));
        assert!(ftp_glob_match("file[!0-9].bin", "fileA.bin"));
        assert!(!ftp_glob_match("file[!0-9].bin", "file3.bin"));
        assert!(ftp_glob_match(r"star\*.bin", "star*.bin"));
        assert!(!ftp_glob_match(r"star\*.bin", "starXYZ.bin"));
    }

    #[test]
    fn html_index_escapes_script_injection_and_redacts_url_credentials() {
        let listing = concat!(
            "-rw-r--r-- 1 ftp ftp 10 Dec 28 02:24 <img src=x onerror=\"alert(1)\">&'a'.txt\r\n",
            "-rw-r--r-- 1 ftp ftp 10 Dec 28 02:24 <script>alert(1)</script>.txt\r\n",
        );
        let entries = parse_listing(listing.as_bytes());
        // Entry containing `/` (`</script>`) is rejected outright by `is_safe_entry_name`.
        assert_eq!(entries.len(), 1);
        let url = Url::parse("ftp://alice:TopSecret99@127.0.0.1:2121/pub/").unwrap();
        let html = generate_html_index(&url, &entries);

        assert!(!html.contains("TopSecret99"));
        assert!(!html.contains("alice"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&amp;&#39;a&#39;.txt"));
    }

    #[test]
    fn parses_unix_and_iso_timestamps_with_precision_and_year_rollover() {
        let now = utc_datetime_to_system_time(2025, 1, 10, 12, 0, 0).unwrap();
        let listing = concat!(
            "-rw-r--r-- 1 ftp ftp 5 Jan  1  2024 audit.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Dec 28 02:24 prev_year.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Jan 15 08:00 same_month_future.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Jan 11 08:00 tz_ahead_ok.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Jan 05 08:00 cur_year.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Feb 29 12:00 leap_prev.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Dec 28 02:24:59 with_secs.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 2024-06-15 10:30 iso_min.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 2024-06-15 10:30:45 iso_sec.bin\r\n",
        );

        let entries = parse_listing_at(listing.as_bytes(), now);
        assert_eq!(entries.len(), 9);

        let ts_audit = entries[0].parsed_timestamp.unwrap();
        assert_eq!(ts_audit.precision, FtpTimestampPrecision::Day);
        assert_eq!(
            ts_audit.system_time,
            utc_datetime_to_system_time(2024, 1, 1, 0, 0, 0).unwrap()
        );
        assert_eq!(
            ts_audit.upper_bound_secs(),
            system_time_to_unix_secs(ts_audit.system_time) + 86_400
        );
        assert_eq!(
            ts_audit.fast_skip_threshold_secs(),
            ts_audit.upper_bound_secs() + FtpTimestamp::MAX_TZ_OFFSET_SECS
        );

        // Dec 28 when now is 2025-01-10 -> rolls back to 2024-12-28
        let ts_prev = entries[1].parsed_timestamp.unwrap();
        assert_eq!(ts_prev.precision, FtpTimestampPrecision::Minute);
        assert_eq!(
            ts_prev.system_time,
            utc_datetime_to_system_time(2024, 12, 28, 2, 24, 0).unwrap()
        );
        assert_eq!(
            ts_prev.upper_bound_secs(),
            system_time_to_unix_secs(ts_prev.system_time) + 60
        );

        // Same-month future day (Jan 15 > Jan 10 + 1) -> rolls back to 2024-01-15
        assert_eq!(
            entries[2].parsed_timestamp.unwrap().system_time,
            utc_datetime_to_system_time(2024, 1, 15, 8, 0, 0).unwrap()
        );

        // Jan 11 (now_day + 1) -> stays in 2025 (TZ ahead of UTC tolerance)
        assert_eq!(
            entries[3].parsed_timestamp.unwrap().system_time,
            utc_datetime_to_system_time(2025, 1, 11, 8, 0, 0).unwrap()
        );

        // Jan 05 -> stays in 2025
        assert_eq!(
            entries[4].parsed_timestamp.unwrap().system_time,
            utc_datetime_to_system_time(2025, 1, 5, 8, 0, 0).unwrap()
        );

        // Feb 29 when now is 2025-01-10 -> rolls back to leap year 2024-02-29
        assert_eq!(
            entries[5].parsed_timestamp.unwrap().system_time,
            utc_datetime_to_system_time(2024, 2, 29, 12, 0, 0).unwrap()
        );

        // Unix `Mon DD HH:MM:SS` -> Second precision
        let ts_sec = entries[6].parsed_timestamp.unwrap();
        assert_eq!(ts_sec.precision, FtpTimestampPrecision::Second);
        assert_eq!(
            ts_sec.system_time,
            utc_datetime_to_system_time(2024, 12, 28, 2, 24, 59).unwrap()
        );
        assert_eq!(
            ts_sec.upper_bound_secs(),
            system_time_to_unix_secs(ts_sec.system_time) + 1
        );

        // ISO `YYYY-MM-DD HH:MM` & `YYYY-MM-DD HH:MM:SS`
        assert_eq!(
            entries[7].parsed_timestamp,
            Some(FtpTimestamp {
                system_time: utc_datetime_to_system_time(2024, 6, 15, 10, 30, 0).unwrap(),
                precision: FtpTimestampPrecision::Minute,
            })
        );
        assert_eq!(
            entries[8].parsed_timestamp,
            Some(FtpTimestamp {
                system_time: utc_datetime_to_system_time(2024, 6, 15, 10, 30, 45).unwrap(),
                precision: FtpTimestampPrecision::Second,
            })
        );
    }

    #[test]
    fn parses_dos_timestamps_am_pm_y2k_and_iso_variants() {
        let listing = concat!(
            "01-01-00  12:00AM                   10 y2k_midnight.bin\r\n",
            "06-15-24  12:30PM                   20 noon_pm.bin\r\n",
            "12/31/99  11:59PM                   30 pre_y2k.bin\r\n",
            "07-04-70  01:05AM                   40 epoch_70.bin\r\n",
            "03/09/2025 04:45PM                  50 four_digit.bin\r\n",
            "2024-08-20 19:15                    60 dos_iso_24h.bin\r\n",
        );

        let entries = parse_listing(listing.as_bytes());
        assert_eq!(entries.len(), 6);

        assert_eq!(
            entries[0].parsed_timestamp,
            Some(FtpTimestamp {
                system_time: utc_datetime_to_system_time(2000, 1, 1, 0, 0, 0).unwrap(),
                precision: FtpTimestampPrecision::Minute,
            })
        );
        assert_eq!(
            entries[1].parsed_timestamp,
            Some(FtpTimestamp {
                system_time: utc_datetime_to_system_time(2024, 6, 15, 12, 30, 0).unwrap(),
                precision: FtpTimestampPrecision::Minute,
            })
        );
        assert_eq!(
            entries[2].parsed_timestamp,
            Some(FtpTimestamp {
                system_time: utc_datetime_to_system_time(1999, 12, 31, 23, 59, 0).unwrap(),
                precision: FtpTimestampPrecision::Minute,
            })
        );
        assert_eq!(
            entries[3].parsed_timestamp,
            Some(FtpTimestamp {
                system_time: utc_datetime_to_system_time(1970, 7, 4, 1, 5, 0).unwrap(),
                precision: FtpTimestampPrecision::Minute,
            })
        );
        assert_eq!(
            entries[4].parsed_timestamp,
            Some(FtpTimestamp {
                system_time: utc_datetime_to_system_time(2025, 3, 9, 16, 45, 0).unwrap(),
                precision: FtpTimestampPrecision::Minute,
            })
        );
        assert_eq!(
            entries[5].parsed_timestamp,
            Some(FtpTimestamp {
                system_time: utc_datetime_to_system_time(2024, 8, 20, 19, 15, 0).unwrap(),
                precision: FtpTimestampPrecision::Minute,
            })
        );
    }

    #[test]
    fn invalid_dates_preserve_entries_with_none_parsed_timestamp() {
        let now = utc_datetime_to_system_time(2025, 6, 1, 0, 0, 0).unwrap();
        let listing = concat!(
            "-rw-r--r-- 1 ftp ftp 5 Feb 30 2024 feb30.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Feb 29 2023 nonleap.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Jan 00 2024 dayzero.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Jan 32 2024 day32.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Dec 28 25:99 badtime.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 2024-13-45 12:00 badiso.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Foo 99 ???? garbled.bin\r\n",
            "99-99-24  02:24AM                   5 dos99.bin\r\n",
            "13-45-24  01:00PM                   5 dos1345.bin\r\n",
            "01-01-24  00:30AM                   5 dos0am.bin\r\n",
            "01-01-24  13:00PM                   5 dos13pm.bin\r\n",
            "01-01-24  25:00                     5 dos25h.bin\r\n",
        );

        let entries = parse_listing_at(listing.as_bytes(), now);
        assert_eq!(
            entries.len(),
            12,
            "entries with invalid timestamps must NOT be silently dropped"
        );
        for entry in &entries {
            assert_eq!(
                entry.parsed_timestamp, None,
                "invalid date for '{}' must yield parsed_timestamp = None",
                entry.name
            );
            assert_eq!(entry.size, Some(5));
        }
    }

    #[test]
    fn parses_yearless_unix_timestamps_across_month_end_and_year_end_for_utc_plus_servers() {
        // Month-end boundary: now = 2025-01-31 22:00Z, UTC+8 server shows `Feb  1 06:00`
        let now_month_end = utc_datetime_to_system_time(2025, 1, 31, 22, 0, 0).unwrap();
        let listing_month_end = concat!(
            "-rw-r--r-- 1 ftp ftp 5 Feb  1 06:00 next_month_utc_plus.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Feb  2 06:00 too_far_future.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Jan 31 22:00 same_day.bin\r\n",
        );
        let entries_me = parse_listing_at(listing_month_end.as_bytes(), now_month_end);
        assert_eq!(entries_me.len(), 3);
        assert_eq!(
            entries_me[0].parsed_timestamp.unwrap().system_time,
            utc_datetime_to_system_time(2025, 2, 1, 6, 0, 0).unwrap(),
            "month-end +1d tolerance must keep Feb 1 in 2025"
        );
        assert_eq!(
            entries_me[1].parsed_timestamp.unwrap().system_time,
            utc_datetime_to_system_time(2024, 2, 2, 6, 0, 0).unwrap(),
            "Feb 2 exceeds +1d tolerance from Jan 31 and must roll back to 2024"
        );
        assert_eq!(
            entries_me[2].parsed_timestamp.unwrap().system_time,
            utc_datetime_to_system_time(2025, 1, 31, 22, 0, 0).unwrap()
        );

        // Year-end boundary: now = 2025-12-31 22:00Z, UTC+8 server shows `Jan  1 06:00`
        let now_year_end = utc_datetime_to_system_time(2025, 12, 31, 22, 0, 0).unwrap();
        let listing_year_end = concat!(
            "-rw-r--r-- 1 ftp ftp 5 Jan  1 06:00 next_year_utc_plus.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Jan  2 06:00 prev_year_jan2.bin\r\n",
            "-rw-r--r-- 1 ftp ftp 5 Dec 31 20:00 same_year_dec31.bin\r\n",
        );
        let entries_ye = parse_listing_at(listing_year_end.as_bytes(), now_year_end);
        assert_eq!(entries_ye.len(), 3);
        assert_eq!(
            entries_ye[0].parsed_timestamp.unwrap().system_time,
            utc_datetime_to_system_time(2026, 1, 1, 6, 0, 0).unwrap(),
            "year-end +1d tolerance must resolve Jan 1 to 2026"
        );
        assert_eq!(
            entries_ye[1].parsed_timestamp.unwrap().system_time,
            utc_datetime_to_system_time(2025, 1, 2, 6, 0, 0).unwrap(),
            "Jan 2 exceeds +1d tolerance from Dec 31 and must resolve to 2025"
        );
        assert_eq!(
            entries_ye[2].parsed_timestamp.unwrap().system_time,
            utc_datetime_to_system_time(2025, 12, 31, 20, 0, 0).unwrap(),
            "Dec 31 at year-end must stay in 2025"
        );
    }
}
