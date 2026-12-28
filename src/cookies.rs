//! HTTP cookie jar (RFC 6265), Mozilla Public Suffix List (PSL) enforcement,
//! Netscape `cookies.txt` loader/atomic saver, and injectable wall-clock expiration.
//!
//! Security guarantees:
//! - Rejects any explicit `Domain` attribute that is a Public Suffix per the compiled-in
//!   Mozilla Public Suffix List (`psl` crate — including ICANN suffixes like `com`, `co.uk`,
//!   `com.cn`, `org`, `net` and private suffixes like `github.io`), or that fails RFC 6265
//!   domain-boundary matching against the request host.
//! - Enforces `Secure` strictly (`https://` only, never `http://`), RFC 6265 `Path` prefix
//!   boundary matching, `Max-Age` precedence over `Expires`, and deterministic wall-clock
//!   expiration & deletion (`Max-Age <= 0` / past `Expires`).
//! - Redacts all cookie values in `Debug` and `Display` output.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::path::Path;
use std::time::SystemTime;

use http::header::{HeaderMap, SET_COOKIE};
use url::{Host, Url};

use crate::cli::SecretString;
use crate::error::{RwgetError, WgetExitCode};
use crate::output::StagedFile;
use crate::retry::system_time_to_unix_secs;
use crate::url_policy::normalize_host_ascii;

pub use crate::retry::{SystemWallClock, WallClock};

/// Unique storage identity key for a cookie inside [`CookieJar`] (RFC 6265 §5.3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CookieKey {
    domain: String,
    path: String,
    name: String,
}

/// Single HTTP cookie stored in a [`CookieJar`].
///
/// Cookie values are wrapped in [`SecretString`] and are never exposed by `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    value: SecretString,
    /// Lowercase ASCII/punycode domain (without leading `.`).
    pub domain: String,
    /// `true` when scoped only to exact `domain` (no `Domain` attribute or Netscape `FALSE`).
    pub host_only: bool,
    /// Normalized path starting with `/`.
    pub path: String,
    /// `true` when cookie may ONLY be sent over `https://`.
    pub secure: bool,
    /// `true` when marked `HttpOnly` (persisted with `#HttpOnly_` in Netscape format).
    pub http_only: bool,
    /// `true` when cookie has a persistent expiry (`Expires` or positive `Max-Age`).
    pub persistent: bool,
    /// Unix timestamp (seconds) at which this cookie expires (`None` for session cookies).
    pub expires: Option<i64>,
}

impl Cookie {
    /// Returns the raw cookie value for wire `Cookie` header formatting or file saving only.
    pub fn value(&self) -> &str {
        self.value.as_str()
    }

    /// Returns `true` if this cookie is expired at `now_secs` (Unix seconds).
    pub fn is_expired(&self, now_secs: i64) -> bool {
        self.expires.is_some_and(|exp| now_secs >= exp)
    }
}

impl fmt::Debug for Cookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cookie")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .field("domain", &self.domain)
            .field("host_only", &self.host_only)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("persistent", &self.persistent)
            .field("expires", &self.expires)
            .finish()
    }
}

impl fmt::Display for Cookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}=<redacted>; Domain={}; Path={}",
            self.name, self.domain, self.path
        )
    }
}

/// In-memory HTTP cookie jar with PSL validation, expiry tracking, and Netscape I/O.
#[derive(Clone, Default)]
pub struct CookieJar {
    cookies: BTreeMap<CookieKey, Cookie>,
}

impl fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let items: Vec<&Cookie> = self.cookies.values().collect();
        f.debug_struct("CookieJar")
            .field("count", &self.cookies.len())
            .field("cookies", &items)
            .finish()
    }
}

/// Returns `true` if `domain` is a Public Suffix according to the compiled-in Mozilla PSL
/// (or is empty, single-label, malformed, or an IP address), and therefore MUST be rejected
/// as an explicit `Set-Cookie` `Domain` attribute.
pub fn is_public_suffix(domain: &str) -> bool {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.parse::<IpAddr>().is_ok()
    {
        return true;
    }

    let Some(ascii) = normalize_host_ascii(trimmed) else {
        return true;
    };

    // Single-label domains (e.g., `com`, `org`, `localhost`, `invalid`) have no registrable label.
    if !ascii.contains('.') {
        return true;
    }

    // `psl::domain_str` returns `None` iff `ascii` itself IS a public suffix (ICANN or Private,
    // such as `com`, `co.uk`, `com.cn`, `github.io`) or invalid, and `Some(registrable)` when
    // at least one label sits beneath the public suffix (`example.com`, `sub.example.invalid`, etc.).
    psl::domain_str(&ascii).is_none()
}

/// Checks RFC 6265 §5.1.3 domain-matching: `host` equals `cookie_domain` OR `host` is a
/// subdomain of `cookie_domain` on a dot boundary (and `host` is not an IP literal).
pub fn domain_matches(host: &str, cookie_domain: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let d = cookie_domain.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || d.is_empty() {
        return false;
    }
    if h == d {
        return true;
    }
    if h.parse::<IpAddr>().is_ok() || d.parse::<IpAddr>().is_ok() {
        return false;
    }
    if h.len() <= d.len() || !h.ends_with(&d) {
        return false;
    }
    h.as_bytes()[h.len() - d.len() - 1] == b'.'
}

/// Checks RFC 6265 §5.1.4 path-matching (`request_path` matches `cookie_path`).
pub fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    let req = if request_path.is_empty() {
        "/"
    } else {
        request_path
    };
    if req == cookie_path {
        return true;
    }
    if !req.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/') || req.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

/// Computes the RFC 6265 §5.1.4 default cookie path from a request URL path.
pub fn default_cookie_path(request_path: &str) -> String {
    if request_path.is_empty() || !request_path.starts_with('/') {
        return "/".to_string();
    }
    match request_path.rfind('/') {
        None | Some(0) => "/".to_string(),
        Some(idx) => request_path[..idx].to_string(),
    }
}

impl CookieJar {
    /// Creates an empty cookie jar.
    pub fn new() -> Self {
        Self {
            cookies: BTreeMap::new(),
        }
    }

    /// Returns the number of cookies currently stored (including not-yet-purged expired entries).
    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    /// Returns `true` if the jar has no cookies.
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    /// Removes all cookies that are expired at `now`.
    pub fn purge_expired(&mut self, now: SystemTime) {
        let now_secs = system_time_to_unix_secs(now);
        self.cookies.retain(|_, c| !c.is_expired(now_secs));
    }

    /// Processes every `Set-Cookie` header on an HTTP response for `url` at wall-clock time `now`.
    pub fn store_from_headers(&mut self, url: &Url, headers: &HeaderMap, now: SystemTime) {
        for raw_val in headers.get_all(SET_COOKIE) {
            if let Ok(header_str) = raw_val.to_str() {
                self.store_from_header(url, header_str, now);
            }
        }
    }

    /// Parses and stores (or deletes, if expired / `Max-Age <= 0`) a single `Set-Cookie` header.
    ///
    /// Returns `true` if the cookie was accepted (stored or triggered deletion), or `false`
    /// if rejected due to syntax error, PSL violation, or domain mismatch.
    pub fn store_from_header(&mut self, url: &Url, set_cookie: &str, now: SystemTime) -> bool {
        let Some(req_host) = extract_normalized_url_host(url) else {
            return false;
        };
        let req_host_is_ip = req_host.parse::<IpAddr>().is_ok();
        let now_secs = system_time_to_unix_secs(now);

        let mut parts = set_cookie.split(';');
        let Some(name_value) = parts.next() else {
            return false;
        };
        let Some((raw_name, raw_value)) = name_value.split_once('=') else {
            return false;
        };
        let name = raw_name.trim();
        let value = raw_value.trim();
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b';' | b',' | b'='))
        {
            return false;
        }
        if value.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return false;
        }

        let mut domain_attr: Option<String> = None;
        let mut invalid_domain_attr = false;
        let mut path_attr: Option<String> = None;
        let mut max_age_attr: Option<i64> = None;
        let mut expires_attr: Option<i64> = None;
        let mut secure = false;
        let mut http_only = false;

        for raw_attr in parts {
            let attr = raw_attr.trim();
            if attr.is_empty() {
                continue;
            }
            if let Some((k, v)) = attr.split_once('=') {
                let attr_name = k.trim();
                let attr_val = v.trim();
                if attr_name.eq_ignore_ascii_case("domain") {
                    let stripped = attr_val.strip_prefix('.').unwrap_or(attr_val);
                    if stripped.is_empty() || stripped.starts_with('.') {
                        invalid_domain_attr = true;
                    } else if let Some(norm) = normalize_host_ascii(stripped) {
                        domain_attr = Some(norm);
                        invalid_domain_attr = false;
                    } else {
                        invalid_domain_attr = true;
                    }
                } else if attr_name.eq_ignore_ascii_case("path") {
                    if attr_val.starts_with('/') && !attr_val.bytes().any(|b| b < 0x20 || b == 0x7F)
                    {
                        path_attr = Some(attr_val.to_string());
                    }
                } else if attr_name.eq_ignore_ascii_case("max-age") {
                    if let Some(parsed) = parse_max_age(attr_val) {
                        max_age_attr = Some(parsed);
                    }
                } else if attr_name.eq_ignore_ascii_case("expires") {
                    if let Some(ts) = parse_cookie_expires(attr_val) {
                        expires_attr = Some(ts);
                    }
                }
            } else if attr.eq_ignore_ascii_case("secure") {
                secure = true;
            } else if attr.eq_ignore_ascii_case("httponly") {
                http_only = true;
            }
        }

        if invalid_domain_attr {
            return false;
        }

        // Resolve domain & host-only flag with strict PSL and domain-boundary enforcement.
        let (domain, host_only) = match domain_attr {
            None => (req_host, true),
            Some(dom) => {
                if req_host_is_ip {
                    // IP literals may only hold host-only cookies matching their exact address.
                    if dom == req_host {
                        (req_host, true)
                    } else {
                        return false;
                    }
                } else {
                    if is_public_suffix(&dom) {
                        return false;
                    }
                    if !domain_matches(&req_host, &dom) {
                        return false;
                    }
                    (dom, false)
                }
            }
        };

        let path = path_attr.unwrap_or_else(|| default_cookie_path(url.path()));

        // Resolve expiration: Max-Age takes strict precedence over Expires (RFC 6265 §5.3).
        let (persistent, expires) = if let Some(max_age) = max_age_attr {
            if max_age <= 0 {
                (true, Some(i64::MIN))
            } else {
                (true, Some(now_secs.saturating_add(max_age)))
            }
        } else if let Some(exp_ts) = expires_attr {
            (true, Some(exp_ts))
        } else {
            (false, None)
        };

        let key = CookieKey {
            domain: domain.clone(),
            path: path.clone(),
            name: name.to_string(),
        };

        // If already expired (e.g., `Max-Age=0` or past `Expires`), remove any matching cookie.
        if expires.is_some_and(|exp| now_secs >= exp) {
            self.cookies.remove(&key);
            return true;
        }

        let cookie = Cookie {
            name: name.to_string(),
            value: SecretString::new(value),
            domain,
            host_only,
            path,
            secure,
            http_only,
            persistent,
            expires,
        };
        self.cookies.insert(key, cookie);
        true
    }

    /// Formats the `Cookie` request header value for `url` at wall-clock time `now`.
    ///
    /// Returns `None` if no non-expired cookies match `url`'s scheme, host, and path.
    pub fn cookie_header_for(&self, url: &Url, now: SystemTime) -> Option<String> {
        let req_host = extract_normalized_url_host(url)?;
        let is_https = url.scheme() == "https";
        let req_path = url.path();
        let now_secs = system_time_to_unix_secs(now);

        let mut matched: Vec<&Cookie> = self
            .cookies
            .values()
            .filter(|c| {
                if c.is_expired(now_secs) {
                    return false;
                }
                if c.secure && !is_https {
                    return false;
                }
                let dom_ok = if c.host_only {
                    req_host == c.domain
                } else {
                    domain_matches(&req_host, &c.domain)
                };
                if !dom_ok {
                    return false;
                }
                path_matches(req_path, &c.path)
            })
            .collect();

        if matched.is_empty() {
            return None;
        }

        // Order by longest path first (RFC 6265 §5.4), then most specific domain, then name.
        matched.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then_with(|| b.domain.len().cmp(&a.domain.len()))
                .then_with(|| a.name.cmp(&b.name))
        });

        let mut header = String::new();
        for (idx, cookie) in matched.iter().enumerate() {
            if idx > 0 {
                header.push_str("; ");
            }
            header.push_str(&cookie.name);
            header.push('=');
            header.push_str(cookie.value());
        }
        Some(header)
    }

    /// Loads cookies in Netscape `cookies.txt` format (including `#HttpOnly_` lines) from `reader`.
    ///
    /// Expired cookies and domain-wide Public Suffix cookies are skipped automatically.
    pub fn load_from_reader<R: BufRead>(
        &mut self,
        reader: R,
        now: SystemTime,
    ) -> io::Result<usize> {
        let now_secs = system_time_to_unix_secs(now);
        let mut loaded = 0usize;

        for (idx, line_res) in reader.lines().enumerate() {
            let raw_line = line_res?;
            let line = if idx == 0 {
                raw_line.strip_prefix('\u{FEFF}').unwrap_or(&raw_line)
            } else {
                &raw_line
            };
            let line = line.trim_end_matches('\r');
            let trimmed_start = line.trim_start_matches([' ', '\t']);
            if trimmed_start.is_empty() {
                continue;
            }

            let (http_only, body) = if let Some(rest) = trimmed_start.strip_prefix("#HttpOnly_") {
                (true, rest)
            } else if trimmed_start.starts_with('#') {
                continue;
            } else {
                (false, trimmed_start)
            };

            let fields: Vec<&str> = body.splitn(7, '\t').collect();
            if fields.len() != 7 {
                continue;
            }

            let raw_domain_field = fields[0].trim();
            let raw_domain = strip_optional_netscape_port(raw_domain_field);
            let include_subdomains = match fields[1].trim() {
                s if s.eq_ignore_ascii_case("TRUE") => true,
                s if s.eq_ignore_ascii_case("FALSE") => false,
                _ => continue,
            };
            let path = fields[2].trim();
            if !path.starts_with('/') {
                continue;
            }
            let secure = match fields[3].trim() {
                s if s.eq_ignore_ascii_case("TRUE") => true,
                s if s.eq_ignore_ascii_case("FALSE") => false,
                _ => continue,
            };
            let Ok(expiry_num) = fields[4].trim().parse::<i64>() else {
                continue;
            };
            let name = fields[5].trim();
            let value = fields[6];
            if name.is_empty() {
                continue;
            }

            let domain_clean = raw_domain.strip_prefix('.').unwrap_or(raw_domain);
            let Some(domain) = normalize_host_ascii(domain_clean) else {
                continue;
            };

            let host_only = !include_subdomains;
            if !host_only && is_public_suffix(&domain) {
                // Reject poisoned Netscape entries targeting a Public Suffix.
                continue;
            }

            let (persistent, expires) = if expiry_num == 0 {
                (false, None)
            } else {
                if now_secs >= expiry_num {
                    continue;
                }
                (true, Some(expiry_num))
            };

            let key = CookieKey {
                domain: domain.clone(),
                path: path.to_string(),
                name: name.to_string(),
            };
            self.cookies.insert(
                key,
                Cookie {
                    name: name.to_string(),
                    value: SecretString::new(value),
                    domain,
                    host_only,
                    path: path.to_string(),
                    secure,
                    http_only,
                    persistent,
                    expires,
                },
            );
            loaded += 1;
        }

        Ok(loaded)
    }

    /// Loads cookies from a Netscape `cookies.txt` file on disk.
    pub fn load_from_file(&mut self, path: &Path, now: SystemTime) -> Result<usize, RwgetError> {
        let file = fs::File::open(path).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Cannot open cookies file '{}': {err}",
                    path.display()
                ),
            )
        })?;
        self.load_from_reader(BufReader::new(file), now)
            .map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Failed reading cookies file '{}': {err}",
                        path.display()
                    ),
                )
            })
    }

    /// Writes cookies in Netscape `cookies.txt` format to `writer`.
    ///
    /// Expired cookies are always omitted; session cookies (`!persistent`) are omitted
    /// unless `keep_session_cookies` is `true`.
    pub fn save_to_writer<W: Write>(
        &self,
        writer: &mut W,
        keep_session_cookies: bool,
        now: SystemTime,
    ) -> io::Result<()> {
        let now_secs = system_time_to_unix_secs(now);
        writeln!(writer, "# Netscape HTTP Cookie File")?;
        writeln!(writer, "# Generated by rwget. Edit at your own risk.")?;
        writeln!(writer)?;

        for cookie in self.cookies.values() {
            if cookie.is_expired(now_secs) {
                continue;
            }
            if !cookie.persistent && !keep_session_cookies {
                continue;
            }

            if cookie.http_only {
                write!(writer, "#HttpOnly_")?;
            }
            if !cookie.host_only {
                write!(writer, ".")?;
            }
            let include_sub = if cookie.host_only { "FALSE" } else { "TRUE" };
            let secure_flag = if cookie.secure { "TRUE" } else { "FALSE" };
            let expiry = cookie.expires.unwrap_or(0);

            writeln!(
                writer,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                cookie.domain,
                include_sub,
                cookie.path,
                secure_flag,
                expiry,
                cookie.name,
                cookie.value()
            )?;
        }

        writer.flush()
    }

    /// Atomically saves cookies in Netscape format to `path` via a sibling temporary file
    /// and rename so existing cookie files are never left partially written.
    pub fn save_to_file_atomic(
        &self,
        path: &Path,
        keep_session_cookies: bool,
        now: SystemTime,
    ) -> Result<(), RwgetError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut staged = StagedFile::open_private(parent)?;
        self.save_to_writer(&mut staged, keep_session_cookies, now)
            .map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Failed writing cookies file '{}': {err}",
                        path.display()
                    ),
                )
            })?;
        let _ = staged.commit_replace(path)?;
        Ok(())
    }
}

use std::io;

fn extract_normalized_url_host(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(d) if !d.is_empty() => Some(d.trim_end_matches('.').to_ascii_lowercase()),
        Host::Ipv4(v4) => Some(v4.to_string()),
        Host::Ipv6(v6) => Some(v6.to_string()),
        _ => None,
    }
}

fn strip_optional_netscape_port(raw_domain: &str) -> &str {
    // Preserve bare IPv6 addresses (which contain multiple colons).
    if raw_domain.starts_with('[') && raw_domain.ends_with(']') {
        return &raw_domain[1..raw_domain.len() - 1];
    }
    if raw_domain.bytes().filter(|&b| b == b':').count() == 1 {
        if let Some((host, port)) = raw_domain.split_once(':') {
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                return host;
            }
        }
    }
    raw_domain
}

fn parse_max_age(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digits = trimmed.strip_prefix('-').unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match trimmed.parse::<i64>() {
        Ok(v) => Some(v),
        Err(_) => {
            if trimmed.starts_with('-') {
                Some(i64::MIN)
            } else {
                Some(i64::MAX)
            }
        }
    }
}

/// Parses HTTP cookie `Expires` timestamps covering RFC 1123, RFC 850, asctime,
/// and common Netscape `DD-Mon-YYYY HH:MM:SS GMT` (4-digit year with hyphens) formats.
pub fn parse_cookie_expires(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(st) = httpdate::parse_http_date(trimmed) {
        return Some(system_time_to_unix_secs(st));
    }

    // Normalize common real-world Set-Cookie variants:
    // - `UTC` suffix -> `GMT`
    // - `Sun, 06-Nov-1994 08:49:37 GMT` -> `Sun, 06 Nov 1994 08:49:37 GMT`
    // - `06-Nov-2026 08:49:37 GMT` -> `Thu, 06 Nov 2026 08:49:37 GMT` (weekday ignored by parser)
    let mut normalized = trimmed.to_string();
    if let Some(prefix) = normalized.strip_suffix(" UTC") {
        normalized = format!("{prefix} GMT");
    }

    if let Ok(st) = httpdate::parse_http_date(&normalized) {
        return Some(system_time_to_unix_secs(st));
    }

    let tokens: Vec<&str> = normalized.split_ascii_whitespace().collect();
    // Format: `Day, DD-Mon-YYYY HH:MM:SS GMT` (4 tokens) or `DD-Mon-YYYY HH:MM:SS GMT` (3 tokens)
    let (date_tok, time_tok) = if tokens.len() == 4 && tokens[0].ends_with(',') {
        (tokens[1], tokens[2])
    } else if tokens.len() == 3 {
        (tokens[0], tokens[1])
    } else {
        return None;
    };

    parse_dashed_dmy_hms_utc(date_tok, time_tok)
}

fn parse_dashed_dmy_hms_utc(date_tok: &str, time_tok: &str) -> Option<i64> {
    let date_parts: Vec<&str> = date_tok.split('-').collect();
    if date_parts.len() != 3 {
        return None;
    }
    let day: i64 = date_parts[0].parse().ok()?;
    let month: i64 = parse_month_abbr(date_parts[1])?;
    let mut year: i64 = date_parts[2].parse().ok()?;
    if date_parts[2].len() == 2 {
        // RFC 6265 §5.1.1 2-digit year pivot.
        year += if year >= 70 { 1900 } else { 2000 };
    } else if date_parts[2].len() != 4 {
        return None;
    }
    if !(1..=31).contains(&day) || !(1601..=9999).contains(&year) {
        return None;
    }

    let time_parts: Vec<&str> = time_tok.split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let hour: i64 = time_parts[0].parse().ok()?;
    let minute: i64 = time_parts[1].parse().ok()?;
    let second: i64 = time_parts[2].parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return None;
    }

    let days_since_epoch = days_from_civil(year, month, day);
    Some(days_since_epoch * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn parse_month_abbr(raw: &str) -> Option<i64> {
    match raw.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// Howard Hinnant's proleptic Gregorian days-since-1970-01-01 conversion.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::{Duration, UNIX_EPOCH};

    use url::Url;

    use super::{
        default_cookie_path, domain_matches, is_public_suffix, parse_cookie_expires, path_matches,
        CookieJar,
    };

    fn t(secs: u64) -> std::time::SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn psl_rejects_public_suffixes_and_allows_registrable_domains() {
        for forbidden in [
            "com",
            "co.uk",
            "com.cn",
            "org",
            "net",
            "github.io",
            "invalid",
            "localhost",
            "",
            ".",
            "127.0.0.1",
        ] {
            assert!(
                is_public_suffix(forbidden),
                "expected '{forbidden}' to be rejected as a public suffix"
            );
        }

        for allowed in [
            "example.com",
            "sub.example.com",
            "example.co.uk",
            "shop.com.cn",
            "myuser.github.io",
            "example.invalid",
            "sub.example.invalid",
            "xn--fsqu00a.invalid",
        ] {
            assert!(
                !is_public_suffix(allowed),
                "expected '{allowed}' to be accepted as a registrable domain"
            );
        }
    }

    #[test]
    fn domain_and_path_matching_enforce_strict_boundaries() {
        assert!(domain_matches("example.com", "example.com"));
        assert!(domain_matches("sub.example.com", "example.com"));
        assert!(!domain_matches("notexample.com", "example.com"));
        assert!(!domain_matches("example.com", "sub.example.com"));

        assert_eq!(default_cookie_path("/a/b/c.txt"), "/a/b");
        assert_eq!(default_cookie_path("/file.txt"), "/");
        assert_eq!(default_cookie_path("/"), "/");

        assert!(path_matches("/app", "/app"));
        assert!(path_matches("/app/page", "/app"));
        assert!(!path_matches("/application", "/app"));
        assert!(path_matches("/app/page", "/app/"));
        assert!(!path_matches("/app", "/app/"));
    }

    #[test]
    fn set_cookie_enforces_psl_secure_path_expiry_and_max_age_precedence() {
        let mut jar = CookieJar::new();
        let now = t(1_700_000_000);

        // Public Suffix domain cookies are strictly rejected.
        let sub_uk = Url::parse("https://app.co.uk/home").unwrap();
        assert!(!jar.store_from_header(&sub_uk, "bad=1; Domain=co.uk", now));
        assert!(!jar.store_from_header(&sub_uk, "bad=2; Domain=.co.uk", now));

        let gh = Url::parse("https://myuser.github.io/site").unwrap();
        assert!(!jar.store_from_header(&gh, "bad=3; Domain=github.io", now));
        assert!(jar.store_from_header(&gh, "ok=1; Domain=myuser.github.io", now));

        // Domain mismatch rejected.
        let site = Url::parse("https://app.example.invalid/dir/index.html").unwrap();
        assert!(!jar.store_from_header(&site, "bad=4; Domain=other.invalid", now));

        // Host-only cookies work on localhost and IPv4/IPv6 loopback.
        let localhost = Url::parse("http://localhost:8080/one.txt").unwrap();
        assert!(jar.store_from_header(&localhost, "lh=yes", now));
        assert_eq!(
            jar.cookie_header_for(&localhost, now).as_deref(),
            Some("lh=yes")
        );
        let ipv4 = Url::parse("http://127.0.0.1:8080/a").unwrap();
        assert!(jar.store_from_header(&ipv4, "v4=1", now));
        let ipv6 = Url::parse("http://[::1]:8080/a").unwrap();
        assert!(jar.store_from_header(&ipv6, "v6=1", now));
        assert_eq!(jar.cookie_header_for(&ipv4, now).as_deref(), Some("v4=1"));
        assert_eq!(jar.cookie_header_for(&ipv6, now).as_deref(), Some("v6=1"));

        // Secure cookie sent ONLY over HTTPS, never HTTP.
        assert!(jar.store_from_header(
            &site,
            "sec=SecretVal; Domain=.example.invalid; Path=/dir; Secure; Max-Age=60",
            now
        ));
        let https_match = Url::parse("https://api.example.invalid/dir/data").unwrap();
        let http_match = Url::parse("http://api.example.invalid/dir/data").unwrap();
        let https_wrong_path = Url::parse("https://api.example.invalid/dir2/data").unwrap();
        assert_eq!(
            jar.cookie_header_for(&https_match, t(1_700_000_030))
                .as_deref(),
            Some("sec=SecretVal")
        );
        assert_eq!(jar.cookie_header_for(&http_match, t(1_700_000_030)), None);
        assert_eq!(
            jar.cookie_header_for(&https_wrong_path, t(1_700_000_030)),
            None
        );

        // Fake clock expiry.
        assert_eq!(jar.cookie_header_for(&https_match, t(1_700_000_060)), None);

        // Max-Age takes precedence over Expires (even when Expires is in the distant past).
        assert!(jar.store_from_header(
            &site,
            "prec=alive; Path=/; Expires=Sun, 06 Nov 1994 08:49:37 GMT; Max-Age=120",
            now
        ));
        assert_eq!(
            jar.cookie_header_for(&site, t(1_700_000_060)).as_deref(),
            Some("prec=alive")
        );

        // Max-Age=0 deletes existing `prec` cookie immediately (leaving unrelated `sec` until t+60).
        assert!(jar.store_from_header(&site, "prec=; Path=/; Max-Age=0", now));
        assert_eq!(
            jar.cookie_header_for(&site, now).as_deref(),
            Some("sec=SecretVal")
        );
        assert_eq!(jar.cookie_header_for(&site, t(1_700_000_060)), None);

        // Debug & Display redact cookie values.
        let dbg = format!("{jar:?}");
        assert!(!dbg.contains("SecretVal"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn netscape_round_trip_handles_httponly_session_toggle_and_psl_rejection() {
        let now = t(1_700_000_000);
        let mut jar = CookieJar::new();
        let url = Url::parse("https://sub.example.invalid/app/login").unwrap();

        assert!(jar.store_from_header(
            &url,
            "persist=PVal; Domain=example.invalid; Path=/; Secure; HttpOnly; Max-Age=3600",
            now
        ));
        assert!(jar.store_from_header(&url, "sess=SVal; Path=/app", now));

        // Without keep_session_cookies: omits `sess`, keeps `persist` with `#HttpOnly_`.
        let mut buf_no_sess = Vec::new();
        jar.save_to_writer(&mut buf_no_sess, false, now).unwrap();
        let text_no_sess = String::from_utf8(buf_no_sess).unwrap();
        assert!(text_no_sess
            .contains("#HttpOnly_.example.invalid\tTRUE\t/\tTRUE\t1700003600\tpersist\tPVal"));
        assert!(!text_no_sess.contains("sess\tSVal"));

        // With keep_session_cookies: includes `sess` with expiry 0.
        let mut buf_with_sess = Vec::new();
        jar.save_to_writer(&mut buf_with_sess, true, now).unwrap();
        let text_with_sess = String::from_utf8(buf_with_sess).unwrap();
        assert!(text_with_sess.contains("sub.example.invalid\tFALSE\t/app\tFALSE\t0\tsess\tSVal"));

        // Reloading skips PSL-poisoned entries and expired entries while restoring #HttpOnly_ & session.
        let poisoned = format!(
            "{text_with_sess}\
             .co.uk\tTRUE\t/\tFALSE\t1700009999\tevil\t1\n\
             .example.invalid\tTRUE\t/\tFALSE\t1600000000\tstale\t1\n"
        );
        let mut reloaded = CookieJar::new();
        reloaded
            .load_from_reader(Cursor::new(poisoned.as_bytes()), now)
            .unwrap();
        assert_eq!(reloaded.len(), 2);

        let hdr = reloaded
            .cookie_header_for(
                &Url::parse("https://sub.example.invalid/app/data").unwrap(),
                now,
            )
            .unwrap();
        // Longest path `/app` comes before `/`.
        assert_eq!(hdr, "sess=SVal; persist=PVal");
    }

    #[test]
    fn expires_date_parser_supports_rfc1123_rfc850_asctime_and_dashed_4digit_year() {
        assert!(parse_cookie_expires("Sun, 06 Nov 1994 08:49:37 GMT").is_some());
        assert!(parse_cookie_expires("Sunday, 06-Nov-94 08:49:37 GMT").is_some());
        assert!(parse_cookie_expires("Sun Nov  6 08:49:37 1994").is_some());
        assert!(parse_cookie_expires("Wed, 09-Jun-2027 10:18:14 GMT").is_some());
        assert!(parse_cookie_expires("09-Jun-2027 10:18:14 UTC").is_some());
        assert!(parse_cookie_expires("not-a-date").is_none());
    }
}
