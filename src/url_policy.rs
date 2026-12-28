//! IDNA/IRI target URL normalization and RFC 6797 / GNU Wget HSTS policy cache.
//!
//! Responsibilities:
//! - Normalizes internationalized URLs using UTS #46 IDNA (`url` crate) so Unicode
//!   hostnames (`例子.invalid`, `münchen.invalid`) become lowercase ASCII punycode
//!   (`xn--...`) before SOCKS5H (`ATYP=0x03`), HTTP proxy `CONNECT`, TLS SNI/certificate
//!   validation, and `no_proxy` matching see them.
//! - UTF-8 percent-encodes non-ASCII path and query segments on the wire without
//!   double-encoding already escaped `%XX` sequences.
//! - Rejects explicit unsupported schemes (`file://`, `gopher://`, `mailto:...`, NcFTP
//!   shorthand) with [`WgetExitCode::ProtocolError`] (7) before any file or network I/O.
//! - Maintains an RFC 6797 HSTS known-hosts cache compatible with GNU Wget's `.wget-hsts`
//!   format, supporting injectable wall-clock expiration, dirty-only atomic writes,
//!   `includeSubDomains`, `max-age=0` deletion, IP-literal exclusion, and port mapping.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use http::header::HeaderMap;
use url::{Host, Url};

use crate::cli::redact_url_userinfo_text;
use crate::config::Options;
use crate::error::{RwgetError, WgetExitCode};
use crate::output::StagedFile;
use crate::retry::system_time_to_unix_secs;

/// Parses and normalizes a CLI or input-file target URL (`http://`, `https://`, `ftp://`,
/// `ftps://`, or Wget shorthand rewritten to `http://`).
///
/// - When `iri_enabled` is `true` (default), internationalized hostnames are converted to
///   ASCII punycode via UTS #46 IDNA and non-ASCII path/query bytes are UTF-8 percent-encoded
///   (including for `ftps://`, which `url::Url` treats as a non-special scheme).
/// - When `iri_enabled` is `false` (`--no-iri`), non-ASCII hostnames are rejected with
///   [`WgetExitCode::ParseError`] (2).
/// - Explicit unsupported schemes (`file://`, `gopher://`, `mailto:...`, NcFTP
///   `host:path`) fail with [`WgetExitCode::ProtocolError`] (7) before any file writes.
/// - Embedded URL passwords are always redacted in returned error messages.
pub fn normalize_target_url(raw: &OsStr, iri_enabled: bool) -> Result<Url, RwgetError> {
    let raw_str = raw.to_str().ok_or_else(|| {
        RwgetError::new(
            WgetExitCode::ParseError,
            "rwget: target URL is not valid UTF-8",
        )
    })?;

    normalize_target_url_str(raw_str, iri_enabled)
}

/// String variant of [`normalize_target_url`].
pub fn normalize_target_url_str(raw_str: &str, iri_enabled: bool) -> Result<Url, RwgetError> {
    if raw_str.is_empty()
        || raw_str
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
    {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: invalid URL '{}'", redact_url_userinfo_text(raw_str)),
        ));
    }

    let safe_display = redact_url_userinfo_text(raw_str);

    if raw_str.starts_with(':') {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: invalid URL '{safe_display}'"),
        ));
    }

    if let Some((scheme, has_double_slash)) = detect_explicit_scheme(raw_str) {
        let scheme_lower = scheme.to_ascii_lowercase();
        if !matches!(scheme_lower.as_str(), "http" | "https" | "ftp" | "ftps") {
            return Err(RwgetError::new(
                WgetExitCode::ProtocolError,
                format!(
                    "rwget: unsupported URL scheme '{scheme_lower}' in '{safe_display}' (only http, https, ftp, and ftps are supported)"
                ),
            ));
        }
        if !has_double_slash {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: invalid URL '{safe_display}'"),
            ));
        }

        if !iri_enabled && raw_authority_host_is_non_ascii(raw_str) {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!(
                    "rwget: non-ASCII hostname in '{safe_display}' rejected because --no-iri is set"
                ),
            ));
        }

        if scheme_lower == "ftps" {
            return normalize_ftps_url(raw_str, &safe_display);
        }

        let parsed = Url::parse(raw_str).map_err(|_| {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: invalid URL '{safe_display}'"),
            )
        })?;
        validate_parsed_target_host(&parsed, &safe_display)?;
        return Ok(parsed);
    }

    // Check for NcFTP-style `host:path` shorthand (where `:` is NOT followed by digits up to `/` or end).
    if is_ncftp_shorthand(raw_str) {
        return Err(RwgetError::new(
            WgetExitCode::ProtocolError,
            format!(
                "rwget: unsupported URL scheme 'ftp' in '{safe_display}' (only http, https, ftp, and ftps are supported)"
            ),
        ));
    }

    let rewritten = format!("http://{raw_str}");
    if !iri_enabled && raw_authority_host_is_non_ascii(&rewritten) {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!(
                "rwget: non-ASCII hostname in '{safe_display}' rejected because --no-iri is set"
            ),
        ));
    }

    let parsed = Url::parse(&rewritten).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: invalid URL '{safe_display}'"),
        )
    })?;
    validate_parsed_target_host(&parsed, &safe_display)?;
    Ok(parsed)
}

/// Normalizes a domain or host string to lowercase ASCII (converting Unicode IDN labels
/// to punycode `xn--...` via UTS #46). Returns `None` if the host is empty or invalid.
pub fn normalize_host_ascii(raw_host: &str) -> Option<String> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(ip) = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .parse::<IpAddr>()
    {
        return Some(ip.to_string());
    }

    match Host::parse(trimmed).ok()? {
        Host::Domain(domain) => {
            if domain.is_empty() {
                None
            } else {
                Some(domain.to_ascii_lowercase())
            }
        }
        Host::Ipv4(v4) => Some(v4.to_string()),
        Host::Ipv6(v6) => Some(v6.to_string()),
    }
}

fn validate_parsed_target_host(url: &Url, safe_display: &str) -> Result<(), RwgetError> {
    if url.host_str().is_none_or(str::is_empty) {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: invalid URL '{safe_display}': missing host"),
        ));
    }
    Ok(())
}

/// Normalizes an `ftps://` URL using special-scheme (`ftp://`) parsing so `ftps://`
/// receives full UTS #46 IDNA punycode host normalization, IPv4/IPv6 validation,
/// UTF-8 path percent-encoding, and explicit `:21` port preservation despite `url::Url`
/// treating `ftps` as a non-special WHATWG scheme.
fn normalize_ftps_url(raw_str: &str, safe_display: &str) -> Result<Url, RwgetError> {
    let Some((_, rest)) = raw_str.split_once("://") else {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: invalid URL '{safe_display}'"),
        ));
    };

    let explicit_port = raw_explicit_port(raw_str);
    let ftp_equiv = format!("ftp://{rest}");
    let ftp_parsed = Url::parse(&ftp_equiv).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: invalid URL '{safe_display}'"),
        )
    })?;
    validate_parsed_target_host(&ftp_parsed, safe_display)?;

    let normalized_host = match ftp_parsed.host() {
        Some(Host::Domain(d)) => normalize_host_ascii(d).ok_or_else(|| {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: invalid URL '{safe_display}': invalid host"),
            )
        })?,
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => format!("[{v6}]"),
        None => {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: invalid URL '{safe_display}': missing host"),
            ));
        }
    };

    let mut rebuilt = String::from("ftps://");
    let has_userinfo = !ftp_parsed.username().is_empty() || ftp_parsed.password().is_some();
    if has_userinfo {
        rebuilt.push_str(ftp_parsed.username());
        if let Some(pass) = ftp_parsed.password() {
            rebuilt.push(':');
            rebuilt.push_str(pass);
        }
        rebuilt.push('@');
    }
    rebuilt.push_str(&normalized_host);
    if let Some(port) = ftp_parsed.port().or(explicit_port) {
        rebuilt.push(':');
        rebuilt.push_str(&port.to_string());
    }
    rebuilt.push_str(ftp_parsed.path());
    if let Some(query) = ftp_parsed.query() {
        rebuilt.push('?');
        rebuilt.push_str(query);
    }
    if let Some(fragment) = ftp_parsed.fragment() {
        rebuilt.push('#');
        rebuilt.push_str(fragment);
    }

    let parsed = Url::parse(&rebuilt).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: invalid URL '{safe_display}'"),
        )
    })?;
    validate_parsed_target_host(&parsed, safe_display)?;
    Ok(parsed)
}

fn raw_explicit_port(url_with_scheme: &str) -> Option<u16> {
    let (_, after_scheme) = url_with_scheme.split_once("://")?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if let Some(rest) = host_port.strip_prefix('[') {
        let (_, after_bracket) = rest.split_once(']')?;
        let port_str = after_bracket.strip_prefix(':')?;
        port_str.parse::<u16>().ok()
    } else {
        let (_, port_str) = host_port.rsplit_once(':')?;
        port_str.parse::<u16>().ok()
    }
}

fn raw_authority_host_is_non_ascii(url_with_scheme: &str) -> bool {
    let Some((_, after_scheme)) = url_with_scheme.split_once("://") else {
        return false;
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    !host_port.is_ascii()
}

/// Detects an explicit RFC 3986 scheme prefix (`scheme://...` or `scheme:...` when not `host:port`).
fn detect_explicit_scheme(s: &str) -> Option<(&str, bool)> {
    let colon_idx = s.find(':')?;
    if colon_idx == 0 {
        return None;
    }
    let prefix = &s[..colon_idx];
    let mut chars = prefix.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }

    let rest = &s[colon_idx + 1..];
    if rest.starts_with("//") {
        return Some((prefix, true));
    }

    if is_port_suffix(rest) {
        return None;
    }

    if prefix.contains('.') {
        return None;
    }

    Some((prefix, false))
}

fn is_ncftp_shorthand(s: &str) -> bool {
    if s.starts_with('[') {
        return false;
    }
    let before_slash = s.split('/').next().unwrap_or(s);
    if let Some((_, after_colon)) = before_slash.split_once(':') {
        return !is_port_suffix(after_colon);
    }
    false
}

fn is_port_suffix(rest: &str) -> bool {
    let port_part = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit())
}

// ===========================================================================
// RFC 6797 / GNU Wget HSTS Policy Store
// ===========================================================================

/// Single Known HSTS Host policy entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HstsEntry {
    /// Unix timestamp (seconds) when this policy was recorded.
    pub created: i64,
    /// Relative TTL in seconds from `created`.
    pub max_age: u64,
    /// Whether subdomains of this host are also covered (`includeSubDomains`).
    pub include_subdomains: bool,
}

impl HstsEntry {
    /// Returns `true` if this entry is expired at wall-clock time `now_secs`.
    pub fn is_expired(&self, now_secs: i64) -> bool {
        let max_age_i64 = i64::try_from(self.max_age).unwrap_or(i64::MAX);
        let expires_at = self.created.saturating_add(max_age_i64);
        now_secs >= expires_at
    }
}

/// Key identifying a Known HSTS Host matching C Wget `src/hsts.c`:
/// `(lowercase ASCII host, explicit_port)` where `explicit_port == 0` denotes default
/// ports (`80` for HTTP, `443` for HTTPS).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct HstsKey {
    host: String,
    explicit_port: u16,
}

/// In-memory and `.wget-hsts`-backed HSTS policy store.
///
/// Tracks a `dirty` flag so the backing file is NEVER created or rewritten unless
/// entries were actually added, updated, deleted, or expired during the session.
#[derive(Debug, Clone, Default)]
pub struct HstsStore {
    entries: BTreeMap<HstsKey, HstsEntry>,
    dirty: bool,
}

impl HstsStore {
    /// Creates an empty, clean (`dirty == false`) HSTS store.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            dirty: false,
        }
    }

    /// Returns `true` if the store has been modified since creation or loading.
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Returns the number of entries currently in the store.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the store contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Loads an existing `.wget-hsts` file if present; missing or unreadable files
    /// return an empty clean store (matching C Wget `hsts_store_open`).
    pub fn load_from_file(path: &Path) -> Self {
        let Ok(content) = fs::read_to_string(path) else {
            return Self::new();
        };
        Self::parse_database(&content)
    }

    /// Parses a `.wget-hsts` text database into a clean (`dirty == false`) store.
    pub fn parse_database(content: &str) -> Self {
        let mut store = Self::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line = if idx == 0 {
                raw_line.strip_prefix('\u{FEFF}').unwrap_or(raw_line)
            } else {
                raw_line
            };
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_ascii_whitespace().collect();
            if parts.len() != 5 {
                continue;
            }
            let Some(host) = normalize_hsts_domain(parts[0]) else {
                continue;
            };
            let Ok(raw_port) = parts[1].parse::<u16>() else {
                continue;
            };
            let Ok(incl_raw) = parts[2].parse::<u8>() else {
                continue;
            };
            let Ok(created) = parts[3].parse::<i64>() else {
                continue;
            };
            let Ok(max_age) = parts[4].parse::<u64>() else {
                continue;
            };
            if max_age == 0 {
                continue;
            }
            let explicit_port = if raw_port == 443 { 0 } else { raw_port };
            store.entries.insert(
                HstsKey {
                    host,
                    explicit_port,
                },
                HstsEntry {
                    created,
                    max_age,
                    include_subdomains: incl_raw != 0,
                },
            );
        }
        store
    }

    /// Processes a `Strict-Transport-Security` header from an HTTP response.
    ///
    /// Enforces RFC 6797 security boundaries:
    /// - Ignored unless `url.scheme() == "https"` and `tls_verified` is `true`.
    /// - Ignored for IPv4/IPv6 literal hosts.
    /// - `max-age=0` removes an existing congruent entry and marks `dirty = true`.
    /// - `max-age > 0` creates or updates the entry and marks `dirty = true`.
    ///
    /// Returns `true` if the store state changed.
    pub fn observe_response(
        &mut self,
        url: &Url,
        headers: &HeaderMap,
        tls_verified: bool,
        now: SystemTime,
    ) -> bool {
        if url.scheme() != "https" || !tls_verified {
            return false;
        }
        let Some(Host::Domain(raw_host)) = url.host() else {
            return false;
        };
        let Some(host) = normalize_hsts_domain(raw_host) else {
            return false;
        };

        // RFC 6797 §8.1: process only the first Strict-Transport-Security header.
        let Some(raw_val) = headers.get("strict-transport-security") else {
            return false;
        };
        let Ok(val_str) = raw_val.to_str() else {
            return false;
        };
        let Some((max_age, include_subdomains)) = parse_sts_header(val_str) else {
            return false;
        };

        let explicit_port = make_explicit_port("https", url.port());
        let key = HstsKey {
            host,
            explicit_port,
        };

        if max_age == 0 {
            if self.entries.remove(&key).is_some() {
                self.dirty = true;
                return true;
            }
            return false;
        }

        let created = system_time_to_unix_secs(now);
        let new_entry = HstsEntry {
            created,
            max_age,
            include_subdomains,
        };
        self.entries.insert(key, new_entry);
        self.dirty = true;
        true
    }

    /// Rewrites an `http://` URL to `https://` if it matches an active HSTS policy
    /// (congruent host or superdomain with `includeSubDomains`).
    ///
    /// Expired matching entries are purged and mark the store `dirty = true`.
    /// Port handling matches C Wget `src/hsts.c`: port `80` / default maps to HTTPS
    /// default (`443`), while an explicit non-80 port is preserved.
    pub fn upgrade_url(&mut self, url: &mut Url, now: SystemTime) -> bool {
        if url.scheme() != "http" {
            return false;
        }
        let Some(Host::Domain(raw_host)) = url.host() else {
            return false;
        };
        let Some(host) = normalize_hsts_domain(raw_host) else {
            return false;
        };

        let explicit_port = make_explicit_port("http", url.port());
        let now_secs = system_time_to_unix_secs(now);

        // 1. Congruent (exact host) match.
        let exact_key = HstsKey {
            host: host.clone(),
            explicit_port,
        };
        if let Some(entry) = self.entries.get(&exact_key).cloned() {
            if entry.is_expired(now_secs) {
                self.entries.remove(&exact_key);
                self.dirty = true;
            } else {
                rewrite_http_url_to_https(url);
                return true;
            }
        }

        // 2. Superdomain match (requires `include_subdomains == true`).
        //    Walk parent domains containing at least one dot (matching C Wget `hsts.c`).
        let mut cursor = host.as_str();
        while let Some(dot_idx) = cursor.find('.') {
            let parent = &cursor[dot_idx + 1..];
            if !parent.contains('.') {
                break;
            }
            let parent_key = HstsKey {
                host: parent.to_string(),
                explicit_port,
            };
            if let Some(entry) = self.entries.get(&parent_key).cloned() {
                if entry.is_expired(now_secs) {
                    self.entries.remove(&parent_key);
                    self.dirty = true;
                } else if entry.include_subdomains {
                    rewrite_http_url_to_https(url);
                    return true;
                } else {
                    // Nearest superdomain matched without includeSubDomains.
                    break;
                }
            }
            cursor = parent;
        }

        false
    }

    /// Serializes live (non-expired) HSTS entries in GNU Wget `.wget-hsts` tab-separated format.
    pub fn serialize(&self, now: SystemTime) -> String {
        let now_secs = system_time_to_unix_secs(now);
        let mut out = String::from(
            "# HSTS 1.0 Known Hosts database for rwget.\n\
             # Edit at your own risk.\n\
             # <hostname>\t<port>\t<incl. subdomains>\t<created>\t<max-age>\n",
        );
        for (key, entry) in &self.entries {
            if entry.is_expired(now_secs) {
                continue;
            }
            let incl = u8::from(entry.include_subdomains);
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                key.host, key.explicit_port, incl, entry.created, entry.max_age
            ));
        }
        out
    }

    /// Atomically writes the HSTS database to `path` using a sibling temporary file and rename.
    pub fn save_to_file_atomic(&self, path: &Path, now: SystemTime) -> Result<(), RwgetError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut staged = StagedFile::open_private(parent)?;
        let content = self.serialize(now);
        staged.write_all(content.as_bytes()).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: failed writing HSTS database '{}': {err}",
                    path.display()
                ),
            )
        })?;
        let _ = staged.commit_replace(path)?;
        Ok(())
    }
}

/// Resolves the HSTS database file path from `options` and `cwd`.
///
/// Precedence matches C Wget `src/main.c::get_hsts_database`:
/// 1. Explicit `--hsts-file=FILE` / `.wgetrc` `hsts_file` (resolved against `cwd`),
/// 2. `<home_dir>\.wget-hsts` when `options.home_dir` is available,
/// 3. `None` (in-memory only) when neither is available.
pub fn resolve_hsts_file_path(options: &Options, cwd: &Path) -> Option<PathBuf> {
    if !options.hsts {
        return None;
    }
    if let Some(explicit) = options
        .hsts_file
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        if explicit.is_absolute() || cwd.as_os_str().is_empty() {
            return Some(explicit.to_path_buf());
        }
        return Some(cwd.join(explicit));
    }
    options.home_dir.as_ref().map(|dir| dir.join(".wget-hsts"))
}

/// Parses an RFC 6797 `Strict-Transport-Security` header value into `(max_age, include_subdomains)`.
pub fn parse_sts_header(raw: &str) -> Option<(u64, bool)> {
    let mut max_age: Option<u64> = None;
    let mut include_subdomains = false;

    for part in raw.split(';') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((raw_name, raw_val)) = token.split_once('=') {
            let name = raw_name.trim();
            let val = raw_val.trim();
            if name.eq_ignore_ascii_case("max-age") {
                if max_age.is_some() {
                    // RFC 6797 §6.1: duplicate max-age invalidates the header.
                    return None;
                }
                let unquoted = val
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(val);
                if unquoted.is_empty() || !unquoted.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let parsed = unquoted.parse::<u64>().ok()?;
                max_age = Some(parsed);
            } else if name.eq_ignore_ascii_case("includesubdomains") {
                // RFC 6797 §6.1.2: includeSubDomains is valueless; a value makes it invalid.
                return None;
            }
        } else if token.eq_ignore_ascii_case("includesubdomains") {
            include_subdomains = true;
        }
    }

    max_age.map(|age| (age, include_subdomains))
}

fn normalize_hsts_domain(raw_host: &str) -> Option<String> {
    let trimmed = raw_host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .parse::<IpAddr>()
        .is_ok()
    {
        return None;
    }
    match Host::parse(trimmed).ok()? {
        Host::Domain(d) if !d.is_empty() => Some(d.to_ascii_lowercase()),
        _ => None,
    }
}

fn make_explicit_port(scheme: &str, port: Option<u16>) -> u16 {
    match (scheme, port) {
        ("https", None | Some(443)) => 0,
        ("http", None | Some(80)) => 0,
        (_, Some(p)) => p,
        (_, None) => 0,
    }
}

fn rewrite_http_url_to_https(url: &mut Url) {
    let orig_port = url.port();
    let _ = url.set_scheme("https");
    if orig_port == Some(80) {
        let _ = url.set_port(None);
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::time::{Duration, UNIX_EPOCH};

    use http::header::{HeaderMap, HeaderName, HeaderValue};
    use url::Url;

    use super::{normalize_host_ascii, normalize_target_url, parse_sts_header, HstsStore};
    use crate::error::WgetExitCode;

    fn t(secs: u64) -> std::time::SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn idna_and_unicode_path_normalization_produces_punycode_and_utf8_percent_encoding() {
        let u1 =
            normalize_target_url(OsStr::new("http://例子.invalid/中文/测试.bin"), true).unwrap();
        assert_eq!(u1.host_str(), Some("xn--fsqu00a.invalid"));
        assert_eq!(u1.path(), "/%E4%B8%AD%E6%96%87/%E6%B5%8B%E8%AF%95.bin");

        let u2 = normalize_target_url(OsStr::new("https://münchen.invalid:8443/文件.bin"), true)
            .unwrap();
        assert_eq!(u2.host_str(), Some("xn--mnchen-3ya.invalid"));
        assert_eq!(u2.port(), Some(8443));
        assert_eq!(u2.path(), "/%E6%96%87%E4%BB%B6.bin");

        // C Wget Test-idn-cmd-utf8.px sample: 今日は.日本 -> xn--v9ju72g90p.xn--wgv71a
        let u3 = normalize_target_url(OsStr::new("今日は.日本/index.html"), true).unwrap();
        assert_eq!(u3.scheme(), "http");
        assert_eq!(u3.host_str(), Some("xn--v9ju72g90p.xn--wgv71a"));

        // Existing %XX escapes must not be double-encoded.
        let u4 = normalize_target_url(
            OsStr::new("http://example.invalid/a%20b/%E6%B5%8B.bin"),
            true,
        )
        .unwrap();
        assert_eq!(u4.path(), "/a%20b/%E6%B5%8B.bin");

        // FTP and FTPS URLs normalize IDN hosts and UTF-8 paths cleanly (including non-special `ftps`).
        let u_ftp = normalize_target_url(OsStr::new("ftp://例子.invalid:2121/中文/测试.bin"), true)
            .unwrap();
        assert_eq!(u_ftp.scheme(), "ftp");
        assert_eq!(u_ftp.host_str(), Some("xn--fsqu00a.invalid"));
        assert_eq!(u_ftp.port(), Some(2121));
        assert_eq!(u_ftp.path(), "/%E4%B8%AD%E6%96%87/%E6%B5%8B%E8%AF%95.bin");

        let u_ftps = normalize_target_url(
            OsStr::new("ftps://alice:s3cr3t@例子.invalid:21/中文/测试.bin"),
            true,
        )
        .unwrap();
        assert_eq!(u_ftps.scheme(), "ftps");
        assert_eq!(u_ftps.username(), "alice");
        assert_eq!(u_ftps.password(), Some("s3cr3t"));
        assert_eq!(u_ftps.host_str(), Some("xn--fsqu00a.invalid"));
        assert_eq!(u_ftps.port(), Some(21));
        assert_eq!(u_ftps.path(), "/%E4%B8%AD%E6%96%87/%E6%B5%8B%E8%AF%95.bin");

        let u_ftps_v6 =
            normalize_target_url(OsStr::new("ftps://[::1]:990/pub/file.bin"), true).unwrap();
        assert_eq!(u_ftps_v6.scheme(), "ftps");
        assert_eq!(u_ftps_v6.host_str(), Some("[::1]"));
        assert_eq!(u_ftps_v6.port(), Some(990));

        // --no-iri rejects non-ASCII hostnames for http, ftp, and ftps.
        for non_ascii in [
            "http://例子.invalid/a",
            "ftp://例子.invalid/a",
            "ftps://例子.invalid/a",
        ] {
            let err = normalize_target_url(OsStr::new(non_ascii), false).unwrap_err();
            assert_eq!(err.exit_code(), WgetExitCode::ParseError);
        }

        // Unsupported schemes fail with ProtocolError (7).
        for bad in [
            "file:///C:/a",
            "gopher://host/1",
            "mailto:user@example.invalid",
        ] {
            let err = normalize_target_url(OsStr::new(bad), true).unwrap_err();
            assert_eq!(err.exit_code(), WgetExitCode::ProtocolError);
        }

        assert_eq!(
            normalize_host_ascii("例子.invalid").as_deref(),
            Some("xn--fsqu00a.invalid")
        );
    }

    #[test]
    fn sts_header_parsing_handles_valid_and_invalid_directives() {
        assert_eq!(parse_sts_header("max-age=3600"), Some((3600, false)));
        assert_eq!(
            parse_sts_header("MAX-AGE=\"86400\"; IncludeSubDomains; preload"),
            Some((86400, true))
        );
        assert_eq!(parse_sts_header("max-age=0"), Some((0, false)));
        assert_eq!(parse_sts_header("includeSubDomains"), None);
        assert_eq!(parse_sts_header("max-age=-10"), None);
        assert_eq!(parse_sts_header("max-age=10; max-age=20"), None);
        assert_eq!(parse_sts_header("max-age=10; includeSubDomains=1"), None);
    }

    #[test]
    fn hsts_store_upgrades_subdomains_handles_ports_expiry_deletion_and_ip_exclusion() {
        let mut store = HstsStore::new();
        assert!(!store.is_dirty());

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=60; includeSubDomains"),
        );

        // Ignored over HTTP and for IP literals and unverified TLS.
        assert!(!store.observe_response(
            &Url::parse("http://hsts.invalid/").unwrap(),
            &hdrs,
            true,
            t(1000)
        ));
        assert!(!store.observe_response(
            &Url::parse("https://127.0.0.1:8443/").unwrap(),
            &hdrs,
            true,
            t(1000)
        ));
        assert!(!store.observe_response(
            &Url::parse("https://hsts.invalid/").unwrap(),
            &hdrs,
            false,
            t(1000)
        ));
        assert!(!store.is_dirty());

        // Valid HTTPS response on default port 443.
        assert!(store.observe_response(
            &Url::parse("https://hsts.invalid/login").unwrap(),
            &hdrs,
            true,
            t(1000)
        ));
        assert!(store.is_dirty());

        // Upgrades exact host & subdomain (port 80 -> default 443).
        let mut u_exact = Url::parse("http://hsts.invalid:80/page").unwrap();
        assert!(store.upgrade_url(&mut u_exact, t(1030)));
        assert_eq!(u_exact.as_str(), "https://hsts.invalid/page");

        let mut u_sub = Url::parse("http://sub.hsts.invalid/page").unwrap();
        assert!(store.upgrade_url(&mut u_sub, t(1030)));
        assert_eq!(u_sub.as_str(), "https://sub.hsts.invalid/page");

        // Explicit non-default port preserved on custom-port HSTS entry.
        let mut custom_hdrs = HeaderMap::new();
        custom_hdrs.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=120"),
        );
        assert!(store.observe_response(
            &Url::parse("https://alt.invalid:8443/").unwrap(),
            &custom_hdrs,
            true,
            t(1000)
        ));
        let mut u_alt = Url::parse("http://alt.invalid:8443/data").unwrap();
        assert!(store.upgrade_url(&mut u_alt, t(1050)));
        assert_eq!(u_alt.as_str(), "https://alt.invalid:8443/data");

        // Subdomain NOT upgraded when includeSubDomains is false.
        let mut u_alt_sub = Url::parse("http://a.alt.invalid:8443/data").unwrap();
        assert!(!store.upgrade_url(&mut u_alt_sub, t(1050)));
        assert_eq!(u_alt_sub.scheme(), "http");

        // Fake-clock expiration purges entry.
        let mut u_expired = Url::parse("http://hsts.invalid/after").unwrap();
        assert!(!store.upgrade_url(&mut u_expired, t(1060)));
        assert_eq!(u_expired.scheme(), "http");

        // max-age=0 deletes active entry.
        let mut del_hdrs = HeaderMap::new();
        del_hdrs.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=0"),
        );
        assert!(store.observe_response(
            &Url::parse("https://alt.invalid:8443/").unwrap(),
            &del_hdrs,
            true,
            t(1055)
        ));
        let mut u_alt2 = Url::parse("http://alt.invalid:8443/after-del").unwrap();
        assert!(!store.upgrade_url(&mut u_alt2, t(1056)));
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn hsts_database_round_trips_serialization() {
        let mut store = HstsStore::new();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=500; includeSubDomains"),
        );
        store.observe_response(
            &Url::parse("https://example.invalid/").unwrap(),
            &hdrs,
            true,
            t(2000),
        );

        let serialized = store.serialize(t(2100));
        let reloaded = HstsStore::parse_database(&serialized);
        assert!(!reloaded.is_dirty());
        assert_eq!(reloaded.len(), 1);

        let mut test_url = Url::parse("http://sub.example.invalid/x").unwrap();
        let mut reloaded_mut = reloaded;
        assert!(reloaded_mut.upgrade_url(&mut test_url, t(2200)));
        assert_eq!(test_url.as_str(), "https://sub.example.invalid/x");
    }
}
