//! Explicit per-hop proxy routing types and resolution with credential-safe formatting.

use std::ffi::OsStr;
use std::fmt;
use std::net::Ipv6Addr;

use url::{Host, Url};

use crate::cli::redact_url_userinfo_text;
use crate::config::Options;
use crate::error::{RwgetError, WgetExitCode};

/// Supported proxy protocol schemes for HTTP/HTTPS and SOCKS5 hops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyScheme {
    /// Plaintext HTTP proxy (`http://`).
    Http,
    /// TLS-protected HTTP proxy (`https://`).
    Https,
    /// SOCKS5 proxy with local DNS resolution (`socks5://`).
    Socks5,
    /// SOCKS5 proxy with remote hostname resolution (`socks5h://`).
    Socks5h,
}

impl ProxyScheme {
    /// Returns the lowercase canonical scheme name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
        }
    }

    /// Returns the default TCP port for this proxy scheme.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
            Self::Socks5 | Self::Socks5h => 1080,
        }
    }
}

impl fmt::Display for ProxyScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Proxy authentication credentials whose password is never exposed in `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProxyCredentials {
    username: String,
    password: String,
}

impl ProxyCredentials {
    /// Constructs a new username/password credential pair.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }

    /// Returns the proxy username.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Returns the proxy password for wire authentication only.
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Concrete proxy endpoint (scheme, host, port, and optional redacted credentials).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProxyEndpoint {
    scheme: ProxyScheme,
    host: String,
    port: u16,
    credentials: Option<ProxyCredentials>,
}

impl ProxyEndpoint {
    /// Creates a proxy endpoint without authentication credentials.
    pub fn new(scheme: ProxyScheme, host: impl Into<String>, port: u16) -> Self {
        Self {
            scheme,
            host: host.into(),
            port,
            credentials: None,
        }
    }

    /// Attaches username/password authentication credentials to this endpoint.
    pub fn with_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.credentials = Some(ProxyCredentials::new(username, password));
        self
    }

    /// Replaces optional credentials on this endpoint.
    pub fn with_optional_credentials(mut self, credentials: Option<ProxyCredentials>) -> Self {
        self.credentials = credentials;
        self
    }

    /// Returns the proxy protocol scheme.
    pub const fn scheme(&self) -> ProxyScheme {
        self.scheme
    }

    /// Returns the proxy host name or IP address.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the proxy TCP port.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns optional proxy authentication credentials.
    pub fn credentials(&self) -> Option<&ProxyCredentials> {
        self.credentials.as_ref()
    }

    /// Formats the host suitable for URI authority placement (bracketing bare IPv6 literals).
    pub fn formatted_host(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') && !self.host.ends_with(']') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }
}

impl fmt::Display for ProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.credentials.is_some() {
            write!(
                f,
                "{}://<redacted>@{}:{}",
                self.scheme,
                self.formatted_host(),
                self.port
            )
        } else {
            write!(
                f,
                "{}://{}:{}",
                self.scheme,
                self.formatted_host(),
                self.port
            )
        }
    }
}

/// Explicit routing decision for a single transport hop.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProxyRoute {
    /// Connect directly to the destination origin without any proxy.
    Direct,
    /// Connect via an HTTP or HTTPS proxy (`CONNECT` tunnel for HTTPS origins).
    Http(ProxyEndpoint),
    /// Connect via a SOCKS5 proxy.
    ///
    /// When `resolve_remotely` is `true` (`socks5h://`), the destination hostname
    /// is sent to the proxy (`ATYP=0x03`) without local DNS resolution of the target.
    /// When `false` (`socks5://`), the destination hostname is resolved locally first.
    Socks5 {
        endpoint: ProxyEndpoint,
        resolve_remotely: bool,
    },
}

impl ProxyRoute {
    /// Creates an HTTP/HTTPS proxy route.
    pub fn http(endpoint: ProxyEndpoint) -> Self {
        Self::Http(endpoint)
    }

    /// Creates a SOCKS5 route with local target DNS resolution (`socks5://`).
    pub fn socks5(endpoint: ProxyEndpoint) -> Self {
        Self::Socks5 {
            endpoint,
            resolve_remotely: false,
        }
    }

    /// Creates a SOCKS5H route with remote proxy DNS resolution (`socks5h://`).
    pub fn socks5h(endpoint: ProxyEndpoint) -> Self {
        Self::Socks5 {
            endpoint,
            resolve_remotely: true,
        }
    }

    /// Converts this route into an explicit `reqwest::Proxy` (or `None` for `Direct`).
    pub(crate) fn to_reqwest_proxy(&self) -> Result<Option<reqwest::Proxy>, RwgetError> {
        match self {
            Self::Direct => Ok(None),
            Self::Http(endpoint) => {
                validate_endpoint_host(endpoint)?;
                let scheme = match endpoint.scheme() {
                    ProxyScheme::Http => "http",
                    ProxyScheme::Https => "https",
                    other => {
                        return Err(RwgetError::new(
                            WgetExitCode::ParseError,
                            format!("incompatible proxy scheme '{other}' for HTTP proxy route"),
                        ));
                    }
                };
                build_reqwest_proxy(scheme, endpoint).map(Some)
            }
            Self::Socks5 {
                endpoint,
                resolve_remotely,
            } => {
                validate_endpoint_host(endpoint)?;
                let scheme = if *resolve_remotely {
                    "socks5h"
                } else {
                    "socks5"
                };
                build_reqwest_proxy(scheme, endpoint).map(Some)
            }
        }
    }
}

impl fmt::Display for ProxyRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => f.write_str("direct"),
            Self::Http(endpoint) => write!(f, "http-proxy({endpoint})"),
            Self::Socks5 {
                endpoint,
                resolve_remotely: true,
            } => write!(f, "socks5h({endpoint})"),
            Self::Socks5 {
                endpoint,
                resolve_remotely: false,
            } => write!(f, "socks5({endpoint})"),
        }
    }
}

fn validate_endpoint_host(endpoint: &ProxyEndpoint) -> Result<(), RwgetError> {
    if endpoint.host().trim().is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("proxy endpoint '{endpoint}' has an empty host"),
        ));
    }
    if endpoint.port() == 0 {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("proxy endpoint '{endpoint}' has invalid port 0"),
        ));
    }
    Ok(())
}

fn build_reqwest_proxy(
    scheme: &str,
    endpoint: &ProxyEndpoint,
) -> Result<reqwest::Proxy, RwgetError> {
    let base_url = format!(
        "{scheme}://{}:{}",
        endpoint.formatted_host(),
        endpoint.port()
    );
    let mut check_url = url::Url::parse(&base_url).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("invalid proxy endpoint '{endpoint}'"),
        )
    })?;

    let mut proxy = reqwest::Proxy::all(&base_url).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("invalid proxy endpoint '{endpoint}'"),
        )
    })?;

    if let Some(creds) = endpoint.credentials() {
        if matches!(scheme, "socks5" | "socks5h")
            && (creds.username().len() > 255 || creds.password().len() > 255)
        {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!("SOCKS5 proxy credentials for '{endpoint}' exceed 255-byte RFC 1929 limit"),
            ));
        }

        // `reqwest::Proxy::basic_auth` stores userinfo via `url::Url::set_username`/`set_password`,
        // which does not percent-encode literal `%`, while `hyper-util`'s proxy matcher
        // percent-decodes userinfo. Pre-escaping `%` -> `%25` preserves literal `%` verbatim.
        let escaped_user = creds.username().replace('%', "%25");
        let escaped_pass = creds.password().replace('%', "%25");
        check_url.set_username(&escaped_user).map_err(|_| {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!("invalid proxy username for '{endpoint}'"),
            )
        })?;
        check_url.set_password(Some(&escaped_pass)).map_err(|_| {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!("invalid proxy password for '{endpoint}'"),
            )
        })?;
        proxy = proxy.basic_auth(&escaped_user, &escaped_pass);
    }

    // Confirm `hyper-util`'s proxy URI parser (`http::Uri`) will accept this URI so it can
    // never silently drop the proxy rule and fall back to a direct connection.
    if check_url.as_str().parse::<http::Uri>().is_err() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("proxy endpoint '{endpoint}' cannot be represented as a valid proxy URI"),
        ));
    }

    Ok(proxy)
}

/// Parses and validates a CLI target URL (`http://`, `https://`, `ftp://`, `ftps://`, or
/// Wget shorthand host/path rewritten to `http://`) with IDNA/IRI normalization enabled.
///
/// - Unsupported schemes (`file://`, `gopher://`, `mailto:...`, NcFTP `host:path`)
///   fail with [`WgetExitCode::ProtocolError`] (7) before any file writes.
/// - Malformed or unparseable URLs fail with [`WgetExitCode::ParseError`] (2).
/// - Never leaks embedded URL passwords in returned errors.
pub fn parse_target_url(raw: &OsStr) -> Result<Url, RwgetError> {
    crate::url_policy::normalize_target_url(raw, true)
}

/// Computes the explicit per-hop [`ProxyRoute`] for a single target `url` under immutable `options`.
///
/// Intended to be called freshly on every request and every redirect hop:
/// 1. Rejects unsupported target URL schemes with [`WgetExitCode::ProtocolError`] (7).
/// 2. Returns [`ProxyRoute::Direct`] when `!options.use_proxy` or `url` matches `options.no_proxy`.
/// 3. Selects proxy string by target scheme (`http` -> configured `http_proxy` else `env_http_proxy`;
///    `https` -> configured `https_proxy` else `env_https_proxy`; `ftp` -> configured `ftp_proxy`
///    else `env_ftp_proxy`; `ftps` -> configured `ftp_proxy` else `env_ftps_proxy`; `ALL_PROXY` is
///    ignored matching C Wget 1.20.3). Explicit empty string `Some("")` suppresses env fallback
///    and returns `Direct`.
/// 4. Strictly parses and validates the proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`,
///    or bare `host[:port]` shorthand -> `http://`), applying default ports (`80`/`443`/`1080`)
///    and credential precedence (complete `proxy_user` + `proxy_password` overrides proxy URL
///    userinfo). Invalid explicit proxies ALWAYS return `Err(ParseError)` and never fall back.
/// 5. Rejects `socks5://` / `socks5h://` proxies for `ftp://` and `ftps://` targets with
///    [`WgetExitCode::ServerError`] (8, matching C Wget `PROXERR`), never falling back to direct.
pub fn route_for(url: &Url, options: &Options) -> Result<ProxyRoute, RwgetError> {
    let target_scheme = url.scheme();
    if !matches!(target_scheme, "http" | "https" | "ftp" | "ftps") {
        return Err(RwgetError::new(
            WgetExitCode::ProtocolError,
            format!(
                "rwget: unsupported URL scheme '{target_scheme}' (only http, https, ftp, and ftps are supported)"
            ),
        ));
    }

    if !options.use_proxy {
        return Ok(ProxyRoute::Direct);
    }

    let target_port = effective_target_port(url, options);
    if matches_no_proxy_with_port(url, &options.no_proxy, target_port) {
        return Ok(ProxyRoute::Direct);
    }

    let raw_proxy = match target_scheme {
        "http" => match options.http_proxy.as_deref() {
            Some(configured) => Some(configured),
            None => options.env_http_proxy.as_deref(),
        },
        "https" => match options.https_proxy.as_deref() {
            Some(configured) => Some(configured),
            None => options.env_https_proxy.as_deref(),
        },
        "ftp" => match options.ftp_proxy.as_deref() {
            Some(configured) => Some(configured),
            None => options.env_ftp_proxy.as_deref(),
        },
        "ftps" => match options.ftp_proxy.as_deref() {
            Some(configured) => Some(configured),
            None => options.env_ftps_proxy.as_deref(),
        },
        _ => unreachable!("target scheme validated above"),
    };

    let Some(raw_proxy) = raw_proxy.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(ProxyRoute::Direct);
    };

    let route = parse_proxy_route(raw_proxy, options)?;

    if matches!(target_scheme, "ftp" | "ftps") && matches!(route, ProxyRoute::Socks5 { .. }) {
        let safe_proxy = redact_url_userinfo_text(raw_proxy);
        return Err(RwgetError::new(
            WgetExitCode::ServerError,
            format!(
                "rwget: Error in proxy URL {safe_proxy}: SOCKS5 proxy is only supported for HTTP and HTTPS."
            ),
        ));
    }

    Ok(route)
}

fn effective_target_port(url: &Url, options: &Options) -> Option<u16> {
    url.port().or_else(|| match url.scheme() {
        "http" => Some(80),
        "https" => Some(443),
        "ftp" => Some(21),
        "ftps" => Some(if options.ftps_implicit { 990 } else { 21 }),
        _ => url.port_or_known_default(),
    })
}

/// Checks whether `url`'s host (and optional effective port) matches any entry in `no_proxy`.
///
/// Semantics:
/// - Exact host match (`localhost`, `127.0.0.1`, `::1`, `[::1]`) — ASCII case-insensitive.
/// - Domain suffix match (`example.com` matches `example.com` and `sub.example.com`, but NOT
///   `notexample.com`; `.example.com` matches `sub.example.com`, matching C Wget `sufmatch`).
/// - Wildcard `*` matches all hosts.
/// - Optional `:port` suffix (`127.0.0.1:8080`, `[::1]:8080`, `.example.com:8443`) restricts
///   matching to the target URL's effective port (`url.port_or_known_default()`, or `21` for `ftps`).
pub fn matches_no_proxy(url: &Url, no_proxy: &[String]) -> bool {
    let target_port = url.port().or_else(|| match url.scheme() {
        "ftps" => Some(21),
        _ => url.port_or_known_default(),
    });
    matches_no_proxy_with_port(url, no_proxy, target_port)
}

fn matches_no_proxy_with_port(url: &Url, no_proxy: &[String], target_port: Option<u16>) -> bool {
    let Some(raw_target_host) = url.host_str() else {
        return false;
    };
    let target_host = strip_ipv6_brackets(raw_target_host).to_ascii_lowercase();
    if target_host.is_empty() {
        return false;
    }
    let target_ipv6 = target_host.parse::<Ipv6Addr>().ok();

    for raw_entry in no_proxy {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }

        let Some((pattern_host, pattern_port)) = parse_no_proxy_entry(entry) else {
            continue;
        };
        if pattern_host.is_empty() {
            continue;
        }
        if let Some(required_port) = pattern_port {
            if target_port != Some(required_port) {
                continue;
            }
        }
        if pattern_host == "*" {
            return true;
        }

        // Canonical IPv6 comparison so `[0:0:0:0:0:0:0:1]` matches `::1`.
        if let (Some(target_ip), Ok(pat_ip)) = (target_ipv6, pattern_host.parse::<Ipv6Addr>()) {
            if target_ip == pat_ip {
                return true;
            }
            continue;
        }

        let pat = if pattern_host.is_ascii() {
            pattern_host.to_ascii_lowercase()
        } else {
            let leading_dot = pattern_host.starts_with('.');
            let stripped = pattern_host.strip_prefix('.').unwrap_or(pattern_host);
            match crate::url_policy::normalize_host_ascii(stripped) {
                Some(puny) if leading_dot => format!(".{puny}"),
                Some(puny) => puny,
                None => continue,
            }
        };
        if target_host.len() < pat.len() || !target_host.ends_with(&pat) {
            continue;
        }
        let prefix_len = target_host.len() - pat.len();
        if prefix_len == 0 || pat.starts_with('.') || target_host.as_bytes()[prefix_len - 1] == b'.'
        {
            return true;
        }
    }

    false
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn parse_no_proxy_entry(entry: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = entry.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }

    let colon_count = entry.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        let (host, port_str) = entry.split_once(':')?;
        let port = port_str.parse::<u16>().ok()?;
        Some((host, Some(port)))
    } else {
        // 0 colons (hostname / IPv4) or >= 2 colons (bare IPv6 literal like `::1`).
        Some((entry, None))
    }
}

fn parse_proxy_route(raw_proxy: &str, options: &Options) -> Result<ProxyRoute, RwgetError> {
    let safe_display = redact_url_userinfo_text(raw_proxy);

    if raw_proxy
        .chars()
        .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
    {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: invalid proxy URL '{safe_display}'"),
        ));
    }

    let (scheme, normalized_url) = if let Some(sep_idx) = raw_proxy.find("://") {
        let scheme_str = raw_proxy[..sep_idx].to_ascii_lowercase();
        let scheme = match scheme_str.as_str() {
            "http" => ProxyScheme::Http,
            "https" => ProxyScheme::Https,
            "socks5" => ProxyScheme::Socks5,
            "socks5h" => ProxyScheme::Socks5h,
            _ => {
                return Err(RwgetError::new(
                    WgetExitCode::ParseError,
                    format!(
                        "rwget: unsupported proxy scheme '{scheme_str}' in proxy URL '{safe_display}'"
                    ),
                ));
            }
        };
        (scheme, raw_proxy.to_string())
    } else {
        // Match C Wget `retr.c::getproxy` shorthand: bare `host[:port]` (optionally with
        // `user:pass@`) defaults to `http://`, while rejecting unknown `scheme:...` forms.
        if !is_valid_http_proxy_shorthand(raw_proxy) {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: invalid proxy URL '{safe_display}'"),
            ));
        }
        (ProxyScheme::Http, format!("http://{raw_proxy}"))
    };

    let parsed = Url::parse(&normalized_url).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: invalid proxy URL '{safe_display}'"),
        )
    })?;

    let host = match parsed.host() {
        Some(Host::Domain(d))
            if !d.is_empty()
                && !d
                    .chars()
                    .any(|c| c.is_ascii_whitespace() || c.is_ascii_control()) =>
        {
            d.to_string()
        }
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => v6.to_string(),
        _ => {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: proxy URL '{safe_display}' is missing a valid host"),
            ));
        }
    };

    let port = parsed.port().unwrap_or_else(|| scheme.default_port());
    if port == 0 {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: proxy URL '{safe_display}' has invalid port 0"),
        ));
    }

    // Credential precedence matching C Wget (`src/http.c:1884` and `2294`):
    // Complete CLI/config proxy credentials (BOTH `proxy_user` AND `proxy_password`)
    // override any userinfo embedded in the proxy URL; otherwise fall back to URL userinfo.
    let credentials = match (&options.proxy_user, &options.proxy_password) {
        (Some(user), Some(pass)) => Some(ProxyCredentials::new(user.clone(), pass.as_str())),
        _ => extract_url_credentials(&parsed, &safe_display)?,
    };

    let endpoint = ProxyEndpoint::new(scheme, host, port).with_optional_credentials(credentials);
    let route = match scheme {
        ProxyScheme::Http | ProxyScheme::Https => ProxyRoute::http(endpoint),
        ProxyScheme::Socks5 => ProxyRoute::socks5(endpoint),
        ProxyScheme::Socks5h => ProxyRoute::socks5h(endpoint),
    };

    // Validate host, RFC 1929 limits, and `http::Uri` compatibility eagerly so invalid
    // explicit proxy configurations fail immediately in `route_for`.
    let _ = route.to_reqwest_proxy()?;

    Ok(route)
}

fn is_valid_http_proxy_shorthand(raw: &str) -> bool {
    if raw.is_empty() || raw.starts_with(':') || raw.starts_with('/') || raw.starts_with('@') {
        return false;
    }
    let authority = raw.split(['/', '?', '#']).next().unwrap_or(raw);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if host_port.is_empty() {
        return false;
    }
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return false;
        };
        if close == 0 {
            return false;
        }
        let after = &rest[close + 1..];
        return after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    }
    match host_port.split_once(':') {
        None => true,
        Some((host, port)) => {
            !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
        }
    }
}

fn extract_url_credentials(
    parsed: &Url,
    safe_display: &str,
) -> Result<Option<ProxyCredentials>, RwgetError> {
    if parsed.username().is_empty() {
        return Ok(None);
    }
    let Some(raw_pass) = parsed.password() else {
        return Ok(None);
    };
    let user = percent_decode_userinfo(parsed.username(), safe_display)?;
    let pass = percent_decode_userinfo(raw_pass, safe_display)?;
    Ok(Some(ProxyCredentials::new(user, pass)))
}

fn percent_decode_userinfo(raw: &str, safe_display: &str) -> Result<String, RwgetError> {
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
    String::from_utf8(out).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: proxy credentials in '{safe_display}' are not valid UTF-8"),
        )
    })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use url::Url;

    use super::{
        matches_no_proxy, parse_target_url, route_for, ProxyCredentials, ProxyEndpoint, ProxyRoute,
        ProxyScheme,
    };
    use crate::cli::SecretString;
    use crate::config::Options;
    use crate::error::WgetExitCode;

    #[test]
    fn debug_and_display_never_expose_plaintext_password() {
        let secret = "Sup3r$ecretPass!99";
        let creds = ProxyCredentials::new("alice", secret);
        let endpoint = ProxyEndpoint::new(ProxyScheme::Socks5h, "127.0.0.1", 1080)
            .with_credentials("alice", secret);
        let route = ProxyRoute::socks5h(endpoint.clone());

        let outputs = [
            format!("{creds:?}"),
            format!("{creds}"),
            format!("{endpoint:?}"),
            format!("{endpoint}"),
            format!("{route:?}"),
            format!("{route}"),
        ];

        for rendered in outputs {
            assert!(
                !rendered.contains(secret),
                "password leaked in formatted output: {rendered}"
            );
            assert!(
                rendered.contains("<redacted>"),
                "expected redaction marker in output: {rendered}"
            );
        }

        assert_eq!(endpoint.to_string(), "socks5h://<redacted>@127.0.0.1:1080");
    }

    #[test]
    fn display_formats_unauthenticated_and_ipv6_endpoints() {
        let v4 = ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 8080);
        assert_eq!(v4.to_string(), "http://127.0.0.1:8080");

        let v6 = ProxyEndpoint::new(ProxyScheme::Socks5, "::1", 1080);
        assert_eq!(v6.to_string(), "socks5://[::1]:1080");

        let v6_bracketed = ProxyEndpoint::new(ProxyScheme::Socks5h, "[::1]", 1080);
        assert_eq!(v6_bracketed.to_string(), "socks5h://[::1]:1080");
    }

    #[test]
    fn default_ports_match_protocol_conventions() {
        assert_eq!(ProxyScheme::Http.default_port(), 80);
        assert_eq!(ProxyScheme::Https.default_port(), 443);
        assert_eq!(ProxyScheme::Socks5.default_port(), 1080);
        assert_eq!(ProxyScheme::Socks5h.default_port(), 1080);
    }

    #[test]
    fn direct_and_valid_proxy_routes_convert_cleanly() {
        assert!(ProxyRoute::Direct.to_reqwest_proxy().unwrap().is_none());

        let http_route = ProxyRoute::http(
            ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 8080)
                .with_credentials("user", "pass"),
        );
        assert!(http_route.to_reqwest_proxy().unwrap().is_some());

        let socks_route =
            ProxyRoute::socks5h(ProxyEndpoint::new(ProxyScheme::Socks5h, "127.0.0.1", 1080));
        assert!(socks_route.to_reqwest_proxy().unwrap().is_some());
    }

    #[test]
    fn invalid_proxy_endpoint_returns_parse_error_without_leaking_secret() {
        let secret = "NeverShowThisPassword";
        let bad_host = ProxyRoute::http(
            ProxyEndpoint::new(ProxyScheme::Http, "", 8080).with_credentials("bob", secret),
        );
        let err = bad_host.to_reqwest_proxy().unwrap_err();
        assert_eq!(err.exit_code(), WgetExitCode::ParseError);
        assert!(!err.message().contains(secret));

        let bad_scheme =
            ProxyRoute::Http(ProxyEndpoint::new(ProxyScheme::Socks5, "127.0.0.1", 1080));
        let err = bad_scheme.to_reqwest_proxy().unwrap_err();
        assert_eq!(err.exit_code(), WgetExitCode::ParseError);
    }

    #[test]
    fn special_character_and_empty_password_proxy_credentials_convert_cleanly() {
        for route in [
            ProxyRoute::http(
                ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 8080)
                    .with_credentials("alice%20u", "P@ss:1/2%41 !#?"),
            ),
            ProxyRoute::socks5(
                ProxyEndpoint::new(ProxyScheme::Socks5, "127.0.0.1", 1080)
                    .with_credentials("alice%20u", "P@ss:1/2%41 !#?"),
            ),
            ProxyRoute::socks5h(
                ProxyEndpoint::new(ProxyScheme::Socks5h, "127.0.0.1", 1080)
                    .with_credentials("bob", ""),
            ),
        ] {
            assert!(
                route.to_reqwest_proxy().unwrap().is_some(),
                "expected proxy conversion to succeed for {route}"
            );
        }
    }

    #[test]
    fn overlong_socks5_credentials_fail_with_parse_error_without_leaking_secret() {
        let long_secret = "S".repeat(256);
        let route = ProxyRoute::socks5h(
            ProxyEndpoint::new(ProxyScheme::Socks5h, "127.0.0.1", 1080)
                .with_credentials("alice", &long_secret),
        );
        let err = route.to_reqwest_proxy().unwrap_err();
        assert_eq!(err.exit_code(), WgetExitCode::ParseError);
        assert!(!err.message().contains(&long_secret));
    }

    #[test]
    fn route_for_applies_default_ports_shorthand_and_credential_precedence() {
        let http_target = Url::parse("http://download.invalid/file.bin").unwrap();
        let https_target = Url::parse("https://download.invalid/file.bin").unwrap();

        // SOCKS5H default port 1080 when omitted
        let opts = Options {
            https_proxy: Some("socks5h://127.0.0.1".to_string()),
            http_proxy: Some("127.0.0.1:8080".to_string()),
            ..Options::default()
        };
        assert_eq!(
            route_for(&https_target, &opts).unwrap(),
            ProxyRoute::socks5h(ProxyEndpoint::new(ProxyScheme::Socks5h, "127.0.0.1", 1080))
        );
        assert_eq!(
            route_for(&http_target, &opts).unwrap(),
            ProxyRoute::http(ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 8080))
        );

        // Complete CLI proxy_user + proxy_password overrides URL userinfo
        let opts_cli_override = Options {
            http_proxy: Some("socks5h://urluser:urlpass@127.0.0.1:1081".to_string()),
            proxy_user: Some("cliuser".to_string()),
            proxy_password: Some(SecretString::new("clipass")),
            ..Options::default()
        };
        assert_eq!(
            route_for(&http_target, &opts_cli_override).unwrap(),
            ProxyRoute::socks5h(
                ProxyEndpoint::new(ProxyScheme::Socks5h, "127.0.0.1", 1081)
                    .with_credentials("cliuser", "clipass")
            )
        );

        // Partial CLI credentials (only proxy_user) fall back to proxy URL userinfo (matching C Wget)
        let opts_partial_cli = Options {
            http_proxy: Some("http://url%20user:p%40ss%251@127.0.0.1:8080".to_string()),
            proxy_user: Some("cliuser".to_string()),
            proxy_password: None,
            ..Options::default()
        };
        assert_eq!(
            route_for(&http_target, &opts_partial_cli).unwrap(),
            ProxyRoute::http(
                ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 8080)
                    .with_credentials("url user", "p@ss%1")
            )
        );
    }

    #[test]
    fn route_for_rejects_invalid_proxy_and_unsupported_target_schemes() {
        let http_target = Url::parse("http://download.invalid/file.bin").unwrap();
        let secret = "HiddenProxySecret99";

        for bad_proxy in [
            format!("socks4://alice:{secret}@127.0.0.1:1080"),
            format!("ftp://alice:{secret}@127.0.0.1:21"),
            "http://:8080".to_string(),
            "socks5h://127.0.0.1:0".to_string(),
            "socks5h://127.0.0.1:99999".to_string(),
            "not a valid proxy".to_string(),
            "socks4:127.0.0.1:1080".to_string(),
        ] {
            let opts = Options {
                http_proxy: Some(bad_proxy.clone()),
                ..Options::default()
            };
            let err = route_for(&http_target, &opts).unwrap_err();
            assert_eq!(
                err.exit_code(),
                WgetExitCode::ParseError,
                "bad proxy {bad_proxy:?} must return ParseError"
            );
            assert!(
                !err.message().contains(secret),
                "proxy error leaked password: {}",
                err.message()
            );
        }

        let gopher_target = Url::parse("gopher://127.0.0.1/1").unwrap();
        let err = route_for(&gopher_target, &Options::default()).unwrap_err();
        assert_eq!(err.exit_code(), WgetExitCode::ProtocolError);
    }

    #[test]
    fn route_for_handles_ftp_and_ftps_http_proxies_no_proxy_ports_and_rejects_socks5() {
        let ftp_target = Url::parse("ftp://download.invalid/file.bin").unwrap();
        let ftps_target = Url::parse("ftps://download.invalid/file.bin").unwrap();
        let secret = "SocksSecretPass!77";

        // SOCKS5 / SOCKS5H MUST be rejected for both ftp:// and ftps:// with ServerError (8),
        // redacting embedded credentials.
        for proxy_url in [
            format!("socks5://alice:{secret}@127.0.0.1:1080"),
            format!("socks5h://alice:{secret}@127.0.0.1:1080"),
        ] {
            for target in [&ftp_target, &ftps_target] {
                let opts = Options {
                    ftp_proxy: Some(proxy_url.clone()),
                    ..Options::default()
                };
                let err = route_for(target, &opts).unwrap_err();
                assert_eq!(err.exit_code(), WgetExitCode::ServerError);
                assert!(
                    !err.message().contains(secret),
                    "SOCKS5 rejection error leaked password: {}",
                    err.message()
                );
                assert!(err.message().contains("SOCKS5 proxy is only supported"));
            }
        }

        // env_ftp_proxy applies to ftp://; env_ftps_proxy applies to ftps://;
        // configured ftp_proxy overrides both.
        let opts_env = Options {
            env_ftp_proxy: Some("http://127.0.0.1:8081".to_string()),
            env_ftps_proxy: Some("http://127.0.0.1:8082".to_string()),
            ..Options::default()
        };
        assert_eq!(
            route_for(&ftp_target, &opts_env).unwrap(),
            ProxyRoute::http(ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 8081))
        );
        assert_eq!(
            route_for(&ftps_target, &opts_env).unwrap(),
            ProxyRoute::http(ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 8082))
        );

        let opts_cfg_override = Options {
            ftp_proxy: Some("http://127.0.0.1:8089".to_string()),
            env_ftp_proxy: Some("http://127.0.0.1:8081".to_string()),
            env_ftps_proxy: Some("http://127.0.0.1:8082".to_string()),
            ..Options::default()
        };
        assert_eq!(
            route_for(&ftps_target, &opts_cfg_override).unwrap(),
            ProxyRoute::http(ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 8089))
        );

        // no_proxy port matching for ftps:// uses port 21 by default and 990 when --ftps-implicit.
        let opts_explicit = Options {
            ftp_proxy: Some("http://127.0.0.1:8089".to_string()),
            no_proxy: vec!["download.invalid:21".to_string()],
            ftps_implicit: false,
            ..Options::default()
        };
        assert_eq!(
            route_for(&ftps_target, &opts_explicit).unwrap(),
            ProxyRoute::Direct
        );

        let opts_implicit_mismatch = Options {
            ftp_proxy: Some("http://127.0.0.1:8089".to_string()),
            no_proxy: vec!["download.invalid:21".to_string()],
            ftps_implicit: true,
            ..Options::default()
        };
        assert_eq!(
            route_for(&ftps_target, &opts_implicit_mismatch).unwrap(),
            ProxyRoute::http(ProxyEndpoint::new(ProxyScheme::Http, "127.0.0.1", 8089))
        );

        let opts_implicit_match = Options {
            ftp_proxy: Some("http://127.0.0.1:8089".to_string()),
            no_proxy: vec!["download.invalid:990".to_string()],
            ftps_implicit: true,
            ..Options::default()
        };
        assert_eq!(
            route_for(&ftps_target, &opts_implicit_match).unwrap(),
            ProxyRoute::Direct
        );
    }

    #[test]
    fn matches_no_proxy_handles_exact_suffix_dot_wildcard_ipv6_and_ports() {
        let u = |s: &str| Url::parse(s).unwrap();
        let list = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();

        assert!(matches_no_proxy(
            &u("http://localhost/a"),
            &list(&["LOCALHOST"])
        ));
        assert!(matches_no_proxy(
            &u("http://example.com/a"),
            &list(&["example.com"])
        ));
        assert!(matches_no_proxy(
            &u("http://sub.example.com/a"),
            &list(&["example.com"])
        ));
        assert!(!matches_no_proxy(
            &u("http://notexample.com/a"),
            &list(&["example.com"])
        ));

        assert!(matches_no_proxy(
            &u("http://sub.example.com/a"),
            &list(&[".example.com"])
        ));
        assert!(!matches_no_proxy(
            &u("http://example.com/a"),
            &list(&[".example.com"])
        ));
        assert!(!matches_no_proxy(
            &u("http://notexample.com/a"),
            &list(&[".example.com"])
        ));

        assert!(matches_no_proxy(
            &u("http://anything.invalid/a"),
            &list(&["*"])
        ));

        assert!(matches_no_proxy(&u("http://[::1]:8080/a"), &list(&["::1"])));
        assert!(matches_no_proxy(
            &u("http://[::1]:8080/a"),
            &list(&["[::1]"])
        ));
        assert!(matches_no_proxy(
            &u("http://[::1]:8080/a"),
            &list(&["[::1]:8080"])
        ));
        assert!(!matches_no_proxy(
            &u("http://[::1]:9090/a"),
            &list(&["[::1]:8080"])
        ));
        assert!(matches_no_proxy(
            &u("http://127.0.0.1:8080/a"),
            &list(&["127.0.0.1:8080"])
        ));
        assert!(!matches_no_proxy(
            &u("http://127.0.0.1:9090/a"),
            &list(&["127.0.0.1:8080"])
        ));
    }

    #[test]
    fn parse_target_url_classifies_valid_unsupported_and_malformed_urls() {
        assert_eq!(
            parse_target_url(OsStr::new("https://example.invalid/a"))
                .unwrap()
                .as_str(),
            "https://example.invalid/a"
        );
        assert_eq!(
            parse_target_url(OsStr::new("127.0.0.1:8080/file.bin"))
                .unwrap()
                .as_str(),
            "http://127.0.0.1:8080/file.bin"
        );

        for unsupported in [
            "gopher://alice:Secret1@127.0.0.1/1",
            "file:///C:/Windows/win.ini",
            "gopher://127.0.0.1/1",
            "mailto:user@example.invalid",
            "host.example:dir/file",
        ] {
            let err = parse_target_url(OsStr::new(unsupported)).unwrap_err();
            assert_eq!(
                err.exit_code(),
                WgetExitCode::ProtocolError,
                "expected ProtocolError for {unsupported:?}"
            );
            assert!(!err.message().contains("Secret1"));
        }

        for malformed in [
            "",
            "://missing",
            "http://",
            "http://127.0.0.1:99999/test",
            "http://[::1/test",
            "http://bad host/test",
        ] {
            let err = parse_target_url(OsStr::new(malformed)).unwrap_err();
            assert_eq!(
                err.exit_code(),
                WgetExitCode::ParseError,
                "expected ParseError for {malformed:?}"
            );
        }
    }
}
