//! Origin HTTP Basic (RFC 7617) and Digest (RFC 2069 / 2617 / 7616) authentication.
//!
//! Security and isolation guarantees:
//! - Strictly isolated from proxy credentials: NEVER reads `proxy_user`/`proxy_password`
//!   and NEVER emits `Proxy-Authorization`.
//! - Plaintext passwords are wrapped in [`SecretString`] and NEVER appear in `Debug`,
//!   `Display`, logs, or error messages.
//! - Parses multiple `WWW-Authenticate` headers and multiple inline comma-separated
//!   challenges in a single header, preferring supported `Digest` (`SHA-256`, `SHA-256-sess`,
//!   `MD5`, `MD5-sess`) over `Basic`.
//! - Strips embedded URL userinfo before requests reach the transport layer.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use http::header::{HeaderMap, HeaderValue, WWW_AUTHENTICATE};
use http::Method;
use md5::{Digest as _, Md5};
use sha2::Sha256;
use url::Url;

use crate::cli::SecretString;
use crate::config::Options;

static CNONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Origin HTTP authentication credentials (strictly separate from proxy credentials).
#[derive(Clone, PartialEq, Eq)]
pub struct OriginCredentials {
    username: String,
    password: SecretString,
}

impl OriginCredentials {
    /// Creates a new origin username/password credential pair.
    pub fn new(username: impl Into<String>, password: SecretString) -> Self {
        Self {
            username: username.into(),
            password,
        }
    }

    /// Returns the origin username.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Returns the raw origin password for wire `Authorization` computation only.
    pub fn password(&self) -> &str {
        self.password.as_str()
    }
}

impl fmt::Debug for OriginCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for OriginCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Resolves origin HTTP/HTTPS credentials from CLI/config options, URL userinfo,
/// and `.netrc` / `_netrc` fallback (when `options.netrc == true`).
///
/// Precedence:
/// - Username: `--http-user` > `--user` > URL embedded username > `.netrc` login.
/// - Password: `--http-password` > `--password` > URL embedded password > `.netrc` password.
///
/// Proxy options (`proxy_user`, `proxy_password`) are strictly ignored.
pub fn resolve_origin_credentials(options: &Options, url: &Url) -> Option<OriginCredentials> {
    let url_user = if url.username().is_empty() {
        None
    } else {
        percent_decode_utf8(url.username())
    };
    let url_pass = url.password().and_then(percent_decode_utf8);

    let netrc = url
        .host_str()
        .and_then(|host| crate::netrc::lookup_netrc_for_host(options, host));

    let explicit_or_url_user = options
        .http_user
        .clone()
        .or_else(|| options.user.clone())
        .or(url_user);

    let username = explicit_or_url_user
        .clone()
        .or_else(|| netrc.as_ref().and_then(|n| n.login.clone()))?;

    let netrc_pass = netrc.as_ref().and_then(|n| {
        // Only apply `.netrc` password if username wasn't explicitly overridden to a different user.
        if explicit_or_url_user.is_none() || n.login.as_deref().is_none_or(|nl| nl == username) {
            n.password.clone()
        } else {
            None
        }
    });

    let password = options
        .http_password
        .clone()
        .or_else(|| options.password.clone())
        .or_else(|| url_pass.map(SecretString::new))
        .or(netrc_pass)?;

    Some(OriginCredentials::new(username, password))
}

/// Returns a copy of `url` with any embedded username and password stripped so
/// credentials are never placed into wire request URIs or leaked into transport diagnostics.
pub fn strip_url_userinfo(url: &Url) -> Url {
    if url.username().is_empty() && url.password().is_none() {
        return url.clone();
    }
    let mut cleaned = url.clone();
    let _ = cleaned.set_username("");
    let _ = cleaned.set_password(None);
    cleaned
}

/// Formats the HTTP origin-form request-target (`path` + optional `?query`) used as
/// the Digest `uri` parameter.
pub fn request_uri_for_digest(url: &Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    }
}

/// Authentication scheme selected to answer a `401 Unauthorized` challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthSchemeUsed {
    Basic,
    Digest(DigestAlgorithm),
}

/// Supported HTTP Digest hash algorithms (RFC 2617 / RFC 7616).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Md5,
    Md5Sess,
    Sha256,
    Sha256Sess,
}

impl DigestAlgorithm {
    /// Parses an HTTP Digest `algorithm` parameter value (ASCII case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("md5") {
            Some(Self::Md5)
        } else if trimmed.eq_ignore_ascii_case("md5-sess") {
            Some(Self::Md5Sess)
        } else if trimmed.eq_ignore_ascii_case("sha-256") {
            Some(Self::Sha256)
        } else if trimmed.eq_ignore_ascii_case("sha-256-sess") {
            Some(Self::Sha256Sess)
        } else {
            None
        }
    }

    /// Returns the canonical RFC 7616 algorithm token name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Md5Sess => "MD5-sess",
            Self::Sha256 => "SHA-256",
            Self::Sha256Sess => "SHA-256-sess",
        }
    }

    const fn is_sess(self) -> bool {
        matches!(self, Self::Md5Sess | Self::Sha256Sess)
    }

    const fn preference_rank(self) -> u8 {
        match self {
            Self::Sha256 | Self::Sha256Sess => 2,
            Self::Md5 | Self::Md5Sess => 1,
        }
    }

    fn hash_hex(self, input: &str) -> String {
        match self {
            Self::Md5 | Self::Md5Sess => {
                let digest = Md5::digest(input.as_bytes());
                to_lower_hex(&digest)
            }
            Self::Sha256 | Self::Sha256Sess => {
                let digest = Sha256::digest(input.as_bytes());
                to_lower_hex(&digest)
            }
        }
    }
}

/// Parsed HTTP Digest challenge parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    pub algorithm: DigestAlgorithm,
    /// `true` when server explicitly included an `algorithm` parameter.
    pub algorithm_explicit: bool,
    /// `true` when `qop="auth"` was offered (RFC 2617 / 7616); `false` for legacy RFC 2069.
    pub use_qop_auth: bool,
}

/// Supported parsed `WWW-Authenticate` challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthChallenge {
    Basic { realm: Option<String> },
    Digest(DigestChallenge),
}

/// Encodes an HTTP `Basic` `Authorization` header value (`Basic <base64(user:pass)>`).
pub fn encode_basic_header(creds: &OriginCredentials) -> Option<HeaderValue> {
    let raw = format!("{}:{}", creds.username(), creds.password());
    let encoded = BASE64_STANDARD.encode(raw.as_bytes());
    HeaderValue::from_str(&format!("Basic {encoded}")).ok()
}

/// Parses all `WWW-Authenticate` headers into supported [`AuthChallenge`] entries.
///
/// Handles both multiple `WWW-Authenticate` header lines AND multiple comma-separated
/// challenges within a single header line (RFC 7235 §4.1).
pub fn parse_www_authenticate_headers(headers: &HeaderMap) -> Vec<AuthChallenge> {
    let mut challenges = Vec::new();
    for raw_val in headers.get_all(WWW_AUTHENTICATE) {
        if let Ok(text) = raw_val.to_str() {
            challenges.extend(parse_www_authenticate_value(text));
        }
    }
    challenges
}

/// Parses a single `WWW-Authenticate` header value that may contain one or more challenges.
pub fn parse_www_authenticate_value(input: &str) -> Vec<AuthChallenge> {
    let raw_challenges = split_rfc7235_challenges(input);
    let mut out = Vec::new();

    for (scheme, params) in raw_challenges {
        if scheme.eq_ignore_ascii_case("basic") {
            let realm = params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("realm"))
                .map(|(_, v)| v.clone());
            out.push(AuthChallenge::Basic { realm });
        } else if scheme.eq_ignore_ascii_case("digest") {
            if let Some(digest) = build_digest_challenge(&params) {
                out.push(AuthChallenge::Digest(digest));
            }
        }
    }

    out
}

/// Selects the strongest supported challenge from `WWW-Authenticate` headers (preferring
/// `Digest` SHA-256 > `Digest` MD5 > `Basic`) and computes the `Authorization` header value.
pub fn build_authorization_for_challenge(
    headers: &HeaderMap,
    creds: &OriginCredentials,
    method: &Method,
    request_uri: &str,
    cnonce_override: Option<&str>,
) -> Option<(AuthSchemeUsed, HeaderValue)> {
    let challenges = parse_www_authenticate_headers(headers);
    if challenges.is_empty() {
        return None;
    }

    // Prefer Digest (highest algorithm rank first) over Basic.
    let best_digest = challenges
        .iter()
        .filter_map(|c| match c {
            AuthChallenge::Digest(d) => Some(d),
            AuthChallenge::Basic { .. } => None,
        })
        .max_by_key(|d| d.algorithm.preference_rank());

    if let Some(digest) = best_digest {
        let header =
            encode_digest_header(digest, creds, method.as_str(), request_uri, cnonce_override)?;
        return Some((AuthSchemeUsed::Digest(digest.algorithm), header));
    }

    if challenges
        .iter()
        .any(|c| matches!(c, AuthChallenge::Basic { .. }))
    {
        let header = encode_basic_header(creds)?;
        return Some((AuthSchemeUsed::Basic, header));
    }

    None
}

/// Computes an HTTP Digest `Authorization` header for a parsed [`DigestChallenge`].
pub fn encode_digest_header(
    challenge: &DigestChallenge,
    creds: &OriginCredentials,
    method: &str,
    request_uri: &str,
    cnonce_override: Option<&str>,
) -> Option<HeaderValue> {
    let alg = challenge.algorithm;
    let cnonce = match cnonce_override {
        Some(explicit) if !explicit.is_empty() => explicit.to_string(),
        _ => generate_cnonce(),
    };
    let nc = "00000001";

    // HA1 = H(username:realm:password)
    let mut ha1 = alg.hash_hex(&format!(
        "{}:{}:{}",
        creds.username(),
        challenge.realm,
        creds.password()
    ));
    if alg.is_sess() {
        // HA1 = H(H(username:realm:password):nonce:cnonce)
        ha1 = alg.hash_hex(&format!("{ha1}:{}:{cnonce}", challenge.nonce));
    }

    // HA2 = H(method:request-uri)
    let ha2 = alg.hash_hex(&format!("{method}:{request_uri}"));

    let response = if challenge.use_qop_auth {
        alg.hash_hex(&format!(
            "{ha1}:{}:{nc}:{cnonce}:auth:{ha2}",
            challenge.nonce
        ))
    } else {
        alg.hash_hex(&format!("{ha1}:{}:{ha2}", challenge.nonce))
    };

    let mut header = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\"",
        escape_quoted_string(creds.username()),
        escape_quoted_string(&challenge.realm),
        escape_quoted_string(&challenge.nonce),
        escape_quoted_string(request_uri),
        response
    );

    if challenge.use_qop_auth {
        header.push_str(&format!(
            ", qop=auth, nc={nc}, cnonce=\"{}\"",
            escape_quoted_string(&cnonce)
        ));
    }

    if let Some(opaque) = &challenge.opaque {
        header.push_str(&format!(", opaque=\"{}\"", escape_quoted_string(opaque)));
    }

    if challenge.algorithm_explicit || alg != DigestAlgorithm::Md5 {
        header.push_str(&format!(", algorithm={}", alg.as_str()));
    }

    HeaderValue::from_str(&header).ok()
}

fn build_digest_challenge(params: &[(String, String)]) -> Option<DigestChallenge> {
    let mut realm: Option<String> = None;
    let mut nonce: Option<String> = None;
    let mut opaque: Option<String> = None;
    let mut qop_raw: Option<String> = None;
    let mut algorithm_raw: Option<String> = None;

    for (k, v) in params {
        if k.eq_ignore_ascii_case("realm") {
            realm = Some(v.clone());
        } else if k.eq_ignore_ascii_case("nonce") {
            nonce = Some(v.clone());
        } else if k.eq_ignore_ascii_case("opaque") {
            opaque = Some(v.clone());
        } else if k.eq_ignore_ascii_case("qop") {
            qop_raw = Some(v.clone());
        } else if k.eq_ignore_ascii_case("algorithm") {
            algorithm_raw = Some(v.clone());
        }
    }

    let realm = realm?;
    let nonce = nonce?;
    if nonce.is_empty() {
        return None;
    }

    let (algorithm, algorithm_explicit) = match algorithm_raw {
        Some(raw) => (DigestAlgorithm::parse(&raw)?, true),
        None => (DigestAlgorithm::Md5, false),
    };

    let use_qop_auth = match qop_raw {
        None => false,
        Some(raw) => {
            // Must offer `auth` among comma-separated qop options (reject `auth-int`-only).
            if raw
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("auth"))
            {
                true
            } else {
                return None;
            }
        }
    };

    Some(DigestChallenge {
        realm,
        nonce,
        opaque,
        algorithm,
        algorithm_explicit,
        use_qop_auth,
    })
}

/// Splits an RFC 7235 `WWW-Authenticate` header string into `(scheme, Vec<(param_name, param_val)>)`.
fn split_rfc7235_challenges(input: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut results: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    let mut current_scheme: Option<String> = None;
    let mut current_params: Vec<(String, String)> = Vec::new();

    while pos < bytes.len() {
        skip_ws_and_commas(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }

        let Some(tok) = read_token(input, &mut pos) else {
            // Skip unexpected character to guarantee forward progress.
            pos += 1;
            continue;
        };

        let after_tok = pos;
        skip_ws(bytes, &mut pos);

        if pos < bytes.len() && bytes[pos] == b'=' {
            // `key = value` auth-param belonging to the active challenge.
            pos += 1;
            skip_ws(bytes, &mut pos);
            let val = if pos < bytes.len() && bytes[pos] == b'"' {
                read_quoted_string(input, &mut pos)
            } else {
                read_param_unquoted_value(input, &mut pos)
            };
            if current_scheme.is_some() {
                current_params.push((tok, val));
            }
        } else {
            // A bare token NOT followed by `=` starts a new auth scheme (or token68 if
            // the current scheme had no params yet and the token is a base64 token68 like NTLM).
            if current_scheme.is_none()
                || is_followed_by_challenge_body(bytes, pos)
                || pos >= bytes.len()
            {
                // If `current_scheme` exists with zero params and next char is `,` or EOF and
                // `tok` looks like a scheme only when not a token68 payload:
                // For `Basic realm="x", Digest realm="y"`, `Digest` is followed by `realm=...`
                // (`is_followed_by_challenge_body` is true!).
                if let Some(prev) = current_scheme.take() {
                    results.push((prev, std::mem::take(&mut current_params)));
                }
                current_scheme = Some(tok);
            } else {
                // Token68 parameter (e.g., `Negotiate <base64>`), skip it safely.
                pos = after_tok;
                let _ = read_param_unquoted_value(input, &mut pos);
            }
        }
    }

    if let Some(scheme) = current_scheme {
        results.push((scheme, current_params));
    }

    results
}

fn is_followed_by_challenge_body(bytes: &[u8], pos: usize) -> bool {
    if pos >= bytes.len() {
        return false;
    }
    bytes[pos] != b','
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t') {
        *pos += 1;
    }
}

fn skip_ws_and_commas(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b',') {
        *pos += 1;
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn read_token(input: &str, pos: &mut usize) -> Option<String> {
    let bytes = input.as_bytes();
    let start = *pos;
    while *pos < bytes.len() && is_tchar(bytes[*pos]) {
        *pos += 1;
    }
    if *pos > start {
        Some(input[start..*pos].to_string())
    } else {
        None
    }
}

fn read_quoted_string(input: &str, pos: &mut usize) -> String {
    let bytes = input.as_bytes();
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return String::new();
    }
    *pos += 1; // skip opening quote
    let mut out = String::new();
    while *pos < bytes.len() {
        let ch = input[*pos..].chars().next().unwrap();
        *pos += ch.len_utf8();
        if ch == '\\' && *pos < bytes.len() {
            let escaped = input[*pos..].chars().next().unwrap();
            *pos += escaped.len_utf8();
            out.push(escaped);
        } else if ch == '"' {
            break;
        } else {
            out.push(ch);
        }
    }
    out
}

fn read_param_unquoted_value(input: &str, pos: &mut usize) -> String {
    let bytes = input.as_bytes();
    let start = *pos;
    while *pos < bytes.len() && !matches!(bytes[*pos], b',' | b' ' | b'\t') {
        *pos += 1;
    }
    input[start..*pos].to_string()
}

fn escape_quoted_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn generate_cnonce() -> String {
    let seq = CNONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pid = std::process::id();
    let seed = format!("rwget-cnonce:{pid}:{seq}:{nanos}");
    let digest = Sha256::digest(seed.as_bytes());
    to_lower_hex(&digest[..8])
}

fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn percent_decode_utf8(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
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
    use http::header::{HeaderMap, HeaderValue, WWW_AUTHENTICATE};
    use http::Method;
    use url::Url;

    use super::{
        build_authorization_for_challenge, encode_basic_header, parse_www_authenticate_headers,
        parse_www_authenticate_value, resolve_origin_credentials, strip_url_userinfo,
        AuthChallenge, AuthSchemeUsed, DigestAlgorithm, OriginCredentials,
    };
    use crate::cli::SecretString;
    use crate::config::Options;

    #[test]
    fn resolves_origin_credentials_with_precedence_and_proxy_isolation() {
        let url_plain = Url::parse("http://example.invalid/secret").unwrap();
        let url_creds = Url::parse("http://urluser:url%3Apass@example.invalid/secret").unwrap();

        // Proxy creds must NEVER leak into origin credentials.
        let proxy_only = Options {
            proxy_user: Some("proxyuser".to_string()),
            proxy_password: Some(SecretString::new("proxypass")),
            ..Options::default()
        };
        assert!(resolve_origin_credentials(&proxy_only, &url_plain).is_none());

        // URL embedded creds used as fallback when CLI origin creds are absent.
        let from_url = resolve_origin_credentials(&proxy_only, &url_creds).unwrap();
        assert_eq!(from_url.username(), "urluser");
        assert_eq!(from_url.password(), "url:pass");

        // --user/--password overrides URL userinfo.
        let with_user = Options {
            user: Some("cliuser".to_string()),
            password: Some(SecretString::new("clipass")),
            ..proxy_only.clone()
        };
        let from_user = resolve_origin_credentials(&with_user, &url_creds).unwrap();
        assert_eq!(from_user.username(), "cliuser");
        assert_eq!(from_user.password(), "clipass");

        // --http-user/--http-password overrides --user/--password.
        let with_http = Options {
            http_user: Some("httpuser".to_string()),
            http_password: Some(SecretString::new("httppass")),
            ..with_user
        };
        let from_http = resolve_origin_credentials(&with_http, &url_creds).unwrap();
        assert_eq!(from_http.username(), "httpuser");
        assert_eq!(from_http.password(), "httppass");

        // Debug & Display redact origin passwords.
        let dbg = format!("{from_http:?}");
        assert!(!dbg.contains("httppass"));
        assert!(dbg.contains("<redacted>"));

        // strip_url_userinfo removes userinfo cleanly.
        let stripped = strip_url_userinfo(&url_creds);
        assert_eq!(stripped.as_str(), "http://example.invalid/secret");
    }

    #[test]
    fn basic_and_digest_challenges_parse_inline_and_prefer_digest_over_basic() {
        let inline = r#"Basic realm="My, Realm", Digest realm="My, Realm", qop="auth, auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41", algorithm=SHA-256"#;
        let parsed = parse_www_authenticate_value(inline);
        assert_eq!(parsed.len(), 2);
        assert!(matches!(parsed[0], AuthChallenge::Basic { .. }));
        assert!(matches!(parsed[1], AuthChallenge::Digest(_)));

        let mut hdrs = HeaderMap::new();
        hdrs.append(WWW_AUTHENTICATE, HeaderValue::from_str(inline).unwrap());

        let creds = OriginCredentials::new("Mufasa", SecretString::new("Circle Of Life"));
        let (scheme, auth_val) = build_authorization_for_challenge(
            &hdrs,
            &creds,
            &Method::GET,
            "/dir/index.html",
            Some("0a4f113b"),
        )
        .unwrap();

        assert_eq!(scheme, AuthSchemeUsed::Digest(DigestAlgorithm::Sha256));
        let auth_str = auth_val.to_str().unwrap();
        assert!(auth_str.starts_with("Digest "));
        assert!(auth_str.contains("qop=auth"));
        assert!(auth_str.contains("nc=00000001"));
        assert!(auth_str.contains("cnonce=\"0a4f113b\""));
        assert!(auth_str.contains("algorithm=SHA-256"));
        assert!(auth_str.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""));
    }

    #[test]
    fn digest_md5_matches_rfc2617_test_vector_and_legacy_rfc2069_works() {
        // RFC 2617 Section 3.5 official test vector!
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(
                r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#,
            ),
        );
        let creds = OriginCredentials::new("Mufasa", SecretString::new("Circle Of Life"));
        let (scheme, val) = build_authorization_for_challenge(
            &hdrs,
            &creds,
            &Method::GET,
            "/dir/index.html",
            Some("0a4f113b"),
        )
        .unwrap();
        assert_eq!(scheme, AuthSchemeUsed::Digest(DigestAlgorithm::Md5));
        let s = val.to_str().unwrap();
        assert!(
            s.contains("response=\"6629fae49393a05397450978507c4ef1\""),
            "unexpected RFC 2617 digest header: {s}"
        );

        // Legacy RFC 2069 (no qop)
        let mut legacy_hdrs = HeaderMap::new();
        legacy_hdrs.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Digest realm="legacy", nonce="abc123""#),
        );
        let (scheme2, val2) =
            build_authorization_for_challenge(&legacy_hdrs, &creds, &Method::GET, "/a", None)
                .unwrap();
        assert_eq!(scheme2, AuthSchemeUsed::Digest(DigestAlgorithm::Md5));
        let s2 = val2.to_str().unwrap();
        assert!(!s2.contains("qop="));
        assert!(!s2.contains("cnonce="));

        // Multiple separate WWW-Authenticate headers: Digest SHA-256 beats Digest MD5 and Basic.
        let mut multi = HeaderMap::new();
        multi.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Basic realm="A""#),
        );
        multi.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Digest realm="A", nonce="n1", qop="auth", algorithm=MD5"#),
        );
        multi.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(
                r#"Digest realm="A", nonce="n2", qop="auth", algorithm=SHA-256"#,
            ),
        );
        assert_eq!(parse_www_authenticate_headers(&multi).len(), 3);
        let (scheme3, _) =
            build_authorization_for_challenge(&multi, &creds, &Method::GET, "/x", None).unwrap();
        assert_eq!(scheme3, AuthSchemeUsed::Digest(DigestAlgorithm::Sha256));

        // Basic encoding verification.
        let basic = encode_basic_header(&OriginCredentials::new(
            "Sauron",
            SecretString::new("TheEye"),
        ))
        .unwrap();
        assert_eq!(basic.to_str().unwrap(), "Basic U2F1cm9uOlRoZUV5ZQ==");
    }
}
