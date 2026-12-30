//! Streaming single-hop HTTP/HTTPS transport built on Reqwest + Tokio + Rustls.
//!
//! Enforces `rwget` transport invariants:
//! - Automatic redirects are disabled (`redirect::Policy::none()`) so upper layers
//!   control redirect policy, cross-origin credential stripping, and per-hop proxy routing.
//! - Implicit environment and OS proxy detection are disabled (`.no_proxy()`); every hop
//!   obeys its explicit [`ProxyRoute`] only.
//! - Implicit response decompression is disabled; raw transfer bytes are streamed verbatim.
//! - TLS certificate and hostname verification remain enabled by default via [`TlsConfig`].
//! - Supports `--bind-address`, `--no-http-keep-alive`, `--dns-cache`/`--no-dns-cache`,
//!   `-4`/`--inet4-only`, `-6`/`--inet6-only`, and `--prefer-family`.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Version};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use url::Url;

use crate::cli::{HttpVersionPolicy, PreferFamily};
use crate::config::Options;
use crate::error::{ErrorDetail, RwgetError, WgetExitCode};
#[cfg(feature = "http3")]
use crate::http3;
use crate::proxy::ProxyRoute;
use crate::retry::{cancelled_error, CancellationToken};
use crate::tls::{
    classify_required_http2_error, classify_reqwest_error, find_tls_verification_error,
    sanitize_error_detail, TlsConfig,
};

/// Requests that may be waiting for or transferring a response at the same time, across all
/// `--jobs` downloads and their segments.
pub const MAX_REQUESTS_IN_FLIGHT: usize = 32;

/// IP address family filtering and preference policy (`-4`, `-6`, `--prefer-family`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IpFamilyPolicy {
    pub inet4_only: bool,
    pub inet6_only: bool,
    pub prefer_family: PreferFamily,
}

impl IpFamilyPolicy {
    /// Returns `true` if `ip` is permitted by `-4` / `-6`.
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        if self.inet4_only && !ip.is_ipv4() {
            return false;
        }
        if self.inet6_only && !ip.is_ipv6() {
            return false;
        }
        true
    }

    /// Filters and stably orders socket addresses according to `-4`, `-6`, and `--prefer-family`.
    pub fn apply(&self, mut addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        if self.inet4_only {
            addrs.retain(SocketAddr::is_ipv4);
        } else if self.inet6_only {
            addrs.retain(SocketAddr::is_ipv6);
        }
        match self.prefer_family {
            PreferFamily::None => {}
            PreferFamily::Ipv4 => {
                addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
            }
            PreferFamily::Ipv6 => {
                addrs.sort_by_key(|a| if a.is_ipv6() { 0u8 } else { 1u8 });
            }
        }
        addrs
    }

    /// Returns `true` when any filter or ordering preference is active.
    pub fn is_active(&self) -> bool {
        self.inet4_only || self.inet6_only || self.prefer_family != PreferFamily::None
    }
}

/// Resolves `--bind-address=ADDRESS` (IPv4/IPv6 literal or local hostname) into an [`IpAddr`].
///
/// Invalid syntax fails with [`WgetExitCode::ParseError`] (2); unresolvable or incompatible
/// addresses fail with [`WgetExitCode::NetworkError`] (4).
pub fn resolve_bind_address(spec: &str, policy: IpFamilyPolicy) -> Result<IpAddr, RwgetError> {
    let trimmed = spec.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
    {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: --bind-address: Invalid address '{spec}'."),
        ));
    }

    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if !policy.allows_ip(ip) {
            return Err(RwgetError::new(
                WgetExitCode::NetworkError,
                format!("rwget: --bind-address '{spec}' is incompatible with requested IP family."),
            ));
        }
        return Ok(ip);
    }

    // Reject obvious non-hostname punctuation like `/` or `:` (when not an IPv6 literal).
    if unbracketed.contains('/') || unbracketed.contains(':') || unbracketed.contains('@') {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: --bind-address: Invalid address '{spec}'."),
        ));
    }

    let resolved: Vec<SocketAddr> = (unbracketed, 0)
        .to_socket_addrs()
        .map_err(|err| {
            RwgetError::new(
                WgetExitCode::NetworkError,
                format!("rwget: Cannot resolve --bind-address '{spec}': {err}"),
            )
        })?
        .collect();
    let filtered = policy.apply(resolved);
    filtered.first().map(SocketAddr::ip).ok_or_else(|| {
        RwgetError::new(
            WgetExitCode::NetworkError,
            format!("rwget: No matching IP address found for --bind-address '{spec}'."),
        )
    })
}

/// Configuration for [`TransportClient`].
#[derive(Clone)]
pub struct TransportConfig {
    /// TLS trust roots and verification settings.
    pub tls: TlsConfig,
    /// Optional DNS resolution timeout.
    pub dns_timeout: Option<Duration>,
    /// Optional TCP/TLS connect timeout.
    pub connect_timeout: Option<Duration>,
    /// Optional per-read inactivity timeout (when enforced by transport directly;
    /// `download` enforces per-chunk inactivity timeout explicitly outside rate limiting).
    pub read_timeout: Option<Duration>,
    /// Optional custom DNS resolver (for deterministic tests and local-vs-remote DNS verification).
    pub dns_resolver: Option<Arc<dyn reqwest::dns::Resolve>>,
    /// Optional local bind IP address (`--bind-address`).
    pub local_address: Option<IpAddr>,
    /// Enable HTTP persistent connection pooling (`--http-keep-alive`, default `true`).
    pub http_keep_alive: bool,
    /// Enable in-memory DNS caching (`--dns-cache`).
    ///
    /// Defaults to `false` in low-level [`TransportConfig::default`] (preserving direct passthrough
    /// for callers injecting custom DNS resolvers), while [`TransportConfig::from_options`] sets
    /// this from [`Options::dns_cache`] (which defaults to `true` per GNU Wget).
    pub dns_cache: bool,
    /// IP family restrictions and preference (`-4`, `-6`, `--prefer-family`).
    pub ip_family: IpFamilyPolicy,
    /// HTTP versions this client may use (`--http-version`).
    pub http_version: HttpVersionPolicy,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            tls: TlsConfig::default(),
            dns_timeout: None,
            connect_timeout: None,
            read_timeout: None,
            dns_resolver: None,
            local_address: None,
            http_keep_alive: true,
            dns_cache: false,
            ip_family: IpFamilyPolicy::default(),
            http_version: HttpVersionPolicy::default(),
        }
    }
}

impl TransportConfig {
    /// Creates a default transport configuration with strict TLS verification and Windows native roots.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a [`TransportConfig`] from resolved [`Options`] and a validated [`TlsConfig`].
    pub fn from_options(options: &Options, tls: TlsConfig) -> Result<Self, RwgetError> {
        let ip_family = IpFamilyPolicy {
            inet4_only: options.inet4_only,
            inet6_only: options.inet6_only,
            prefer_family: options.prefer_family,
        };
        let local_address = match options.bind_address.as_deref() {
            Some(spec) => Some(resolve_bind_address(spec, ip_family)?),
            None => None,
        };

        Ok(Self {
            tls,
            dns_timeout: options.dns_timeout,
            connect_timeout: options.connect_timeout,
            read_timeout: None,
            dns_resolver: None,
            local_address,
            http_keep_alive: options.http_keep_alive,
            dns_cache: options.dns_cache,
            ip_family,
            http_version: options.effective_http_version(),
        })
    }

    /// Sets the TLS configuration.
    pub fn with_tls(mut self, tls: TlsConfig) -> Self {
        self.tls = tls;
        self
    }

    /// Sets the DNS resolution timeout.
    pub fn with_dns_timeout(mut self, timeout: Duration) -> Self {
        self.dns_timeout = Some(timeout);
        self
    }

    /// Sets the connect timeout.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Sets the per-read inactivity timeout.
    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = Some(timeout);
        self
    }

    /// Injects a custom DNS resolver used by Reqwest for direct and local-resolve proxy hops.
    pub fn with_dns_resolver(mut self, resolver: Arc<dyn reqwest::dns::Resolve>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    /// Sets the local bind IP address (`--bind-address`).
    pub fn with_local_address(mut self, ip: IpAddr) -> Self {
        self.local_address = Some(ip);
        self
    }

    /// Enables or disables HTTP keep-alive connection pooling (`--no-http-keep-alive`).
    pub fn with_http_keep_alive(mut self, enabled: bool) -> Self {
        self.http_keep_alive = enabled;
        self
    }

    /// Enables or disables in-memory DNS caching (`--no-dns-cache`).
    pub fn with_dns_cache(mut self, enabled: bool) -> Self {
        self.dns_cache = enabled;
        self
    }

    /// Sets IP family filtering/preference (`-4`, `-6`, `--prefer-family`).
    pub fn with_ip_family(mut self, policy: IpFamilyPolicy) -> Self {
        self.ip_family = policy;
        self
    }
}

impl fmt::Debug for TransportConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportConfig")
            .field("tls", &self.tls)
            .field("dns_timeout", &self.dns_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("local_address", &self.local_address)
            .field("http_keep_alive", &self.http_keep_alive)
            .field("dns_cache", &self.dns_cache)
            .field("ip_family", &self.ip_family)
            .field("http_version", &self.http_version)
            .field(
                "dns_resolver",
                &if self.dns_resolver.is_some() {
                    "Some(<custom>)"
                } else {
                    "None"
                },
            )
            .finish()
    }
}

/// A single-hop HTTP/HTTPS request with explicit proxy routing.
#[derive(Clone)]
pub struct TransportRequest {
    /// HTTP request method (e.g., `GET`, `HEAD`, `POST`, `PUT`).
    pub method: Method,
    /// Target URL (`http://` or `https://`).
    pub url: Url,
    /// Additional HTTP request headers for this hop.
    pub headers: HeaderMap,
    /// Optional request body bytes.
    pub body: Option<Bytes>,
    /// Explicit proxy route for this single hop.
    pub route: ProxyRoute,
}

impl TransportRequest {
    /// Constructs a new request with explicit method, URL, and proxy route.
    pub fn new(method: Method, url: Url, route: ProxyRoute) -> Self {
        Self {
            method,
            url,
            headers: HeaderMap::new(),
            body: None,
            route,
        }
    }

    /// Constructs a `GET` request for `url` using `route`.
    pub fn get(url: Url, route: ProxyRoute) -> Self {
        Self::new(Method::GET, url, route)
    }

    /// Inserts an HTTP header onto this request.
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// Replaces the header map on this request.
    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// Sets an optional request body.
    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Some(body.into());
        self
    }
}

impl fmt::Debug for TransportRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut sanitized_url = self.url.clone();
        if !sanitized_url.username().is_empty() || sanitized_url.password().is_some() {
            let _ = sanitized_url.set_username("<redacted>");
            let _ = sanitized_url.set_password(None);
        }

        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                let name = k.as_str();
                if name.eq_ignore_ascii_case("authorization")
                    || name.eq_ignore_ascii_case("proxy-authorization")
                    || name.eq_ignore_ascii_case("cookie")
                {
                    (name, "<redacted>")
                } else {
                    (name, v.to_str().unwrap_or("<non-utf8>"))
                }
            })
            .collect();

        f.debug_struct("TransportRequest")
            .field("method", &self.method)
            .field("url", &sanitized_url.as_str())
            .field("headers", &redacted_headers)
            .field("body_len", &self.body.as_ref().map(Bytes::len))
            .field("route", &self.route)
            .finish()
    }
}

/// Statistics collected while streaming a response body to a writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamStats {
    /// Total raw payload bytes written to the sink.
    pub bytes_written: u64,
    /// Number of non-empty chunks received and written.
    pub chunk_count: usize,
}

/// Streaming HTTP/HTTPS response whose body is read incrementally without full-body buffering.
pub struct TransportResponse {
    inner: ResponseInner,
    slot: Option<OwnedSemaphorePermit>,
}

enum ResponseInner {
    Tcp(reqwest::Response),
    #[cfg(feature = "http3")]
    Quic(Box<http3::Http3Response>),
}

impl TransportResponse {
    /// Keeps `slot` occupied until the body ends or this response is dropped.
    pub(crate) fn occupy(mut self, slot: OwnedSemaphorePermit) -> Self {
        self.slot = Some(slot);
        self
    }

    /// Returns the HTTP status code.
    pub fn status(&self) -> StatusCode {
        match &self.inner {
            ResponseInner::Tcp(response) => response.status(),
            #[cfg(feature = "http3")]
            ResponseInner::Quic(response) => response.status,
        }
    }

    /// Returns the HTTP protocol version.
    pub fn version(&self) -> Version {
        match &self.inner {
            ResponseInner::Tcp(response) => response.version(),
            #[cfg(feature = "http3")]
            ResponseInner::Quic(_) => Version::HTTP_3,
        }
    }

    /// Returns the response headers.
    pub fn headers(&self) -> &HeaderMap {
        match &self.inner {
            ResponseInner::Tcp(response) => response.headers(),
            #[cfg(feature = "http3")]
            ResponseInner::Quic(response) => &response.headers,
        }
    }

    /// Returns the exact response body length if known from HTTP framing.
    pub fn content_length(&self) -> Option<u64> {
        match &self.inner {
            ResponseInner::Tcp(response) => response.content_length(),
            #[cfg(feature = "http3")]
            ResponseInner::Quic(response) => {
                crate::resume::parse_strict_content_length(&response.headers)
                    .ok()
                    .flatten()
            }
        }
    }

    /// Returns the URL of this response.
    pub fn url(&self) -> &Url {
        match &self.inner {
            ResponseInner::Tcp(response) => response.url(),
            #[cfg(feature = "http3")]
            ResponseInner::Quic(response) => &response.url,
        }
    }

    /// Reads the next chunk from the streaming response body, returning `Ok(None)` at EOF.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, RwgetError> {
        self.next_chunk_ignore_length(false).await
    }

    /// Reads the next chunk from the streaming response body, returning `Ok(None)` at EOF.
    ///
    /// When `ignore_length` is `true` (`--ignore-length`), premature EOF before a bogus
    /// `Content-Length` header is reached is treated as a clean end-of-stream (`Ok(None)`).
    pub async fn next_chunk_ignore_length(
        &mut self,
        ignore_length: bool,
    ) -> Result<Option<Bytes>, RwgetError> {
        let chunk = match &mut self.inner {
            ResponseInner::Tcp(response) => match response.chunk().await {
                Ok(chunk) => chunk,
                // Ignoring a declared length must not hide a broken chunk stream.
                Err(err)
                    if ignore_length
                        && response
                            .headers()
                            .contains_key(http::header::CONTENT_LENGTH)
                        && !response
                            .headers()
                            .contains_key(http::header::TRANSFER_ENCODING)
                        && is_incomplete_body_eof(&err) =>
                {
                    None
                }
                Err(err) => return Err(classify_reqwest_error(&err)),
            },
            #[cfg(feature = "http3")]
            ResponseInner::Quic(response) => response.next_chunk(ignore_length).await?,
        };
        if chunk.is_none() {
            self.slot = None;
        }
        Ok(chunk)
    }

    /// Streams the remaining response body directly into `writer` chunk-by-chunk,
    /// returning the total bytes and non-empty chunks written.
    pub async fn stream_to_writer<W: Write>(
        &mut self,
        writer: &mut W,
    ) -> Result<StreamStats, RwgetError> {
        let mut bytes_written: u64 = 0;
        let mut chunk_count: usize = 0;

        while let Some(chunk) = self.next_chunk().await? {
            if chunk.is_empty() {
                continue;
            }
            writer.write_all(&chunk).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!("failed writing response body: {err}"),
                )
            })?;
            bytes_written = bytes_written.saturating_add(chunk.len() as u64);
            chunk_count += 1;
        }

        writer.flush().map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!("failed flushing response body: {err}"),
            )
        })?;

        Ok(StreamStats {
            bytes_written,
            chunk_count,
        })
    }
}

impl fmt::Debug for TransportResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportResponse")
            .field("status", &self.status())
            .field("version", &self.version())
            .field("content_length", &self.content_length())
            .finish()
    }
}

/// Reusable streaming HTTP/HTTPS transport client that isolates per-route Reqwest clients
/// and shares an optional in-memory DNS cache across hops.
pub struct TransportClient {
    config: TransportConfig,
    clients: Mutex<HashMap<ProxyRoute, reqwest::Client>>,
    dns_cache: Arc<Mutex<HashMap<String, Vec<SocketAddr>>>>,
    request_slots: Arc<Semaphore>,
    #[cfg(feature = "http3")]
    http3: http3::Http3Client,
}

impl TransportClient {
    /// Creates a new transport client with the given configuration.
    pub fn new(config: TransportConfig) -> Self {
        Self {
            config,
            clients: Mutex::new(HashMap::new()),
            dns_cache: Arc::new(Mutex::new(HashMap::new())),
            request_slots: Arc::new(Semaphore::new(MAX_REQUESTS_IN_FLIGHT)),
            #[cfg(feature = "http3")]
            http3: http3::Http3Client::default(),
        }
    }

    /// Replaces [`MAX_REQUESTS_IN_FLIGHT`] for this client.
    pub fn with_request_limit(mut self, limit: usize) -> Self {
        self.request_slots = Arc::new(Semaphore::new(limit));
        self
    }

    /// Waits for a free request slot. Callers must not hold one while they wait for another.
    pub(crate) async fn request_slot(
        &self,
        cancel: &CancellationToken,
    ) -> Result<OwnedSemaphorePermit, RwgetError> {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(cancelled_error()),
            slot = Arc::clone(&self.request_slots).acquire_owned() => {
                Ok(slot.expect("request slots are never closed"))
            }
        }
    }

    /// Creates a transport client with default strict TLS and Windows native roots.
    pub fn with_default_config() -> Self {
        Self::new(TransportConfig::default())
    }

    /// Returns the immutable transport configuration.
    pub fn config(&self) -> &TransportConfig {
        &self.config
    }

    /// Resolves `host:port` using this client's DNS cache (`--dns-cache`),
    /// `--dns-timeout`, and IP family policy (`-4`, `-6`, `--prefer-family`).
    pub async fn resolve_host_addrs(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, RwgetError> {
        let unbracketed = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            if !self.config.ip_family.allows_ip(ip) {
                return Err(RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::General,
                    format!("rwget: address '{host}' does not match requested IP family"),
                ));
            }
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let key = unbracketed.to_ascii_lowercase();
        if self.config.dns_cache {
            let guard = self.dns_cache.lock().expect("lock dns cache");
            if let Some(cached) = guard.get(&key) {
                let with_port: Vec<SocketAddr> = cached
                    .iter()
                    .map(|a| SocketAddr::new(a.ip(), port))
                    .collect();
                if !with_port.is_empty() {
                    return Ok(with_port);
                }
            }
        }

        let lookup_fut = tokio::net::lookup_host((unbracketed, port));
        let raw_addrs: Vec<SocketAddr> = match self.config.dns_timeout {
            Some(timeout) => match tokio::time::timeout(timeout, lookup_fut).await {
                Ok(Ok(iter)) => iter.collect(),
                Ok(Err(err)) => {
                    return Err(RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        ErrorDetail::TransientNetwork,
                        format!("rwget: DNS lookup failed for '{host}': {err}"),
                    ));
                }
                Err(_) => {
                    return Err(RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        ErrorDetail::Timeout,
                        format!("rwget: DNS lookup timed out for '{host}'"),
                    ));
                }
            },
            None => lookup_fut
                .await
                .map_err(|err| {
                    RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        ErrorDetail::TransientNetwork,
                        format!("rwget: DNS lookup failed for '{host}': {err}"),
                    )
                })?
                .collect(),
        };

        let filtered = self.config.ip_family.apply(raw_addrs);
        if filtered.is_empty() {
            return Err(RwgetError::with_detail(
                WgetExitCode::NetworkError,
                ErrorDetail::General,
                format!("rwget: unable to resolve host address '{host}' for requested IP family"),
            ));
        }

        if self.config.dns_cache {
            let mut guard = self.dns_cache.lock().expect("lock dns cache");
            guard.insert(key, filtered.clone());
        }

        Ok(filtered)
    }

    /// Sends a single HTTP/HTTPS hop without automatic redirects or implicit retries.
    pub async fn send_once(
        &self,
        request: TransportRequest,
    ) -> Result<TransportResponse, RwgetError> {
        match request.url.scheme() {
            "http" | "https" => {}
            other => {
                return Err(RwgetError::new(
                    WgetExitCode::ProtocolError,
                    format!("unsupported URL scheme '{other}' in HTTP/HTTPS transport"),
                ));
            }
        }

        let version = self.config.http_version;
        if version.is_required() && request.url.scheme() != "https" {
            return Err(RwgetError::new(
                WgetExitCode::ProtocolError,
                "rwget: --http-version=2 and 3 require an https:// URL",
            ));
        }
        if version == HttpVersionPolicy::Http3 {
            return self.send_http3(request).await;
        }

        // Enforce `-4`/`-6` on IP literal targets when connecting directly (since Reqwest
        // bypasses `dns_resolver` for IP literals).
        if request.route == ProxyRoute::Direct {
            if let Some(raw_host) = request.url.host_str() {
                let unbracketed = raw_host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(raw_host);
                if let Ok(ip) = unbracketed.parse::<IpAddr>() {
                    if !self.config.ip_family.allows_ip(ip) {
                        return Err(RwgetError::with_detail(
                            WgetExitCode::NetworkError,
                            ErrorDetail::General,
                            format!(
                                "rwget: host '{raw_host}' is incompatible with requested IP family"
                            ),
                        ));
                    }
                }
            }
        }

        let client = self.client_for_route(&request.route)?;
        let mut req_builder = client.request(request.method, request.url);

        if !request.headers.is_empty() {
            req_builder = req_builder.headers(request.headers);
        }

        if let Some(body) = request.body {
            req_builder = req_builder.body(body);
        }

        let response = req_builder.send().await.map_err(|err| {
            if version == HttpVersionPolicy::Http2 {
                classify_required_http2_error(&err)
            } else {
                classify_reqwest_error(&err)
            }
        })?;

        Ok(TransportResponse {
            inner: ResponseInner::Tcp(response),
            slot: None,
        })
    }

    /// Sends a request over QUIC. Proxied hops fail before the target is resolved, so nothing
    /// about them reaches the local network.
    async fn send_http3(&self, request: TransportRequest) -> Result<TransportResponse, RwgetError> {
        let unavailable = |reason: &str| {
            RwgetError::new(
                WgetExitCode::ProtocolError,
                format!("rwget: --http-version=3 {reason}"),
            )
        };
        if request.route != ProxyRoute::Direct {
            return Err(unavailable(
                "cannot be used through a proxy; use --http-version=2 to keep the proxy, \
                 or --no-proxy to connect directly",
            ));
        }
        #[cfg(not(feature = "http3"))]
        return Err(unavailable("is not included in this build"));
        #[cfg(feature = "http3")]
        {
            let host = request.url.host_str().unwrap_or_default();
            let port = request.url.port_or_known_default().unwrap_or(443);
            let addrs = self.resolve_host_addrs(host, port).await?;
            let options = http3::ConnectOptions {
                tls: &self.config.tls,
                local_address: self.config.local_address,
                connect_timeout: self.config.connect_timeout,
            };
            let response = self.http3.send(request, &addrs, options).await?;
            Ok(TransportResponse {
                inner: ResponseInner::Quic(Box::new(response)),
                slot: None,
            })
        }
    }

    fn client_for_route(&self, route: &ProxyRoute) -> Result<reqwest::Client, RwgetError> {
        {
            let guard = self.clients.lock().expect("lock transport client cache");
            if let Some(existing) = guard.get(route) {
                return Ok(existing.clone());
            }
        }

        let built = self.build_reqwest_client(route)?;
        let mut guard = self.clients.lock().expect("lock transport client cache");
        let entry = guard.entry(route.clone()).or_insert_with(|| built);
        Ok(entry.clone())
    }

    fn build_reqwest_client(&self, route: &ProxyRoute) -> Result<reqwest::Client, RwgetError> {
        // Order matters: `.no_proxy()` clears any proxies and disables implicit OS/env proxies;
        // explicit `.proxy(...)` is applied strictly afterwards when `route` is proxied.
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .no_proxy();

        if let Some(proxy) = route.to_reqwest_proxy()? {
            builder = builder.proxy(proxy);
        }

        if let Some(local_ip) = self.config.local_address {
            builder = builder.local_address(local_ip);
        }

        if !self.config.http_keep_alive {
            builder = builder.pool_max_idle_per_host(0);
        }

        if let Some(connect_timeout) = self.config.connect_timeout {
            builder = builder.connect_timeout(connect_timeout);
        }

        if let Some(read_timeout) = self.config.read_timeout {
            builder = builder.read_timeout(read_timeout);
        }

        // Install our unified DNS resolver wrapper whenever custom resolver, DNS cache,
        // DNS timeout, or IP family filtering/preference is configured.
        let inner: Arc<dyn reqwest::dns::Resolve> = match &self.config.dns_resolver {
            Some(custom) => Arc::clone(custom),
            None => Arc::new(TokioLookupDnsResolver),
        };
        builder = builder.dns_resolver(Arc::new(RwgetDnsResolver {
            inner,
            cache: Arc::clone(&self.dns_cache),
            cache_enabled: self.config.dns_cache,
            timeout: self.config.dns_timeout,
            ip_family: self.config.ip_family,
        }));

        builder = self
            .config
            .tls
            .apply_to_client_builder(builder, self.config.http_version)?;

        builder.build().map_err(|err| {
            if let Some(detail) = find_tls_verification_error(&err) {
                return RwgetError::new(
                    WgetExitCode::SslVerifyError,
                    format!("TLS configuration error: {detail}"),
                );
            }
            let detail = sanitize_error_detail(&err);
            let lower = detail.to_ascii_lowercase();
            if lower.contains("cert") || lower.contains("tls") || lower.contains("root") {
                RwgetError::new(
                    WgetExitCode::SslVerifyError,
                    format!("TLS configuration error: {detail}"),
                )
            } else {
                RwgetError::new(
                    WgetExitCode::GenericError,
                    format!("failed to initialize HTTP transport client: {detail}"),
                )
            }
        })
    }
}

impl fmt::Debug for TransportClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportClient")
            .field("config", &self.config)
            .finish()
    }
}

/// Returns `true` when `err` returned by `reqwest::Response::chunk()` represents HTTP/1.1
/// premature EOF before a declared `Content-Length` was reached (used exclusively when
/// `--ignore-length` is active).
fn is_incomplete_body_eof(err: &reqwest::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(node) = current {
        if let Some(io_err) = node.downcast_ref::<io::Error>() {
            if io_err.kind() == io::ErrorKind::UnexpectedEof {
                return true;
            }
        }
        let msg = node.to_string().to_ascii_lowercase();
        if msg.contains("end of file before message length reached")
            || msg.contains("incomplete message")
        {
            return true;
        }
        current = node.source();
    }
    false
}

/// System DNS resolver backed by `tokio::net::lookup_host`.
struct TokioLookupDnsResolver;

impl reqwest::dns::Resolve for TokioLookupDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Unified DNS resolver wrapper implementing `--dns-cache`/`--no-dns-cache`,
/// `--dns-timeout`, `-4`/`--inet4-only`, `-6`/`--inet6-only`, and `--prefer-family`.
struct RwgetDnsResolver {
    inner: Arc<dyn reqwest::dns::Resolve>,
    cache: Arc<Mutex<HashMap<String, Vec<SocketAddr>>>>,
    cache_enabled: bool,
    timeout: Option<Duration>,
    ip_family: IpFamilyPolicy,
}

impl reqwest::dns::Resolve for RwgetDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let key = name.as_str().to_ascii_lowercase();
        let cache = Arc::clone(&self.cache);
        let cache_enabled = self.cache_enabled;
        let timeout = self.timeout;
        let ip_family = self.ip_family;

        if cache_enabled {
            if let Some(hit) = cache.lock().expect("lock dns cache").get(&key).cloned() {
                return Box::pin(async move {
                    let iter: reqwest::dns::Addrs = Box::new(hit.into_iter());
                    Ok(iter)
                });
            }
        }

        let fut = self.inner.resolve(name);
        Box::pin(async move {
            let resolved_iter = match timeout {
                Some(limit) => match tokio::time::timeout(limit, fut).await {
                    Ok(res) => res?,
                    Err(_) => {
                        return Err(Box::new(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "DNS lookup timed out",
                        ))
                            as Box<dyn std::error::Error + Send + Sync>);
                    }
                },
                None => fut.await?,
            };

            let raw: Vec<SocketAddr> = resolved_iter.collect();
            let filtered = ip_family.apply(raw);
            if filtered.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no matching IP addresses for requested address family",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            if cache_enabled {
                cache
                    .lock()
                    .expect("lock dns cache")
                    .insert(key, filtered.clone());
            }

            let iter: reqwest::dns::Addrs = Box::new(filtered.into_iter());
            Ok(iter)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use http::header::{AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION, USER_AGENT};
    use http::HeaderValue;
    use url::Url;

    use super::{resolve_bind_address, IpFamilyPolicy, TransportClient, TransportRequest};
    use crate::cli::PreferFamily;
    use crate::error::WgetExitCode;
    use crate::proxy::{ProxyEndpoint, ProxyRoute, ProxyScheme};

    #[test]
    fn transport_request_debug_redacts_sensitive_headers_and_url_credentials() {
        let url = Url::parse("https://alice:TopSecret123@example.invalid/file.bin").unwrap();
        let route = ProxyRoute::socks5h(
            ProxyEndpoint::new(ProxyScheme::Socks5h, "127.0.0.1", 1080)
                .with_credentials("proxyuser", "ProxyPass456"),
        );
        let req = TransportRequest::get(url, route)
            .with_header(
                AUTHORIZATION,
                HeaderValue::from_static("Basic dXNlcjpwYXNz"),
            )
            .with_header(
                PROXY_AUTHORIZATION,
                HeaderValue::from_static("Basic cHJveHk6cGFzcw=="),
            )
            .with_header(COOKIE, HeaderValue::from_static("session=SecretCookie789"))
            .with_header(USER_AGENT, HeaderValue::from_static("rwget-test/0.1"));

        let rendered = format!("{req:?}");
        assert!(!rendered.contains("TopSecret123"), "URL password leaked");
        assert!(!rendered.contains("ProxyPass456"), "proxy password leaked");
        assert!(!rendered.contains("dXNlcjpwYXNz"), "Authorization leaked");
        assert!(
            !rendered.contains("cHJveHk6cGFzcw=="),
            "Proxy-Authorization leaked"
        );
        assert!(!rendered.contains("SecretCookie789"), "Cookie leaked");
        assert!(rendered.contains("rwget-test/0.1"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn ip_family_policy_filters_sorts_and_validates_bind_address() {
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 80);

        let only4 = IpFamilyPolicy {
            inet4_only: true,
            ..Default::default()
        };
        assert_eq!(only4.apply(vec![v6, v4]), vec![v4]);

        let only6 = IpFamilyPolicy {
            inet6_only: true,
            ..Default::default()
        };
        assert_eq!(only6.apply(vec![v4, v6]), vec![v6]);

        let pref4 = IpFamilyPolicy {
            prefer_family: PreferFamily::Ipv4,
            ..Default::default()
        };
        assert_eq!(pref4.apply(vec![v6, v4]), vec![v4, v6]);

        let pref6 = IpFamilyPolicy {
            prefer_family: PreferFamily::Ipv6,
            ..Default::default()
        };
        assert_eq!(pref6.apply(vec![v4, v6]), vec![v6, v4]);

        assert_eq!(
            resolve_bind_address("127.0.0.1", IpFamilyPolicy::default()).unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            resolve_bind_address("not valid/addr", IpFamilyPolicy::default())
                .unwrap_err()
                .exit_code(),
            WgetExitCode::ParseError
        );
        assert_eq!(
            resolve_bind_address("127.0.0.1", only6)
                .unwrap_err()
                .exit_code(),
            WgetExitCode::NetworkError
        );
    }

    #[tokio::test]
    async fn unsupported_url_scheme_fails_with_protocol_error() {
        let client = TransportClient::with_default_config();
        let url = Url::parse("ftp://127.0.0.1/file.bin").unwrap();
        let req = TransportRequest::get(url, ProxyRoute::Direct);

        let err = client.send_once(req).await.unwrap_err();
        assert_eq!(err.exit_code(), WgetExitCode::ProtocolError);
    }
}
