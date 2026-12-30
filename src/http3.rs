//! HTTP/3 requests over QUIC for `--http-version=3`.
//!
//! Only direct HTTPS requests get here: [`crate::transport`] rejects proxied and plain HTTP hops
//! before any name is resolved. Certificates are checked by the same TLS configuration as every
//! other connection, restricted to TLS 1.3 as QUIC requires.

use std::collections::HashMap;
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3_quinn::quinn;
use http::header::{HeaderValue, ACCEPT, HOST};
use http::{HeaderMap, StatusCode, Uri};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::ConnectionError;
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

use crate::cli::SecureProtocol;
use crate::error::{ErrorDetail, RwgetError, WgetExitCode};
use crate::resume::parse_strict_content_length;
use crate::tls::TlsConfig;
use crate::transport::TransportRequest;

/// Applies when `--connect-timeout` is not set. Networks that drop UDP never report an error, and
/// waiting for the 900 second read timeout would look like a hang.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Keeps idle connections usable while another segment or job is still being written.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

type Requests = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type RequestStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Origin = (String, u16);
/// Held while connecting, so overlapping first requests share one handshake.
type ConnectionSlot = Arc<AsyncMutex<Option<Connection>>>;

#[derive(Clone)]
struct Connection {
    quic: quinn::Connection,
    requests: Requests,
}

/// Pool of QUIC connections, one per origin.
#[derive(Default)]
pub(crate) struct Http3Client {
    config: Mutex<Option<quinn::ClientConfig>>,
    connections: Mutex<HashMap<Origin, ConnectionSlot>>,
}

/// Connection settings taken from the transport configuration.
pub(crate) struct ConnectOptions<'a> {
    pub tls: &'a TlsConfig,
    pub local_address: Option<IpAddr>,
    pub connect_timeout: Option<Duration>,
}

impl Http3Client {
    /// Sends one request, connecting to one of `addrs` unless the origin is already connected.
    pub(crate) async fn send(
        &self,
        request: TransportRequest,
        addrs: &[SocketAddr],
        options: ConnectOptions<'_>,
    ) -> Result<Http3Response, RwgetError> {
        let url = request.url;
        let host = url.host_str().unwrap_or_default().to_string();
        let port = url.port_or_known_default().unwrap_or(443);
        let http_request = build_request(request.method, &url, request.headers)?;

        let slot = {
            let mut connections = self.connections.lock().expect("lock HTTP/3 connections");
            Arc::clone(connections.entry((host.clone(), port)).or_default())
        };
        let mut connection = {
            let mut current = slot.lock().await;
            match current.as_ref() {
                Some(open) if open.quic.close_reason().is_none() => open.clone(),
                _ => {
                    let config = self.client_config(options.tls)?;
                    let opened = connect(config, &host, addrs, &options).await?;
                    current.insert(opened).clone()
                }
            }
        };

        let quic = connection.quic;
        let mut stream = connection
            .requests
            .send_request(http_request)
            .await
            .map_err(|err| h3_error(&quic, err))?;
        stream.finish().await.map_err(|err| h3_error(&quic, err))?;
        let (head, ()) = stream
            .recv_response()
            .await
            .map_err(|err| h3_error(&quic, err))?
            .into_parts();
        Ok(Http3Response {
            status: head.status,
            remaining: parse_strict_content_length(&head.headers).ok().flatten(),
            headers: head.headers,
            url,
            quic,
            stream,
        })
    }

    fn client_config(&self, tls: &TlsConfig) -> Result<quinn::ClientConfig, RwgetError> {
        let mut cached = self.config.lock().expect("lock HTTP/3 configuration");
        if let Some(config) = cached.as_ref() {
            return Ok(config.clone());
        }
        let tls = tls.clone().with_secure_protocol(SecureProtocol::Tls13);
        let tls = tls.build_rustls_client_config(vec![b"h3".to_vec()], true)?;
        // QUIC protects its first packets with this suite whatever `--ciphers` selects.
        let initial_suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|suite| suite.quic_suite())
            .expect("ring supports QUIC");
        let quic_tls = QuicClientConfig::with_initial(tls, initial_suite).map_err(|err| {
            RwgetError::new(
                WgetExitCode::SslVerifyError,
                format!("rwget: TLS configuration cannot be used for HTTP/3: {err}"),
            )
        })?;
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
        let mut config = quinn::ClientConfig::new(Arc::new(quic_tls));
        config.transport_config(Arc::new(transport));
        Ok(cached.insert(config).clone())
    }
}

fn build_request(
    method: http::Method,
    url: &Url,
    mut headers: HeaderMap,
) -> Result<http::Request<()>, RwgetError> {
    let invalid = |err: &dyn std::fmt::Display| {
        RwgetError::new(
            WgetExitCode::ProtocolError,
            format!("rwget: cannot build the HTTP/3 request: {err}"),
        )
    };
    let uri: Uri = url.as_str().parse().map_err(|err| invalid(&err))?;
    let mut parts = uri.into_parts();
    // HTTP/3 carries the host in `:authority`; a second, different value would be rejected.
    if let Some(host) = headers.remove(HOST) {
        parts.authority = Some(host.as_bytes().try_into().map_err(|err| invalid(&err))?);
    }
    headers
        .entry(ACCEPT)
        .or_insert(HeaderValue::from_static("*/*"));
    let uri = Uri::from_parts(parts).map_err(|err| invalid(&err))?;
    let mut request = http::Request::new(());
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    Ok(request)
}

async fn connect(
    config: quinn::ClientConfig,
    host: &str,
    addrs: &[SocketAddr],
    options: &ConnectOptions<'_>,
) -> Result<Connection, RwgetError> {
    let usable = |addr: &&SocketAddr| {
        options
            .local_address
            .is_none_or(|local| local.is_ipv4() == addr.is_ipv4())
    };
    let mut last_error = RwgetError::new(
        WgetExitCode::NetworkError,
        format!("rwget: no address of '{host}' matches --bind-address"),
    );
    for addr in addrs.iter().filter(usable) {
        let timeout = options.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT);
        let attempt = connect_to(config.clone(), host, *addr, options.local_address);
        match tokio::time::timeout(timeout, attempt).await {
            Ok(Ok(connection)) => return Ok(connection),
            // Another address cannot repair a rejected certificate or protocol.
            Ok(Err(err)) if err.exit_code() != WgetExitCode::NetworkError => return Err(err),
            Ok(Err(err)) => last_error = err,
            Err(_) => {
                last_error = RwgetError::with_detail(
                    WgetExitCode::NetworkError,
                    ErrorDetail::Timeout,
                    format!("network timeout: no HTTP/3 answer from {addr} (UDP)"),
                );
            }
        }
    }
    Err(last_error)
}

async fn connect_to(
    config: quinn::ClientConfig,
    host: &str,
    addr: SocketAddr,
    local_address: Option<IpAddr>,
) -> Result<Connection, RwgetError> {
    let local = local_address.unwrap_or(match addr {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    });
    let endpoint = quinn::Endpoint::client(SocketAddr::new(local, 0)).map_err(|err| {
        RwgetError::new(
            WgetExitCode::NetworkError,
            format!("rwget: cannot open a UDP socket on {local}: {err}"),
        )
    })?;
    let server_name = host.trim_start_matches('[').trim_end_matches(']');
    let quic = endpoint
        .connect_with(config, addr, server_name)
        .map_err(|err| {
            RwgetError::new(
                WgetExitCode::NetworkError,
                format!("rwget: cannot start an HTTP/3 connection: {err}"),
            )
        })?
        .await
        .map_err(|err| quic_error(&err))?;
    let (mut driver, requests) = h3::client::new(h3_quinn::Connection::new(quic.clone()))
        .await
        .map_err(|err| h3_error(&quic, err))?;
    // Reports nothing itself: requests see the same failure. The runtime drops it on exit, so an
    // idle connection never delays the end of the program.
    tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
    Ok(Connection { quic, requests })
}

/// Response whose body is read from its QUIC stream chunk by chunk.
pub(crate) struct Http3Response {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) url: Url,
    /// Declared body bytes still to come.
    remaining: Option<u64>,
    quic: quinn::Connection,
    stream: RequestStream,
}

impl Http3Response {
    /// Reads the next chunk and checks it against `Content-Length`, which QUIC does not enforce.
    pub(crate) async fn next_chunk(
        &mut self,
        ignore_length: bool,
    ) -> Result<Option<Bytes>, RwgetError> {
        let chunk = match self.stream.recv_data().await {
            Ok(Some(mut data)) => {
                let len = data.remaining();
                data.copy_to_bytes(len)
            }
            Ok(None) => {
                return match self.remaining {
                    Some(missing) if missing > 0 && !ignore_length => Err(RwgetError::with_detail(
                        WgetExitCode::NetworkError,
                        ErrorDetail::TransientNetwork,
                        format!("network error: body ended {missing} bytes early"),
                    )),
                    _ => Ok(None),
                };
            }
            Err(err) => return Err(h3_error(&self.quic, err)),
        };
        if let Some(remaining) = self.remaining.as_mut().filter(|_| !ignore_length) {
            *remaining = remaining.checked_sub(chunk.len() as u64).ok_or_else(|| {
                RwgetError::new(
                    WgetExitCode::ServerError,
                    "rwget: ERROR: server sent more bytes than declared.",
                )
            })?;
        }
        Ok(Some(chunk))
    }
}

/// Maps a QUIC error code that carries a TLS alert, like [`crate::tls`] does for TCP connections.
fn crypto_error(code: u64, message: &str) -> Option<RwgetError> {
    match code.checked_sub(0x100)? {
        40 | 42..=48 | 51 | 70 | 113 | 114 | 116 => Some(RwgetError::new(
            WgetExitCode::SslVerifyError,
            format!("TLS certificate verification failed: {message}"),
        )),
        120 => Some(RwgetError::new(
            WgetExitCode::ProtocolError,
            format!("rwget: the server does not speak HTTP/3: {message}"),
        )),
        _ => None,
    }
}

fn transient(message: impl std::fmt::Display) -> RwgetError {
    RwgetError::with_detail(
        WgetExitCode::NetworkError,
        ErrorDetail::TransientNetwork,
        format!("network error: {message}"),
    )
}

fn quic_error(err: &ConnectionError) -> RwgetError {
    let code = match err {
        ConnectionError::TransportError(err) => Some(u64::from(err.code)),
        ConnectionError::ConnectionClosed(close) => Some(u64::from(close.error_code)),
        ConnectionError::VersionMismatch => {
            return RwgetError::new(
                WgetExitCode::ProtocolError,
                format!("rwget: HTTP/3 is not available: {err}"),
            );
        }
        ConnectionError::TimedOut => {
            return RwgetError::with_detail(
                WgetExitCode::NetworkError,
                ErrorDetail::Timeout,
                "network timeout: the HTTP/3 connection stopped responding",
            );
        }
        _ => None,
    };
    code.and_then(|code| crypto_error(code, &err.to_string()))
        .unwrap_or_else(|| transient(err))
}

/// Explains an HTTP/3 failure. When the whole connection is gone its QUIC close reason says more
/// than the error of one stream.
fn h3_error(quic: &quinn::Connection, err: impl std::fmt::Display) -> RwgetError {
    match quic.close_reason() {
        Some(reason) => quic_error(&reason),
        None => transient(err),
    }
}
