//! Loopback HTTP/1.1 forward and HTTPS `CONNECT` test proxy (`127.0.0.1:0`)
//! with explicit target allowlisting, optional Basic `Proxy-Authorization`,
//! rejection/close modes, and sanitized session recording.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_FORWARD_BYTES: usize = 1024 * 1024;

/// Authentication policy for [`HttpTestProxy`].
#[derive(Debug, Clone)]
pub enum HttpProxyAuthMode {
    /// No `Proxy-Authorization` required.
    NoAuth,
    /// Requires HTTP Basic `Proxy-Authorization` matching the configured test credentials.
    Basic {
        expected_user: String,
        expected_pass: String,
    },
}

/// Forwarding / rejection mode for [`HttpTestProxy`].
#[derive(Debug, Clone)]
pub enum HttpProxyBehavior {
    /// Forwards plain HTTP requests and HTTPS `CONNECT` tunnels strictly for explicit
    /// `(lowercase_host, port)` entries mapped to local loopback upstreams.
    /// Any unlisted destination is rejected with `403 Forbidden`.
    Forward(HashMap<(String, u16), SocketAddr>),
    /// Rejects every plain HTTP or `CONNECT` request with the given HTTP status and reason
    /// without ever contacting an upstream server.
    Reject {
        status_code: u16,
        reason: &'static str,
    },
    /// Immediately closes the client TCP connection after reading the request head
    /// without writing any HTTP response.
    CloseImmediately,
}

/// Configuration for [`HttpTestProxy`].
#[derive(Debug, Clone)]
pub struct HttpProxyConfig {
    pub auth: HttpProxyAuthMode,
    pub behavior: HttpProxyBehavior,
}

impl HttpProxyConfig {
    /// Forwarding HTTP/CONNECT proxy without authentication for multiple allowed targets.
    pub fn forward_routes(routes: impl IntoIterator<Item = ((String, u16), SocketAddr)>) -> Self {
        let map = routes
            .into_iter()
            .map(|((host, port), addr)| ((host.to_ascii_lowercase(), port), addr))
            .collect();
        Self {
            auth: HttpProxyAuthMode::NoAuth,
            behavior: HttpProxyBehavior::Forward(map),
        }
    }

    /// Forwarding HTTP/CONNECT proxy without authentication for a single `(host, port)` target.
    pub fn forward_single(host: &str, port: u16, upstream: SocketAddr) -> Self {
        Self::forward_routes([((host.to_string(), port), upstream)])
    }

    /// Proxy that rejects every plain HTTP and `CONNECT` request with `status_code` / `reason`.
    pub fn reject(status_code: u16, reason: &'static str) -> Self {
        Self {
            auth: HttpProxyAuthMode::NoAuth,
            behavior: HttpProxyBehavior::Reject {
                status_code,
                reason,
            },
        }
    }

    /// Proxy that closes the socket immediately upon receiving a request without replying.
    pub fn close_immediately() -> Self {
        Self {
            auth: HttpProxyAuthMode::NoAuth,
            behavior: HttpProxyBehavior::CloseImmediately,
        }
    }

    /// Enables HTTP Basic `Proxy-Authorization` verification on this proxy configuration.
    pub fn with_basic_auth(mut self, expected_user: &str, expected_pass: &str) -> Self {
        self.auth = HttpProxyAuthMode::Basic {
            expected_user: expected_user.to_string(),
            expected_pass: expected_pass.to_string(),
        };
        self
    }
}

/// Sanitized record of a single client request handled by [`HttpTestProxy`].
///
/// Raw credentials and `Proxy-Authorization` tokens are NEVER stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedHttpProxySession {
    pub method: String,
    pub target: String,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub has_proxy_authorization: bool,
    pub proxy_authorization_scheme: Option<String>,
    pub proxy_authorization_accepted: Option<bool>,
    pub response_status: Option<u16>,
    pub forwarded_to: Option<SocketAddr>,
}

struct ProxyState {
    config: HttpProxyConfig,
    sessions: Mutex<Vec<RecordedHttpProxySession>>,
}

/// Loopback-only HTTP forward + HTTPS `CONNECT` test proxy binding `127.0.0.1:0`.
pub struct HttpTestProxy {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    state: Arc<ProxyState>,
    accept_thread: Option<JoinHandle<()>>,
}

impl HttpTestProxy {
    /// Starts the test HTTP proxy on `127.0.0.1:0`.
    pub fn start(config: HttpProxyConfig) -> Self {
        let listener =
            TcpListener::bind("127.0.0.1:0").expect("bind loopback HTTP proxy on 127.0.0.1:0");
        let addr = listener.local_addr().expect("read local HTTP proxy addr");
        let shutdown = Arc::new(AtomicBool::new(false));
        let state = Arc::new(ProxyState {
            config,
            sessions: Mutex::new(Vec::new()),
        });

        let accept_shutdown = Arc::clone(&shutdown);
        let accept_state = Arc::clone(&state);
        let accept_thread = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            for incoming in listener.incoming() {
                if accept_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                match incoming {
                    Ok(stream) => {
                        workers.retain(|h| !h.is_finished());
                        let conn_state = Arc::clone(&accept_state);
                        workers.push(thread::spawn(move || {
                            let _ = handle_client(stream, &conn_state);
                        }));
                    }
                    Err(_) => {
                        if accept_shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        Self {
            addr,
            shutdown,
            state,
            accept_thread: Some(accept_thread),
        }
    }

    /// Returns the bound loopback socket address (`127.0.0.1:<port>`).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Builds an `http://127.0.0.1:<port>` proxy URL string.
    pub fn http_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Returns a snapshot of all sanitized sessions recorded so far.
    pub fn sessions(&self) -> Vec<RecordedHttpProxySession> {
        self.state
            .sessions
            .lock()
            .expect("lock HTTP proxy sessions mutex")
            .clone()
    }

    /// Returns the total number of sessions recorded so far.
    pub fn session_count(&self) -> usize {
        self.state
            .sessions
            .lock()
            .expect("lock HTTP proxy sessions mutex")
            .len()
    }
}

impl Drop for HttpTestProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn push_session(state: &ProxyState, session: RecordedHttpProxySession) {
    state
        .sessions
        .lock()
        .expect("lock HTTP proxy sessions mutex")
        .push(session);
}

struct ParsedClientRequest {
    method: String,
    target: String,
    host_header: Option<String>,
    proxy_auth_raw: Option<String>,
    content_length: usize,
    forward_headers: Vec<(String, String)>,
}

fn handle_client(mut client: TcpStream, state: &ProxyState) -> io::Result<()> {
    client.set_read_timeout(Some(IO_TIMEOUT))?;
    client.set_write_timeout(Some(IO_TIMEOUT))?;

    let Some((raw_head, trailing_bytes)) = read_http_head(&mut client)? else {
        return Ok(());
    };

    let req = parse_client_request(&raw_head)?;
    let is_connect = req.method.eq_ignore_ascii_case("CONNECT");
    let parsed_target = if is_connect {
        parse_connect_authority(&req.target).map(|(h, p)| (h, p, String::new()))
    } else {
        parse_http_forward_target(&req.target, req.host_header.as_deref())
    };

    let proxy_auth_scheme = req
        .proxy_auth_raw
        .as_deref()
        .and_then(|v| v.split_whitespace().next())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut session = RecordedHttpProxySession {
        method: req.method.clone(),
        target: req.target.clone(),
        target_host: parsed_target.as_ref().map(|(h, _, _)| h.clone()),
        target_port: parsed_target.as_ref().map(|(_, p, _)| *p),
        has_proxy_authorization: req.proxy_auth_raw.is_some(),
        proxy_authorization_scheme: proxy_auth_scheme,
        proxy_authorization_accepted: None,
        response_status: None,
        forwarded_to: None,
    };

    if matches!(state.config.behavior, HttpProxyBehavior::CloseImmediately) {
        push_session(state, session);
        let _ = client.shutdown(Shutdown::Both);
        return Ok(());
    }

    if let HttpProxyAuthMode::Basic {
        expected_user,
        expected_pass,
    } = &state.config.auth
    {
        let accepted =
            verify_basic_auth(req.proxy_auth_raw.as_deref(), expected_user, expected_pass);
        session.proxy_authorization_accepted = Some(accepted);
        if !accepted {
            session.response_status = Some(407);
            push_session(state, session);
            let resp = concat!(
                "HTTP/1.1 407 Proxy Authentication Required\r\n",
                "Proxy-Authenticate: Basic realm=\"rwget-test\"\r\n",
                "Content-Type: text/plain; charset=utf-8\r\n",
                "Content-Length: 28\r\n",
                "Connection: close\r\n\r\n",
                "Proxy Authentication Needed\n"
            );
            client.write_all(resp.as_bytes())?;
            client.flush()?;
            let _ = client.shutdown(Shutdown::Both);
            return Ok(());
        }
    }

    match &state.config.behavior {
        HttpProxyBehavior::CloseImmediately => unreachable!("handled above"),
        HttpProxyBehavior::Reject {
            status_code,
            reason,
        } => {
            session.response_status = Some(*status_code);
            push_session(state, session);
            write_simple_response(&mut client, *status_code, reason, b"Proxy Rejected\n")?;
            let _ = client.shutdown(Shutdown::Both);
            Ok(())
        }
        HttpProxyBehavior::Forward(routes) => {
            let Some((host, port, origin_path)) = parsed_target else {
                session.response_status = Some(400);
                push_session(state, session);
                write_simple_response(&mut client, 400, "Bad Request", b"Invalid Proxy Target\n")?;
                let _ = client.shutdown(Shutdown::Both);
                return Ok(());
            };

            let key = (host.to_ascii_lowercase(), port);
            let Some(&upstream_addr) = routes.get(&key) else {
                session.response_status = Some(403);
                push_session(state, session);
                write_simple_response(
                    &mut client,
                    403,
                    "Forbidden",
                    b"Proxy Target Not Allowed\n",
                )?;
                let _ = client.shutdown(Shutdown::Both);
                return Ok(());
            };

            let mut upstream = match TcpStream::connect_timeout(&upstream_addr, IO_TIMEOUT) {
                Ok(s) => s,
                Err(_) => {
                    session.response_status = Some(502);
                    push_session(state, session);
                    write_simple_response(
                        &mut client,
                        502,
                        "Bad Gateway",
                        b"Upstream Unreachable\n",
                    )?;
                    let _ = client.shutdown(Shutdown::Both);
                    return Ok(());
                }
            };
            upstream.set_read_timeout(Some(IO_TIMEOUT))?;
            upstream.set_write_timeout(Some(IO_TIMEOUT))?;

            if is_connect {
                session.response_status = Some(200);
                session.forwarded_to = Some(upstream_addr);
                // Record before writing `200 Connection Established` so client completion happens-after recording.
                push_session(state, session);

                client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
                client.flush()?;
                if !trailing_bytes.is_empty() {
                    upstream.write_all(&trailing_bytes)?;
                    upstream.flush()?;
                }
                relay_bidirectional(client, upstream);
                return Ok(());
            }

            // Plain HTTP forward proxy: rewrite request line to origin-form and strip hop-by-hop proxy headers.
            let mut forward_head = format!("{} {} HTTP/1.1\r\n", req.method, origin_path);
            let mut has_host = false;
            for (name, value) in &req.forward_headers {
                if name.eq_ignore_ascii_case("host") {
                    has_host = true;
                }
                forward_head.push_str(name);
                forward_head.push_str(": ");
                forward_head.push_str(value);
                forward_head.push_str("\r\n");
            }
            if !has_host {
                if port == 80 {
                    forward_head.push_str(&format!("Host: {host}\r\n"));
                } else {
                    forward_head.push_str(&format!("Host: {host}:{port}\r\n"));
                }
            }
            forward_head.push_str("Connection: close\r\n\r\n");

            upstream.write_all(forward_head.as_bytes())?;
            if !trailing_bytes.is_empty() {
                upstream.write_all(&trailing_bytes)?;
            }
            if req.content_length > trailing_bytes.len() {
                let mut remaining =
                    (req.content_length - trailing_bytes.len()).min(MAX_BODY_FORWARD_BYTES);
                let mut scratch = [0u8; 4096];
                while remaining > 0 {
                    let to_read = remaining.min(scratch.len());
                    let n = client.read(&mut scratch[..to_read])?;
                    if n == 0 {
                        break;
                    }
                    upstream.write_all(&scratch[..n])?;
                    remaining -= n;
                }
            }
            upstream.flush()?;

            let mut first_buf = [0u8; 4096];
            let first_n = upstream.read(&mut first_buf)?;
            let upstream_status = if first_n > 0 {
                parse_http_status_code(&first_buf[..first_n])
            } else {
                None
            };

            session.forwarded_to = Some(upstream_addr);
            session.response_status = upstream_status;
            // Record before sending upstream response bytes back to the client.
            push_session(state, session);

            if first_n > 0 {
                client.write_all(&first_buf[..first_n])?;
                let _ = io::copy(&mut upstream, &mut client);
            }
            client.flush()?;
            let _ = client.shutdown(Shutdown::Both);
            Ok(())
        }
    }
}

fn write_simple_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    body: &[u8],
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn read_http_head(stream: &mut TcpStream) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = pos + 4;
            let trailing = buf.split_off(head_end);
            return Ok(Some((buf, trailing)));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP proxy request header exceeded limit",
            ));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn parse_client_request(raw: &[u8]) -> io::Result<ParsedClientRequest> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing proxy request line"))?;

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing proxy method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing proxy target"))?
        .to_string();

    let mut host_header = None;
    let mut proxy_auth_raw = None;
    let mut content_length = 0usize;
    let mut forward_headers = Vec::new();

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((raw_name, raw_val)) = line.split_once(':') {
            let name = raw_name.trim().to_string();
            let val = raw_val.trim().to_string();
            let lower = name.to_ascii_lowercase();
            match lower.as_str() {
                "proxy-authorization" => {
                    proxy_auth_raw = Some(val);
                }
                "proxy-connection" | "connection" => {
                    // Strip hop-by-hop proxy/connection headers before forwarding upstream.
                }
                "host" => {
                    host_header = Some(val.clone());
                    forward_headers.push((name, val));
                }
                "content-length" => {
                    content_length = val.parse::<usize>().unwrap_or(0);
                    forward_headers.push((name, val));
                }
                _ => {
                    forward_headers.push((name, val));
                }
            }
        }
    }

    Ok(ParsedClientRequest {
        method,
        target,
        host_header,
        proxy_auth_raw,
        content_length,
        forward_headers,
    })
}

fn parse_connect_authority(authority: &str) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, port_part) = rest.split_once("]:")?;
        let port = port_part.parse::<u16>().ok()?;
        Some((ip.to_string(), port))
    } else {
        let (host, port_part) = authority.rsplit_once(':')?;
        let port = port_part.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    }
}

fn parse_http_forward_target(
    target: &str,
    host_header: Option<&str>,
) -> Option<(String, u16, String)> {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (host, port) = parse_authority_with_default_port(authority, 80)?;
        Some((host, port, path))
    } else if target.starts_with('/') {
        let host_val = host_header?;
        let (host, port) = parse_authority_with_default_port(host_val, 80)?;
        Some((host, port, target.to_string()))
    } else {
        None
    }
}

fn parse_authority_with_default_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((ip, port_str)) = rest.split_once("]:") {
            let port = port_str.parse::<u16>().ok()?;
            Some((ip.to_string(), port))
        } else {
            let ip = rest.strip_suffix(']')?;
            Some((ip.to_string(), default_port))
        }
    } else if let Some((host, port_str)) = host_port.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    } else if !host_port.is_empty() {
        Some((host_port.to_string(), default_port))
    } else {
        None
    }
}

fn parse_http_status_code(raw: &[u8]) -> Option<u16> {
    let first_line = raw
        .split(|&b| b == b'\n')
        .next()
        .map(|s| String::from_utf8_lossy(s))?;
    first_line.split_whitespace().nth(1)?.parse::<u16>().ok()
}

fn verify_basic_auth(header_val: Option<&str>, expected_user: &str, expected_pass: &str) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let mut parts = raw.split_whitespace();
    let Some(scheme) = parts.next() else {
        return false;
    };
    let Some(token) = parts.next() else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") || parts.next().is_some() {
        return false;
    }

    let expected_token = base64_encode(format!("{expected_user}:{expected_pass}").as_bytes());
    token == expected_token
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    match chunks.remainder() {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn relay_bidirectional(client: TcpStream, upstream: TcpStream) {
    let Ok(mut client_reader) = client.try_clone() else {
        return;
    };
    let Ok(mut upstream_writer) = upstream.try_clone() else {
        return;
    };

    let c2u = thread::spawn(move || {
        let _ = io::copy(&mut client_reader, &mut upstream_writer);
        let _ = upstream_writer.shutdown(Shutdown::Write);
    });

    let mut upstream_reader = upstream;
    let mut client_writer = client;
    let _ = io::copy(&mut upstream_reader, &mut client_writer);
    let _ = client_writer.shutdown(Shutdown::Write);

    let _ = c2u.join();
}
