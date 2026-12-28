//! Loopback HTTP/1.1 test server (`127.0.0.1:0`) with route configuration,
//! proxy-rejection support, and sanitized request recording.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_DRAIN_BYTES: usize = 1024 * 1024;

/// Static HTTP response returned for a matched route or fallback handler.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(String, String)>,
}

impl HttpResponse {
    /// Creates a `200 OK` binary response.
    pub fn ok_binary(body: Vec<u8>) -> Self {
        Self {
            status_code: 200,
            reason: "OK",
            content_type: "application/octet-stream",
            body,
            extra_headers: Vec::new(),
        }
    }

    /// Creates a `200 OK` HTML response.
    #[allow(dead_code)]
    pub fn ok_html(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status_code: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            body: body.into(),
            extra_headers: Vec::new(),
        }
    }

    /// Creates a `200 OK` CSS response.
    #[allow(dead_code)]
    pub fn ok_css(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status_code: 200,
            reason: "OK",
            content_type: "text/css; charset=utf-8",
            body: body.into(),
            extra_headers: Vec::new(),
        }
    }

    /// Creates a `200 OK` plain-text response.
    #[allow(dead_code)]
    pub fn ok_text(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status_code: 200,
            reason: "OK",
            content_type: "text/plain; charset=utf-8",
            body: body.into(),
            extra_headers: Vec::new(),
        }
    }

    /// Creates an HTTP redirect response (`301`/`302`/`307`/`308`) with `Location`.
    #[allow(dead_code)]
    pub fn redirect(status_code: u16, location: impl Into<String>) -> Self {
        let reason = match status_code {
            301 => "Moved Permanently",
            302 => "Found",
            303 => "See Other",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            _ => "Redirect",
        };
        Self {
            status_code,
            reason,
            content_type: "text/plain; charset=utf-8",
            body: b"Redirecting\n".to_vec(),
            extra_headers: vec![("Location".to_string(), location.into())],
        }
    }

    /// Creates a `404 Not Found` plain-text response.
    pub fn not_found() -> Self {
        Self {
            status_code: 404,
            reason: "Not Found",
            content_type: "text/plain; charset=utf-8",
            body: b"Not Found\n".to_vec(),
            extra_headers: Vec::new(),
        }
    }

    /// Creates a `403 Forbidden` proxy rejection response.
    pub fn forbidden_proxy() -> Self {
        Self {
            status_code: 403,
            reason: "Forbidden",
            content_type: "text/plain; charset=utf-8",
            body: b"Proxy Access Denied\n".to_vec(),
            extra_headers: Vec::new(),
        }
    }
}

/// Sanitized metadata for a single HTTP request received by [`HttpTestServer`].
///
/// Raw credential values in `Authorization`, `Proxy-Authorization`, and `Cookie`
/// headers are never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedHttpRequest {
    pub method: String,
    pub target: String,
    pub version: String,
    pub host: Option<String>,
    pub has_authorization: bool,
    pub authorization_scheme: Option<String>,
    pub has_proxy_authorization: bool,
    pub proxy_authorization_scheme: Option<String>,
    pub headers: Vec<(String, String)>,
}

struct ServerState {
    routes: HashMap<String, HttpResponse>,
    default_response: HttpResponse,
    requests: Mutex<Vec<RecordedHttpRequest>>,
}

/// Loopback-only HTTP test server binding `127.0.0.1:0` with clean shutdown on drop.
pub struct HttpTestServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    state: Arc<ServerState>,
    accept_thread: Option<JoinHandle<()>>,
}

impl HttpTestServer {
    /// Starts an origin HTTP server with configured path routes and `404 Not Found` fallback.
    pub fn start(routes: impl IntoIterator<Item = (String, HttpResponse)>) -> Self {
        Self::start_with_default(routes, HttpResponse::not_found())
    }

    /// Starts an HTTP proxy server that rejects every request with the given response
    /// (for example `403 Forbidden`) without forwarding to any upstream server.
    pub fn start_proxy_reject(response: HttpResponse) -> Self {
        Self::start_with_default(std::iter::empty(), response)
    }

    /// Starts an origin HTTP server on a specific loopback IP (`127.0.0.1`, `127.0.0.2`, etc.).
    #[allow(dead_code)]
    pub fn start_on_ip(ip: &str, routes: impl IntoIterator<Item = (String, HttpResponse)>) -> Self {
        Self::start_on_ip_with_default(ip, routes, HttpResponse::not_found())
    }

    /// Starts an HTTP server with explicit routes and fallback response.
    pub fn start_with_default(
        routes: impl IntoIterator<Item = (String, HttpResponse)>,
        default_response: HttpResponse,
    ) -> Self {
        Self::start_on_ip_with_default("127.0.0.1", routes, default_response)
    }

    /// Starts an HTTP server bound to `ip:0` with explicit routes and fallback response.
    pub fn start_on_ip_with_default(
        ip: &str,
        routes: impl IntoIterator<Item = (String, HttpResponse)>,
        default_response: HttpResponse,
    ) -> Self {
        let bind_addr = format!("{ip}:0");
        let listener = TcpListener::bind(&bind_addr)
            .unwrap_or_else(|e| panic!("bind loopback HTTP test server on {bind_addr}: {e}"));
        let addr = listener.local_addr().expect("read local loopback address");
        let shutdown = Arc::new(AtomicBool::new(false));
        let state = Arc::new(ServerState {
            routes: routes.into_iter().collect(),
            default_response,
            requests: Mutex::new(Vec::new()),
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
                            let _ = handle_connection(stream, &conn_state);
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

    /// Builds an `http://127.0.0.1:<port><path>` URL for this server.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    /// Returns a snapshot of all sanitized requests recorded so far.
    pub fn requests(&self) -> Vec<RecordedHttpRequest> {
        self.state
            .requests
            .lock()
            .expect("lock HTTP requests mutex")
            .clone()
    }

    /// Returns the total number of HTTP requests recorded so far.
    pub fn request_count(&self) -> usize {
        self.state
            .requests
            .lock()
            .expect("lock HTTP requests mutex")
            .len()
    }
}

impl Drop for HttpTestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: &ServerState) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let (raw_head, body_already_read) = match read_http_head(&mut stream)? {
        Some(parts) => parts,
        None => return Ok(()),
    };

    let (recorded, content_length) = parse_request_head(&raw_head)?;
    if content_length > body_already_read {
        let remaining = (content_length - body_already_read).min(MAX_BODY_DRAIN_BYTES);
        drain_exact(&mut stream, remaining)?;
    }

    let response = state
        .routes
        .get(&recorded.target)
        .cloned()
        .unwrap_or_else(|| state.default_response.clone());
    let is_head = recorded.method.eq_ignore_ascii_case("HEAD");

    // Record before sending the response so the client exit strictly happens-after recording.
    state
        .requests
        .lock()
        .expect("lock HTTP requests mutex")
        .push(recorded);

    let mut header_block = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status_code,
        response.reason,
        response.content_type,
        response.body.len()
    );
    for (name, value) in &response.extra_headers {
        header_block.push_str(name);
        header_block.push_str(": ");
        header_block.push_str(value);
        header_block.push_str("\r\n");
    }
    header_block.push_str("\r\n");

    stream.write_all(header_block.as_bytes())?;
    if !is_head && !response.body.is_empty() {
        stream.write_all(&response.body)?;
    }
    stream.flush()?;
    let _ = stream.shutdown(Shutdown::Both);
    Ok(())
}

fn read_http_head(stream: &mut TcpStream) -> io::Result<Option<(Vec<u8>, usize)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    loop {
        if let Some(pos) = find_header_end(&buf) {
            let head_end = pos + 4;
            let extra = buf.len() - head_end;
            buf.truncate(head_end);
            return Ok(Some((buf, extra)));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP request header exceeded maximum length",
            ));
        }

        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn drain_exact(stream: &mut TcpStream, mut remaining: usize) -> io::Result<()> {
    let mut scratch = [0u8; 2048];
    while remaining > 0 {
        let to_read = remaining.min(scratch.len());
        let n = stream.read(&mut scratch[..to_read])?;
        if n == 0 {
            break;
        }
        remaining -= n;
    }
    Ok(())
}

fn parse_request_head(raw: &[u8]) -> io::Result<(RecordedHttpRequest, usize)> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP request line"))?;

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP target"))?
        .to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();

    let mut host = None;
    let mut has_authorization = false;
    let mut authorization_scheme = None;
    let mut has_proxy_authorization = false;
    let mut proxy_authorization_scheme = None;
    let mut content_length = 0usize;
    let mut headers = Vec::new();

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((raw_name, raw_val)) = line.split_once(':') {
            let name = raw_name.trim().to_string();
            let val = raw_val.trim();
            let lower = name.to_ascii_lowercase();

            match lower.as_str() {
                "host" => {
                    host = Some(val.to_string());
                    headers.push((name, val.to_string()));
                }
                "authorization" => {
                    has_authorization = true;
                    let scheme = extract_auth_scheme(val);
                    let redacted = format_redacted_auth(scheme.as_deref());
                    authorization_scheme = scheme;
                    headers.push((name, redacted));
                }
                "proxy-authorization" => {
                    has_proxy_authorization = true;
                    let scheme = extract_auth_scheme(val);
                    let redacted = format_redacted_auth(scheme.as_deref());
                    proxy_authorization_scheme = scheme;
                    headers.push((name, redacted));
                }
                "cookie" => {
                    headers.push((name, "<redacted>".to_string()));
                }
                "content-length" => {
                    content_length = val.parse::<usize>().unwrap_or(0);
                    headers.push((name, val.to_string()));
                }
                _ => {
                    headers.push((name, val.to_string()));
                }
            }
        }
    }

    Ok((
        RecordedHttpRequest {
            method,
            target,
            version,
            host,
            has_authorization,
            authorization_scheme,
            has_proxy_authorization,
            proxy_authorization_scheme,
            headers,
        },
        content_length,
    ))
}

fn extract_auth_scheme(value: &str) -> Option<String> {
    value
        .split_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn format_redacted_auth(scheme: Option<&str>) -> String {
    match scheme {
        Some(s) => format!("{s} <redacted>"),
        None => "<redacted>".to_string(),
    }
}
