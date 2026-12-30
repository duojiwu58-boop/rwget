//! Loopback HTTP/1.1 server whose responses can be held at named gates, so tests can observe
//! which requests overlap instead of inferring concurrency from elapsed time.

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Upper bound for every gate and wait, so a broken client fails a test instead of hanging it.
pub const GATE_TIMEOUT: Duration = Duration::from_secs(10);

/// One received request. Header names are lowercase; credentials are never recorded.
#[derive(Debug, Clone)]
pub struct GatedRequest {
    /// Zero-based arrival order across the whole server.
    pub index: usize,
    pub method: String,
    pub target: String,
    pub peer: SocketAddr,
    pub headers: Vec<(String, String)>,
}

impl GatedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Parses `Range: bytes=START-[END]` as inclusive offsets.
    pub fn range(&self) -> Option<(u64, Option<u64>)> {
        let (start, end) = self
            .header("range")?
            .strip_prefix("bytes=")?
            .split_once('-')?;
        Some((start.parse().ok()?, end.parse().ok()))
    }
}

/// Scripted response for one request.
#[derive(Debug, Clone)]
pub struct GatedReply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Holds the whole response until [`GatedHttpServer::release`] is called with this name.
    pub gate: Option<String>,
    /// Sends this many body bytes, then holds the rest until the named gate opens.
    pub pause: Option<(usize, String)>,
    /// Closes the connection after this many body bytes while still declaring the full length.
    pub cut_after: Option<usize>,
}

impl GatedReply {
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
            gate: None,
            pause: None,
            cut_after: None,
        }
    }

    /// Serves `body` with a strong `etag`, honoring `Range` when `If-Range` is absent or matches.
    pub fn ranged(request: &GatedRequest, body: &[u8], etag: &str) -> Self {
        let total = body.len() as u64;
        let fresh = request.header("if-range").is_none_or(|v| v == etag);
        let reply = match request.range().filter(|_| fresh) {
            None => Self::new(200, body),
            Some((start, _)) if start >= total => {
                Self::new(416, "").with_header("Content-Range", format!("bytes */{total}"))
            }
            Some((start, end)) => {
                let end = end.unwrap_or(total - 1).min(total - 1);
                Self::new(206, &body[start as usize..=end as usize])
                    .with_header("Content-Range", format!("bytes {start}-{end}/{total}"))
            }
        };
        reply
            .with_header("ETag", etag)
            .with_header("Accept-Ranges", "bytes")
    }

    pub fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    pub fn with_gate(mut self, name: impl Into<String>) -> Self {
        self.gate = Some(name.into());
        self
    }

    pub fn with_pause(mut self, bytes: usize, gate: impl Into<String>) -> Self {
        self.pause = Some((bytes, gate.into()));
        self
    }

    pub fn with_cut_after(mut self, bytes: usize) -> Self {
        self.cut_after = Some(bytes);
        self
    }
}

#[derive(Default)]
struct Activity {
    requests: Vec<GatedRequest>,
    active: usize,
    peak: usize,
    open_gates: HashSet<String>,
    all_open: bool,
}

type Handler = dyn Fn(&GatedRequest) -> GatedReply + Send + Sync;

struct Shared {
    activity: Mutex<Activity>,
    changed: Condvar,
    shutdown: AtomicBool,
    handler: Box<Handler>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Activity> {
        self.activity.lock().expect("lock server activity")
    }

    fn wait_for_gate(&self, gate: &str) {
        self.wait_until(GATE_TIMEOUT, |a| a.all_open || a.open_gates.contains(gate));
    }

    fn wait_until(&self, timeout: Duration, ready: impl Fn(&Activity) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        let mut activity = self.lock();
        while !ready(&activity) {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            activity = self
                .changed
                .wait_timeout(activity, left)
                .expect("wait for server activity")
                .0;
        }
        true
    }
}

/// Server bound to `127.0.0.1:0`. Dropping it opens every gate and joins all threads.
pub struct GatedHttpServer {
    addr: SocketAddr,
    shared: Arc<Shared>,
    accept_thread: Option<JoinHandle<()>>,
}

impl GatedHttpServer {
    pub fn start(
        handler: impl Fn(&GatedRequest) -> GatedReply + Send + Sync + 'static,
    ) -> GatedHttpServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind gated HTTP server");
        let addr = listener.local_addr().expect("gated server address");
        let shared = Arc::new(Shared {
            activity: Mutex::default(),
            changed: Condvar::new(),
            shutdown: AtomicBool::new(false),
            handler: Box::new(handler),
        });
        let accept_shared = Arc::clone(&shared);
        let accept_thread = thread::spawn(move || {
            let mut workers = Vec::new();
            for stream in listener.incoming() {
                if accept_shared.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let shared = Arc::clone(&accept_shared);
                workers.push(thread::spawn(move || {
                    let _ = serve(stream, &shared);
                }));
            }
            for worker in workers {
                let _ = worker.join();
            }
        });
        Self {
            addr,
            shared,
            accept_thread: Some(accept_thread),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// Opens one gate for current and future requests.
    pub fn release(&self, gate: &str) {
        self.shared.lock().open_gates.insert(gate.to_string());
        self.shared.changed.notify_all();
    }

    pub fn release_all(&self) {
        self.shared.lock().all_open = true;
        self.shared.changed.notify_all();
    }

    pub fn requests(&self) -> Vec<GatedRequest> {
        self.shared.lock().requests.clone()
    }

    pub fn targets(&self) -> Vec<String> {
        self.requests().into_iter().map(|r| r.target).collect()
    }

    /// Highest number of requests that were unanswered at the same time.
    pub fn peak(&self) -> usize {
        self.shared.lock().peak
    }

    /// Waits until at least `count` requests have arrived in total.
    pub fn wait_for_requests(&self, count: usize) -> bool {
        self.shared
            .wait_until(GATE_TIMEOUT, |a| a.requests.len() >= count)
    }

    /// Waits until `count` requests are unanswered at the same time.
    pub fn wait_for_active(&self, count: usize) -> bool {
        self.shared.wait_until(GATE_TIMEOUT, |a| a.active >= count)
    }

    /// Returns `true` if no request beyond `count` arrives within `window`.
    pub fn stays_at(&self, count: usize, window: Duration) -> bool {
        !self.shared.wait_until(window, |a| a.requests.len() > count)
    }
}

impl Drop for GatedHttpServer {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        self.release_all();
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn serve(mut stream: TcpStream, shared: &Shared) -> io::Result<()> {
    stream.set_read_timeout(Some(GATE_TIMEOUT))?;
    stream.set_write_timeout(Some(GATE_TIMEOUT))?;
    let peer = stream.peer_addr()?;
    let Some(mut request) = read_request(&mut stream, peer)? else {
        return Ok(());
    };
    {
        let mut activity = shared.lock();
        request.index = activity.requests.len();
        activity.requests.push(request.clone());
        activity.active += 1;
        activity.peak = activity.peak.max(activity.active);
    }
    shared.changed.notify_all();
    let mut active = ActiveGuard(Some(shared));

    let reply = (shared.handler)(&request);
    if let Some(gate) = &reply.gate {
        shared.wait_for_gate(gate);
    }

    let mut wire = format!(
        "HTTP/1.1 {} Scripted\r\nContent-Length: {}\r\nConnection: close\r\n",
        reply.status,
        reply.body.len()
    )
    .into_bytes();
    for (name, value) in &reply.headers {
        wire.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    wire.extend_from_slice(b"\r\n");
    if request.method != "HEAD" {
        let sent = reply.cut_after.unwrap_or(usize::MAX).min(reply.body.len());
        let mut body = &reply.body[..sent];
        if let Some((bytes, gate)) = &reply.pause {
            let (first, rest) = body.split_at((*bytes).min(sent));
            wire.extend_from_slice(first);
            stream.write_all(&std::mem::take(&mut wire))?;
            shared.wait_for_gate(gate);
            body = rest;
        }
        wire.extend_from_slice(body);
    }

    // The client may start its next request as soon as the last byte arrives, so the request
    // stops counting as active just before that byte. Otherwise serial clients could show 2.
    let last = wire.pop();
    stream.write_all(&wire)?;
    active.finish();
    stream.write_all(last.as_slice())?;
    stream.flush()
}

struct ActiveGuard<'a>(Option<&'a Shared>);

impl ActiveGuard<'_> {
    fn finish(&mut self) {
        if let Some(shared) = self.0.take() {
            shared.lock().active -= 1;
            shared.changed.notify_all();
        }
    }
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.finish();
    }
}

fn read_request(stream: &mut TcpStream, peer: SocketAddr) -> io::Result<Option<GatedRequest>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte)? == 0 {
            return Ok(None);
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let mut request_line = lines.next().unwrap_or("").split(' ');
    let method = request_line.next().unwrap_or("").to_string();
    let target = request_line.next().unwrap_or("").to_string();
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| {
            let name = name.trim().to_ascii_lowercase();
            let value = match name.as_str() {
                "authorization" | "proxy-authorization" => "<redacted>",
                _ => value.trim(),
            };
            (name, value.to_string())
        })
        .collect();
    let request = GatedRequest {
        index: 0,
        method,
        target,
        peer,
        headers,
    };
    // Closing with unread input would reset the connection and could lose the response.
    if let Some(length) = request.header("content-length") {
        let length = length.parse().map_err(io::Error::other)?;
        io::copy(&mut stream.take(length), &mut io::sink())?;
    }
    Ok(Some(request))
}
