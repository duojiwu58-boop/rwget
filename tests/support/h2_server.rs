//! Loopback HTTPS server that speaks HTTP/2 or HTTP/1.1 as negotiated, sharing the scripted
//! replies of [`super::concurrent_http`].

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use super::concurrent_http::{GatedReply, GatedRequest, GATE_TIMEOUT};

type Handler = dyn Fn(&GatedRequest) -> GatedReply + Send + Sync;

/// What a server saw, shared by the HTTP/2 and HTTP/3 test servers.
#[derive(Default)]
pub struct Observed {
    pub requests: Mutex<Vec<GatedRequest>>,
    /// Gated requests so far. It never decreases, so no waiter can miss the target.
    arrived: watch::Sender<usize>,
    /// Gated requests in progress and their highest number.
    active: Mutex<(usize, usize)>,
}

impl Observed {
    pub fn requests(&self) -> Vec<GatedRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub fn peak(&self) -> usize {
        self.active.lock().unwrap().1
    }

    /// Records a request and, for replies gated as `"N"`, waits until N of them have arrived.
    pub async fn exchange(&self, mut request: GatedRequest, handler: &Handler) -> GatedReply {
        {
            let mut requests = self.requests.lock().unwrap();
            request.index = requests.len();
            requests.push(request.clone());
        }
        let reply = handler(&request);
        if let Some(wanted) = reply
            .gate
            .as_ref()
            .map(|gate| gate.parse::<usize>().unwrap())
        {
            {
                let mut active = self.active.lock().unwrap();
                active.0 += 1;
                active.1 = active.1.max(active.0);
            }
            let mut arrived = self.arrived.subscribe();
            self.arrived.send_modify(|count| *count += 1);
            let reached = arrived.wait_for(|count| *count >= wanted);
            let _ = tokio::time::timeout(GATE_TIMEOUT, reached).await;
        }
        reply
    }

    pub fn finish_gated(&self, reply: &GatedReply) {
        if reply.gate.is_some() {
            self.active.lock().unwrap().0 -= 1;
        }
    }
}

pub fn from_http_request<B>(request: &http::Request<B>, peer: SocketAddr) -> GatedRequest {
    let headers = request.headers().iter();
    GatedRequest {
        index: 0,
        method: request.method().to_string(),
        target: request
            .uri()
            .path_and_query()
            .map_or(request.uri().path(), |target| target.as_str())
            .to_string(),
        peer,
        headers: headers
            .map(|(name, value)| {
                let value = value.to_str().unwrap_or("").to_string();
                (name.as_str().to_string(), value)
            })
            .collect(),
    }
}

pub fn to_http_response(reply: &GatedReply) -> http::Response<()> {
    let mut response = http::Response::builder().status(reply.status);
    for (name, value) in &reply.headers {
        response = response.header(name, value);
    }
    response
        .header("content-length", reply.body.len())
        .body(())
        .unwrap()
}

pub struct TlsHttpServer {
    pub addr: SocketAddr,
    pub observed: Arc<Observed>,
    /// Application protocol negotiated on each connection.
    pub protocols: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    /// First bytes of connections without ALPN, which are never served normally.
    pub first_bytes: Arc<Mutex<Vec<Vec<u8>>>>,
    task: tokio::task::JoinHandle<()>,
}

/// How to treat clients when no application protocol was negotiated.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WithoutAlpn {
    ErrorPage,
    Disconnect,
}

impl TlsHttpServer {
    pub async fn start(
        config: rustls::ServerConfig,
        without_alpn: WithoutAlpn,
        handler: impl Fn(&GatedRequest) -> GatedReply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let handler: Arc<Handler> = Arc::new(handler);
        let observed = Arc::new(Observed::default());
        let protocols = Arc::new(Mutex::new(Vec::new()));
        let first_bytes = Arc::new(Mutex::new(Vec::new()));
        let (seen, alpn, unknown) = (observed.clone(), protocols.clone(), first_bytes.clone());
        let task = tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let (acceptor, handler) = (acceptor.clone(), handler.clone());
                let (seen, alpn, unknown) = (seen.clone(), alpn.clone(), unknown.clone());
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let protocol = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                    alpn.lock().unwrap().push(protocol.clone());
                    match protocol.as_deref() {
                        Some(b"h2") => serve_h2(stream, peer, seen, handler).await,
                        Some(_) => serve_http1(stream, peer, &seen, &*handler).await,
                        None => refuse(stream, without_alpn, &unknown).await,
                    }
                });
            }
        });
        Self {
            addr,
            observed,
            protocols,
            first_bytes,
            task,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://{}{path}", self.addr)
    }

    pub fn protocols(&self) -> Vec<Option<Vec<u8>>> {
        self.protocols.lock().unwrap().clone()
    }
}

impl Drop for TlsHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type Tls = tokio_rustls::server::TlsStream<TcpStream>;

async fn serve_h2(stream: Tls, peer: SocketAddr, seen: Arc<Observed>, handler: Arc<Handler>) {
    let Ok(mut connection) = h2::server::handshake(stream).await else {
        return;
    };
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let (seen, handler) = (seen.clone(), handler.clone());
        tokio::spawn(async move {
            let request = from_http_request(&request, peer);
            let is_head = request.method == "HEAD";
            let reply = seen.exchange(request, &*handler).await;
            let empty = is_head || reply.body.is_empty();
            let Ok(mut stream) = respond.send_response(to_http_response(&reply), empty) else {
                return;
            };
            if !empty {
                let sent = reply.cut_after.unwrap_or(reply.body.len());
                let complete = sent == reply.body.len();
                let _ = stream.send_data(reply.body[..sent].to_vec().into(), complete);
                if !complete {
                    // A reset discards queued data, so let the partial body leave first.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    stream.send_reset(h2::Reason::INTERNAL_ERROR);
                }
            }
            seen.finish_gated(&reply);
        });
    }
}

async fn serve_http1(mut stream: Tls, peer: SocketAddr, seen: &Observed, handler: &Handler) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let text = String::from_utf8_lossy(&head);
    let mut request_line = text.split(' ');
    let request = http::Request::builder()
        .method(request_line.next().unwrap())
        .uri(request_line.next().unwrap())
        .body(())
        .unwrap();
    let mut request = from_http_request(&request, peer);
    request.headers = text
        .lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.to_string()))
        .collect();
    let reply = seen.exchange(request, handler).await;
    let mut wire = format!(
        "HTTP/1.1 {} Scripted\r\nContent-Length: {}\r\nConnection: close\r\n",
        reply.status,
        reply.body.len()
    );
    for (name, value) in &reply.headers {
        wire.push_str(&format!("{name}: {value}\r\n"));
    }
    wire.push_str("\r\n");
    let _ = stream.write_all(wire.as_bytes()).await;
    let _ = stream.write_all(&reply.body).await;
    let _ = stream.shutdown().await;
    seen.finish_gated(&reply);
}

async fn refuse(mut stream: Tls, how: WithoutAlpn, unknown: &Mutex<Vec<Vec<u8>>>) {
    let mut first = vec![0u8; 256];
    let read = stream.read(&mut first).await.unwrap_or(0);
    first.truncate(read);
    unknown.lock().unwrap().push(first);
    if how == WithoutAlpn::ErrorPage {
        let page = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(page).await;
        let _ = stream.shutdown().await;
        // Closing with unread input would reset the connection and could hide the page.
        while matches!(stream.read(&mut [0u8; 256]).await, Ok(n) if n > 0) {}
    }
}
