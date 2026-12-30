//! Loopback HTTP/3 server on UDP, sharing the scripted replies of [`super::concurrent_http`].

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use h3_quinn::quinn;
use quinn::crypto::rustls::QuicServerConfig;

use super::concurrent_http::{GatedReply, GatedRequest};
use super::h2_server::{from_http_request, to_http_response, Observed};

/// Body bytes per DATA frame, so every test body arrives in several pieces.
const FRAME_SIZE: usize = 40_000;

pub struct Http3Server {
    pub addr: SocketAddr,
    pub observed: Arc<Observed>,
    pub connections: Arc<AtomicUsize>,
    endpoint: quinn::Endpoint,
}

impl Http3Server {
    pub fn start(
        config: rustls::ServerConfig,
        handler: impl Fn(&GatedRequest) -> GatedReply + Send + Sync + 'static,
    ) -> Self {
        Self::start_with(config, false, handler)
    }

    /// With `one_request_each`, every connection announces with `GOAWAY` that its first request
    /// is its last, but stays open at the QUIC level.
    pub fn start_with(
        config: rustls::ServerConfig,
        one_request_each: bool,
        handler: impl Fn(&GatedRequest) -> GatedReply + Send + Sync + 'static,
    ) -> Self {
        let config = QuicServerConfig::try_from(config).unwrap();
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(config)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let observed = Arc::new(Observed::default());
        let connections = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);
        let (accepting, seen, count) = (endpoint.clone(), observed.clone(), connections.clone());
        tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                let (seen, count, handler) = (seen.clone(), count.clone(), handler.clone());
                tokio::spawn(async move {
                    let Ok(quic) = incoming.await else { return };
                    count.fetch_add(1, Ordering::SeqCst);
                    let peer = quic.remote_address();
                    let quic = h3_quinn::Connection::new(quic);
                    let Ok(mut http) = h3::server::Connection::<_, Bytes>::new(quic).await else {
                        return;
                    };
                    while let Ok(Some(resolver)) = http.accept().await {
                        let (seen, handler) = (seen.clone(), handler.clone());
                        if one_request_each {
                            let _ = http.shutdown(0).await;
                        }
                        tokio::spawn(async move {
                            let Ok((request, mut stream)) = resolver.resolve_request().await else {
                                return;
                            };
                            let request = from_http_request(&request, peer);
                            let is_head = request.method == "HEAD";
                            let reply = seen.exchange(request, &*handler).await;
                            let _ = stream.send_response(to_http_response(&reply)).await;
                            let sent = reply.cut_after.unwrap_or(reply.body.len());
                            if !is_head {
                                for frame in reply.body[..sent].chunks(FRAME_SIZE) {
                                    let _ = stream.send_data(Bytes::copy_from_slice(frame)).await;
                                }
                            }
                            // Ends the body, early if it was cut, without an error of its own.
                            let _ = stream.finish().await;
                            seen.finish_gated(&reply);
                        });
                    }
                    if one_request_each {
                        // Dropping `http` would close the QUIC connection as well.
                        std::future::pending::<()>().await;
                    }
                });
            }
        });
        Self {
            addr,
            observed,
            connections,
            endpoint,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://{}{path}", self.addr)
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for Http3Server {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"");
    }
}
