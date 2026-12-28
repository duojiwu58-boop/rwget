//! Loopback SOCKS5 test proxy (`127.0.0.1:0`) supporting RFC 1928 & RFC 1929,
//! controlled forwarding to local loopback targets, rejection modes, and sanitized logging.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// RFC 1928 authentication method constants.
pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_USER_PASS: u8 = 0x02;
pub const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

/// RFC 1928 command constants.
pub const CMD_CONNECT: u8 = 0x01;

/// RFC 1928 address type (ATYP) constants.
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

/// RFC 1928 reply code constants.
pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// Authentication policy for [`Socks5TestProxy`].
#[derive(Debug, Clone)]
pub enum Socks5AuthMode {
    /// Accepts no-authentication (`0x00`).
    NoAuth,
    /// Requires RFC 1929 username/password (`0x02`) matching the configured test credentials.
    UserPass {
        expected_user: String,
        expected_pass: String,
    },
    /// Rejects all client-offered authentication methods with `0xFF`.
    RejectAllMethods,
}

/// Post-authentication handling mode for [`Socks5TestProxy`].
#[derive(Debug, Clone)]
pub enum Socks5Behavior {
    /// Maps explicit `(lowercase_host, port)` pairs to local loopback targets and relays TCP bytes.
    /// Any unlisted target is rejected with `REP = 0x02` and never connected to externally.
    Forward(HashMap<(String, u16), SocketAddr>),
    /// Completes greeting/auth and parses CONNECT, then replies with the given error code (`rep`).
    RejectConnect { rep: u8 },
    /// Closes the TCP connection immediately after reading the client greeting.
    DropDuringGreeting,
    /// Closes the TCP connection immediately after reading the CONNECT request without replying.
    DropAfterConnect,
}

/// Configuration for [`Socks5TestProxy`].
#[derive(Debug, Clone)]
pub struct Socks5Config {
    pub auth: Socks5AuthMode,
    pub behavior: Socks5Behavior,
}

impl Socks5Config {
    /// Forwarding proxy with no authentication mapping multiple `(host, port)` targets to local upstreams.
    #[allow(dead_code)]
    pub fn forward_routes(routes: impl IntoIterator<Item = ((String, u16), SocketAddr)>) -> Self {
        let map = routes
            .into_iter()
            .map(|((host, port), upstream)| ((host.to_ascii_lowercase(), port), upstream))
            .collect();
        Self {
            auth: Socks5AuthMode::NoAuth,
            behavior: Socks5Behavior::Forward(map),
        }
    }

    /// Forwarding proxy with RFC 1929 username/password authentication mapping multiple `(host, port)` targets.
    #[allow(dead_code)]
    pub fn forward_routes_with_auth(
        routes: impl IntoIterator<Item = ((String, u16), SocketAddr)>,
        expected_user: &str,
        expected_pass: &str,
    ) -> Self {
        let map = routes
            .into_iter()
            .map(|((host, port), upstream)| ((host.to_ascii_lowercase(), port), upstream))
            .collect();
        Self {
            auth: Socks5AuthMode::UserPass {
                expected_user: expected_user.to_string(),
                expected_pass: expected_pass.to_string(),
            },
            behavior: Socks5Behavior::Forward(map),
        }
    }

    /// Forwarding proxy with no authentication mapping a single `(host, port)` to `upstream`.
    pub fn forward_single(host: &str, port: u16, upstream: SocketAddr) -> Self {
        let mut routes = HashMap::new();
        routes.insert((host.to_ascii_lowercase(), port), upstream);
        Self {
            auth: Socks5AuthMode::NoAuth,
            behavior: Socks5Behavior::Forward(routes),
        }
    }

    /// Forwarding proxy requiring RFC 1929 username/password authentication.
    pub fn forward_single_with_auth(
        host: &str,
        port: u16,
        upstream: SocketAddr,
        expected_user: &str,
        expected_pass: &str,
    ) -> Self {
        let mut routes = HashMap::new();
        routes.insert((host.to_ascii_lowercase(), port), upstream);
        Self {
            auth: Socks5AuthMode::UserPass {
                expected_user: expected_user.to_string(),
                expected_pass: expected_pass.to_string(),
            },
            behavior: Socks5Behavior::Forward(routes),
        }
    }

    /// Proxy that accepts no-auth greeting, parses CONNECT, and replies with `rep` (e.g. `0x05`).
    pub fn reject_connect(rep: u8) -> Self {
        Self {
            auth: Socks5AuthMode::NoAuth,
            behavior: Socks5Behavior::RejectConnect { rep },
        }
    }

    /// Proxy that drops the socket immediately during greeting.
    pub fn drop_during_greeting() -> Self {
        Self {
            auth: Socks5AuthMode::NoAuth,
            behavior: Socks5Behavior::DropDuringGreeting,
        }
    }

    /// Proxy that accepts greeting/auth, reads CONNECT, and drops the socket without replying.
    #[allow(dead_code)]
    pub fn drop_after_connect() -> Self {
        Self {
            auth: Socks5AuthMode::NoAuth,
            behavior: Socks5Behavior::DropAfterConnect,
        }
    }
}

/// Sanitized metadata recorded for a single SOCKS5 client session.
///
/// Raw usernames and passwords are never recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedSocks5Session {
    pub greeting_methods: Vec<u8>,
    pub selected_method: Option<u8>,
    pub auth_attempted: bool,
    pub auth_succeeded: Option<bool>,
    pub command: Option<u8>,
    pub atyp: Option<u8>,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub reply_code: Option<u8>,
    pub forwarded_to: Option<SocketAddr>,
}

struct ProxyState {
    config: Socks5Config,
    sessions: Mutex<Vec<RecordedSocks5Session>>,
}

/// Loopback-only SOCKS5 test proxy binding `127.0.0.1:0` with clean shutdown on drop.
pub struct Socks5TestProxy {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    state: Arc<ProxyState>,
    accept_thread: Option<JoinHandle<()>>,
}

impl Socks5TestProxy {
    /// Starts a SOCKS5 test proxy on `127.0.0.1:0` with the given configuration.
    pub fn start(config: Socks5Config) -> Self {
        let listener =
            TcpListener::bind("127.0.0.1:0").expect("bind loopback SOCKS5 proxy on 127.0.0.1:0");
        let addr = listener.local_addr().expect("read local SOCKS5 address");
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

    /// Builds a `socks5h://127.0.0.1:<port>` URL string for this proxy.
    pub fn socks5h_url(&self) -> String {
        format!("socks5h://{}", self.addr)
    }

    /// Builds a `socks5://127.0.0.1:<port>` URL string for this proxy.
    pub fn socks5_url(&self) -> String {
        format!("socks5://{}", self.addr)
    }

    /// Returns all sanitized sessions recorded so far.
    pub fn sessions(&self) -> Vec<RecordedSocks5Session> {
        self.state
            .sessions
            .lock()
            .expect("lock SOCKS5 sessions mutex")
            .clone()
    }
}

impl Drop for Socks5TestProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn push_session(state: &ProxyState, session: RecordedSocks5Session) {
    state
        .sessions
        .lock()
        .expect("lock SOCKS5 sessions mutex")
        .push(session);
}

fn handle_client(mut client: TcpStream, state: &ProxyState) -> io::Result<()> {
    client.set_read_timeout(Some(IO_TIMEOUT))?;
    client.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut greeting_head = [0u8; 2];
    if client.read_exact(&mut greeting_head).is_err() {
        return Ok(());
    }
    if greeting_head[0] != 0x05 {
        return Ok(());
    }

    let nmethods = greeting_head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if client.read_exact(&mut methods).is_err() {
        return Ok(());
    }

    let mut session = RecordedSocks5Session {
        greeting_methods: methods.clone(),
        selected_method: None,
        auth_attempted: false,
        auth_succeeded: None,
        command: None,
        atyp: None,
        target_host: None,
        target_port: None,
        reply_code: None,
        forwarded_to: None,
    };

    if matches!(state.config.behavior, Socks5Behavior::DropDuringGreeting) {
        push_session(state, session);
        let _ = client.shutdown(Shutdown::Both);
        return Ok(());
    }

    // Method selection + optional RFC 1929 username/password subnegotiation
    match &state.config.auth {
        Socks5AuthMode::NoAuth => {
            if methods.contains(&METHOD_NO_AUTH) {
                session.selected_method = Some(METHOD_NO_AUTH);
                client.write_all(&[0x05, METHOD_NO_AUTH])?;
                client.flush()?;
            } else {
                session.selected_method = Some(METHOD_NO_ACCEPTABLE);
                push_session(state, session);
                let _ = client.write_all(&[0x05, METHOD_NO_ACCEPTABLE]);
                let _ = client.flush();
                let _ = client.shutdown(Shutdown::Both);
                return Ok(());
            }
        }
        Socks5AuthMode::UserPass {
            expected_user,
            expected_pass,
        } => {
            if !methods.contains(&METHOD_USER_PASS) {
                session.selected_method = Some(METHOD_NO_ACCEPTABLE);
                push_session(state, session);
                let _ = client.write_all(&[0x05, METHOD_NO_ACCEPTABLE]);
                let _ = client.flush();
                let _ = client.shutdown(Shutdown::Both);
                return Ok(());
            }
            session.selected_method = Some(METHOD_USER_PASS);
            client.write_all(&[0x05, METHOD_USER_PASS])?;
            client.flush()?;

            session.auth_attempted = true;
            let mut sub_head = [0u8; 2];
            if client.read_exact(&mut sub_head).is_err() {
                session.auth_succeeded = Some(false);
                push_session(state, session);
                return Ok(());
            }
            let ulen = sub_head[1] as usize;
            let mut user_bytes = vec![0u8; ulen];
            if client.read_exact(&mut user_bytes).is_err() {
                session.auth_succeeded = Some(false);
                push_session(state, session);
                return Ok(());
            }
            let mut plen_buf = [0u8; 1];
            if client.read_exact(&mut plen_buf).is_err() {
                session.auth_succeeded = Some(false);
                push_session(state, session);
                return Ok(());
            }
            let mut pass_bytes = vec![0u8; plen_buf[0] as usize];
            if client.read_exact(&mut pass_bytes).is_err() {
                session.auth_succeeded = Some(false);
                push_session(state, session);
                return Ok(());
            }

            let ok = sub_head[0] == 0x01
                && user_bytes == expected_user.as_bytes()
                && pass_bytes == expected_pass.as_bytes();
            session.auth_succeeded = Some(ok);

            if ok {
                client.write_all(&[0x01, 0x00])?;
                client.flush()?;
            } else {
                push_session(state, session);
                let _ = client.write_all(&[0x01, 0x01]);
                let _ = client.flush();
                let _ = client.shutdown(Shutdown::Both);
                return Ok(());
            }
        }
        Socks5AuthMode::RejectAllMethods => {
            session.selected_method = Some(METHOD_NO_ACCEPTABLE);
            push_session(state, session);
            let _ = client.write_all(&[0x05, METHOD_NO_ACCEPTABLE]);
            let _ = client.flush();
            let _ = client.shutdown(Shutdown::Both);
            return Ok(());
        }
    }

    // Parse CONNECT request
    let mut req_head = [0u8; 4];
    if client.read_exact(&mut req_head).is_err() {
        push_session(state, session);
        return Ok(());
    }
    if req_head[0] != 0x05 {
        push_session(state, session);
        return Ok(());
    }

    let cmd = req_head[1];
    let atyp = req_head[3];
    session.command = Some(cmd);
    session.atyp = Some(atyp);

    let host = match atyp {
        ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            client.read_exact(&mut addr)?;
            Ipv4Addr::from(addr).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain)?;
            String::from_utf8_lossy(&domain).into_owned()
        }
        ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            client.read_exact(&mut addr)?;
            Ipv6Addr::from(addr).to_string()
        }
        _ => {
            session.reply_code = Some(REP_ADDRESS_TYPE_NOT_SUPPORTED);
            push_session(state, session);
            let _ = write_reply(&mut client, REP_ADDRESS_TYPE_NOT_SUPPORTED, None);
            let _ = client.shutdown(Shutdown::Both);
            return Ok(());
        }
    };

    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes)?;
    let port = u16::from_be_bytes(port_bytes);

    session.target_host = Some(host.clone());
    session.target_port = Some(port);

    match &state.config.behavior {
        Socks5Behavior::DropDuringGreeting => unreachable!("handled above"),
        Socks5Behavior::DropAfterConnect => {
            push_session(state, session);
            let _ = client.shutdown(Shutdown::Both);
            Ok(())
        }
        Socks5Behavior::RejectConnect { rep } => {
            session.reply_code = Some(*rep);
            push_session(state, session);
            write_reply(&mut client, *rep, None)?;
            let _ = client.shutdown(Shutdown::Both);
            Ok(())
        }
        Socks5Behavior::Forward(routes) => {
            if cmd != CMD_CONNECT {
                session.reply_code = Some(REP_COMMAND_NOT_SUPPORTED);
                push_session(state, session);
                write_reply(&mut client, REP_COMMAND_NOT_SUPPORTED, None)?;
                let _ = client.shutdown(Shutdown::Both);
                return Ok(());
            }

            let key = (host.to_ascii_lowercase(), port);
            let Some(&upstream_addr) = routes.get(&key) else {
                session.reply_code = Some(REP_NOT_ALLOWED);
                push_session(state, session);
                write_reply(&mut client, REP_NOT_ALLOWED, None)?;
                let _ = client.shutdown(Shutdown::Both);
                return Ok(());
            };

            let upstream = match TcpStream::connect_timeout(&upstream_addr, IO_TIMEOUT) {
                Ok(s) => s,
                Err(_) => {
                    session.reply_code = Some(REP_CONNECTION_REFUSED);
                    push_session(state, session);
                    write_reply(&mut client, REP_CONNECTION_REFUSED, None)?;
                    let _ = client.shutdown(Shutdown::Both);
                    return Ok(());
                }
            };
            upstream.set_read_timeout(Some(IO_TIMEOUT))?;
            upstream.set_write_timeout(Some(IO_TIMEOUT))?;

            let bind_addr = upstream.local_addr().ok();
            session.reply_code = Some(REP_SUCCEEDED);
            session.forwarded_to = Some(upstream_addr);
            // Record before sending the CONNECT reply so client completion strictly happens-after recording.
            push_session(state, session);

            write_reply(&mut client, REP_SUCCEEDED, bind_addr)?;
            relay_bidirectional(client, upstream);
            Ok(())
        }
    }
}

fn write_reply(stream: &mut TcpStream, rep: u8, bind_addr: Option<SocketAddr>) -> io::Result<()> {
    let (ip, port) = match bind_addr {
        Some(SocketAddr::V4(v4)) => (v4.ip().octets(), v4.port()),
        _ => ([0, 0, 0, 0], 0),
    };
    let reply = [
        0x05,
        rep,
        0x00,
        ATYP_IPV4,
        ip[0],
        ip[1],
        ip[2],
        ip[3],
        (port >> 8) as u8,
        (port & 0xFF) as u8,
    ];
    stream.write_all(&reply)?;
    stream.flush()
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
