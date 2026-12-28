//! Async loopback FTP & FTPS mock test server (`127.0.0.1:0`) with PASV/EPSV/PORT/EPRT,
//! explicit `AUTH TLS`, implicit TLS, `PBSZ`/`PROT P`/`PROT C`, TLS session resumption
//! tracking, truncation schedules for `-c` resume, Unix & DOS listings, and sanitized
//! command transcripts.
#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{HandshakeKind, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Ephemeral in-memory certificate bundle for FTPS tests (never touches Windows cert stores).
pub struct FtpTestCerts {
    pub trusted_ca_pem: String,
    pub valid_loopback_acceptor: TlsAcceptor,
    pub wrong_host_acceptor: TlsAcceptor,
    pub untrusted_ca_acceptor: TlsAcceptor,
}

impl FtpTestCerts {
    /// Generates fresh ephemeral CA and leaf certificates for loopback FTPS testing.
    pub fn generate() -> Self {
        let trusted_ca = generate_ca("rwget-ftps-test-trusted-ca");
        let untrusted_ca = generate_ca("rwget-ftps-test-untrusted-ca");

        let valid_leaf = sign_leaf_cert(
            &trusted_ca,
            vec!["127.0.0.1".to_string(), "localhost".to_string()],
        );
        let wrong_host_leaf = sign_leaf_cert(&trusted_ca, vec!["wrong-host.invalid".to_string()]);
        let untrusted_leaf = sign_leaf_cert(
            &untrusted_ca,
            vec!["127.0.0.1".to_string(), "localhost".to_string()],
        );

        Self {
            trusted_ca_pem: trusted_ca.pem(),
            valid_loopback_acceptor: build_tls_acceptor(valid_leaf.0, valid_leaf.1),
            wrong_host_acceptor: build_tls_acceptor(wrong_host_leaf.0, wrong_host_leaf.1),
            untrusted_ca_acceptor: build_tls_acceptor(untrusted_leaf.0, untrusted_leaf.1),
        }
    }
}

fn generate_ca(common_name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);

    let key = KeyPair::generate().expect("generate ephemeral CA keypair");
    CertifiedIssuer::self_signed(params, key).expect("self-sign ephemeral CA")
}

fn sign_leaf_cert(
    issuer: &CertifiedIssuer<'_, KeyPair>,
    sans: Vec<String>,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut params = CertificateParams::new(sans).expect("create FTPS leaf cert params");
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;

    let leaf_key = KeyPair::generate().expect("generate ephemeral leaf keypair");
    let leaf_cert = params
        .signed_by(&leaf_key, issuer)
        .expect("sign FTPS leaf cert");

    (
        leaf_cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
}

fn build_tls_acceptor(
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> TlsAcceptor {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("configure FTPS server TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("configure FTPS server cert/key");
    TlsAcceptor::from(Arc::new(server_cfg))
}

/// Authentication policy for [`FtpTestServer`].
#[derive(Clone)]
pub enum FtpAuthPolicy {
    /// Accepts `anonymous` or `ftp` with any password.
    AnonymousOnly,
    /// Accepts only the exact configured username and password.
    RequireCredentials { user: String, pass: String },
}

/// TLS security mode for [`FtpTestServer`].
#[derive(Clone)]
pub enum FtpTlsMode {
    /// Plaintext FTP only (`AUTH TLS` returns `500 AUTH TLS not supported`).
    PlainOnly,
    /// Explicit FTPS (`220` plaintext -> `AUTH TLS` -> TLS upgrade).
    ExplicitTls {
        acceptor: TlsAcceptor,
        /// When `true`, rejects non-resumed data channel TLS handshakes with `425`.
        require_data_resumption: bool,
    },
    /// Implicit FTPS (immediate TLS handshake before sending `220`).
    ImplicitTls { acceptor: TlsAcceptor },
}

/// Configuration for [`FtpTestServer`].
#[derive(Clone)]
pub struct FtpServerConfig {
    /// Virtual files mapped by normalized absolute path (e.g. `"/pub/payload.bin"`).
    pub files: HashMap<String, Vec<u8>>,
    /// Optional per-file UTC modification timestamps mapped by normalized absolute path.
    pub file_mtimes: HashMap<String, SystemTime>,
    /// Custom raw `LIST` output mapped by normalized directory path (e.g. `"/pub"` or `"/"`).
    pub custom_listings: HashMap<String, String>,
    /// Authentication policy.
    pub auth: FtpAuthPolicy,
    /// TLS mode (plain, explicit FTPS, or implicit FTPS).
    pub tls: FtpTlsMode,
    /// Whether `REST` is supported (`false` returns `502`).
    pub allow_rest: bool,
    /// Whether `SIZE` is supported (`false` returns `502`).
    pub allow_size: bool,
    /// Report the remaining bytes instead of the full size in the 150 reply.
    pub report_remaining: bool,
    /// Whether `MDTM` is supported (`false` returns `502`).
    pub allow_mdtm: bool,
    /// Whether `PASV` is supported (`false` returns `500`).
    pub allow_pasv: bool,
    /// Optional malformed `227` reply to test `FTPINVPASV`.
    pub bad_pasv_reply: Option<String>,
    /// Optional queue of per-`RETR` byte truncation limits (`Some(n)` sends only `n` bytes
    /// then sends `426`; `None` sends the full remaining payload).
    pub truncate_schedule: VecDeque<Option<usize>>,
}

impl FtpServerConfig {
    /// Creates a plain anonymous FTP server serving `files`.
    pub fn new(files: impl IntoIterator<Item = (String, Vec<u8>)>) -> Self {
        Self {
            files: files.into_iter().collect(),
            file_mtimes: HashMap::new(),
            custom_listings: HashMap::new(),
            auth: FtpAuthPolicy::AnonymousOnly,
            tls: FtpTlsMode::PlainOnly,
            allow_rest: true,
            allow_size: true,
            report_remaining: false,
            allow_mdtm: false,
            allow_pasv: true,
            bad_pasv_reply: None,
            truncate_schedule: VecDeque::new(),
        }
    }

    pub fn with_listing(mut self, dir: impl Into<String>, listing: impl Into<String>) -> Self {
        self.custom_listings.insert(dir.into(), listing.into());
        self
    }

    pub fn with_file_mtime(mut self, path: impl Into<String>, mtime: SystemTime) -> Self {
        self.file_mtimes.insert(path.into(), mtime);
        self
    }

    pub fn with_auth(mut self, auth: FtpAuthPolicy) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_tls(mut self, tls: FtpTlsMode) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_allow_rest(mut self, allow: bool) -> Self {
        self.allow_rest = allow;
        self
    }

    pub fn with_allow_size(mut self, allow: bool) -> Self {
        self.allow_size = allow;
        self
    }

    pub fn with_allow_mdtm(mut self, allow: bool) -> Self {
        self.allow_mdtm = allow;
        self
    }

    pub fn with_allow_pasv(mut self, allow: bool) -> Self {
        self.allow_pasv = allow;
        self
    }

    pub fn with_bad_pasv_reply(mut self, reply: impl Into<String>) -> Self {
        self.bad_pasv_reply = Some(reply.into());
        self
    }

    pub fn with_truncate_schedule(
        mut self,
        schedule: impl IntoIterator<Item = Option<usize>>,
    ) -> Self {
        self.truncate_schedule = schedule.into_iter().collect();
        self
    }
}

/// Sanitized telemetry snapshot recorded by [`FtpTestServer`].
///
/// Raw `PASS` credentials are NEVER stored (`PASS <redacted>`).
#[derive(Debug, Clone, Default)]
pub struct FtpServerRecord {
    pub connection_count: usize,
    pub commands: Vec<String>,
    pub pasv_count: usize,
    pub epsv_count: usize,
    pub port_count: usize,
    pub eprt_count: usize,
    pub rest_offsets: Vec<u64>,
    pub retr_targets: Vec<String>,
    pub mdtm_targets: Vec<String>,
    /// One entry per TLS data-channel handshake (`true` = TLS session resumed, `false` = full).
    pub data_tls_resumed: Vec<bool>,
    /// Number of plaintext data transfers (`ftp://`, fallback, or `PROT C`).
    pub data_plain_transfers: usize,
}

struct VirtualFs {
    files: HashMap<String, Vec<u8>>,
    file_mtimes: HashMap<String, SystemTime>,
    custom_listings: HashMap<String, String>,
}

struct SharedState {
    auth: FtpAuthPolicy,
    tls: FtpTlsMode,
    allow_rest: bool,
    allow_size: bool,
    report_remaining: bool,
    allow_mdtm: bool,
    allow_pasv: bool,
    bad_pasv_reply: Option<String>,
    fs: Mutex<VirtualFs>,
    truncate_queue: Mutex<VecDeque<Option<usize>>>,
    record: Mutex<FtpServerRecord>,
}

/// Loopback FTP/FTPS test server binding `127.0.0.1:0` on a dedicated background Tokio thread.
pub struct FtpTestServer {
    addr: SocketAddr,
    state: Arc<SharedState>,
    shutdown_tx: Option<watch::Sender<bool>>,
    thread_handle: Option<JoinHandle<()>>,
}

impl FtpTestServer {
    /// Starts the mock FTP/FTPS server on `127.0.0.1:0`.
    pub fn start(config: FtpServerConfig) -> Self {
        let truncate_queue = Mutex::new(config.truncate_schedule);
        let state = Arc::new(SharedState {
            auth: config.auth,
            tls: config.tls,
            allow_rest: config.allow_rest,
            allow_size: config.allow_size,
            report_remaining: config.report_remaining,
            allow_mdtm: config.allow_mdtm,
            allow_pasv: config.allow_pasv,
            bad_pasv_reply: config.bad_pasv_reply,
            fs: Mutex::new(VirtualFs {
                files: config.files,
                file_mtimes: config.file_mtimes,
                custom_listings: config.custom_listings,
            }),
            truncate_queue,
            record: Mutex::new(FtpServerRecord::default()),
        });
        let (addr_tx, addr_rx) = mpsc::channel::<SocketAddr>();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let state_bg = Arc::clone(&state);

        let thread_handle = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build mock FTP server runtime");
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind loopback FTP mock server on 127.0.0.1:0");
                let bound = listener.local_addr().expect("read bound FTP addr");
                let _ = addr_tx.send(bound);

                let mut tasks = Vec::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        accept_res = listener.accept() => {
                            match accept_res {
                                Ok((stream, _peer)) => {
                                    let conn_state = Arc::clone(&state_bg);
                                    tasks.push(tokio::spawn(async move {
                                        let _ = handle_ftp_connection(stream, conn_state).await;
                                    }));
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                for task in tasks {
                    task.abort();
                }
            });
        });

        let addr = addr_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("FTP mock server failed to bind");

        Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            thread_handle: Some(thread_handle),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn ftp_url(&self, path: &str) -> String {
        format!("ftp://{}{}", self.addr, path)
    }

    pub fn ftps_url(&self, path: &str) -> String {
        format!("ftps://{}{}", self.addr, path)
    }

    pub fn record(&self) -> FtpServerRecord {
        self.state.record.lock().expect("lock FTP record").clone()
    }

    pub fn set_file(&self, path: impl Into<String>, data: Vec<u8>) {
        self.state
            .fs
            .lock()
            .expect("lock FTP virtual fs")
            .files
            .insert(path.into(), data);
    }

    pub fn set_file_mtime(&self, path: impl Into<String>, mtime: SystemTime) {
        self.state
            .fs
            .lock()
            .expect("lock FTP virtual fs")
            .file_mtimes
            .insert(path.into(), mtime);
    }

    pub fn set_custom_listing(&self, dir: impl Into<String>, listing: impl Into<String>) {
        self.state
            .fs
            .lock()
            .expect("lock FTP virtual fs")
            .custom_listings
            .insert(dir.into(), listing.into());
    }

    pub fn clear_custom_listing(&self, dir: &str) {
        self.state
            .fs
            .lock()
            .expect("lock FTP virtual fs")
            .custom_listings
            .remove(dir);
    }
}

impl Drop for FtpTestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.thread_handle.take() {
            let _ = handle.join();
        }
    }
}

enum ServerStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl ServerStream {
    async fn read_line_buf(&mut self, buf: &mut Vec<u8>) -> Option<String> {
        loop {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = buf.drain(..=pos).collect();
                if line.ends_with(b"\n") {
                    line.pop();
                }
                if line.ends_with(b"\r") {
                    line.pop();
                }
                return Some(String::from_utf8_lossy(&line).into_owned());
            }
            let mut chunk = [0u8; 1024];
            let n = match tokio::time::timeout(IO_TIMEOUT, async {
                match self {
                    Self::Plain(s) => s.read(&mut chunk).await,
                    Self::Tls(s) => s.read(&mut chunk).await,
                }
            })
            .await
            {
                Ok(Ok(n)) if n > 0 => n,
                _ => return None,
            };
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn write_reply(&mut self, line: &str) -> Result<(), ()> {
        let wire = format!("{line}\r\n");
        tokio::time::timeout(IO_TIMEOUT, async {
            match self {
                Self::Plain(s) => {
                    s.write_all(wire.as_bytes()).await?;
                    s.flush().await
                }
                Self::Tls(s) => {
                    s.write_all(wire.as_bytes()).await?;
                    s.flush().await
                }
            }
        })
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
    }
}

enum DataEndpoint {
    Passive(TcpListener),
    Active(SocketAddr),
}

async fn handle_ftp_connection(tcp: TcpStream, state: Arc<SharedState>) -> Result<(), ()> {
    {
        let mut rec = state.record.lock().expect("lock FTP record");
        rec.connection_count += 1;
    }

    let mut control_tls = false;
    let mut data_tls = false;
    let mut stream = match &state.tls {
        FtpTlsMode::ImplicitTls { acceptor } => {
            let tls = tokio::time::timeout(IO_TIMEOUT, acceptor.accept(tcp))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            control_tls = true;
            ServerStream::Tls(Box::new(tls))
        }
        FtpTlsMode::PlainOnly | FtpTlsMode::ExplicitTls { .. } => ServerStream::Plain(tcp),
    };

    stream.write_reply("220 rwget-mock-ftp ready").await?;

    let mut read_buf = Vec::with_capacity(2048);
    let mut pending_user: Option<String> = None;
    let mut authenticated = false;
    let mut cwd = String::from("/");
    let mut pending_data: Option<DataEndpoint> = None;
    let mut rest_offset: u64 = 0;

    while let Some(line) = stream.read_line_buf(&mut read_buf).await {
        let (raw_cmd, raw_arg) = match line.split_once(' ') {
            Some((c, a)) => (c, a),
            None => (line.as_str(), ""),
        };
        let cmd = raw_cmd.to_ascii_uppercase();

        // Record sanitized command transcript (never store plaintext passwords!).
        {
            let mut rec = state.record.lock().expect("lock FTP record");
            if cmd == "PASS" {
                rec.commands.push("PASS <redacted>".to_string());
            } else {
                rec.commands.push(line.clone());
            }
        }

        match cmd.as_str() {
            "AUTH" => {
                if raw_arg.eq_ignore_ascii_case("TLS") || raw_arg.eq_ignore_ascii_case("SSL") {
                    match &state.tls {
                        FtpTlsMode::ExplicitTls { acceptor, .. } => {
                            stream.write_reply("234 Proceed with negotiation.").await?;
                            let ServerStream::Plain(plain_tcp) = stream else {
                                return Err(());
                            };
                            read_buf.clear();
                            let tls = tokio::time::timeout(IO_TIMEOUT, acceptor.accept(plain_tcp))
                                .await
                                .map_err(|_| ())?
                                .map_err(|_| ())?;
                            control_tls = true;
                            stream = ServerStream::Tls(Box::new(tls));
                        }
                        FtpTlsMode::PlainOnly | FtpTlsMode::ImplicitTls { .. } => {
                            stream.write_reply("500 AUTH TLS not supported.").await?;
                        }
                    }
                } else {
                    stream.write_reply("504 Unknown AUTH mechanism.").await?;
                }
            }
            "USER" => {
                pending_user = Some(raw_arg.to_string());
                stream.write_reply("331 Password required.").await?;
            }
            "PASS" => {
                let user = pending_user.as_deref().unwrap_or("");
                let ok = match &state.auth {
                    FtpAuthPolicy::AnonymousOnly => {
                        user.eq_ignore_ascii_case("anonymous") || user.eq_ignore_ascii_case("ftp")
                    }
                    FtpAuthPolicy::RequireCredentials {
                        user: expected_u,
                        pass: expected_p,
                    } => user == expected_u && raw_arg == expected_p,
                };
                if ok {
                    authenticated = true;
                    stream.write_reply("230 User logged in.").await?;
                } else {
                    authenticated = false;
                    stream.write_reply("530 Login incorrect.").await?;
                }
            }
            "PBSZ" => {
                if control_tls {
                    stream.write_reply("200 PBSZ=0").await?;
                } else {
                    stream.write_reply("503 Security not active.").await?;
                }
            }
            "PROT" => {
                if !control_tls {
                    stream.write_reply("503 Security not active.").await?;
                } else if raw_arg.eq_ignore_ascii_case("P") {
                    data_tls = true;
                    stream.write_reply("200 Protection level set to P.").await?;
                } else if raw_arg.eq_ignore_ascii_case("C") {
                    data_tls = false;
                    stream.write_reply("200 Protection level set to C.").await?;
                } else {
                    stream.write_reply("536 PROT level unsupported.").await?;
                }
            }
            "SYST" => {
                stream.write_reply("215 UNIX Type: L8").await?;
            }
            "PWD" => {
                stream
                    .write_reply(&format!("257 \"{cwd}\" is current directory."))
                    .await?;
            }
            "TYPE" => {
                stream
                    .write_reply(&format!("200 Type set to {raw_arg}."))
                    .await?;
            }
            "CWD" => {
                if !authenticated {
                    stream.write_reply("530 Not logged in.").await?;
                    continue;
                }
                let next_dir = join_ftp_path(&cwd, raw_arg);
                let exists = {
                    let vfs = state.fs.lock().expect("lock FTP virtual fs");
                    directory_exists(&vfs, &next_dir)
                };
                if exists {
                    cwd = next_dir;
                    stream.write_reply("250 Directory changed.").await?;
                } else {
                    stream
                        .write_reply("550 Failed to change directory.")
                        .await?;
                }
            }
            "SIZE" => {
                if !authenticated {
                    stream.write_reply("530 Not logged in.").await?;
                    continue;
                }
                if !state.allow_size {
                    stream.write_reply("502 SIZE not implemented.").await?;
                    continue;
                }
                let full_path = join_ftp_path(&cwd, raw_arg);
                let size = {
                    let vfs = state.fs.lock().expect("lock FTP virtual fs");
                    vfs.files.get(&full_path).map(Vec::len)
                };
                if let Some(len) = size {
                    stream.write_reply(&format!("213 {len}")).await?;
                } else {
                    stream.write_reply("550 File not found.").await?;
                }
            }
            "MDTM" => {
                if !authenticated {
                    stream.write_reply("530 Not logged in.").await?;
                    continue;
                }
                if !state.allow_mdtm {
                    stream.write_reply("502 MDTM not implemented.").await?;
                    continue;
                }
                let full_path = join_ftp_path(&cwd, raw_arg);
                state
                    .record
                    .lock()
                    .expect("lock FTP record")
                    .mdtm_targets
                    .push(full_path.clone());
                let mtime = {
                    let vfs = state.fs.lock().expect("lock FTP virtual fs");
                    if vfs.files.contains_key(&full_path) {
                        vfs.file_mtimes.get(&full_path).copied()
                    } else {
                        None
                    }
                };
                if let Some(ts) = mtime {
                    stream
                        .write_reply(&format!("213 {}", format_mdtm_utc(ts)))
                        .await?;
                } else {
                    stream.write_reply("550 File not found.").await?;
                }
            }
            "REST" => {
                if !authenticated {
                    stream.write_reply("530 Not logged in.").await?;
                    continue;
                }
                if !state.allow_rest {
                    stream.write_reply("502 REST not supported.").await?;
                    continue;
                }
                match raw_arg.trim().parse::<u64>() {
                    Ok(off) => {
                        rest_offset = off;
                        state
                            .record
                            .lock()
                            .expect("lock FTP record")
                            .rest_offsets
                            .push(off);
                        stream
                            .write_reply(&format!("350 Restarting at {off}."))
                            .await?;
                    }
                    Err(_) => {
                        stream.write_reply("501 Invalid REST offset.").await?;
                    }
                }
            }
            "PASV" => {
                state.record.lock().expect("lock FTP record").pasv_count += 1;
                if let Some(bad) = &state.bad_pasv_reply {
                    stream.write_reply(bad).await?;
                    continue;
                }
                if !state.allow_pasv {
                    stream.write_reply("500 PASV disabled.").await?;
                    continue;
                }
                let data_listener = TcpListener::bind("127.0.0.1:0").await.map_err(|_| ())?;
                let daddr = data_listener.local_addr().map_err(|_| ())?;
                let p1 = (daddr.port() >> 8) as u8;
                let p2 = (daddr.port() & 0xFF) as u8;
                pending_data = Some(DataEndpoint::Passive(data_listener));
                stream
                    .write_reply(&format!("227 Entering Passive Mode (127,0,0,1,{p1},{p2})."))
                    .await?;
            }
            "EPSV" => {
                state.record.lock().expect("lock FTP record").epsv_count += 1;
                let data_listener = TcpListener::bind("127.0.0.1:0").await.map_err(|_| ())?;
                let daddr = data_listener.local_addr().map_err(|_| ())?;
                pending_data = Some(DataEndpoint::Passive(data_listener));
                stream
                    .write_reply(&format!(
                        "229 Entering Extended Passive Mode (|||{}|)",
                        daddr.port()
                    ))
                    .await?;
            }
            "PORT" => {
                state.record.lock().expect("lock FTP record").port_count += 1;
                match parse_port_command(raw_arg) {
                    Some(addr) => {
                        pending_data = Some(DataEndpoint::Active(addr));
                        stream.write_reply("200 PORT command successful.").await?;
                    }
                    None => {
                        stream.write_reply("501 Invalid PORT argument.").await?;
                    }
                }
            }
            "EPRT" => {
                state.record.lock().expect("lock FTP record").eprt_count += 1;
                match parse_eprt_command(raw_arg) {
                    Some(addr) => {
                        pending_data = Some(DataEndpoint::Active(addr));
                        stream.write_reply("200 EPRT command successful.").await?;
                    }
                    None => {
                        stream.write_reply("501 Invalid EPRT argument.").await?;
                    }
                }
            }
            "LIST" => {
                if !authenticated {
                    stream.write_reply("530 Not logged in.").await?;
                    continue;
                }
                let Some(endpoint) = pending_data.take() else {
                    stream.write_reply("425 Use PASV or PORT first.").await?;
                    continue;
                };
                let listing_text = {
                    let vfs = state.fs.lock().expect("lock FTP virtual fs");
                    build_listing_for_dir(&vfs, &cwd)
                };
                stream
                    .write_reply("150 Opening ASCII mode data connection for file list.")
                    .await?;
                match open_data_and_send(endpoint, listing_text.as_bytes(), data_tls, &state).await
                {
                    Ok(()) => {
                        stream.write_reply("226 Transfer complete.").await?;
                    }
                    Err(code) => {
                        stream
                            .write_reply(&format!("{code} Data transfer failed."))
                            .await?;
                    }
                }
            }
            "RETR" => {
                if !authenticated {
                    stream.write_reply("530 Not logged in.").await?;
                    continue;
                }
                let full_path = join_ftp_path(&cwd, raw_arg);
                state
                    .record
                    .lock()
                    .expect("lock FTP record")
                    .retr_targets
                    .push(full_path.clone());
                let file_bytes = {
                    let vfs = state.fs.lock().expect("lock FTP virtual fs");
                    vfs.files.get(&full_path).cloned()
                };
                let Some(file_bytes) = file_bytes else {
                    rest_offset = 0;
                    pending_data = None;
                    stream.write_reply("550 File not found.").await?;
                    continue;
                };
                let Some(endpoint) = pending_data.take() else {
                    rest_offset = 0;
                    stream.write_reply("425 Use PASV or PORT first.").await?;
                    continue;
                };

                let start = (rest_offset as usize).min(file_bytes.len());
                rest_offset = 0;
                let remaining = &file_bytes[start..];

                let trunc_limit = state
                    .truncate_queue
                    .lock()
                    .expect("lock truncate queue")
                    .pop_front()
                    .flatten();
                let (to_send, truncated) = match trunc_limit {
                    Some(limit) if limit < remaining.len() => (&remaining[..limit], true),
                    _ => (remaining, false),
                };

                stream
                    .write_reply(&format!(
                        "150 Opening BINARY mode data connection for {raw_arg} ({} bytes).",
                        if state.report_remaining {
                            remaining.len()
                        } else {
                            file_bytes.len()
                        }
                    ))
                    .await?;

                match open_data_and_send(endpoint, to_send, data_tls, &state).await {
                    Ok(()) => {
                        if truncated {
                            stream
                                .write_reply("426 Connection closed; transfer aborted.")
                                .await?;
                        } else {
                            stream.write_reply("226 Transfer complete.").await?;
                        }
                    }
                    Err(code) => {
                        stream
                            .write_reply(&format!("{code} Data connection rejected."))
                            .await?;
                    }
                }
            }
            "QUIT" => {
                stream.write_reply("221 Goodbye.").await?;
                break;
            }
            _ => {
                stream
                    .write_reply(&format!("500 Unknown command '{cmd}'."))
                    .await?;
            }
        }
    }

    Ok(())
}

async fn open_data_and_send(
    endpoint: DataEndpoint,
    payload: &[u8],
    use_data_tls: bool,
    state: &SharedState,
) -> Result<(), u16> {
    let mut tcp = match endpoint {
        DataEndpoint::Passive(listener) => {
            let (sock, _) = tokio::time::timeout(IO_TIMEOUT, listener.accept())
                .await
                .map_err(|_| 425u16)?
                .map_err(|_| 425u16)?;
            sock
        }
        DataEndpoint::Active(addr) => tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| 425u16)?
            .map_err(|_| 425u16)?,
    };

    if use_data_tls {
        let (acceptor, require_resumption) = match &state.tls {
            FtpTlsMode::ExplicitTls {
                acceptor,
                require_data_resumption,
            } => (acceptor, *require_data_resumption),
            FtpTlsMode::ImplicitTls { acceptor } => (acceptor, false),
            FtpTlsMode::PlainOnly => return Err(425),
        };

        let mut tls_stream = tokio::time::timeout(IO_TIMEOUT, acceptor.accept(tcp))
            .await
            .map_err(|_| 425u16)?
            .map_err(|_| 425u16)?;

        let resumed = tls_stream.get_ref().1.handshake_kind() == Some(HandshakeKind::Resumed);
        state
            .record
            .lock()
            .expect("lock FTP record")
            .data_tls_resumed
            .push(resumed);

        if require_resumption && !resumed {
            let _ = tls_stream.shutdown().await;
            return Err(425);
        }

        tokio::time::timeout(IO_TIMEOUT, async {
            tls_stream.write_all(payload).await?;
            tls_stream.flush().await?;
            tls_stream.shutdown().await
        })
        .await
        .map_err(|_| 426u16)?
        .map_err(|_| 426u16)?;
    } else {
        state
            .record
            .lock()
            .expect("lock FTP record")
            .data_plain_transfers += 1;

        tokio::time::timeout(IO_TIMEOUT, async {
            tcp.write_all(payload).await?;
            tcp.flush().await?;
            tcp.shutdown().await
        })
        .await
        .map_err(|_| 426u16)?
        .map_err(|_| 426u16)?;
    }

    Ok(())
}

fn join_ftp_path(cwd: &str, arg: &str) -> String {
    if arg.starts_with('/') {
        normalize_ftp_path(arg)
    } else if cwd == "/" {
        normalize_ftp_path(&format!("/{arg}"))
    } else {
        normalize_ftp_path(&format!("{cwd}/{arg}"))
    }
}

fn normalize_ftp_path(path: &str) -> String {
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn directory_exists(vfs: &VirtualFs, dir: &str) -> bool {
    if dir == "/" || vfs.custom_listings.contains_key(dir) {
        return true;
    }
    let prefix = format!("{dir}/");
    vfs.files.keys().any(|k| k.starts_with(&prefix))
}

fn build_listing_for_dir(vfs: &VirtualFs, dir: &str) -> String {
    if let Some(custom) = vfs.custom_listings.get(dir) {
        return custom.clone();
    }
    let prefix = if dir == "/" {
        "/".to_string()
    } else {
        format!("{dir}/")
    };
    let mut lines = Vec::new();
    let mut subdirs: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut entries: Vec<(&str, &str, usize)> = Vec::new();
    for (path, data) in &vfs.files {
        let Some(rest) = path.strip_prefix(&prefix) else {
            continue;
        };
        if rest.is_empty() {
            continue;
        }
        if let Some((dir_name, _)) = rest.split_once('/') {
            if !dir_name.is_empty() {
                subdirs.insert(dir_name);
            }
        } else {
            entries.push((rest, path.as_str(), data.len()));
        }
    }
    for subdir in subdirs {
        lines.push(format!(
            "drwxr-xr-x 2 ftp ftp     4096 Dec 28 02:24 {subdir}\r\n"
        ));
    }
    entries.sort_by_key(|(name, _, _)| *name);
    for (name, full_path, len) in entries {
        let ts_field = match vfs.file_mtimes.get(full_path) {
            Some(&mtime) => format_unix_ls_utc(mtime),
            None => "Dec 28 02:24".to_string(),
        };
        lines.push(format!(
            "-rw-r--r-- 1 ftp ftp {len:>8} {ts_field} {name}\r\n"
        ));
    }
    lines.concat()
}

fn system_time_to_utc_parts(time: SystemTime) -> (i64, u32, u32, u32, u32, u32) {
    let secs = match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(err) => -(err.duration().as_secs() as i64),
    };
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = (rem / 3600) as u32;
    let minute = ((rem % 3600) / 60) as u32;
    let second = (rem % 60) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + i64::from(month <= 2);
    (year, month, day, hour, minute, second)
}

fn format_mdtm_utc(time: SystemTime) -> String {
    let (year, month, day, hour, minute, second) = system_time_to_utc_parts(time);
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}")
}

fn format_unix_ls_utc(time: SystemTime) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, month, day, _, _, _) = system_time_to_utc_parts(time);
    let mon = MONTHS
        .get((month as usize).saturating_sub(1))
        .copied()
        .unwrap_or("Jan");
    format!("{mon} {day:>2}  {year:04}")
}

/// Constructs a UTC [`SystemTime`] from `(year, month, day, hour, minute, second)`.
pub fn utc_time(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> SystemTime {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total_secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec);
    if total_secs >= 0 {
        UNIX_EPOCH + Duration::from_secs(total_secs as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(total_secs.unsigned_abs())
    }
}

/// Returns signed Unix epoch seconds for `time`.
pub fn unix_secs(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(err) => -(err.duration().as_secs() as i64),
    }
}

/// Writes `data` to `path` (creating parent directories) and sets its modification time to `mtime`.
pub fn write_file_with_mtime(path: &Path, data: &[u8], mtime: SystemTime) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).expect("create parent dirs for test fixture file");
        }
    }
    let mut f = File::create(path).expect("create test fixture file");
    f.write_all(data).expect("write test fixture file");
    f.flush().expect("flush test fixture file");
    f.set_modified(mtime).expect("set test fixture file mtime");
}

fn parse_port_command(arg: &str) -> Option<SocketAddr> {
    let nums: Vec<u8> = arg
        .trim()
        .split(',')
        .map(|s| s.trim().parse::<u8>().ok())
        .collect::<Option<Vec<_>>>()?;
    if nums.len() != 6 {
        return None;
    }
    let ip = Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3]);
    let port = (u16::from(nums[4]) << 8) | u16::from(nums[5]);
    if port == 0 {
        return None;
    }
    Some(SocketAddr::new(IpAddr::V4(ip), port))
}

fn parse_eprt_command(arg: &str) -> Option<SocketAddr> {
    let trimmed = arg.trim();
    let delim = *trimmed.as_bytes().first()? as char;
    let parts: Vec<&str> = trimmed.split(delim).collect();
    if parts.len() != 5 {
        return None;
    }
    let ip: IpAddr = parts[2].parse().ok()?;
    let port: u16 = parts[3].parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(SocketAddr::new(ip, port))
}
