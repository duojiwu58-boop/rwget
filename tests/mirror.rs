//! M7b integration tests: recursive downloading, mirroring, `robots.txt`,
//! HTML/CSS link extraction, offline link conversion (`-k`, `-K`, `--convert-file-only`,
//! `-E`), domain/host/scheme/path/glob/regex/tag filters, directory layouts & Windows
//! path safety, `--delete-after`, recursive `--spider`, `-i -F -B`, recursive FTP,
//! frozen M7b fixtures, and optional C-Wget 1.20.3 reference parity test.

#[allow(dead_code)]
mod support;

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use support::fixture::{
    load_all_m7b_fixtures, load_m7b_fixture, validate_m7b_fixture, M7bMirrorScenario,
};
use support::ftp::{
    unix_secs, utc_time, write_file_with_mtime, FtpServerConfig, FtpTestCerts, FtpTestServer,
    FtpTlsMode,
};
use support::http::{HttpResponse, HttpTestServer};
use support::sandbox::{require_reference_wget, Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};

fn wget_exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_wget"))
}

/// Recursively collects all file paths relative to `root` as sorted POSIX-slash strings.
fn collect_relative_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    collect_files_rec(root, root, &mut out);
    out.sort();
    out
}

fn collect_files_rec(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files_rec(root, &path, out);
        } else if let Ok(rel) = path.strip_prefix(root) {
            let posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.push(posix);
        }
    }
}

fn sorted_request_targets(server: &HttpTestServer) -> Vec<String> {
    let mut targets: Vec<String> = server.requests().into_iter().map(|r| r.target).collect();
    targets.sort();
    targets
}

// ===========================================================================
// Ephemeral Loopback HTTPS Test Server (for `--https-only` with `rcgen` CA)
// ===========================================================================

struct HttpsTestServer {
    addr: SocketAddr,
    ca_pem: String,
    requests: Arc<Mutex<Vec<String>>>,
    shutdown_tx: Option<watch::Sender<bool>>,
    handle: Option<JoinHandle<()>>,
}

impl HttpsTestServer {
    fn start(routes: impl IntoIterator<Item = (String, HttpResponse)>) -> Self {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "rwget-mirror-https-ca");
        let ca_key = KeyPair::generate().expect("generate CA key");
        let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("self-sign CA");
        let ca_pem = ca.pem();

        let mut leaf_params =
            CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("leaf params");
        leaf_params.is_ca = IsCa::ExplicitNoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf_key = KeyPair::generate().expect("generate leaf key");
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca).expect("sign leaf");

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cert_der: CertificateDer<'static> = leaf_cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("tls cert");
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let routes_map: Arc<HashMap<String, HttpResponse>> = Arc::new(routes.into_iter().collect());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (addr_tx, addr_rx) = mpsc::channel::<SocketAddr>();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let req_bg = Arc::clone(&requests);
        let routes_bg = Arc::clone(&routes_map);
        let handle = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("https server rt");
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind https");
                let bound = listener.local_addr().expect("local addr");
                let _ = addr_tx.send(bound);
                let mut tasks = Vec::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() { break; }
                        }
                        res = listener.accept() => {
                            let Ok((tcp, _)) = res else { break; };
                            let acc = acceptor.clone();
                            let rmap = Arc::clone(&routes_bg);
                            let rlog = Arc::clone(&req_bg);
                            tasks.push(tokio::spawn(async move {
                                let Ok(Ok(mut tls)) = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    acc.accept(tcp),
                                ).await else { return; };
                                let mut buf = vec![0u8; 4096];
                                let Ok(Ok(n)) = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    tls.read(&mut buf),
                                ).await else { return; };
                                if n == 0 { return; }
                                let text = String::from_utf8_lossy(&buf[..n]);
                                let first_line = text.lines().next().unwrap_or("");
                                let mut parts = first_line.split_whitespace();
                                let method = parts.next().unwrap_or("GET");
                                let target = parts.next().unwrap_or("/").to_string();
                                rlog.lock().unwrap().push(target.clone());
                                let resp = rmap
                                    .get(&target)
                                    .cloned()
                                    .unwrap_or_else(HttpResponse::not_found);
                                let head = format!(
                                    "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    resp.status_code, resp.reason, resp.content_type, resp.body.len()
                                );
                                let _ = tls.write_all(head.as_bytes()).await;
                                if !method.eq_ignore_ascii_case("HEAD") {
                                    let _ = tls.write_all(&resp.body).await;
                                }
                                let _ = tls.flush().await;
                                let _ = tls.shutdown().await;
                            }));
                        }
                    }
                }
                for t in tasks {
                    t.abort();
                }
            });
        });

        let addr = addr_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("receive https addr");
        Self {
            addr,
            ca_pem,
            requests,
            shutdown_tx: Some(shutdown_tx),
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("https://{}{}", self.addr, path)
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for HttpsTestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ===========================================================================
// 1. Cyclic Small Site: Bounded Termination, Exact Requests & Local Tree
// ===========================================================================

#[test]
fn mirror_cyclic_site_terminates_with_exact_requests_and_tree() {
    let server = HttpTestServer::start([
        (
            "/index.html".to_string(),
            HttpResponse::ok_html(
                r#"<html><body><a href="a.html">A</a><a href="index.html#self">Self</a></body></html>"#,
            ),
        ),
        (
            "/a.html".to_string(),
            HttpResponse::ok_html(
                r#"<html><body><a href="b.html">B</a><a href="index.html">Home</a></body></html>"#,
            ),
        ),
        (
            "/b.html".to_string(),
            HttpResponse::ok_html(
                r#"<html><body><a href="index.html">Home</a><a href="a.html#frag">A</a></body></html>"#,
            ),
        ),
    ]);

    let sbx = Sandbox::new("mirror-cycle");
    let res = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-r", &server.url("/index.html")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert!(res.stdout.is_empty());

    // Exact bounded request set: each page fetched ONCE + one /robots.txt probe.
    assert_eq!(
        sorted_request_targets(&server),
        vec!["/a.html", "/b.html", "/index.html", "/robots.txt"]
    );

    let host_dir = format!("127.0.0.1+{}", server.addr().port());
    assert_eq!(
        collect_relative_files(sbx.work_dir()),
        vec![
            format!("{host_dir}/a.html"),
            format!("{host_dir}/b.html"),
            format!("{host_dir}/index.html"),
        ]
    );
}

// ===========================================================================
// 2. Depth Limits (-l 1, -l 2, -m) and Page Requisites (-p)
// ===========================================================================

#[test]
fn mirror_depth_limits_and_page_requisites_with_css_assets() {
    let server = HttpTestServer::start([
        (
            "/index.html".to_string(),
            HttpResponse::ok_html(
                r#"<html><head>
                    <link rel="stylesheet" href="css/main.css">
                    <script src="js/app.js"></script>
                </head><body>
                    <img src="img/logo.png">
                    <a href="d1.html">D1</a>
                </body></html>"#,
            ),
        ),
        (
            "/css/main.css".to_string(),
            HttpResponse::ok_css(
                r#"@import "extra.css"; body { background: url("../img/bg.png"); }"#,
            ),
        ),
        (
            "/css/extra.css".to_string(),
            HttpResponse::ok_css(r#".box { background: url(../img/icon.png); }"#),
        ),
        (
            "/js/app.js".to_string(),
            HttpResponse::ok_text("console.log('ok');"),
        ),
        (
            "/img/logo.png".to_string(),
            HttpResponse::ok_binary(b"LOGO".to_vec()),
        ),
        (
            "/img/bg.png".to_string(),
            HttpResponse::ok_binary(b"BG".to_vec()),
        ),
        (
            "/img/icon.png".to_string(),
            HttpResponse::ok_binary(b"ICON".to_vec()),
        ),
        (
            "/d1.html".to_string(),
            HttpResponse::ok_html(r#"<a href="d2.html">D2</a>"#),
        ),
        (
            "/d2.html".to_string(),
            HttpResponse::ok_html(r#"<a href="d3.html">D3</a>"#),
        ),
        (
            "/d3.html".to_string(),
            HttpResponse::ok_html(r#"<a href="d4.html">D4</a>"#),
        ),
        (
            "/d4.html".to_string(),
            HttpResponse::ok_html(r#"<a href="d5.html">D5</a>"#),
        ),
        (
            "/d5.html".to_string(),
            HttpResponse::ok_html(r#"<a href="d6.html">D6</a>"#),
        ),
        (
            "/d6.html".to_string(),
            HttpResponse::ok_html(r#"<p>deepest</p>"#),
        ),
    ]);

    let host_dir = format!("127.0.0.1+{}", server.addr().port());

    // 2a. `-r -l 1`: fetches index.html + direct links (d1.html, css/main.css, js/app.js, img/logo.png),
    //     does NOT descend into d2.html or css/main.css's children.
    let sbx_l1 = Sandbox::new("mirror-l1");
    let res_l1 = sbx_l1.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-l",
            "1",
            &server.url("/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_l1.exit_code,
        Some(0),
        "stderr: {}",
        res_l1.sanitized_stderr
    );
    let files_l1 = collect_relative_files(sbx_l1.work_dir());
    assert!(files_l1.contains(&format!("{host_dir}/d1.html")));
    assert!(!files_l1.contains(&format!("{host_dir}/d2.html")));

    // 2b. `-r -l 2`: reaches d2.html and css/extra.css & img/bg.png, NOT d3.html.
    let sbx_l2 = Sandbox::new("mirror-l2");
    let res_l2 = sbx_l2.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-l",
            "2",
            &server.url("/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_l2.exit_code, Some(0));
    let files_l2 = collect_relative_files(sbx_l2.work_dir());
    assert!(files_l2.contains(&format!("{host_dir}/d2.html")));
    assert!(files_l2.contains(&format!("{host_dir}/css/extra.css")));
    assert!(files_l2.contains(&format!("{host_dir}/img/bg.png")));
    assert!(!files_l2.contains(&format!("{host_dir}/d3.html")));

    // 2c. `-m` (mirror = infinite recursion depth): reaches past default level 5 all the way to d6.html!
    let sbx_m = Sandbox::new("mirror-inf");
    let res_m = sbx_m.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-m", &server.url("/index.html")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_m.exit_code, Some(0));
    let files_m = collect_relative_files(sbx_m.work_dir());
    assert!(files_m.contains(&format!("{host_dir}/d6.html")));
    assert!(files_m.contains(&format!("{host_dir}/img/icon.png")));

    // 2d. `-p` alone (without `-r`): depth 0 page + inline requisites (CSS, CSS url() image,
    //     CSS @import, <img>, <script>), while NOT following `<a href="d1.html">`!
    let sbx_p = Sandbox::new("mirror-page-req");
    let res_p = sbx_p.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-p", &server.url("/index.html")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_p.exit_code,
        Some(0),
        "stderr: {}",
        res_p.sanitized_stderr
    );
    let files_p = collect_relative_files(sbx_p.work_dir());
    assert!(files_p.contains(&format!("{host_dir}/index.html")));
    assert!(files_p.contains(&format!("{host_dir}/css/main.css")));
    assert!(files_p.contains(&format!("{host_dir}/css/extra.css")));
    assert!(files_p.contains(&format!("{host_dir}/img/bg.png")));
    assert!(files_p.contains(&format!("{host_dir}/img/logo.png")));
    assert!(files_p.contains(&format!("{host_dir}/js/app.js")));
    assert!(
        !files_p.contains(&format!("{host_dir}/d1.html")),
        "-p alone must not follow non-inline <a> links: {files_p:?}"
    );
}

// ===========================================================================
// 3. Offline Link Conversion (-k, -K, --convert-file-only, -E)
// ===========================================================================

#[test]
fn mirror_convert_links_backup_file_only_and_adjust_extension() {
    let server = HttpTestServer::start([
        (
            "/index".to_string(),
            HttpResponse::ok_html(
                r#"<html><head>
                    <base href="/sub/">
                    <link rel="stylesheet" href="/style">
                </head><body>
                    <a href="page#sec">SubPage</a>
                    <a href="notfetched.bin">Remote</a>
                </body></html>"#,
            ),
        ),
        (
            "/sub/page".to_string(),
            HttpResponse::ok_html(r#"<a href="/index">Back</a><a href="deep.html">Deep</a>"#),
        ),
        (
            "/sub/notfetched.bin".to_string(),
            HttpResponse::ok_binary(b"SKIP".to_vec()),
        ),
        (
            "/style".to_string(),
            HttpResponse::ok_css(r#"body { background: url("/img/bg.png"); }"#),
        ),
        (
            "/img/bg.png".to_string(),
            HttpResponse::ok_binary(b"PNGDATA".to_vec()),
        ),
    ]);

    let host_dir = format!("127.0.0.1+{}", server.addr().port());

    // 3a. `-r -l 1 -p -k -K -E`: adjusts `/index` -> `index.html`, `/sub/page` -> `sub/page.html`,
    //     `/style` -> `style.css`; converts HTML + CSS links consistently; nullifies `<base href>`;
    //     converts non-downloaded relative links to complete URLs; creates `.orig` backups!
    let sbx = Sandbox::new("mirror-k-K-E");
    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-l",
            "1",
            "-p",
            "-k",
            "-K",
            "-E",
            "-R",
            "notfetched.bin",
            &server.url("/index"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);

    let index_path = sbx.work_dir().join(&host_dir).join("index.html");
    let page_path = sbx.work_dir().join(&host_dir).join("sub/page.html");
    let css_path = sbx.work_dir().join(&host_dir).join("style.css");
    assert!(index_path.is_file());
    assert!(page_path.is_file());
    assert!(css_path.is_file());

    let index_html = fs::read_to_string(&index_path).unwrap();
    assert!(
        index_html.contains(r#"<base href="">"#),
        "index: {index_html}"
    );
    assert!(
        index_html.contains(r#"href="style.css""#),
        "index must reference -E adjusted style.css: {index_html}"
    );
    assert!(
        index_html.contains(r#"href="sub/page.html#sec""#),
        "index must reference -E adjusted sub/page.html#sec: {index_html}"
    );
    assert!(
        index_html.contains(&format!(
            r#"href="http://127.0.0.1:{}/sub/notfetched.bin""#,
            server.addr().port()
        )),
        "unfetched relative link must become absolute URL: {index_html}"
    );

    let page_html = fs::read_to_string(&page_path).unwrap();
    assert!(
        page_html.contains(r#"href="../index.html""#),
        "page must point back to ../index.html: {page_html}"
    );
    assert!(
        page_html.contains(&format!(
            r#"href="http://127.0.0.1:{}/sub/deep.html""#,
            server.addr().port()
        )),
        "depth-2 unfetched link must become absolute URL: {page_html}"
    );

    let css_text = fs::read_to_string(&css_path).unwrap();
    assert!(
        css_text.contains(r#"url("img/bg.png")"#),
        "CSS url() must be converted to relative path: {css_text}"
    );

    // `-K` backups preserve original unconverted bytes.
    let index_orig = fs::read_to_string(sbx.work_dir().join(&host_dir).join("index.html.orig"))
        .expect("index.html.orig must exist");
    assert!(index_orig.contains(r#"href="/style""#));
    assert!(index_orig.contains(r#"<base href="/sub/">"#));

    let css_orig = fs::read_to_string(sbx.work_dir().join(&host_dir).join("style.css.orig"))
        .expect("style.css.orig must exist");
    assert!(css_orig.contains(r#"url("/img/bg.png")"#));

    // 3b. `--convert-file-only -E`: rewrites ONLY the basename portion, preserving directory prefix!
    let sbx_cfo = Sandbox::new("mirror-cfo");
    let res_cfo = sbx_cfo.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-l",
            "1",
            "-E",
            "--convert-file-only",
            &server.url("/index"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_cfo.exit_code, Some(0));
    let cfo_index =
        fs::read_to_string(sbx_cfo.work_dir().join(&host_dir).join("index.html")).unwrap();
    assert!(
        cfo_index.contains(r#"href="/style.css""#),
        "--convert-file-only must keep leading slash & adjust basename: {cfo_index}"
    );
    assert!(
        cfo_index.contains(r#"href="page.html#sec""#),
        "--convert-file-only must adjust basename & keep fragment: {cfo_index}"
    );
}

// ===========================================================================
// 4. robots.txt Precedence, Single Fetch, `-e robots=off`, Meta Nofollow
// ===========================================================================

#[test]
fn mirror_robots_txt_precedence_override_and_meta_nofollow() {
    let server = HttpTestServer::start([
        (
            "/robots.txt".to_string(),
            HttpResponse::ok_text(
                "\
User-agent: *
Disallow: /

User-agent: wget
Allow: /allowed/open.html
Disallow: /allowed/
Disallow: /blocked.html
",
            ),
        ),
        (
            "/index.html".to_string(),
            HttpResponse::ok_html(
                r#"<a href="/allowed/open.html">Open</a>
                   <a href="/allowed/closed.html">Closed</a>
                   <a href="/blocked.html">Blocked</a>
                   <a href="/nofollow.html">NF</a>"#,
            ),
        ),
        (
            "/allowed/open.html".to_string(),
            HttpResponse::ok_html("<html>open</html>"),
        ),
        (
            "/allowed/closed.html".to_string(),
            HttpResponse::ok_html("<html>closed</html>"),
        ),
        (
            "/blocked.html".to_string(),
            HttpResponse::ok_html("<html>blocked</html>"),
        ),
        (
            "/nofollow.html".to_string(),
            HttpResponse::ok_html(
                r#"<html><head><meta name="robots" content="index, nofollow"></head>
                   <body><a href="/after_nf.html">Should not follow</a></body></html>"#,
            ),
        ),
        (
            "/after_nf.html".to_string(),
            HttpResponse::ok_html("<html>after nf</html>"),
        ),
    ]);

    // 4a. Default (`robots = on`): exact `wget` rules override `*`, `/robots.txt` fetched ONCE,
    //     `Allow: /allowed/open.html` beats `Disallow: /allowed/`, `/blocked.html` blocked,
    //     and `<meta name="robots" content="nofollow">` blocks `/after_nf.html`!
    let sbx = Sandbox::new("mirror-robots-on");
    let res = sbx.run_command(
        wget_exe(),
        &["--no-config", "--no-hsts", "-r", &server.url("/index.html")],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);

    let reqs: Vec<String> = server.requests().into_iter().map(|r| r.target).collect();
    assert_eq!(
        reqs.iter().filter(|t| t.as_str() == "/robots.txt").count(),
        1,
        "/robots.txt must be fetched at most once per origin: {reqs:?}"
    );
    assert!(reqs.contains(&"/allowed/open.html".to_string()));
    assert!(reqs.contains(&"/nofollow.html".to_string()));
    assert!(!reqs.contains(&"/allowed/closed.html".to_string()));
    assert!(!reqs.contains(&"/blocked.html".to_string()));
    assert!(
        !reqs.contains(&"/after_nf.html".to_string()),
        "<meta name=robots content=nofollow> must prevent following links"
    );

    // 4b. `-e robots=off` overrides BOTH `robots.txt` AND `<meta name="robots" content="nofollow">`!
    let server2 = HttpTestServer::start([
        (
            "/robots.txt".to_string(),
            HttpResponse::ok_text("User-agent: *\nDisallow: /\n"),
        ),
        (
            "/index.html".to_string(),
            HttpResponse::ok_html(
                r#"<meta name="robots" content="nofollow"><a href="/blocked.html">Go</a>"#,
            ),
        ),
        (
            "/blocked.html".to_string(),
            HttpResponse::ok_html("<html>reached</html>"),
        ),
    ]);

    let sbx_off = Sandbox::new("mirror-robots-off");
    let res_off = sbx_off.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-e",
            "robots=off",
            &server2.url("/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_off.exit_code, Some(0));
    let reqs2 = sorted_request_targets(&server2);
    assert_eq!(reqs2, vec!["/blocked.html", "/index.html"]);
}

// ===========================================================================
// 5. Domain, Host & Scheme Filters (-H, -D, --exclude-domains, --https-only,
//    -L, --follow-ftp)
// ===========================================================================

#[test]
fn mirror_host_domain_https_relative_and_follow_ftp_filters() {
    // Three distinct loopback hosts: 127.0.0.1, 127.0.0.2, 127.0.0.3!
    let host2 = HttpTestServer::start_on_ip(
        "127.0.0.2",
        [(
            "/two.html".to_string(),
            HttpResponse::ok_html("<html>host2</html>"),
        )],
    );
    let host3 = HttpTestServer::start_on_ip(
        "127.0.0.3",
        [(
            "/three.html".to_string(),
            HttpResponse::ok_html("<html>host3</html>"),
        )],
    );
    let ftp_srv = FtpTestServer::start(FtpServerConfig::new([(
        "/pub/data.bin".to_string(),
        b"FTP-LINKED-DATA".to_vec(),
    )]));

    let host1 = HttpTestServer::start_on_ip(
        "127.0.0.1",
        [
            (
                "/sub/index.html".to_string(),
                HttpResponse::ok_html(format!(
                    r#"<a href="rel.html">Rel</a>
                       <a href="/abs.html">Abs</a>
                       <a href="{}">Host2</a>
                       <a href="{}">Host3</a>
                       <a href="{}">FtpFile</a>"#,
                    host2.url("/two.html"),
                    host3.url("/three.html"),
                    ftp_srv.ftp_url("/pub/data.bin"),
                )),
            ),
            (
                "/sub/rel.html".to_string(),
                HttpResponse::ok_html("<html>rel</html>"),
            ),
            (
                "/abs.html".to_string(),
                HttpResponse::ok_html("<html>abs</html>"),
            ),
        ],
    );

    // 5a. Default same-host isolation (without -H): host2, host3, and ftp_srv NOT touched.
    let sbx_iso = Sandbox::new("mirror-same-host");
    let res_iso = sbx_iso.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-e",
            "robots=off",
            &host1.url("/sub/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_iso.exit_code, Some(0));
    assert_eq!(host2.request_count(), 0);
    assert_eq!(host3.request_count(), 0);
    assert_eq!(ftp_srv.record().connection_count, 0);

    // 5b. `-H -D 127.0.0.1,127.0.0.2` spans to host2 while blocking host3;
    //     `--follow-ftp` fetches `ftp://.../pub/data.bin`!
    let sbx_span = Sandbox::new("mirror-span-domains-ftp");
    let res_span = sbx_span.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-e",
            "robots=off",
            "-H",
            "-D",
            "127.0.0.1,127.0.0.2",
            "--follow-ftp",
            &host1.url("/sub/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_span.exit_code,
        Some(0),
        "stderr: {}",
        res_span.sanitized_stderr
    );
    assert_eq!(host2.request_count(), 1);
    assert_eq!(host3.request_count(), 0);
    let ftp_file = sbx_span
        .work_dir()
        .join(format!("127.0.0.1+{}", ftp_srv.addr().port()))
        .join("pub/data.bin");
    assert_eq!(fs::read(&ftp_file).unwrap(), b"FTP-LINKED-DATA");

    // 5c. `-H --exclude-domains=127.0.0.2`: spans to host3, excludes host2!
    let h2_before = host2.request_count();
    let sbx_ex = Sandbox::new("mirror-exclude-domains");
    let res_ex = sbx_ex.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-e",
            "robots=off",
            "-H",
            "--exclude-domains=127.0.0.2",
            &host1.url("/sub/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_ex.exit_code, Some(0));
    assert_eq!(host2.request_count(), h2_before);
    assert_eq!(host3.request_count(), 1);

    // 5d. `-L` (`--relative`): fetches `rel.html` ONLY, skips `/abs.html` and full `http://` links!
    let sbx_rel = Sandbox::new("mirror-relative");
    let res_rel = sbx_rel.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-e",
            "robots=off",
            "-L",
            &host1.url("/sub/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_rel.exit_code, Some(0));
    let rel_files = collect_relative_files(sbx_rel.work_dir());
    let h1_dir = format!("127.0.0.1+{}", host1.addr().port());
    assert_eq!(
        rel_files,
        vec![
            format!("{h1_dir}/sub/index.html"),
            format!("{h1_dir}/sub/rel.html"),
        ]
    );

    // 5e. `--https-only` with ephemeral `rcgen` test CA: follows HTTPS link, blocks HTTP link!
    let plain_http = HttpTestServer::start([(
        "/insecure.html".to_string(),
        HttpResponse::ok_html("<html>plain</html>"),
    )]);
    let https_srv = HttpsTestServer::start([
        (
            "/index.html".to_string(),
            HttpResponse::ok_html(format!(
                r#"<a href="secure.html">TLS</a><a href="{}">Plain</a>"#,
                plain_http.url("/insecure.html")
            )),
        ),
        (
            "/secure.html".to_string(),
            HttpResponse::ok_html("<html>secure</html>"),
        ),
    ]);

    let sbx_tls = Sandbox::new("mirror-https-only");
    let ca_file = sbx_tls.cfg_dir().join("test-ca.pem");
    fs::write(&ca_file, &https_srv.ca_pem).unwrap();
    let res_tls = sbx_tls.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-e",
            "robots=off",
            "--https-only",
            "--ca-certificate",
            ca_file.to_str().unwrap(),
            &https_srv.url("/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_tls.exit_code,
        Some(0),
        "stderr: {}",
        res_tls.sanitized_stderr
    );
    assert!(https_srv.requests().contains(&"/secure.html".to_string()));
    assert_eq!(
        plain_http.request_count(),
        0,
        "--https-only must never fetch plaintext HTTP links"
    );
}

// ===========================================================================
// 6. Path, Glob, Regex, Tag, Strict-Comments Filters & --rejected-log
// ===========================================================================

#[test]
fn mirror_path_glob_regex_tags_strict_comments_and_rejected_log() {
    let server = HttpTestServer::start([
        (
            "/robots.txt".to_string(),
            HttpResponse::ok_text("User-agent: *\nDisallow: /sub/denied.html\n"),
        ),
        (
            "/parent.html".to_string(),
            HttpResponse::ok_html("<html>parent</html>"),
        ),
        (
            "/assets/style.css".to_string(),
            HttpResponse::ok_css("body { color: black; }"),
        ),
        (
            "/sub/index.html".to_string(),
            HttpResponse::ok_html(
                r#"<html><head><link rel="stylesheet" href="/assets/style.css"></head>
                   <body>
                     <a href="/parent.html">Up</a>
                     <a href="denied.html">Denied</a>
                     <a href="child.html">Child</a>
                     <img src="HERO.PNG">
                     <a href="skip.tmp">Tmp</a>
                     <!-- begin -- <a href="strict_only.html">S</a> -- end -->
                   </body></html>"#,
            ),
        ),
        (
            "/sub/denied.html".to_string(),
            HttpResponse::ok_html("<html>denied-by-robots</html>"),
        ),
        (
            "/sub/child.html".to_string(),
            HttpResponse::ok_html(r#"<a href="keep.png">Keep</a><a href="bad.bin">Bad</a>"#),
        ),
        (
            "/sub/HERO.PNG".to_string(),
            HttpResponse::ok_binary(b"PNG1".to_vec()),
        ),
        (
            "/sub/keep.png".to_string(),
            HttpResponse::ok_binary(b"PNG2".to_vec()),
        ),
        ("/sub/skip.tmp".to_string(), HttpResponse::ok_text("tmp")),
        (
            "/sub/bad.bin".to_string(),
            HttpResponse::ok_binary(b"BIN".to_vec()),
        ),
        (
            "/sub/strict_only.html".to_string(),
            HttpResponse::ok_html("<html>strict</html>"),
        ),
    ]);

    let host_dir = format!("127.0.0.1+{}", server.addr().port());

    // 6a. `-r -np -p -A png --ignore-case --rejected-log=rej.tsv`:
    //     - `-np` blocks `/parent.html` (logged as PARENT), EXCEPT `-p` allows inline `/assets/style.css`
    //       (which is then deleted because `-A png` doesn't accept `.css`)!
    //     - Intermediate HTML `/sub/child.html` IS fetched to discover `/sub/keep.png`, then deleted
    //       because `-A png` rejects `.html`!
    //     - `--ignore-case` matches `HERO.PNG` against `-A png`!
    //     - `denied.html` logged as `ROBOTS`, `skip.tmp` / `bad.bin` logged as `RULES`!
    let sbx = Sandbox::new("mirror-filters-rejlog");
    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-np",
            "-p",
            "-A",
            "png",
            "--ignore-case",
            "--rejected-log=rej.tsv",
            &server.url("/sub/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);

    let files = collect_relative_files(sbx.work_dir());
    assert!(
        files.contains(&format!("{host_dir}/sub/HERO.PNG")),
        "files: {files:?}"
    );
    assert!(
        files.contains(&format!("{host_dir}/sub/keep.png")),
        "files: {files:?}"
    );
    // Intermediate HTMLs were deleted after link harvesting because `-A png` rejects them!
    assert!(!files.contains(&format!("{host_dir}/sub/index.html")));
    assert!(!files.contains(&format!("{host_dir}/sub/child.html")));
    assert!(!files.contains(&format!("{host_dir}/parent.html")));
    assert!(!files.contains(&format!("{host_dir}/sub/skip.tmp")));
    assert!(!files.contains(&format!("{host_dir}/sub/bad.bin")));

    let rej_log = fs::read_to_string(sbx.work_dir().join("rej.tsv")).unwrap();
    let mut lines = rej_log.lines();
    assert_eq!(
        lines.next().unwrap(),
        "REASON\tU_URL\tU_SCHEME\tU_HOST\tU_PORT\tU_PATH\tU_PARAMS\tU_QUERY\tU_FRAGMENT\t\
         P_URL\tP_SCHEME\tP_HOST\tP_PORT\tP_PATH\tP_PARAMS\tP_QUERY\tP_FRAGMENT"
    );
    assert!(rej_log.contains("PARENT\t"), "rej.tsv:\n{rej_log}");
    assert!(rej_log.contains("ROBOTS\t"), "rej.tsv:\n{rej_log}");
    assert!(rej_log.contains("RULES\t"), "rej.tsv:\n{rej_log}");

    // 6b. `--strict-comments` discovers `strict_only.html`, while default ignores it!
    let sbx_sc = Sandbox::new("mirror-strict-comments");
    let res_sc = sbx_sc.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-l",
            "1",
            "-np",
            "-e",
            "robots=off",
            "--strict-comments",
            &server.url("/sub/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_sc.exit_code, Some(0));
    assert!(sbx_sc
        .work_dir()
        .join(&host_dir)
        .join("sub/strict_only.html")
        .is_file());

    // 6c. `--accept-regex`, `--reject-regex`, `--regex-type=posix`, `--ignore-case`,
    //     `-I` / `-X`, `--follow-tags` / `--ignore-tags`!
    let filter_srv = HttpTestServer::start([
        (
            "/index.html".to_string(),
            HttpResponse::ok_html(
                r#"<a href="/docs/guide.html">Guide</a>
                   <a href="/docs/private/secret.html">Secret</a>
                   <a href="/blog/post1.html">Blog</a>
                   <img src="/docs/pic.png">"#,
            ),
        ),
        (
            "/docs/guide.html".to_string(),
            HttpResponse::ok_html("<html>guide</html>"),
        ),
        (
            "/docs/private/secret.html".to_string(),
            HttpResponse::ok_html("<html>secret</html>"),
        ),
        (
            "/blog/post1.html".to_string(),
            HttpResponse::ok_html("<html>blog</html>"),
        ),
        (
            "/docs/pic.png".to_string(),
            HttpResponse::ok_binary(b"PIC".to_vec()),
        ),
    ]);
    let fhost = format!("127.0.0.1+{}", filter_srv.addr().port());

    let sbx_ix = Sandbox::new("mirror-I-X-tags");
    let res_ix = sbx_ix.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-e",
            "robots=off",
            "-I",
            "/DOCS",
            "-X",
            "/docs/private",
            "--ignore-case",
            "--ignore-tags=img",
            &filter_srv.url("/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_ix.exit_code, Some(0));
    assert_eq!(
        collect_relative_files(sbx_ix.work_dir()),
        vec![
            format!("{fhost}/docs/guide.html"),
            format!("{fhost}/index.html"),
        ]
    );

    let sbx_rx = Sandbox::new("mirror-regex");
    let res_rx = sbx_rx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-e",
            "robots=off",
            "--regex-type=posix",
            "--accept-regex=/(docs|blog)/",
            "--reject-regex=SECRET",
            "--ignore-case",
            "--follow-tags=a",
            &filter_srv.url("/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_rx.exit_code, Some(0));
    assert_eq!(
        collect_relative_files(sbx_rx.work_dir()),
        vec![
            format!("{fhost}/blog/post1.html"),
            format!("{fhost}/docs/guide.html"),
            format!("{fhost}/index.html"),
        ]
    );

    // 6d. Invalid `--accept-regex` and invalid `--regex-type` fail eagerly with ParseError (2)!
    let sbx_bad = Sandbox::new("mirror-bad-regex");
    let r_bad_rx = sbx_bad.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--accept-regex=[unclosed",
            "http://127.0.0.1/",
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_bad_rx.exit_code, Some(2));
    let r_bad_rt = sbx_bad.run_command(
        wget_exe(),
        &["--no-config", "--regex-type=invalid", "http://127.0.0.1/"],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(r_bad_rt.exit_code, Some(2));
}

// ===========================================================================
// 7. Directory Layouts (-nd, -x, -nH, --protocol-directories, --cut-dirs, -P),
//    Query Disambiguation, Redirects & Windows Path Safety
// ===========================================================================

#[test]
fn mirror_directory_layouts_query_disambiguation_redirects_and_windows_safety() {
    let server = HttpTestServer::start([
        (
            "/a/b/index.html".to_string(),
            HttpResponse::ok_html(
                r#"<a href="page?id=1">P1</a>
                   <a href="page?id=2">P2</a>
                   <a href="/a/b/CON">ConFile</a>
                   <a href="/a/b/COM1/NUL.html">ReservedDir</a>
                   <a href="/a/b/..%2F..%2Fescape.html">EncodedTrav</a>
                   <a href="/a/b/redir">Redir</a>"#,
            ),
        ),
        (
            "/a/b/page?id=1".to_string(),
            HttpResponse::ok_html("<html>page1</html>"),
        ),
        (
            "/a/b/page?id=2".to_string(),
            HttpResponse::ok_html("<html>page2</html>"),
        ),
        ("/a/b/CON".to_string(), HttpResponse::ok_text("con-payload")),
        (
            "/a/b/COM1/NUL.html".to_string(),
            HttpResponse::ok_html("<html>reserved-ok</html>"),
        ),
        (
            "/a/b/..%2F..%2Fescape.html".to_string(),
            HttpResponse::ok_html("<html>trapped</html>"),
        ),
        (
            "/a/b/redir".to_string(),
            HttpResponse::redirect(302, "/a/b/dest.html"),
        ),
        (
            "/a/b/dest.html".to_string(),
            HttpResponse::ok_html("<html>dest</html>"),
        ),
    ]);

    // 7a. `-r -nH --protocol-directories --cut-dirs=1 -P out`
    let sbx = Sandbox::new("mirror-layout-safety");
    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-e",
            "robots=off",
            "-nH",
            "--protocol-directories",
            "--cut-dirs=1",
            "-P",
            "out",
            &server.url("/a/b/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);

    let files = collect_relative_files(sbx.work_dir());
    // Every file MUST stay strictly inside `out/http/b/...`!
    assert!(
        files.iter().all(|f| f.starts_with("out/http/b/")),
        "escaped tree: {files:?}"
    );
    assert!(
        files.contains(&"out/http/b/page@id=1".to_string()),
        "files: {files:?}"
    );
    assert!(
        files.contains(&"out/http/b/page@id=2".to_string()),
        "files: {files:?}"
    );
    assert_eq!(
        fs::read_to_string(sbx.work_dir().join("out/http/b/page@id=1")).unwrap(),
        "<html>page1</html>"
    );
    assert_eq!(
        fs::read_to_string(sbx.work_dir().join("out/http/b/page@id=2")).unwrap(),
        "<html>page2</html>"
    );
    // Windows reserved names `CON`, `COM1`, `NUL.html` sanitized with leading `_`!
    assert!(
        files.contains(&"out/http/b/_CON".to_string()),
        "files: {files:?}"
    );
    assert!(
        files.contains(&"out/http/b/_COM1/_NUL.html".to_string()),
        "files: {files:?}"
    );
    // Encoded traversal stayed inside `out/http/b/`!
    assert!(!sbx.work_dir().join("escape.html").exists());
    assert!(!sbx.root().join("escape.html").exists());

    // 7b. `-nd` (flat directory) + `-x` (non-recursive force-directories)
    let sbx_nd = Sandbox::new("mirror-nd");
    let res_nd = sbx_nd.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-nd",
            "-e",
            "robots=off",
            &server.url("/a/b/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_nd.exit_code, Some(0));
    let nd_files = collect_relative_files(sbx_nd.work_dir());
    assert!(
        nd_files.iter().all(|f| !f.contains('/')),
        "expected flat dir: {nd_files:?}"
    );
    assert!(nd_files.contains(&"page@id=1".to_string()));
    assert!(nd_files.contains(&"page@id=2".to_string()));

    let sbx_x = Sandbox::new("mirror-force-x");
    let res_x = sbx_x.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-x",
            &server.url("/a/b/dest.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_x.exit_code, Some(0));
    let host_dir = format!("127.0.0.1+{}", server.addr().port());
    assert_eq!(
        collect_relative_files(sbx_x.work_dir()),
        vec![format!("{host_dir}/a/b/dest.html")]
    );

    // 7c. Cross-host redirect during crawl WITHOUT `-H`: does not descend into foreign host links!
    let foreign = HttpTestServer::start_on_ip(
        "127.0.0.2",
        [
            (
                "/landed.html".to_string(),
                HttpResponse::ok_html(r#"<a href="never.html">Never</a>"#),
            ),
            (
                "/never.html".to_string(),
                HttpResponse::ok_html("<html>never</html>"),
            ),
        ],
    );
    let origin_redir = HttpTestServer::start_on_ip(
        "127.0.0.1",
        [(
            "/start.html".to_string(),
            HttpResponse::redirect(302, foreign.url("/landed.html")),
        )],
    );
    let sbx_xr = Sandbox::new("mirror-xhost-redir");
    let res_xr = sbx_xr.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-e",
            "robots=off",
            &origin_redir.url("/start.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_xr.exit_code, Some(0));
    let foreign_reqs = sorted_request_targets(&foreign);
    assert!(foreign_reqs.contains(&"/landed.html".to_string()));
    assert!(
        !foreign_reqs.contains(&"/never.html".to_string()),
        "cross-host redirect must not descend without -H: {foreign_reqs:?}"
    );
}

// ===========================================================================
// 8. --delete-after, Recursive --spider, and -i FILE -F -B URL
// ===========================================================================

#[test]
fn mirror_delete_after_recursive_spider_and_force_html_input_file() {
    let server = HttpTestServer::start([
        (
            "/robots.txt".to_string(),
            HttpResponse::ok_text("User-agent: *\nDisallow: /skip.html\n"),
        ),
        (
            "/index.html".to_string(),
            HttpResponse::ok_html(
                r#"<a href="sub/next.html">Next</a><a href="skip.html">Skip</a>"#,
            ),
        ),
        (
            "/sub/next.html".to_string(),
            HttpResponse::ok_html(r#"<p>done</p>"#),
        ),
    ]);

    // 8a. `--delete-after`: crawls `/index.html` and `/sub/next.html`, leaves ZERO files or dirs!
    let sbx_del = Sandbox::new("mirror-delete-after");
    let res_del = sbx_del.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "--delete-after",
            &server.url("/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_del.exit_code,
        Some(0),
        "stderr: {}",
        res_del.sanitized_stderr
    );
    assert!(
        res_del.work_files.is_empty(),
        "--delete-after must leave zero files/dirs: {:?}",
        res_del.work_files
    );
    let del_reqs = sorted_request_targets(&server);
    assert!(del_reqs.contains(&"/sub/next.html".to_string()));
    assert!(!del_reqs.contains(&"/skip.html".to_string()));

    // 8b. Recursive `--spider`: traverses links and leaves ZERO local files or dirs!
    let spider_srv = HttpTestServer::start([
        (
            "/index.html".to_string(),
            HttpResponse::ok_html(r#"<a href="leaf.html">Leaf</a>"#),
        ),
        (
            "/leaf.html".to_string(),
            HttpResponse::ok_html("<html>leaf</html>"),
        ),
    ]);
    let sbx_sp = Sandbox::new("mirror-spider-ok");
    let res_sp = sbx_sp.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "--spider",
            &spider_srv.url("/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_sp.exit_code,
        Some(0),
        "stderr: {}",
        res_sp.sanitized_stderr
    );
    assert!(
        res_sp.work_files.is_empty(),
        "recursive --spider must leave zero local files/dirs: {:?}",
        res_sp.work_files
    );
    assert!(spider_srv
        .requests()
        .iter()
        .any(|r| r.target == "/leaf.html"));

    // Recursive `--spider` detects broken 404 link -> exit 8, still zero local files!
    let broken_srv = HttpTestServer::start([(
        "/index.html".to_string(),
        HttpResponse::ok_html(r#"<a href="missing.html">Broken</a>"#),
    )]);
    let sbx_sp404 = Sandbox::new("mirror-spider-404");
    let res_sp404 = sbx_sp404.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "--spider",
            &broken_srv.url("/index.html"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_sp404.exit_code, Some(8));
    assert!(res_sp404.work_files.is_empty());

    // 8c. `-i FILE -F -B URL` (`--force-html` + `--base`)!
    let batch_srv = HttpTestServer::start([
        ("/docs/one.txt".to_string(), HttpResponse::ok_text("ONE")),
        ("/docs/two.txt".to_string(), HttpResponse::ok_text("TWO")),
    ]);
    let sbx_fi = Sandbox::new("mirror-force-html-input");
    let input_html = sbx_fi.cfg_dir().join("links.html");
    fs::write(
        &input_html,
        r#"<html><body><a href="one.txt">1</a><a href="two.txt">2</a></body></html>"#,
    )
    .unwrap();
    let res_fi = sbx_fi.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-i",
            input_html.to_str().unwrap(),
            "-F",
            "-B",
            &batch_srv.url("/docs/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_fi.exit_code,
        Some(0),
        "stderr: {}",
        res_fi.sanitized_stderr
    );
    assert_eq!(
        fs::read_to_string(sbx_fi.work_dir().join("one.txt")).unwrap(),
        "ONE"
    );
    assert_eq!(
        fs::read_to_string(sbx_fi.work_dir().join("two.txt")).unwrap(),
        "TWO"
    );
}

// ===========================================================================
// 9. Recursive FTP (`-r` / `-m` on Loopback FTP Server with Subdirectories)
// ===========================================================================

#[test]
fn mirror_recursive_ftp_levels_accept_and_mirror_listing() {
    let ftp_srv = FtpTestServer::start(FtpServerConfig::new([
        ("/pub/top.txt".to_string(), b"TOP".to_vec()),
        ("/pub/sub/mid.txt".to_string(), b"MID".to_vec()),
        ("/pub/sub/skip.log".to_string(), b"LOG".to_vec()),
        ("/pub/sub/deep/bottom.txt".to_string(), b"BOTTOM".to_vec()),
    ]));
    let host_dir = format!("127.0.0.1+{}", ftp_srv.addr().port());

    // 9a. `-r -l 1`: fetches only `/pub/top.txt`, does NOT descend into `/pub/sub/`.
    let sbx_l1 = Sandbox::new("mirror-ftp-l1");
    let res_l1 = sbx_l1.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-r",
            "-l",
            "1",
            &ftp_srv.ftp_url("/pub/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_l1.exit_code,
        Some(0),
        "stderr: {}",
        res_l1.sanitized_stderr
    );
    assert_eq!(
        collect_relative_files(sbx_l1.work_dir()),
        vec![format!("{host_dir}/pub/top.txt")]
    );

    // 9b. `-m -A *.txt -nH --cut-dirs=1`: infinite depth across nested subdirs, accepts only
    //     `.txt`, keeps `.listing` files (because `-m` implies `--no-remove-listing`)!
    let sbx_m = Sandbox::new("mirror-ftp-m");
    let res_m = sbx_m.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-hsts",
            "-m",
            "-A",
            "*.txt",
            "-nH",
            "--cut-dirs=1",
            &ftp_srv.ftp_url("/pub/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(
        res_m.exit_code,
        Some(0),
        "stderr: {}",
        res_m.sanitized_stderr
    );
    let files_m = collect_relative_files(sbx_m.work_dir());
    assert!(
        files_m.contains(&"top.txt".to_string()),
        "files: {files_m:?}"
    );
    assert!(
        files_m.contains(&"sub/mid.txt".to_string()),
        "files: {files_m:?}"
    );
    assert!(
        files_m.contains(&"sub/deep/bottom.txt".to_string()),
        "files: {files_m:?}"
    );
    assert!(
        !files_m.contains(&"sub/skip.log".to_string()),
        "files: {files_m:?}"
    );
    assert!(
        files_m.contains(&".listing".to_string()),
        "-m must preserve .listing: {files_m:?}"
    );
    assert!(
        files_m.contains(&"sub/.listing".to_string()),
        "files: {files_m:?}"
    );
    assert_eq!(
        fs::read_to_string(sbx_m.work_dir().join("sub/deep/bottom.txt")).unwrap(),
        "BOTTOM"
    );
}

// ===========================================================================
// 10. Frozen M7b Fixtures & Optional C-Wget 1.20.3 Reference Comparison
// ===========================================================================

fn verify_m7b_scenario_on_binary(
    exe: &Path,
    scenario: &M7bMirrorScenario,
    server: &HttpTestServer,
    args: &[String],
    label: &str,
) {
    let sbx = Sandbox::new(label);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let res = sbx.run_command(exe, &arg_refs, &[], DEFAULT_SUBPROCESS_TIMEOUT);

    assert_eq!(
        res.exit_code,
        Some(scenario.exit_code),
        "{}: exit mismatch (stderr: {})",
        scenario.name,
        res.sanitized_stderr
    );
    if scenario.stdout_empty {
        assert!(
            res.stdout.is_empty(),
            "{}: expected empty stdout",
            scenario.name
        );
    }
    if scenario.stderr_non_empty {
        assert!(
            !res.stderr.is_empty(),
            "{}: expected non-empty stderr",
            scenario.name
        );
    }

    let port = server.addr().port();
    let hostport = format!("127.0.0.1+{port}");

    let expected_files: Vec<String> = scenario
        .expected_relative_files
        .iter()
        .map(|p| p.replace("{HOSTPORT}", &hostport))
        .collect();
    let actual_files = collect_relative_files(sbx.work_dir());
    assert_eq!(
        actual_files, expected_files,
        "{}: local file tree mismatch",
        scenario.name
    );

    let actual_reqs = sorted_request_targets(server);
    assert_eq!(
        actual_reqs, scenario.expected_requested_paths,
        "{}: HTTP request set mismatch",
        scenario.name
    );
    for forbidden in &scenario.expected_forbidden_paths {
        assert!(
            !actual_reqs.contains(forbidden),
            "{}: forbidden path {forbidden:?} was requested",
            scenario.name
        );
    }

    for la in &scenario.expected_link_assertions {
        let rel = la.file.replace("{HOSTPORT}", &hostport);
        let full: PathBuf = sbx.work_dir().join(&rel);
        let content = fs::read_to_string(&full)
            .unwrap_or_else(|e| panic!("{}: cannot read {}: {e}", scenario.name, full.display()));
        for needle in &la.must_contain {
            let expanded = needle
                .replace("{PORT}", &port.to_string())
                .replace("{HOSTPORT}", &hostport);
            assert!(
                content.contains(&expanded),
                "{}: {} missing {expanded:?}; actual:\n{content}",
                scenario.name,
                rel
            );
        }
        for needle in &la.must_not_contain {
            let expanded = needle
                .replace("{PORT}", &port.to_string())
                .replace("{HOSTPORT}", &hostport);
            assert!(
                !content.contains(&expanded),
                "{}: {} must not contain {expanded:?}; actual:\n{content}",
                scenario.name,
                rel
            );
        }
    }
}

fn run_all_frozen_m7b_scenarios_on_binary(exe: &Path, prefix: &str) {
    // 1. mirror_cycle_site
    {
        let fix = load_m7b_fixture("mirror_cycle_site");
        let sc = fix.scenario("mirror_cycle_site");
        let srv = HttpTestServer::start([
            (
                "/index.html".to_string(),
                HttpResponse::ok_html(r#"<a href="a.html">A</a><a href="index.html">Self</a>"#),
            ),
            (
                "/a.html".to_string(),
                HttpResponse::ok_html(r#"<a href="b.html">B</a><a href="index.html">Home</a>"#),
            ),
            (
                "/b.html".to_string(),
                HttpResponse::ok_html(r#"<a href="index.html">Home</a><a href="a.html">A</a>"#),
            ),
        ]);
        let args = vec![
            "--no-config".to_string(),
            "--no-hsts".to_string(),
            "-r".to_string(),
            srv.url("/index.html"),
        ];
        verify_m7b_scenario_on_binary(exe, sc, &srv, &args, &format!("{prefix}-cycle"));
    }

    // 2. mirror_robots_no_parent
    {
        let fix = load_m7b_fixture("mirror_robots_no_parent");
        let sc = fix.scenario("mirror_robots_no_parent");
        let srv = HttpTestServer::start([
            (
                "/robots.txt".to_string(),
                HttpResponse::ok_text("User-agent: *\nDisallow: /sub/secret/\n"),
            ),
            (
                "/parent.html".to_string(),
                HttpResponse::ok_html("<html>parent</html>"),
            ),
            (
                "/sub/index.html".to_string(),
                HttpResponse::ok_html(
                    r#"<a href="ok.html">OK</a><a href="secret/hidden.html">Secret</a><a href="../parent.html">Up</a>"#,
                ),
            ),
            (
                "/sub/ok.html".to_string(),
                HttpResponse::ok_html("<html>ok</html>"),
            ),
            (
                "/sub/secret/hidden.html".to_string(),
                HttpResponse::ok_html("<html>hidden</html>"),
            ),
        ]);
        let args = vec![
            "--no-config".to_string(),
            "--no-hsts".to_string(),
            "-r".to_string(),
            "-np".to_string(),
            srv.url("/sub/index.html"),
        ];
        verify_m7b_scenario_on_binary(exe, sc, &srv, &args, &format!("{prefix}-robots-np"));
    }

    // 3. mirror_convert_links
    {
        let fix = load_m7b_fixture("mirror_convert_links");
        let sc = fix.scenario("mirror_convert_links");
        let srv = HttpTestServer::start([
            (
                "/index.html".to_string(),
                HttpResponse::ok_html(r#"<a href="/sub/page.html#sec">Page</a>"#),
            ),
            (
                "/sub/page.html".to_string(),
                HttpResponse::ok_html(
                    r#"<a href="/index.html">Back</a><a href="deep.html">Deep</a>"#,
                ),
            ),
            (
                "/sub/deep.html".to_string(),
                HttpResponse::ok_html("<html>deep</html>"),
            ),
        ]);
        let args = vec![
            "--no-config".to_string(),
            "--no-hsts".to_string(),
            "-r".to_string(),
            "-l".to_string(),
            "1".to_string(),
            "-k".to_string(),
            srv.url("/index.html"),
        ];
        verify_m7b_scenario_on_binary(exe, sc, &srv, &args, &format!("{prefix}-convert"));
    }
}

#[test]
fn frozen_m7b_fixtures_validate_and_match_rwget() {
    let all = load_all_m7b_fixtures();
    assert_eq!(all.len(), 3, "expected exactly 3 frozen M7b fixtures");
    for (filename, raw, fixture) in &all {
        validate_m7b_fixture(filename, raw, fixture);
    }

    run_all_frozen_m7b_scenarios_on_binary(wget_exe(), "rwget-m7b-fix");
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn frozen_m7b_fixtures_match_reference_c_wget() {
    let reference = require_reference_wget();
    let sbx = Sandbox::new("m7b-ref-bin");
    let copied = sbx.prepare_reference_binary(&reference);
    run_all_frozen_m7b_scenarios_on_binary(&copied, "ref-m7b-fix");
}

// ===========================================================================
// 11. M8a Defect 2: FTP Mirror & Recursive Timestamping Regression Suite
// ===========================================================================

#[test]
fn mirror_ftp_audit_timestamping_skips_retr_for_default_and_nd() {
    let audit_listing = "-rw-r--r-- 1 ftp ftp 5 Jan  1  2024 test.bin\r\n";
    let newer_mtime = utc_time(2026, 6, 1, 12, 0, 0);

    // 11a. Exact audit scenario with `-m` (default directory structure `127.0.0.1+PORT/test.bin`).
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/test.bin".to_string(), b"older".to_vec())])
                .with_listing("/", audit_listing),
        );
        let sbx = Sandbox::new("m8a-ftp-audit-m");
        let host_dir = format!("127.0.0.1+{}", srv.addr().port());
        let local_path = sbx.work_dir().join(&host_dir).join("test.bin");
        write_file_with_mtime(&local_path, b"newer", newer_mtime);

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-m",
                &srv.ftp_url("/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(&local_path).unwrap(),
            b"newer",
            "local newer file must be preserved under -m"
        );
        assert_eq!(
            unix_secs(fs::metadata(&local_path).unwrap().modified().unwrap()),
            unix_secs(newer_mtime),
            "local file mtime must remain untouched"
        );
        let rec = srv.record();
        assert!(
            rec.retr_targets.is_empty(),
            "-m must NOT send RETR when remote is older, got: {:?}",
            rec.retr_targets
        );
        assert_eq!(
            rec.connection_count, 1,
            "mirror fast-skip must not open a second FTP connection for clearly older file"
        );
    }

    // 11b. Exact audit scenario with `-m -nd` (flat directory structure `test.bin`).
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/test.bin".to_string(), b"older".to_vec())])
                .with_listing("/", audit_listing),
        );
        let sbx = Sandbox::new("m8a-ftp-audit-m-nd");
        let local_path = sbx.work_dir().join("test.bin");
        write_file_with_mtime(&local_path, b"newer", newer_mtime);

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-m",
                "-nd",
                &srv.ftp_url("/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(&local_path).unwrap(),
            b"newer",
            "local newer file must be preserved under -m -nd"
        );
        assert_eq!(
            unix_secs(fs::metadata(&local_path).unwrap().modified().unwrap()),
            unix_secs(newer_mtime)
        );
        let rec = srv.record();
        assert!(
            rec.retr_targets.is_empty(),
            "-m -nd must NOT send RETR when remote is older, got: {:?}",
            rec.retr_targets
        );
        assert_eq!(rec.connection_count, 1);
    }
}

#[test]
fn mirror_ftp_timestamping_missing_remote_newer_same_ts_diff_len_and_no_use_server_timestamps() {
    let ts_2024_jan = utc_time(2024, 1, 1, 0, 0, 0);
    let ts_2024_jun = utc_time(2024, 6, 15, 12, 30, 45);
    let ts_2024_aug = utc_time(2024, 8, 20, 9, 15, 0);

    // 11c. Local does not exist -> executes RETR, creates file with exact server MDTM mtime.
    let srv = FtpTestServer::start(
        FtpServerConfig::new([("/test.bin".to_string(), b"v1111".to_vec())])
            .with_allow_mdtm(true)
            .with_file_mtime("/test.bin", ts_2024_jun),
    );
    let sbx = Sandbox::new("m8a-ftp-mirror-lifecycle");
    let host_dir = format!("127.0.0.1+{}", srv.addr().port());
    let local_path = sbx.work_dir().join(&host_dir).join("test.bin");

    let run1 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-m",
            &srv.ftp_url("/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(run1.exit_code, Some(0), "stderr: {}", run1.sanitized_stderr);
    assert_eq!(fs::read(&local_path).unwrap(), b"v1111");
    assert_eq!(
        unix_secs(fs::metadata(&local_path).unwrap().modified().unwrap()),
        unix_secs(ts_2024_jun),
        "freshly mirrored file must receive server MDTM mtime"
    );
    assert_eq!(srv.record().retr_targets, vec!["/test.bin"]);

    // 11d. Re-run with unchanged remote (exact same timestamp and length) -> skips RETR!
    let run2 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-m",
            &srv.ftp_url("/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(run2.exit_code, Some(0), "stderr: {}", run2.sanitized_stderr);
    assert_eq!(
        srv.record().retr_targets.len(),
        1,
        "unchanged remote file must NOT trigger a second RETR"
    );

    // 11e. Remote becomes newer -> executes RETR, updates content and local mtime!
    srv.set_file("/test.bin", b"v2222".to_vec());
    srv.set_file_mtime("/test.bin", ts_2024_aug);
    let run3 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-m",
            &srv.ftp_url("/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(run3.exit_code, Some(0), "stderr: {}", run3.sanitized_stderr);
    assert_eq!(fs::read(&local_path).unwrap(), b"v2222");
    assert_eq!(
        unix_secs(fs::metadata(&local_path).unwrap().modified().unwrap()),
        unix_secs(ts_2024_aug),
        "updated file must get new server MDTM mtime"
    );
    assert_eq!(srv.record().retr_targets.len(), 2);

    // 11f. Same timestamp (`ts_2024_aug`), DIFFERENT length -> executes RETR and updates file!
    srv.set_file("/test.bin", b"v2222-longer".to_vec());
    let run4 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-m",
            &srv.ftp_url("/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(run4.exit_code, Some(0), "stderr: {}", run4.sanitized_stderr);
    assert_eq!(fs::read(&local_path).unwrap(), b"v2222-longer");
    assert_eq!(srv.record().retr_targets.len(), 3);

    // 11g. `--no-use-server-timestamps`: remote newer than local -> downloads and keeps current
    //      local clock mtime instead of server timestamp (`2024-08-20`)!
    write_file_with_mtime(&local_path, b"stale", ts_2024_jan);
    let before_now = unix_secs(SystemTime::now());
    let run5 = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-m",
            "--no-use-server-timestamps",
            &srv.ftp_url("/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(run5.exit_code, Some(0), "stderr: {}", run5.sanitized_stderr);
    assert_eq!(fs::read(&local_path).unwrap(), b"v2222-longer");
    let actual_mtime = unix_secs(fs::metadata(&local_path).unwrap().modified().unwrap());
    assert!(
        actual_mtime >= before_now - 5 && actual_mtime != unix_secs(ts_2024_aug),
        "--no-use-server-timestamps must keep local wall-clock mtime (got {actual_mtime}, server was {}, now ~{before_now})",
        unix_secs(ts_2024_aug)
    );
}

#[test]
fn mirror_ftp_timestamping_unparseable_list_fallback_and_mdtm_override() {
    let invalid_listing = concat!(
        "-rw-r--r-- 1 ftp ftp 5 Feb 30 2024 badfeb.bin\r\n",
        "-rw-r--r-- 1 ftp ftp 5 Jan 00 2024 badzero.bin\r\n",
    );
    let newer_mtime = utc_time(2026, 6, 1, 0, 0, 0);
    let older_mtime = utc_time(2024, 1, 1, 0, 0, 0);

    // 11h. MDTM disabled + unparseable LIST timestamps -> conservative fallback executes RETR!
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([
                ("/badfeb.bin".to_string(), b"remot".to_vec()),
                ("/badzero.bin".to_string(), b"remot".to_vec()),
            ])
            .with_listing("/", invalid_listing)
            .with_allow_mdtm(false),
        );
        let sbx = Sandbox::new("m8a-ftp-unparseable-no-mdtm");
        write_file_with_mtime(&sbx.work_dir().join("badfeb.bin"), b"local", newer_mtime);
        write_file_with_mtime(&sbx.work_dir().join("badzero.bin"), b"local", newer_mtime);

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-m",
                "-nd",
                &srv.ftp_url("/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(sbx.work_dir().join("badfeb.bin")).unwrap(),
            b"remot"
        );
        assert_eq!(
            fs::read(sbx.work_dir().join("badzero.bin")).unwrap(),
            b"remot"
        );
        assert_eq!(srv.record().retr_targets.len(), 2);
    }

    // 11i. MDTM enabled + unparseable LIST timestamp -> honors MDTM and skips RETR!
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/badfeb.bin".to_string(), b"older".to_vec())])
                .with_listing("/", "-rw-r--r-- 1 ftp ftp 5 Feb 30 2024 badfeb.bin\r\n")
                .with_allow_mdtm(true)
                .with_file_mtime("/badfeb.bin", older_mtime),
        );
        let sbx = Sandbox::new("m8a-ftp-unparseable-with-mdtm");
        let local_path = sbx.work_dir().join("badfeb.bin");
        write_file_with_mtime(&local_path, b"newer", newer_mtime);

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-m",
                "-nd",
                &srv.ftp_url("/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(&local_path).unwrap(), b"newer");
        let rec = srv.record();
        assert_eq!(rec.mdtm_targets, vec!["/badfeb.bin"]);
        assert!(
            rec.retr_targets.is_empty(),
            "MDTM must override unparseable LIST timestamp and skip RETR"
        );
    }
}

#[test]
fn mirror_ftp_recursive_r_n_continue_preserve_permissions_and_ftps() {
    let ts_2024 = utc_time(2024, 1, 1, 0, 0, 0);
    let ts_2025 = utc_time(2025, 6, 15, 0, 0, 0);
    let ts_2026 = utc_time(2026, 6, 1, 0, 0, 0);

    // 11j. `-r -N` across subdirectories: skips up-to-date file, retrieves newer file.
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([
                ("/pub/keep.bin".to_string(), b"older".to_vec()),
                ("/pub/sub/update.bin".to_string(), b"fresh".to_vec()),
            ])
            .with_file_mtime("/pub/keep.bin", ts_2024)
            .with_file_mtime("/pub/sub/update.bin", ts_2025),
        );
        let sbx = Sandbox::new("m8a-ftp-r-n");
        let host_dir = format!("127.0.0.1+{}", srv.addr().port());
        let keep_path = sbx.work_dir().join(&host_dir).join("pub/keep.bin");
        let update_path = sbx.work_dir().join(&host_dir).join("pub/sub/update.bin");
        write_file_with_mtime(&keep_path, b"local", ts_2026);
        write_file_with_mtime(&update_path, b"stale", ts_2024);

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "-N",
                &srv.ftp_url("/pub/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(fs::read(&keep_path).unwrap(), b"local");
        assert_eq!(fs::read(&update_path).unwrap(), b"fresh");
        assert_eq!(srv.record().retr_targets, vec!["/pub/sub/update.bin"]);
    }

    // 11k. `-m -c` when remote is NEWER with the SAME length (5 bytes):
    //      MUST NOT falsely treat local file as already complete or send REST,
    //      MUST retrieve full fresh file!
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/same.bin".to_string(), b"fresh".to_vec())])
                .with_allow_mdtm(true)
                .with_file_mtime("/same.bin", ts_2025),
        );
        let sbx = Sandbox::new("m8a-ftp-m-c-newer-same-len");
        let host_dir = format!("127.0.0.1+{}", srv.addr().port());
        let local_path = sbx.work_dir().join(&host_dir).join("same.bin");
        write_file_with_mtime(&local_path, b"stale", ts_2024);

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-m",
                "-c",
                &srv.ftp_url("/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(&local_path).unwrap(),
            b"fresh",
            "-m -c must overwrite stale same-length file with newer remote file"
        );
        let rec = srv.record();
        assert_eq!(rec.retr_targets, vec!["/same.bin"]);
        assert!(
            rec.rest_offsets.is_empty(),
            "-m -c on newer remote file must NOT send REST onto stale local file"
        );
    }

    // 11l. `-m --preserve-permissions` re-run on an existing read-only file:
    //      Run 1 saves `ro.bin` with readonly bit AND server mtime;
    //      Run 2 MUST NOT fail with "target file is read-only" and MUST skip RETR!
    {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/ro.bin".to_string(), b"abcde".to_vec())])
                .with_listing("/", "-r--r--r-- 1 ftp ftp 5 Jan  1  2024 ro.bin\r\n")
                .with_allow_mdtm(true)
                .with_file_mtime("/ro.bin", ts_2024),
        );
        let sbx = Sandbox::new("m8a-ftp-m-preserve-perms-rerun");
        let host_dir = format!("127.0.0.1+{}", srv.addr().port());
        let ro_path = sbx.work_dir().join(&host_dir).join("ro.bin");

        let run1 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-m",
                "--preserve-permissions",
                &srv.ftp_url("/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(run1.exit_code, Some(0), "stderr: {}", run1.sanitized_stderr);
        let meta1 = fs::metadata(&ro_path).unwrap();
        assert!(
            meta1.permissions().readonly(),
            "ro.bin must be marked read-only after run 1"
        );
        assert_eq!(
            unix_secs(meta1.modified().unwrap()),
            unix_secs(ts_2024),
            "ro.bin must have server mtime applied before read-only attribute"
        );

        let run2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-m",
                "--preserve-permissions",
                &srv.ftp_url("/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        // Clear read-only before assertions/Drop so Sandbox cleanup succeeds on Windows.
        let mut perms = fs::metadata(&ro_path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(&ro_path, perms);

        assert_eq!(
            run2.exit_code,
            Some(0),
            "-m --preserve-permissions re-run on up-to-date read-only file must succeed, stderr: {}",
            run2.sanitized_stderr
        );
        assert_eq!(
            srv.record().retr_targets.len(),
            1,
            "second -m --preserve-permissions run must NOT re-retrieve unchanged ro.bin"
        );
    }

    // 11m. Explicit FTPS with `-m` (ephemeral CA + `--ca-certificate`):
    //      Run 1 downloads & stamps mtime; Run 2 skips RETR!
    {
        let certs = FtpTestCerts::generate();
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/sec.bin".to_string(), b"tlsok".to_vec())])
                .with_tls(FtpTlsMode::ExplicitTls {
                    acceptor: certs.valid_loopback_acceptor.clone(),
                    require_data_resumption: true,
                })
                .with_allow_mdtm(true)
                .with_file_mtime("/sec.bin", ts_2024),
        );
        let sbx = Sandbox::new("m8a-ftps-mirror-ts");
        let ca_file = sbx.cfg_dir().join("ca.pem");
        fs::write(&ca_file, &certs.trusted_ca_pem).unwrap();
        let host_dir = format!("127.0.0.1+{}", srv.addr().port());
        let local_path = sbx.work_dir().join(&host_dir).join("sec.bin");

        let run1 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-m",
                "--ca-certificate",
                ca_file.to_str().unwrap(),
                &srv.ftps_url("/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(run1.exit_code, Some(0), "stderr: {}", run1.sanitized_stderr);
        assert_eq!(fs::read(&local_path).unwrap(), b"tlsok");
        assert_eq!(
            unix_secs(fs::metadata(&local_path).unwrap().modified().unwrap()),
            unix_secs(ts_2024)
        );
        assert_eq!(srv.record().retr_targets.len(), 1);

        let run2 = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-m",
                "--ca-certificate",
                ca_file.to_str().unwrap(),
                &srv.ftps_url("/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(run2.exit_code, Some(0), "stderr: {}", run2.sanitized_stderr);
        assert_eq!(
            srv.record().retr_targets.len(),
            1,
            "second FTPS -m run must skip RETR when local matches server mtime & size"
        );
    }
}

fn verify_ftp_mirror_timestamping_parity_on_exe(exe: &Path, prefix: &str) {
    let audit_listing = "-rw-r--r-- 1 ftp ftp 5 Jan  1  2024 test.bin\r\n";
    let newer_listing = "-rw-r--r-- 1 ftp ftp 5 Jun 15  2025 test.bin\r\n";
    let ts_2024 = utc_time(2024, 1, 1, 0, 0, 0);
    let ts_2026 = utc_time(2026, 6, 1, 12, 0, 0);

    // 1. Audit local-newer skip: `-m` and `-m -nd`
    for (mode_label, extra_args, flat) in [
        ("m-skip", vec!["-m"], false),
        ("m-nd-skip", vec!["-m", "-nd"], true),
    ] {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/test.bin".to_string(), b"older".to_vec())])
                .with_listing("/", audit_listing),
        );
        let sbx = Sandbox::new(&format!("{prefix}-{mode_label}"));
        let local_path = if flat {
            sbx.work_dir().join("test.bin")
        } else {
            sbx.work_dir()
                .join(format!("127.0.0.1+{}", srv.addr().port()))
                .join("test.bin")
        };
        write_file_with_mtime(&local_path, b"newer", ts_2026);

        let url = srv.ftp_url("/");
        let mut args = vec!["--no-config", "--no-proxy", "--no-hsts"];
        args.extend(extra_args);
        args.push(&url);

        let res = sbx.run_command(exe, &args, &[], DEFAULT_SUBPROCESS_TIMEOUT);
        assert_eq!(
            res.exit_code,
            Some(0),
            "{prefix}-{mode_label}: stderr={}",
            res.sanitized_stderr
        );
        assert_eq!(
            fs::read(&local_path).unwrap(),
            b"newer",
            "{prefix}-{mode_label}: local newer file must be preserved"
        );
        assert!(
            srv.record().retr_targets.is_empty(),
            "{prefix}-{mode_label}: must NOT send RETR"
        );
    }

    // 2. Remote-newer download: `-m` and `-m -nd`
    for (mode_label, extra_args, flat) in [
        ("m-update", vec!["-m"], false),
        ("m-nd-update", vec!["-m", "-nd"], true),
    ] {
        let srv = FtpTestServer::start(
            FtpServerConfig::new([("/test.bin".to_string(), b"fresh".to_vec())])
                .with_listing("/", newer_listing),
        );
        let sbx = Sandbox::new(&format!("{prefix}-{mode_label}"));
        let local_path = if flat {
            sbx.work_dir().join("test.bin")
        } else {
            sbx.work_dir()
                .join(format!("127.0.0.1+{}", srv.addr().port()))
                .join("test.bin")
        };
        write_file_with_mtime(&local_path, b"older", ts_2024);

        let url = srv.ftp_url("/");
        let mut args = vec!["--no-config", "--no-proxy", "--no-hsts"];
        args.extend(extra_args);
        args.push(&url);

        let res = sbx.run_command(exe, &args, &[], DEFAULT_SUBPROCESS_TIMEOUT);
        assert_eq!(
            res.exit_code,
            Some(0),
            "{prefix}-{mode_label}: stderr={}",
            res.sanitized_stderr
        );
        assert_eq!(
            fs::read(&local_path).unwrap(),
            b"fresh",
            "{prefix}-{mode_label}: remote newer file must overwrite local"
        );
        assert_eq!(
            srv.record().retr_targets,
            vec!["/test.bin"],
            "{prefix}-{mode_label}: must send exactly 1 RETR"
        );
    }
}

#[test]
#[ignore = "Requires RWGET_REFERENCE pointing to C Wget 1.20.3 dist\\wget.exe"]
fn mirror_ftp_timestamping_matches_reference_c_wget() {
    let reference = require_reference_wget();
    let bin_sbx = Sandbox::new("m8a-ftp-ref-bin");
    let copied_ref = bin_sbx.prepare_reference_binary(&reference);

    verify_ftp_mirror_timestamping_parity_on_exe(&copied_ref, "ref-ftp-ts");
    verify_ftp_mirror_timestamping_parity_on_exe(wget_exe(), "rwget-ftp-ts");
}

// ===========================================================================
// M8a Defect 3: Recursive `--delete-after`, `robots.txt`, `downloaded_meta`
// cache hits, `-A`/`-R` filtering, and FTP `-m --delete-after`
// ===========================================================================

struct ConditionalHttpServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<(String, String, bool)>>>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ConditionalHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str, bool) -> (u16, &'static str, &'static str, Vec<u8>)
            + Send
            + Sync
            + 'static,
    {
        use std::io::{Read, Write};
        use std::net::TcpListener as StdTcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind conditional HTTP");
        let addr = listener.local_addr().expect("local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let handler = Arc::new(handler);

        let bg_reqs = Arc::clone(&requests);
        let bg_down = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if bg_down.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else { break };
                let rlog = Arc::clone(&bg_reqs);
                let h = Arc::clone(&handler);
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                        let Ok(n) = stream.read(&mut tmp) else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let head = String::from_utf8_lossy(&buf);
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let target = parts.next().unwrap_or("/").to_string();
                    let has_ims = lines.any(|l| {
                        l.split_once(':').is_some_and(|(k, _)| {
                            k.trim().eq_ignore_ascii_case("if-modified-since")
                        })
                    });
                    rlog.lock()
                        .unwrap()
                        .push((method.clone(), target.clone(), has_ims));

                    let (status, reason, ct, body) = h(&method, &target, has_ims);
                    let mut wire = format!("HTTP/1.1 {status} {reason}\r\n");
                    if status != 304 && status != 204 {
                        wire.push_str(&format!(
                            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
                            body.len()
                        ));
                    }
                    wire.push_str("Connection: close\r\n\r\n");
                    let _ = stream.write_all(wire.as_bytes());
                    if !method.eq_ignore_ascii_case("HEAD") && status != 304 && status != 204 {
                        let _ = stream.write_all(&body);
                    }
                    let _ = stream.flush();
                });
            }
        });

        Self {
            addr,
            requests,
            shutdown,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn requests(&self) -> Vec<(String, String, bool)> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for ConditionalHttpServer {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::net::TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn recursive_delete_after_preserves_preexisting_files_robots_and_cache_hits() {
    // 1. `-r -nc --delete-after`: pre-existing `index.html` + pre-existing `robots.txt` +
    //    newly fetched child pages + robots Disallow enforcement!
    {
        let server = HttpTestServer::start([
            (
                "/robots.txt".to_string(),
                HttpResponse::ok_text("User-agent: *\nDisallow: /secret/\n"),
            ),
            (
                "/index.html".to_string(),
                HttpResponse::ok_html("<html><body>REMOTE INDEX</body></html>"),
            ),
            (
                "/child.html".to_string(),
                HttpResponse::ok_html("<html><body>child page</body></html>"),
            ),
            (
                "/sub/deep.html".to_string(),
                HttpResponse::ok_html("<html><body>deep page</body></html>"),
            ),
            (
                "/secret/blocked.html".to_string(),
                HttpResponse::ok_html("<html><body>should never fetch</body></html>"),
            ),
        ]);

        let sbx = Sandbox::new("m8a-rec-nc-del-after");
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", server.addr().port()));
        fs::create_dir_all(&host_dir).unwrap();

        let pre_index = host_dir.join("index.html");
        let pre_index_body =
            b"<html><a href=\"/child.html\">c</a><a href=\"/sub/deep.html\">d</a><a href=\"/secret/blocked.html\">s</a></html>";
        fs::write(&pre_index, pre_index_body).unwrap();

        let pre_robots = host_dir.join("robots.txt");
        let pre_robots_body = b"# pre-existing user robots.txt must survive verbatim\n";
        fs::write(&pre_robots, pre_robots_body).unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "-nc",
                "--delete-after",
                &server.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);

        // Pre-existing index.html and robots.txt MUST be preserved untouched!
        assert!(
            pre_index.is_file(),
            "-r -nc --delete-after must preserve pre-existing index.html"
        );
        assert_eq!(fs::read(&pre_index).unwrap(), pre_index_body);
        assert!(
            pre_robots.is_file(),
            "-r -nc --delete-after must preserve pre-existing robots.txt"
        );
        assert_eq!(
            fs::read(&pre_robots).unwrap(),
            pre_robots_body,
            "pre-existing robots.txt must never be overwritten or deleted under --delete-after"
        );

        // Newly fetched child pages MUST be deleted and empty `sub/` pruned!
        assert!(!host_dir.join("child.html").exists());
        assert!(!host_dir.join("sub").exists());

        // Server saw `/robots.txt`, `/child.html`, `/sub/deep.html`, NOT `/index.html` or `/secret/blocked.html`!
        let targets = sorted_request_targets(&server);
        assert!(targets.contains(&"/robots.txt".to_string()));
        assert!(targets.contains(&"/child.html".to_string()));
        assert!(targets.contains(&"/sub/deep.html".to_string()));
        assert!(
            !targets.contains(&"/index.html".to_string()),
            "-nc must skip fetching pre-existing index.html"
        );
        assert!(
            !targets.contains(&"/secret/blocked.html".to_string()),
            "in-memory robots.txt rules must still block /secret/blocked.html"
        );
    }

    // 2. `-m --delete-after` with HTTP 304 on pre-existing `index.html`, pre-existing `robots.txt`,
    //    and newly fetched child page + nested subdir
    {
        let server = ConditionalHttpServer::start(|_method, target, has_ims| match target {
            "/robots.txt" => (
                200,
                "OK",
                "text/plain",
                b"User-agent: *\nDisallow: /private/\n".to_vec(),
            ),
            "/index.html" if has_ims => (304, "Not Modified", "text/html", Vec::new()),
            "/index.html" => (
                200,
                "OK",
                "text/html",
                b"<html><body>SHOULD NOT REPLACE</body></html>".to_vec(),
            ),
            "/child.html" => (
                200,
                "OK",
                "text/html",
                b"<html><body>child</body></html>".to_vec(),
            ),
            "/sub/leaf.html" => (
                200,
                "OK",
                "text/html",
                b"<html><body>leaf</body></html>".to_vec(),
            ),
            "/private/no.html" => (
                200,
                "OK",
                "text/html",
                b"<html><body>blocked</body></html>".to_vec(),
            ),
            _ => (404, "Not Found", "text/plain", b"not found".to_vec()),
        });

        let sbx = Sandbox::new("m8a-mirror-304-del-after");
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", server.addr.port()));
        fs::create_dir_all(&host_dir).unwrap();

        let pre_index = host_dir.join("index.html");
        let pre_index_body =
            b"<html><a href=\"/child.html\">c</a><a href=\"/sub/leaf.html\">l</a><a href=\"/private/no.html\">p</a></html>";
        fs::write(&pre_index, pre_index_body).unwrap();

        let pre_robots = host_dir.join("robots.txt");
        let pre_robots_body = b"# local robots mirror keep\n";
        fs::write(&pre_robots, pre_robots_body).unwrap();

        let user_sibling = host_dir.join("keep_sibling.txt");
        fs::write(&user_sibling, b"do-not-delete").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-m",
                "--delete-after",
                &server.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);

        assert!(
            pre_index.is_file(),
            "-m --delete-after must preserve 304-skipped pre-existing index.html"
        );
        assert_eq!(fs::read(&pre_index).unwrap(), pre_index_body);
        assert!(
            pre_robots.is_file(),
            "-m --delete-after must preserve pre-existing robots.txt"
        );
        assert_eq!(fs::read(&pre_robots).unwrap(), pre_robots_body);
        assert!(user_sibling.is_file());
        assert_eq!(fs::read(&user_sibling).unwrap(), b"do-not-delete");

        // Newly fetched child pages and empty `sub/` must be removed
        assert!(!host_dir.join("child.html").exists());
        assert!(!host_dir.join("sub").exists());

        let req_targets: Vec<String> = server.requests().into_iter().map(|(_, t, _)| t).collect();
        assert!(req_targets.contains(&"/child.html".to_string()));
        assert!(req_targets.contains(&"/sub/leaf.html".to_string()));
        assert!(!req_targets.contains(&"/private/no.html".to_string()));
    }

    // 3. Multi-URL recursive batch hitting `downloaded_meta` cache:
    //    URL #1 skips pre-existing `index.html` (populating `downloaded_meta`);
    //    URL #2 hits `downloaded_meta` for `index.html` -> MUST NOT delete `index.html`!
    {
        let server = HttpTestServer::start([
            ("/robots.txt".to_string(), HttpResponse::not_found()),
            (
                "/index.html".to_string(),
                HttpResponse::ok_html("<html><body>remote index</body></html>"),
            ),
            (
                "/child.html".to_string(),
                HttpResponse::ok_html("<html><body>child</body></html>"),
            ),
            (
                "/other.html".to_string(),
                HttpResponse::ok_html("<html><a href=\"/index.html\">back</a></html>"),
            ),
        ]);

        let sbx = Sandbox::new("m8a-rec-cache-hit-del-after");
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", server.addr().port()));
        fs::create_dir_all(&host_dir).unwrap();

        let pre_index = host_dir.join("index.html");
        let pre_index_body = b"<html><a href=\"/child.html\">child</a></html>";
        fs::write(&pre_index, pre_index_body).unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "-nc",
                "--delete-after",
                &server.url("/index.html"),
                &server.url("/index.html"),
                &server.url("/other.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert!(
            pre_index.is_file(),
            "multi-URL recursive cache hit on downloaded_meta must NOT delete pre-existing index.html"
        );
        assert_eq!(fs::read(&pre_index).unwrap(), pre_index_body);
        assert!(!host_dir.join("child.html").exists());
        assert!(!host_dir.join("other.html").exists());
    }

    // 4. Recursive `--delete-after` on a brand-new site removes all newly downloaded files
    //    and prunes empty created directories while preserving unrelated user files/dirs!
    {
        let server = HttpTestServer::start([
            (
                "/robots.txt".to_string(),
                HttpResponse::ok_text("User-agent: *\nAllow: /\n"),
            ),
            (
                "/index.html".to_string(),
                HttpResponse::ok_html("<html><a href=\"/sub/child.html\">go</a></html>"),
            ),
            (
                "/sub/child.html".to_string(),
                HttpResponse::ok_html("<html><body>fresh child</body></html>"),
            ),
        ]);

        let sbx = Sandbox::new("m8a-rec-new-site-del-after");
        let unrelated_file = sbx.work_dir().join("user_outside.txt");
        let unrelated_dir = sbx.work_dir().join("user_folder");
        let unrelated_nested = unrelated_dir.join("stay.txt");
        fs::create_dir_all(&unrelated_dir).unwrap();
        fs::write(&unrelated_file, b"keep-outside").unwrap();
        fs::write(&unrelated_nested, b"keep-nested").unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "--delete-after",
                &server.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);

        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", server.addr().port()));
        assert!(
            !host_dir.exists(),
            "brand-new host directory created under -r --delete-after must be completely pruned"
        );
        assert_eq!(fs::read(&unrelated_file).unwrap(), b"keep-outside");
        assert_eq!(fs::read(&unrelated_nested).unwrap(), b"keep-nested");
    }
}

#[test]
fn recursive_accept_filter_preserves_preexisting_html_and_deletes_newly_fetched_rejected_html() {
    let png_hero = b"\x89PNG\r\n\x1a\nHERO".to_vec();
    let png_icon = b"\x89PNG\r\n\x1a\nICON".to_vec();
    let pre_index_body =
        b"<html><a href=\"/page2.html\">next</a><img src=\"/hero.png\"></html>".to_vec();
    let page2_body = b"<html><img src=\"/sub/icon.png\"></html>".to_vec();

    // 1. `-r -nc -A png` with pre-existing `index.html` + newly fetched `page2.html` + `.png` assets
    //    AND repeated start URL hitting `downloaded_meta` cache
    {
        let server = HttpTestServer::start([
            ("/robots.txt".to_string(), HttpResponse::not_found()),
            (
                "/index.html".to_string(),
                HttpResponse::ok_html("<html><body>remote index</body></html>"),
            ),
            (
                "/page2.html".to_string(),
                HttpResponse::ok_html(page2_body.clone()),
            ),
            (
                "/hero.png".to_string(),
                HttpResponse::ok_binary(png_hero.clone()),
            ),
            (
                "/sub/icon.png".to_string(),
                HttpResponse::ok_binary(png_icon.clone()),
            ),
        ]);

        let sbx = Sandbox::new("m8a-rec-nc-accept-png");
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", server.addr().port()));
        fs::create_dir_all(&host_dir).unwrap();
        let pre_index = host_dir.join("index.html");
        fs::write(&pre_index, &pre_index_body).unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "-nc",
                "-A",
                "png",
                &server.url("/index.html"),
                &server.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);

        assert!(
            pre_index.is_file(),
            "-r -nc -A png must preserve pre-existing index.html after link harvesting"
        );
        assert_eq!(fs::read(&pre_index).unwrap(), pre_index_body);
        assert!(
            !host_dir.join("page2.html").exists(),
            "newly downloaded intermediate page2.html rejected by -A png must be deleted"
        );
        assert_eq!(fs::read(host_dir.join("hero.png")).unwrap(), png_hero);
        assert_eq!(fs::read(host_dir.join("sub/icon.png")).unwrap(), png_icon);
    }

    // 2. `-r -N -A png` with HTTP 304 on pre-existing `index.html` + newly fetched `page2.html` + `.png`
    {
        let p2 = page2_body.clone();
        let hero = png_hero.clone();
        let icon = png_icon.clone();
        let server = ConditionalHttpServer::start(move |_method, target, has_ims| match target {
            "/robots.txt" => (404, "Not Found", "text/plain", b"none".to_vec()),
            "/index.html" if has_ims => (304, "Not Modified", "text/html", Vec::new()),
            "/index.html" => (
                200,
                "OK",
                "text/html",
                b"<html><body>remote</body></html>".to_vec(),
            ),
            "/page2.html" => (200, "OK", "text/html", p2.clone()),
            "/hero.png" => (200, "OK", "image/png", hero.clone()),
            "/sub/icon.png" => (200, "OK", "image/png", icon.clone()),
            _ => (404, "Not Found", "text/plain", b"not found".to_vec()),
        });

        let sbx = Sandbox::new("m8a-rec-n-accept-png");
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", server.addr.port()));
        fs::create_dir_all(&host_dir).unwrap();
        let pre_index = host_dir.join("index.html");
        fs::write(&pre_index, &pre_index_body).unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "-N",
                "-A",
                "png",
                &server.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);

        assert!(
            pre_index.is_file(),
            "-r -N -A png with HTTP 304 must preserve pre-existing index.html after link harvesting"
        );
        assert_eq!(fs::read(&pre_index).unwrap(), pre_index_body);
        assert!(
            !host_dir.join("page2.html").exists(),
            "newly downloaded intermediate page2.html rejected by -A png must be deleted"
        );
        assert_eq!(fs::read(host_dir.join("hero.png")).unwrap(), png_hero);
        assert_eq!(fs::read(host_dir.join("sub/icon.png")).unwrap(), png_icon);
    }
}

#[test]
fn mirror_ftp_delete_after_preserves_up_to_date_files_and_deletes_new() {
    let ts_2024 = utc_time(2024, 1, 1, 0, 0, 0);
    let ts_2026 = utc_time(2026, 6, 1, 12, 0, 0);
    let root_listing = concat!(
        "-rw-r--r-- 1 ftp ftp 5 Jan  1  2024 keep.bin\r\n",
        "-rw-r--r-- 1 ftp ftp 5 Jan  1  2024 fresh.bin\r\n",
        "drwxr-xr-x 2 ftp ftp 0 Jan  1  2024 sub\r\n",
    );
    let sub_listing = "-rw-r--r-- 1 ftp ftp 6 Jan  1  2024 nested.bin\r\n";

    let srv = FtpTestServer::start(
        FtpServerConfig::new([
            ("/keep.bin".to_string(), b"older".to_vec()),
            ("/fresh.bin".to_string(), b"newly".to_vec()),
            ("/sub/nested.bin".to_string(), b"nested".to_vec()),
        ])
        .with_listing("/", root_listing)
        .with_listing("/sub", sub_listing)
        .with_file_mtime("/keep.bin", ts_2024)
        .with_file_mtime("/fresh.bin", ts_2024)
        .with_file_mtime("/sub/nested.bin", ts_2024),
    );

    let sbx = Sandbox::new("m8a-ftp-mirror-del-after");
    let host_dir = sbx
        .work_dir()
        .join(format!("127.0.0.1+{}", srv.addr().port()));
    let keep_path = host_dir.join("keep.bin");
    write_file_with_mtime(&keep_path, b"local", ts_2026);

    let res = sbx.run_command(
        wget_exe(),
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-m",
            "--delete-after",
            &srv.ftp_url("/"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);

    // Pre-existing up-to-date `keep.bin` MUST be preserved untouched!
    assert!(
        keep_path.is_file(),
        "FTP -m --delete-after must preserve pre-existing up-to-date file"
    );
    assert_eq!(fs::read(&keep_path).unwrap(), b"local");

    // Newly downloaded files, empty `sub/`, and `.listing` MUST NOT remain!
    assert!(!host_dir.join("fresh.bin").exists());
    assert!(!host_dir.join("sub").exists());
    assert!(
        !host_dir.join(".listing").exists(),
        "FTP -m --delete-after must not leave .listing on disk"
    );

    let rec = srv.record();
    assert!(
        !rec.retr_targets.contains(&"/keep.bin".to_string()),
        "up-to-date keep.bin must not be retrieved: {:?}",
        rec.retr_targets
    );
    assert!(rec.retr_targets.contains(&"/fresh.bin".to_string()));
    assert!(rec.retr_targets.contains(&"/sub/nested.bin".to_string()));
}

// ===========================================================================
// M8d Batch 1: Recursive FTP Proxy Gate, `robots.txt` Protection & Fatal Error
// Propagation, Recursive `--delete-after -O` Dir Preservation, and FTP `-w`
// ===========================================================================

#[test]
fn recursive_ftp_honors_proxy_gate_rejects_socks5_and_routes_http_proxy() {
    use support::socks5::{Socks5Config, Socks5TestProxy};

    let ftp_srv = FtpTestServer::start(FtpServerConfig::new([
        ("/pub/a.txt".to_string(), b"DIRECT-FTP-A".to_vec()),
        ("/pub/sub/b.txt".to_string(), b"DIRECT-FTP-B".to_vec()),
    ]));
    let socks_proxy = Socks5TestProxy::start(Socks5Config::forward_routes([]));

    // 1a. `-r` on `ftp://.../pub/` with `ftp_proxy=socks5://...`:
    //     MUST reject immediately with exit 8, ZERO connections to FTP origin or SOCKS5!
    {
        let sbx = Sandbox::new("m8d-rec-ftp-socks5");
        let res = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-r", &ftp_srv.ftp_url("/pub/")],
            &[("ftp_proxy", &socks_proxy.socks5_url())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(8),
            "recursive FTP with SOCKS5 ftp_proxy must exit 8, stderr: {}",
            res.sanitized_stderr
        );
        assert_eq!(
            ftp_srv.record().connection_count,
            0,
            "recursive FTP with SOCKS5 proxy must NEVER connect directly to FTP origin"
        );
        assert_eq!(socks_proxy.sessions().len(), 0);
    }

    // 1b. `-r --follow-ftp` from HTTP page linking to `ftp://.../pub/` with `ftp_proxy=socks5://...`:
    //     MUST reject FTP link with exit 8 and ZERO connections to FTP origin!
    {
        let ftp_url = ftp_srv.ftp_url("/pub/");
        let http_srv = HttpTestServer::start([
            ("/robots.txt".to_string(), HttpResponse::not_found()),
            (
                "/index.html".to_string(),
                HttpResponse::ok_html(format!(
                    "<html><body><a href=\"{ftp_url}\">FTP</a></body></html>"
                )),
            ),
        ]);
        let sbx = Sandbox::new("m8d-rec-follow-ftp-socks5");
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-hsts",
                "-r",
                "--follow-ftp",
                &http_srv.url("/index.html"),
            ],
            &[("ftp_proxy", &socks_proxy.socks5_url())],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(8),
            "--follow-ftp with SOCKS5 ftp_proxy must exit 8, stderr: {}",
            res.sanitized_stderr
        );
        assert_eq!(
            ftp_srv.record().connection_count,
            0,
            "--follow-ftp with SOCKS5 proxy must NEVER connect directly to FTP origin"
        );
        assert_eq!(socks_proxy.sessions().len(), 0);
    }

    // 1c. `-r` on `ftp://.../pub/` with `ftp_proxy=http://...`:
    //     MUST route through HTTP proxy (HTML directory listing -> child files via proxy)
    //     with ZERO direct connections to the FTP origin!
    {
        let ftp_pub_url = ftp_srv.ftp_url("/pub/");
        let ftp_a_url = ftp_srv.ftp_url("/pub/a.txt");
        let ftp_sub_url = ftp_srv.ftp_url("/pub/sub/");
        let ftp_b_url = ftp_srv.ftp_url("/pub/sub/b.txt");

        let http_proxy = HttpTestServer::start([
            (
                ftp_pub_url.clone(),
                HttpResponse::ok_html(
                    "<html><body><a href=\"a.txt\">a</a><a href=\"sub/\">sub</a></body></html>",
                ),
            ),
            (
                ftp_a_url.clone(),
                HttpResponse::ok_binary(b"PROXIED-A".to_vec()),
            ),
            (
                ftp_sub_url.clone(),
                HttpResponse::ok_html("<html><body><a href=\"b.txt\">b</a></body></html>"),
            ),
            (
                ftp_b_url.clone(),
                HttpResponse::ok_binary(b"PROXIED-B".to_vec()),
            ),
        ]);
        let proxy_env = format!("http://{}", http_proxy.addr());

        let sbx = Sandbox::new("m8d-rec-ftp-http-proxy");
        let res = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-r", &ftp_pub_url],
            &[("ftp_proxy", &proxy_env)],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(0),
            "recursive FTP via HTTP proxy must succeed via proxy HTML crawl, stderr: {}",
            res.sanitized_stderr
        );
        assert_eq!(
            ftp_srv.record().connection_count,
            0,
            "recursive FTP with HTTP ftp_proxy must NEVER connect directly to FTP origin!"
        );
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", ftp_srv.addr().port()));
        assert_eq!(
            fs::read(host_dir.join("pub").join("a.txt")).unwrap(),
            b"PROXIED-A"
        );
        assert_eq!(
            fs::read(host_dir.join("pub").join("sub").join("b.txt")).unwrap(),
            b"PROXIED-B"
        );
    }

    // 1d. `-r` on `ftp://.../pub/` with rejecting HTTP proxy (403) -> exit 8, ZERO direct FTP!
    {
        let reject_proxy = HttpTestServer::start_proxy_reject(HttpResponse::forbidden_proxy());
        let proxy_env = format!("http://{}", reject_proxy.addr());
        let sbx = Sandbox::new("m8d-rec-ftp-http-proxy-403");
        let res = sbx.run_command(
            wget_exe(),
            &["--no-config", "--no-hsts", "-r", &ftp_srv.ftp_url("/pub/")],
            &[("ftp_proxy", &proxy_env)],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(8), "stderr: {}", res.sanitized_stderr);
        assert_eq!(ftp_srv.record().connection_count, 0);
        assert!(reject_proxy.request_count() >= 1);
    }
}

#[test]
fn robots_txt_preserves_preexisting_under_nc_readonly_backups_and_propagates_fatal_errors() {
    use rwget::batch::run_batch_with_controls;
    use rwget::config::Options;
    use rwget::download::DownloadControls;
    use rwget::error::WgetExitCode;
    use rwget::retry::{CancellationToken, SystemClock};
    use rwget::transport::{TransportClient, TransportConfig};
    use std::ffi::OsString;

    let server = HttpTestServer::start([
        (
            "/robots.txt".to_string(),
            HttpResponse::ok_text("User-agent: *\nDisallow: /secret/\n"),
        ),
        (
            "/index.html".to_string(),
            HttpResponse::ok_html(
                "<html><body><a href=\"/open.html\">open</a><a href=\"/secret/hidden.html\">hidden</a></body></html>",
            ),
        ),
        (
            "/open.html".to_string(),
            HttpResponse::ok_html("<html><body>OPEN</body></html>"),
        ),
        (
            "/secret/hidden.html".to_string(),
            HttpResponse::ok_html("<html><body>HIDDEN</body></html>"),
        ),
    ]);

    // 5a. `-r -nc` (without `--delete-after`) with pre-existing `robots.txt`:
    //     pre-existing `robots.txt` MUST NOT be clobbered, AND remote rules MUST be enforced!
    {
        let sbx = Sandbox::new("m8d-robots-nc-preserve");
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", server.addr().port()));
        fs::create_dir_all(&host_dir).unwrap();
        let pre_robots = host_dir.join("robots.txt");
        let sentinel = b"# pre-existing local robots keep under -nc\n";
        fs::write(&pre_robots, sentinel).unwrap();

        let before = server.request_count();
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "-nc",
                &server.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(&pre_robots).unwrap(),
            sentinel,
            "-r -nc must NOT clobber pre-existing robots.txt"
        );
        let new_reqs: Vec<String> = server.requests()[before..]
            .iter()
            .map(|r| r.target.clone())
            .collect();
        assert!(new_reqs.contains(&"/open.html".to_string()));
        assert!(
            !new_reqs.contains(&"/secret/hidden.html".to_string()),
            "in-memory robots.txt under -nc must still block /secret/hidden.html: {new_reqs:?}"
        );
    }

    // 5b. `-r` with pre-existing READ-ONLY `robots.txt`:
    //     MUST fetch in memory without clobbering or failing, and enforce rules!
    {
        let sbx = Sandbox::new("m8d-robots-readonly-preserve");
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", server.addr().port()));
        fs::create_dir_all(&host_dir).unwrap();
        let ro_robots = host_dir.join("robots.txt");
        let sentinel = b"# read-only local robots\n";
        fs::write(&ro_robots, sentinel).unwrap();
        let orig_perms = fs::metadata(&ro_robots).unwrap().permissions();
        let mut perms = orig_perms.clone();
        perms.set_readonly(true);
        fs::set_permissions(&ro_robots, perms).unwrap();

        let before = server.request_count();
        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                &server.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );

        // Restore original permissions before Sandbox Drop so temp cleanup succeeds on Windows.
        let _ = fs::set_permissions(&ro_robots, orig_perms);

        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(&ro_robots).unwrap(),
            sentinel,
            "read-only pre-existing robots.txt must NOT be clobbered"
        );
        let new_reqs: Vec<String> = server.requests()[before..]
            .iter()
            .map(|r| r.target.clone())
            .collect();
        assert!(new_reqs.contains(&"/open.html".to_string()));
        assert!(!new_reqs.contains(&"/secret/hidden.html".to_string()));
    }

    // 5c. `-r --backups=2` with pre-existing writable `robots.txt`:
    //     MUST rotate pre-existing `robots.txt` to `robots.txt.1`!
    {
        let sbx = Sandbox::new("m8d-robots-backups");
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", server.addr().port()));
        fs::create_dir_all(&host_dir).unwrap();
        let pre_robots = host_dir.join("robots.txt");
        let sentinel = b"# previous robots backup me\n";
        fs::write(&pre_robots, sentinel).unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "--backups=2",
                &server.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert_eq!(
            fs::read(host_dir.join("robots.txt.1")).unwrap(),
            sentinel,
            "-r --backups=2 must rotate pre-existing robots.txt into robots.txt.1"
        );
        assert!(fs::read_to_string(&pre_robots)
            .unwrap()
            .contains("Disallow: /secret/"));
    }

    // 5d. `FileIoError` during `robots.txt` fetch (both on-disk `download_url_with_session`
    //     when `robots.txt/index.html` is a pre-existing directory, AND in-memory
    //     `fetch_url_bytes_with_session` when WARC temp-dir fails during `/robots.txt`!)
    //     MUST propagate exit 3 (`FileIoError`) instead of being swallowed as `allow_all()` exit 0!
    {
        let sbx = Sandbox::new("m8d-robots-file-io-error-disk");
        let host_dir = sbx
            .work_dir()
            .join(format!("127.0.0.1+{}", server.addr().port()));
        fs::create_dir_all(host_dir.join("robots.txt").join("index.html")).unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                &server.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(3),
            "on-disk FileIoError fetching/saving robots.txt MUST propagate exit 3; stderr: {}",
            res.sanitized_stderr
        );
    }
    {
        let sbx = Sandbox::new("m8d-robots-file-io-error-warc");
        let warc_tmp = sbx.cfg_dir().join("warc_tmp_vanish");
        fs::create_dir_all(&warc_tmp).unwrap();
        let warc_tmp_bg = warc_tmp.clone();
        let warc_srv = ConditionalHttpServer::start(move |_method, target, _has_ims| {
            if target == "/robots.txt" {
                // Remove WARC tempdir before response headers arrive so `create_temp_file` fails with FileIoError!
                let _ = fs::remove_dir_all(&warc_tmp_bg);
                (
                    200,
                    "OK",
                    "text/plain",
                    b"User-agent: *\nAllow: /\n".to_vec(),
                )
            } else if target == "/index.html" {
                (
                    200,
                    "OK",
                    "text/html",
                    b"<html><body><a href=\"/child.html\">c</a></body></html>".to_vec(),
                )
            } else {
                (200, "OK", "text/html", b"<html>child</html>".to_vec())
            }
        });

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "-nc",
                "--warc-file=arc_robots_io",
                "--no-warc-compression",
                &format!("--warc-tempdir={}", warc_tmp.display()),
                &warc_srv.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(
            res.exit_code,
            Some(3),
            "WARC FileIoError during in-memory robots.txt fetch MUST propagate exit 3; stderr: {}",
            res.sanitized_stderr
        );
    }

    // 5e. Cancellation triggered during `/robots.txt` fetch MUST propagate exit 1 (`GenericError` / Cancelled)
    //     and abort crawl instead of continuing with `allow_all()`!
    {
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let cancel_srv = ConditionalHttpServer::start(move |_method, target, _has_ims| {
            if target == "/robots.txt" {
                cancel_bg.cancel();
                (
                    200,
                    "OK",
                    "text/plain",
                    b"User-agent: *\nAllow: /\n".to_vec(),
                )
            } else if target == "/index.html" {
                (
                    200,
                    "OK",
                    "text/html",
                    b"<html><body><a href=\"/child.html\">c</a></body></html>".to_vec(),
                )
            } else {
                (200, "OK", "text/html", b"<html>child</html>".to_vec())
            }
        });
        let sbx = Sandbox::new("m8d-robots-cancel");
        let opts = Options {
            recursive: true,
            dirstruct: true,
            hsts: false,
            use_proxy: false,
            robots: true,
            ..Options::default()
        };
        let controls = DownloadControls::new(Arc::new(SystemClock::new()), cancel);
        let client = TransportClient::new(TransportConfig::default());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = rt.block_on(run_batch_with_controls(
            &client,
            &opts,
            &[OsString::from(cancel_srv.url("/index.html"))],
            sbx.work_dir(),
            &controls,
            &mut out,
            &mut err,
        ));
        assert_eq!(
            code,
            WgetExitCode::GenericError,
            "cancellation during robots.txt must propagate GenericError (exit 1), stderr: {}",
            String::from_utf8_lossy(&err)
        );
        let reqs = cancel_srv.requests();
        assert!(
            !reqs.iter().any(|(_, t, _)| t == "/child.html"),
            "cancelled robots.txt fetch must abort crawl before fetching child.html: {reqs:?}"
        );
    }
}

#[test]
fn recursive_delete_after_with_explicit_output_document_preserves_user_dirs() {
    // 6-rec-a: HTTP `-r --delete-after -O existing_sub/nested/out.html`
    {
        let server = HttpTestServer::start([
            ("/robots.txt".to_string(), HttpResponse::not_found()),
            (
                "/index.html".to_string(),
                HttpResponse::ok_html("<html><body>hello</body></html>"),
            ),
        ]);
        let sbx = Sandbox::new("m8d-rec-http-del-o-subdir");
        let nested = sbx.work_dir().join("existing_sub").join("nested");
        fs::create_dir_all(&nested).unwrap();

        let res = sbx.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "--delete-after",
                "-O",
                "existing_sub/nested/out.html",
                &server.url("/index.html"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
        assert!(!nested.join("out.html").exists());
        assert!(
            nested.is_dir(),
            "HTTP -r --delete-after -O subdir/file MUST preserve pre-existing user directory"
        );
    }

    // 6-rec-b: FTP `-r --delete-after -O existing_sub/nested/out.bin` (single file AND dir)
    {
        let srv = FtpTestServer::start(FtpServerConfig::new([(
            "/pub/item.bin".to_string(),
            b"FTP-BODY".to_vec(),
        )]));

        let sbx1 = Sandbox::new("m8d-rec-ftp-file-del-o-subdir");
        let nested1 = sbx1.work_dir().join("existing_sub").join("nested");
        fs::create_dir_all(&nested1).unwrap();
        let res1 = sbx1.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "--delete-after",
                "-O",
                "existing_sub/nested/out.bin",
                &srv.ftp_url("/pub/item.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res1.exit_code, Some(0), "stderr: {}", res1.sanitized_stderr);
        assert!(!nested1.join("out.bin").exists());
        assert!(
            nested1.is_dir(),
            "FTP single-file -r --delete-after -O subdir/file MUST preserve pre-existing user directory"
        );

        let sbx2 = Sandbox::new("m8d-rec-ftp-dir-del-o-subdir");
        let nested2 = sbx2.work_dir().join("existing_sub").join("nested");
        fs::create_dir_all(&nested2).unwrap();
        let res2 = sbx2.run_command(
            wget_exe(),
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-r",
                "--delete-after",
                "-O",
                "existing_sub/nested/out.bin",
                &srv.ftp_url("/pub/"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(res2.exit_code, Some(0), "stderr: {}", res2.sanitized_stderr);
        assert!(!nested2.join("out.bin").exists());
        assert!(
            nested2.is_dir(),
            "FTP dir -r --delete-after -O subdir/file MUST preserve pre-existing user directory"
        );
    }
}

#[test]
fn recursive_ftp_applies_wait_between_directory_files() {
    use rwget::batch::run_batch_with_controls;
    use rwget::config::Options;
    use rwget::download::DownloadControls;
    use rwget::error::WgetExitCode;
    use rwget::retry::{CancellationToken, DownloadClock, SleepFuture};
    use rwget::transport::{TransportClient, TransportConfig};
    use std::ffi::OsString;

    struct RecordingClock {
        sleeps: Arc<Mutex<Vec<Duration>>>,
    }
    impl DownloadClock for RecordingClock {
        fn now(&self) -> Duration {
            Duration::ZERO
        }
        fn sleep<'a>(
            &'a self,
            duration: Duration,
            _cancel: &'a CancellationToken,
        ) -> SleepFuture<'a> {
            self.sleeps.lock().unwrap().push(duration);
            Box::pin(async { true })
        }
    }

    let srv = FtpTestServer::start(FtpServerConfig::new([
        ("/pub/f1.bin".to_string(), b"one".to_vec()),
        ("/pub/f2.bin".to_string(), b"two".to_vec()),
        ("/pub/f3.bin".to_string(), b"three".to_vec()),
    ]));
    let sleeps = Arc::new(Mutex::new(Vec::new()));
    let clock = Arc::new(RecordingClock {
        sleeps: Arc::clone(&sleeps),
    });
    let controls = DownloadControls::new(clock, CancellationToken::new());
    let sbx = Sandbox::new("m8d-rec-ftp-wait");
    let opts = Options {
        recursive: true,
        dirstruct: true,
        wait: Some(Duration::from_secs(3)),
        hsts: false,
        use_proxy: false,
        ..Options::default()
    };
    let client = TransportClient::new(TransportConfig::default());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = rt.block_on(run_batch_with_controls(
        &client,
        &opts,
        &[OsString::from(srv.ftp_url("/pub/"))],
        sbx.work_dir(),
        &controls,
        &mut out,
        &mut err,
    ));
    assert_eq!(
        code,
        WgetExitCode::Ok,
        "stderr: {}",
        String::from_utf8_lossy(&err)
    );
    let recorded = sleeps.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![Duration::from_secs(3), Duration::from_secs(3)],
        "recursive FTP must apply -w wait between consecutive downloaded files in a directory"
    );
}
