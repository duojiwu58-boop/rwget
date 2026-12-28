//! M5 integration tests: multi-URL CLI execution order, `-i FILE` and `-i -` stdin
//! sequential batching, `-O -` and `-O FILE` sequential concatenation, mixed-failure
//! exit-code aggregation with valid-file preservation, and cross-URL cookie sharing
//! vs second-origin isolation + `--save-cookies` persistence on partial failure.

#[allow(dead_code)]
mod support;

use std::ffi::OsString;
use std::fs;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use rwget::config::{EnvSnapshot, RunContext};
use rwget::error::WgetExitCode;
use rwget::run_with_context;

use support::http::{HttpResponse, HttpTestServer};
use support::sandbox::{Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};
use support::sha256::{sha256_file, sha256_hex};

fn os_args(items: &[String]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn allocate_closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

// ===========================================================================
// 1. Multiple CLI URLs execute strictly in input order and save expected files
// ===========================================================================

#[test]
fn multiple_cli_urls_execute_strictly_in_order_and_save_expected_files() {
    let p1 = b"alpha-first-payload".to_vec();
    let p2 = b"beta-second-payload".to_vec();
    let p3 = b"gamma-third-payload".to_vec();

    let server = HttpTestServer::start([
        ("/one.bin".to_string(), HttpResponse::ok_binary(p1.clone())),
        ("/two.bin".to_string(), HttpResponse::ok_binary(p2.clone())),
        (
            "/three.bin".to_string(),
            HttpResponse::ok_binary(p3.clone()),
        ),
    ]);

    let sandbox = Sandbox::new("batch_cli_order");
    let ctx = RunContext::new(
        os_args(&[
            "--no-config".into(),
            "--no-hsts".into(),
            server.url("/one.bin"),
            server.url("/two.bin"),
            server.url("/three.bin"),
        ]),
        EnvSnapshot::new(),
        sandbox.bin_dir().to_path_buf(),
        sandbox.work_dir().to_path_buf(),
    );

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_with_context(&ctx, &mut stdout, &mut stderr);
    assert_eq!(
        code,
        WgetExitCode::Ok,
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(stdout.is_empty());

    let targets: Vec<String> = server.requests().into_iter().map(|r| r.target).collect();
    assert_eq!(targets, vec!["/one.bin", "/two.bin", "/three.bin"]);

    assert_eq!(
        sha256_file(&sandbox.work_dir().join("one.bin")).unwrap(),
        sha256_hex(&p1)
    );
    assert_eq!(
        sha256_file(&sandbox.work_dir().join("two.bin")).unwrap(),
        sha256_hex(&p2)
    );
    assert_eq!(
        sha256_file(&sandbox.work_dir().join("three.bin")).unwrap(),
        sha256_hex(&p3)
    );
}

// ===========================================================================
// 2. -i FILE, mixed CLI + -i FILE, -i - stdin, -O - and -O FILE concat,
//    and missing -i FILE -> FileIoError (3)
// ===========================================================================

#[test]
fn input_file_mixed_cli_stdin_missing_file_and_concatenation() {
    let server = HttpTestServer::start([
        (
            "/a.txt".to_string(),
            HttpResponse::ok_binary(b"AAA\n".to_vec()),
        ),
        (
            "/b.txt".to_string(),
            HttpResponse::ok_binary(b"BBB\n".to_vec()),
        ),
        (
            "/c.txt".to_string(),
            HttpResponse::ok_binary(b"CCC\n".to_vec()),
        ),
    ]);

    let sandbox = Sandbox::new("batch_input_file");
    let list_file = sandbox.work_dir().join("urls.txt");
    fs::write(
        &list_file,
        format!(
            "\r\n  {}  \r\n\n{}\r\n",
            server.url("/b.txt"),
            server.url("/c.txt")
        ),
    )
    .unwrap();

    // 2A. Mixed CLI URL + `-i urls.txt` + `-qO-` sequential stdout concatenation!
    let ctx_stdout = RunContext::new(
        os_args(&[
            "--no-config".into(),
            "--no-hsts".into(),
            "-qO-".into(),
            "-i".into(),
            list_file.to_string_lossy().into_owned(),
            server.url("/a.txt"),
        ]),
        EnvSnapshot::new(),
        sandbox.bin_dir().to_path_buf(),
        sandbox.work_dir().to_path_buf(),
    );
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_with_context(&ctx_stdout, &mut out, &mut err);
    assert_eq!(code, WgetExitCode::Ok);
    assert!(err.is_empty());
    assert_eq!(out, b"AAA\nBBB\nCCC\n");

    // 2B. `-i -` reading from injected RunContext stdin + `-O combined.bin` concatenation!
    let combined_path = sandbox.work_dir().join("combined.bin");
    let stdin_payload = format!(
        "{}\r\n{}\r\n{}\n",
        server.url("/c.txt"),
        server.url("/missing.txt"),
        server.url("/a.txt")
    );
    let ctx_stdin = RunContext::new(
        os_args(&[
            "--no-config".into(),
            "--no-hsts".into(),
            "-i-".into(),
            "-O".into(),
            combined_path.to_string_lossy().into_owned(),
        ]),
        EnvSnapshot::new(),
        sandbox.bin_dir().to_path_buf(),
        sandbox.work_dir().to_path_buf(),
    )
    .with_stdin(stdin_payload.into_bytes());
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let code2 = run_with_context(&ctx_stdin, &mut out2, &mut err2);
    // Middle URL returned 404 -> exit 8, while valid URLs /c.txt and /a.txt were concatenated!
    assert_eq!(code2, WgetExitCode::ServerError);
    assert_eq!(fs::read(&combined_path).unwrap(), b"CCC\nAAA\n");

    // 2C. Multi-URL `-O FILE` when ALL URLs fail preserves existing target file untouched!
    let protected = sandbox.work_dir().join("keep_me.bin");
    fs::write(&protected, b"ORIGINAL_BYTES").unwrap();
    let ctx_all_fail = RunContext::new(
        os_args(&[
            "--no-config".into(),
            "--no-hsts".into(),
            "-O".into(),
            protected.to_string_lossy().into_owned(),
            server.url("/missing1"),
            server.url("/missing2"),
        ]),
        EnvSnapshot::new(),
        sandbox.bin_dir().to_path_buf(),
        sandbox.work_dir().to_path_buf(),
    );
    let code_fail = run_with_context(&ctx_all_fail, &mut Vec::new(), &mut Vec::new());
    assert_eq!(code_fail, WgetExitCode::ServerError);
    assert_eq!(fs::read(&protected).unwrap(), b"ORIGINAL_BYTES");

    // 2D. Missing `-i FILE` fails cleanly with FileIoError (3).
    let ctx_missing = RunContext::new(
        os_args(&[
            "--no-config".into(),
            "--no-hsts".into(),
            "--input-file=does_not_exist_999.txt".into(),
        ]),
        EnvSnapshot::new(),
        sandbox.bin_dir().to_path_buf(),
        sandbox.work_dir().to_path_buf(),
    );
    let mut err_missing = Vec::new();
    let code_missing = run_with_context(&ctx_missing, &mut Vec::new(), &mut err_missing);
    assert_eq!(code_missing, WgetExitCode::FileIoError);
    assert!(String::from_utf8_lossy(&err_missing).contains("Cannot read input file"));
}

// ===========================================================================
// 3. Mixed success + failure exit-code aggregation preserves all valid files:
//    200 + 404 + 200 -> 8
//    200 + 404 + refused -> 4
//    200 + 401 + 404 -> 6
// ===========================================================================

#[test]
fn mixed_success_and_failure_batch_exit_code_aggregation_preserves_valid_files() {
    let mut unauth = HttpResponse::not_found();
    unauth.status_code = 401;
    unauth.reason = "Unauthorized";
    unauth.body = b"Unauthorized\n".to_vec();
    unauth.extra_headers.push((
        "WWW-Authenticate".to_string(),
        r#"Basic realm="Batch""#.to_string(),
    ));

    let server = HttpTestServer::start([
        (
            "/ok1.bin".to_string(),
            HttpResponse::ok_binary(b"FILE_1".to_vec()),
        ),
        (
            "/ok2.bin".to_string(),
            HttpResponse::ok_binary(b"FILE_2".to_vec()),
        ),
        ("/auth.bin".to_string(), unauth),
    ]);

    // Case 3A: 200 + 404 + 200 -> valid files preserved, exit 8 (ServerError)
    let sb_a = Sandbox::new("batch_agg_8");
    let ctx_a = RunContext::new(
        os_args(&[
            "--no-config".into(),
            "--no-hsts".into(),
            server.url("/ok1.bin"),
            server.url("/missing.bin"),
            server.url("/ok2.bin"),
        ]),
        EnvSnapshot::new(),
        sb_a.bin_dir().to_path_buf(),
        sb_a.work_dir().to_path_buf(),
    );
    assert_eq!(
        run_with_context(&ctx_a, &mut Vec::new(), &mut Vec::new()),
        WgetExitCode::ServerError
    );
    assert_eq!(
        fs::read(sb_a.work_dir().join("ok1.bin")).unwrap(),
        b"FILE_1"
    );
    assert_eq!(
        fs::read(sb_a.work_dir().join("ok2.bin")).unwrap(),
        b"FILE_2"
    );
    assert!(!sb_a.work_dir().join("missing.bin").exists());

    // Case 3B: 200 + 404 + refused -> valid file preserved, exit 4 (NetworkError < ServerError)
    let closed_port = allocate_closed_port();
    let sb_b = Sandbox::new("batch_agg_4");
    let ctx_b = RunContext::new(
        os_args(&[
            "--no-config".into(),
            "--no-hsts".into(),
            "-t".into(),
            "1".into(),
            server.url("/ok1.bin"),
            server.url("/missing.bin"),
            format!("http://127.0.0.1:{closed_port}/refused.bin"),
        ]),
        EnvSnapshot::new(),
        sb_b.bin_dir().to_path_buf(),
        sb_b.work_dir().to_path_buf(),
    );
    assert_eq!(
        run_with_context(&ctx_b, &mut Vec::new(), &mut Vec::new()),
        WgetExitCode::NetworkError
    );
    assert_eq!(
        fs::read(sb_b.work_dir().join("ok1.bin")).unwrap(),
        b"FILE_1"
    );
    assert!(!sb_b.work_dir().join("refused.bin").exists());

    // Case 3C: 200 + 401 + 404 -> valid file preserved, exit 6 (AuthError < ServerError)
    let sb_c = Sandbox::new("batch_agg_6");
    let ctx_c = RunContext::new(
        os_args(&[
            "--no-config".into(),
            "--no-hsts".into(),
            server.url("/ok1.bin"),
            server.url("/auth.bin"),
            server.url("/missing.bin"),
        ]),
        EnvSnapshot::new(),
        sb_c.bin_dir().to_path_buf(),
        sb_c.work_dir().to_path_buf(),
    );
    assert_eq!(
        run_with_context(&ctx_c, &mut Vec::new(), &mut Vec::new()),
        WgetExitCode::AuthError
    );
    assert_eq!(
        fs::read(sb_c.work_dir().join("ok1.bin")).unwrap(),
        b"FILE_1"
    );
    assert!(!sb_c.work_dir().join("auth.bin").exists());
}

// ===========================================================================
// 4. Cross-URL session cookie sharing on same origin vs isolation from second
//    origin within a single batch + --save-cookies persisted even on partial failure
// ===========================================================================

#[tokio::test]
async fn batch_shares_session_cookies_on_same_origin_isolates_second_origin_and_saves_on_partial_failure(
) {
    tokio::time::timeout(Duration::from_secs(15), async {
        // Origin A (127.0.0.1:<portA>)
        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_a = listener_a.local_addr().unwrap().port();
        let observed_a = Arc::new(std::sync::Mutex::new(Vec::<(String, Option<String>)>::new()));
        let obs_a_bg = Arc::clone(&observed_a);
        let task_a = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener_a.accept().await else {
                    break;
                };
                let obs = Arc::clone(&obs_a_bg);
                tokio::spawn(async move {
                    let (target, cookie) = read_target_and_cookie(&mut s).await;
                    obs.lock().unwrap().push((target.clone(), cookie.clone()));
                    let resp = match target.as_str() {
                        "/login" => {
                            "HTTP/1.1 200 OK\r\n\
                             Set-Cookie: sess=batchSess42; Path=/\r\n\
                             Set-Cookie: pref=dark; Path=/; Max-Age=3600\r\n\
                             Content-Length: 5\r\n\
                             Connection: close\r\n\r\n\
                             LOGIN"
                                .to_string()
                        }
                        "/profile" => {
                            let body = cookie.unwrap_or_else(|| "NONE".to_string());
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        }
                        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nMISS"
                            .to_string(),
                    };
                    let _ = tokio::io::AsyncWriteExt::write_all(&mut s, resp.as_bytes()).await;
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut s).await;
                });
            }
        });

        // Origin B (accessed via distinct host `localhost:<portB>`)
        let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = listener_b.local_addr().unwrap().port();
        let observed_b = Arc::new(std::sync::Mutex::new(Vec::<(String, Option<String>)>::new()));
        let obs_b_bg = Arc::clone(&observed_b);
        let task_b = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener_b.accept().await else {
                    break;
                };
                let obs = Arc::clone(&obs_b_bg);
                tokio::spawn(async move {
                    let (target, cookie) = read_target_and_cookie(&mut s).await;
                    obs.lock().unwrap().push((target, cookie.clone()));
                    let body = cookie.unwrap_or_else(|| "CLEAN_B".to_string());
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tokio::io::AsyncWriteExt::write_all(&mut s, resp.as_bytes()).await;
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut s).await;
                });
            }
        });

        let sandbox = Sandbox::new("batch_cookie_sharing");
        let saved_cookies = sandbox.work_dir().join("batch_cookies.txt");

        let args = os_args(&[
            "--no-config".into(),
            "--no-hsts".into(),
            "--keep-session-cookies".into(),
            "--save-cookies".into(),
            saved_cookies.to_string_lossy().into_owned(),
            format!("http://127.0.0.1:{port_a}/login"),
            format!("http://127.0.0.1:{port_a}/profile"),
            format!("http://localhost:{port_b}/check"),
            format!("http://127.0.0.1:{port_a}/missing"),
        ]);

        let work_dir = sandbox.work_dir().to_path_buf();
        let bin_dir = sandbox.bin_dir().to_path_buf();

        // Run `run_with_context` on a blocking thread so it can build its own current_thread runtime.
        let (code, stderr_bytes) = tokio::task::spawn_blocking(move || {
            let ctx = RunContext::new(args, EnvSnapshot::new(), bin_dir, work_dir);
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_with_context(&ctx, &mut out, &mut err);
            (code, err)
        })
        .await
        .unwrap();

        task_a.abort();
        task_b.abort();

        // URL 4 returned 404 -> exit 8, yet valid files 1-3 AND saved cookies MUST be persisted!
        assert_eq!(code, WgetExitCode::ServerError);
        assert!(
            !String::from_utf8_lossy(&stderr_bytes).contains("batchSess42"),
            "cookie values must never leak into stderr"
        );

        let profile_body = fs::read_to_string(sandbox.work_dir().join("profile")).unwrap();
        assert!(
            profile_body.contains("sess=batchSess42"),
            "session cookie not shared on same origin: {profile_body}"
        );
        assert!(
            profile_body.contains("pref=dark"),
            "persistent cookie not shared on same origin: {profile_body}"
        );

        // Origin B received ZERO cookies from Origin A!
        let check_body = fs::read_to_string(sandbox.work_dir().join("check")).unwrap();
        assert_eq!(check_body, "CLEAN_B");
        let b_reqs = observed_b.lock().unwrap().clone();
        assert_eq!(b_reqs.len(), 1);
        assert_eq!(b_reqs[0].1, None, "Origin A cookie leaked to Origin B!");

        // Saved cookie file persisted at end of batch despite URL 4 failing!
        assert!(saved_cookies.is_file());
        let saved_text = fs::read_to_string(&saved_cookies).unwrap();
        assert!(saved_text.contains("sess\tbatchSess42"));
        assert!(saved_text.contains("pref\tdark"));
    })
    .await
    .expect("batch cookie sharing test timed out");
}

async fn read_target_and_cookie(stream: &mut tokio::net::TcpStream) -> (String, Option<String>) {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        let Ok(n) = tokio::io::AsyncReadExt::read(stream, &mut chunk).await else {
            break;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let target = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    let mut cookie = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("cookie") {
                cookie = Some(v.trim().to_string());
            }
        }
    }
    (target, cookie)
}

// ===========================================================================
// 5. Compiled wget.exe end-to-end `-i FILE` and `-O -` verification
// ===========================================================================

#[test]
fn compiled_wget_exe_batch_input_file_and_exit_aggregation() {
    let server = HttpTestServer::start([
        ("/p1".to_string(), HttpResponse::ok_binary(b"ONE-".to_vec())),
        ("/p2".to_string(), HttpResponse::ok_binary(b"TWO".to_vec())),
    ]);

    let sandbox = Sandbox::new("batch_exe");
    let exe_path =
        sandbox.prepare_reference_binary(std::path::Path::new(env!("CARGO_BIN_EXE_wget")));
    let url_list = sandbox.work_dir().join("list.txt");
    fs::write(
        &url_list,
        format!("{}\n{}\n", server.url("/p1"), server.url("/p2")),
    )
    .unwrap();

    let run = sandbox.run_command(
        &exe_path,
        &[
            "--no-config",
            "--no-hsts",
            "-qO-",
            "-i",
            url_list.to_str().unwrap(),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
    assert!(run.stderr.is_empty());
    assert_eq!(run.stdout, b"ONE-TWO");
}

// ===========================================================================
// 6. M8a Defect 3: `--delete-after` in single/multi-URL batches, `-O FILE`,
//    and `-P` subdirectories with unrelated sibling files/dirs
// ===========================================================================

#[test]
fn delete_after_batch_single_and_multi_url_o_preserves_skipped_and_cleans_new() {
    let server = HttpTestServer::start([
        (
            "/one.bin".to_string(),
            HttpResponse::ok_binary(b"ONE-REMOTE".to_vec()),
        ),
        (
            "/two.bin".to_string(),
            HttpResponse::ok_binary(b"TWO-REMOTE".to_vec()),
        ),
        (
            "/nested/file.txt".to_string(),
            HttpResponse::ok_text(b"nested-payload".to_vec()),
        ),
    ]);

    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_wget"));

    // 6a. Multi-URL `-nc --delete-after -O existing.bin URL1 URL2` preserves `existing.bin`
    {
        let sbx = Sandbox::new("m8a-batch-nc-del-o-existing");
        let existing = sbx.work_dir().join("existing.bin");
        fs::write(&existing, b"KEEP-EXISTING-CONCAT").unwrap();
        let before_reqs = server.requests().len();

        let run = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-nc",
                "--delete-after",
                "-O",
                "existing.bin",
                &server.url("/one.bin"),
                &server.url("/two.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
        assert!(
            existing.is_file(),
            "-nc --delete-after -O existing.bin must preserve pre-existing file"
        );
        assert_eq!(fs::read(&existing).unwrap(), b"KEEP-EXISTING-CONCAT");
        assert_eq!(
            server.requests().len(),
            before_reqs,
            "-nc skip must not hit server"
        );
    }

    // 6b. Multi-URL `--delete-after -O combined_new.bin URL1 URL2` deletes newly created target
    {
        let sbx = Sandbox::new("m8a-batch-del-o-new");
        let combined = sbx.work_dir().join("combined_new.bin");

        let run = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "--delete-after",
                "-O",
                "combined_new.bin",
                &server.url("/one.bin"),
                &server.url("/two.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
        assert!(
            !combined.exists(),
            "multi-URL --delete-after -O FILE must delete newly created combined file"
        );
        assert!(run.work_files.is_empty());
    }

    // 6c. Multi-URL non-`-O` `-nc --delete-after URL1 URL2`:
    //     pre-existing `one.bin` preserved, newly downloaded `two.bin` deleted!
    {
        let sbx = Sandbox::new("m8a-batch-nc-del-mixed");
        let one = sbx.work_dir().join("one.bin");
        let two = sbx.work_dir().join("two.bin");
        fs::write(&one, b"KEEP-ONE").unwrap();

        let run = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-nc",
                "--delete-after",
                &server.url("/one.bin"),
                &server.url("/two.bin"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
        assert!(one.is_file(), "pre-existing one.bin must be preserved");
        assert_eq!(fs::read(&one).unwrap(), b"KEEP-ONE");
        assert!(
            !two.exists(),
            "newly downloaded two.bin must be deleted under --delete-after"
        );
    }

    // 6d. `-P subdir -x --delete-after` with unrelated sibling file and dir in `subdir`:
    //     newly downloaded file & empty created dirs pruned; sibling user file/dir untouched!
    {
        let sbx = Sandbox::new("m8a-batch-del-prefix-sibling");
        let prefix = sbx.work_dir().join("subdir");
        let sibling_file = prefix.join("user_keep.txt");
        let sibling_dir = prefix.join("user_dir");
        let sibling_nested = sibling_dir.join("note.txt");
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::write(&sibling_file, b"USER-SIBLING").unwrap();
        fs::write(&sibling_nested, b"USER-NESTED").unwrap();

        let run = sbx.run_command(
            exe,
            &[
                "--no-config",
                "--no-proxy",
                "--no-hsts",
                "-x",
                "-P",
                "subdir",
                "--delete-after",
                &server.url("/nested/file.txt"),
            ],
            &[],
            DEFAULT_SUBPROCESS_TIMEOUT,
        );
        assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
        assert!(sibling_file.is_file(), "unrelated sibling file must remain");
        assert_eq!(fs::read(&sibling_file).unwrap(), b"USER-SIBLING");
        assert!(
            sibling_nested.is_file(),
            "unrelated sibling dir/file must remain"
        );
        assert_eq!(fs::read(&sibling_nested).unwrap(), b"USER-NESTED");

        let host_dir_name = format!("127.0.0.1+{}", server.addr().port());
        assert!(
            !prefix.join(&host_dir_name).exists(),
            "empty created host/nested subdirs under -P must be pruned"
        );
    }
}

// ===========================================================================
// 7. M8d Batch 1: `--delete-after -O subdir/file` preserves user dirs &
//    non-UTF-8 `--local-encoding`/`--remote-encoding` emits single warning
// ===========================================================================

#[test]
fn delete_after_explicit_output_document_preserves_preexisting_user_dirs() {
    let server = HttpTestServer::start([(
        "/item.bin".to_string(),
        HttpResponse::ok_binary(b"payload-body".to_vec()),
    )]);
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_wget"));

    let sbx = Sandbox::new("m8d-batch-del-o-subdir");
    let nested_dir = sbx.work_dir().join("existing_user_dir").join("nested");
    fs::create_dir_all(&nested_dir).unwrap();
    let out_file = nested_dir.join("out.bin");

    let run = sbx.run_command(
        exe,
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "--delete-after",
            "-O",
            "existing_user_dir/nested/out.bin",
            &server.url("/item.bin"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(run.exit_code, Some(0), "stderr: {}", run.sanitized_stderr);
    assert!(!out_file.exists(), "downloaded file must be deleted");
    assert!(
        nested_dir.is_dir(),
        "pre-existing user directory for explicit -O MUST NOT be pruned by --delete-after"
    );
}

#[test]
fn non_utf8_local_and_remote_encoding_emit_single_warning_when_not_quiet() {
    let server = HttpTestServer::start([
        ("/a.txt".to_string(), HttpResponse::ok_binary(b"A".to_vec())),
        ("/b.txt".to_string(), HttpResponse::ok_binary(b"B".to_vec())),
    ]);
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_wget"));

    // Non-UTF-8 encodings across 2 URLs -> warn ONCE per flag on stderr.
    let sbx = Sandbox::new("m8d-enc-warn");
    let res = sbx.run_command(
        exe,
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "--local-encoding=ISO-8859-1",
            "--remote-encoding=GBK",
            &server.url("/a.txt"),
            &server.url("/b.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert_eq!(
        res.sanitized_stderr.matches("--local-encoding").count(),
        1,
        "expected exactly one --local-encoding warning, stderr:\n{}",
        res.sanitized_stderr
    );
    assert_eq!(
        res.sanitized_stderr.matches("--remote-encoding").count(),
        1,
        "expected exactly one --remote-encoding warning, stderr:\n{}",
        res.sanitized_stderr
    );

    // Quiet mode suppresses the warning.
    let sbx_q = Sandbox::new("m8d-enc-warn-quiet");
    let res_q = sbx_q.run_command(
        exe,
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "-q",
            "--local-encoding=ISO-8859-1",
            "--remote-encoding=GBK",
            &server.url("/a.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_q.exit_code, Some(0));
    assert!(
        res_q.sanitized_stderr.is_empty(),
        "quiet mode must suppress encoding warning, got: {}",
        res_q.sanitized_stderr
    );

    // UTF-8 encodings emit zero warnings.
    let sbx_u = Sandbox::new("m8d-enc-utf8");
    let res_u = sbx_u.run_command(
        exe,
        &[
            "--no-config",
            "--no-proxy",
            "--no-hsts",
            "--local-encoding=UTF-8",
            "--remote-encoding=utf8",
            &server.url("/a.txt"),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res_u.exit_code, Some(0));
    assert!(!res_u.sanitized_stderr.contains("--local-encoding"));
    assert!(!res_u.sanitized_stderr.contains("--remote-encoding"));
}
