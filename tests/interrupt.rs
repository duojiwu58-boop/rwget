//! `-c` progress must survive a process that is killed or interrupted mid-transfer.

#[allow(dead_code)]
mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use support::sandbox::{Sandbox, DEFAULT_SUBPROCESS_TIMEOUT};

const ETAG: &str = "\"interrupt-v1\"";

fn payload() -> Vec<u8> {
    (0..4 * 1024 * 1024usize)
        .map(|i| (i.wrapping_mul(31).wrapping_add(i >> 8) & 0xFF) as u8)
        .collect()
}

/// Range-capable server that paces every response until `fast` is set.
struct PacedServer {
    addr: SocketAddr,
    ranges: Arc<Mutex<Vec<Option<u64>>>>,
    fast: Arc<Mutex<bool>>,
}

impl PacedServer {
    fn start(body: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let fast = Arc::new(Mutex::new(false));
        let (seen, speed) = (Arc::clone(&ranges), Arc::clone(&fast));
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                serve(stream, &body, &seen, *speed.lock().unwrap());
            }
        });
        Self { addr, ranges, fast }
    }

    fn url(&self) -> String {
        format!("http://{}/big.bin", self.addr)
    }

    fn set_fast(&self) {
        *self.fast.lock().unwrap() = true;
    }

    fn ranges(&self) -> Vec<Option<u64>> {
        self.ranges.lock().unwrap().clone()
    }
}

fn serve(mut stream: TcpStream, body: &[u8], ranges: &Mutex<Vec<Option<u64>>>, fast: bool) {
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    }
    let range = String::from_utf8_lossy(&request).lines().find_map(|line| {
        let start = line
            .to_ascii_lowercase()
            .strip_prefix("range: bytes=")?
            .to_string();
        start.strip_suffix('-')?.parse::<u64>().ok()
    });
    ranges.lock().unwrap().push(range);

    let start = range.unwrap_or(0) as usize;
    let mut head = match range {
        Some(_) => format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{}/{}\r\n",
            body.len() - 1,
            body.len()
        ),
        None => "HTTP/1.1 200 OK\r\n".to_string(),
    };
    head.push_str(&format!(
        "ETag: {ETAG}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len() - start
    ));
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    for piece in body[start..].chunks(32 * 1024) {
        if stream.write_all(piece).is_err() {
            return;
        }
        if !fast {
            thread::sleep(Duration::from_millis(50));
        }
    }
}

fn spawn_download(dir: &Path, url: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_wget"))
        .args(["--no-config", "--no-hsts", "--no-proxy", "-q", "-c", url])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn finish_and_verify(sbx: &Sandbox, server: &PacedServer, expected: &[u8]) {
    server.set_fast();
    let res = sbx.run_command(
        Path::new(env!("CARGO_BIN_EXE_wget")),
        &[
            "--no-config",
            "--no-hsts",
            "--no-proxy",
            "-c",
            &server.url(),
        ],
        &[],
        DEFAULT_SUBPROCESS_TIMEOUT,
    );
    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.sanitized_stderr);
    assert!(fs::read(sbx.work_dir().join("big.bin")).unwrap() == expected);
    let mut names: Vec<_> = fs::read_dir(sbx.work_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["big.bin"],
        "no temporary or sidecar file may remain"
    );
}

#[test]
fn killed_first_download_resumes_from_last_checkpoint() {
    let body = payload();
    let server = PacedServer::start(body.clone());
    let sbx = Sandbox::new("interrupt-kill");
    let part = sbx.work_dir().join("big.bin.rwget.part");
    let state = sbx.work_dir().join("big.bin.rwget.state");

    let mut child = spawn_download(sbx.work_dir(), &server.url());
    wait_until("first checkpoint", || state.is_file());
    let saved = fs::metadata(&part).unwrap().len();
    // Let the file outgrow the recorded state, as after any kill between checkpoints.
    wait_until("data after the checkpoint", || {
        fs::metadata(&part).unwrap().len() > saved
    });
    child.kill().unwrap();
    child.wait().unwrap();

    finish_and_verify(&sbx, &server, &body);
    let ranges = server.ranges();
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[0], None);
    assert!(ranges[1].is_some_and(|start| start > 0), "{ranges:?}");
}

#[test]
fn unrecorded_tail_of_partial_file_is_replaced() {
    let body = payload();
    let server = PacedServer::start(body.clone());
    let sbx = Sandbox::new("interrupt-tail");
    let recorded = 1_000_000usize;
    let mut data = body[..recorded].to_vec();
    data.extend_from_slice(&[0u8; 5000]);
    fs::write(sbx.work_dir().join("big.bin.rwget.part"), data).unwrap();
    fs::write(
        sbx.work_dir().join("big.bin.rwget.state"),
        format!(
            "version=1\nurl={}\nbytes_written={recorded}\nexpected_total={}\netag={ETAG}\n",
            server.url(),
            body.len()
        ),
    )
    .unwrap();

    finish_and_verify(&sbx, &server, &body);
    assert_eq!(server.ranges(), [Some(recorded as u64)]);
}

#[cfg(unix)]
#[test]
fn sigint_saves_all_progress_and_dies_from_the_signal() {
    use std::os::unix::process::ExitStatusExt;

    let body = payload();
    let server = PacedServer::start(body.clone());
    let sbx = Sandbox::new("interrupt-sigint");
    let state = sbx.work_dir().join("big.bin.rwget.state");

    let mut child = spawn_download(sbx.work_dir(), &server.url());
    wait_until("first checkpoint", || state.is_file());
    let sent = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    assert_eq!(child.wait().unwrap().signal(), Some(2));

    let part_len = fs::metadata(sbx.work_dir().join("big.bin.rwget.part"))
        .unwrap()
        .len();
    assert!(fs::read_to_string(&state)
        .unwrap()
        .contains(&format!("bytes_written={part_len}\n")));

    finish_and_verify(&sbx, &server, &body);
    assert_eq!(server.ranges(), [None, Some(part_len)]);
}
