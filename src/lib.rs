//! Core library entrypoint for `rwget`, a Rust rewrite of Wget.

pub mod auth;
pub mod batch;
pub mod checksum;
pub mod cli;
pub mod config;
pub mod convert;
pub mod cookies;
pub mod download;
pub mod error;
pub mod ftp;
pub mod ftp_ls;
pub mod html_css;
#[cfg(feature = "http3")]
mod http3;
mod interrupt;
pub mod mirror;
pub mod netrc;
pub mod output;
pub mod proxy;
pub mod resume;
pub mod retry;
pub mod robots;
mod scheduler;
mod segments;
pub mod tls;
pub mod transport;
pub mod url_policy;
pub mod warc;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::cli::{normalize_directive_name, SecretString};
use crate::config::{EnvSnapshot, Options, ResolvedCommand, RunContext, Verbosity};
use crate::download::DownloadControls;
use crate::error::{RwgetError, WgetExitCode};
use crate::tls::TlsConfig;
use crate::transport::{TransportClient, TransportConfig};

/// Crate version embedded at compile time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Windows process creation flag `CREATE_NO_WINDOW` (0x08000000) used by `-b` / `--background`.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Runs `rwget` using the current process's arguments, environment, executable
/// directory, working directory, and standard output/error streams.
///
/// Handles Ctrl+C and termination signals during downloads: partial `-c` progress is saved
/// first, then the process exits with the platform's interrupted status without returning.
pub fn run_from_env() -> WgetExitCode {
    let ctx = RunContext::from_current_process();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = run_inner(&ctx, &mut stdout, &mut stderr, true);
    let _ = stdout.flush();
    interrupt::exit_if_interrupted();
    code
}

/// Runs `rwget` with an explicit execution context snapshot and output writers.
pub fn run_with_context<O, E>(ctx: &RunContext, stdout: &mut O, stderr: &mut E) -> WgetExitCode
where
    O: Write,
    E: Write,
{
    run_inner(ctx, stdout, stderr, false)
}

fn run_inner<O, E>(
    ctx: &RunContext,
    stdout: &mut O,
    stderr: &mut E,
    handle_signals: bool,
) -> WgetExitCode
where
    O: Write,
    E: Write,
{
    let resolved = match config::resolve(ctx) {
        Ok(cmd) => cmd,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            if err.exit_code() == WgetExitCode::ParseError
                || err.message().contains("verbose and quiet")
            {
                let _ = write_usage_hint(stderr);
            }
            return err.exit_code();
        }
    };

    match resolved {
        ResolvedCommand::Version => write_version(stdout),
        ResolvedCommand::Help => write_help(stdout),
        ResolvedCommand::Download { mut options, urls } => {
            if urls.is_empty() && options.input_file.is_none() {
                let _ = write_missing_url(stderr);
                return WgetExitCode::GenericError;
            }

            // Handle `-b` / `--background` by detaching a child process of `current_exe()`.
            if options.background && ctx.allow_background {
                return spawn_background_child(ctx, &options, stdout, stderr);
            }

            // Obtain interactive or askpass password before collecting/running downloads.
            if options.ask_password {
                match read_ask_password(ctx.stdin.as_deref()) {
                    Ok(secret) => {
                        options.password = Some(secret);
                    }
                    Err(err) => {
                        if options.verbosity != Verbosity::Quiet {
                            let _ = writeln!(stderr, "{err}");
                        }
                        return err.exit_code();
                    }
                }
            } else if let Some(ref askpass_cmd) = options.use_askpass {
                let prompt_user = options
                    .http_user
                    .as_deref()
                    .or(options.ftp_user.as_deref())
                    .or(options.user.as_deref());
                let prompt = match prompt_user {
                    Some(u) if !u.is_empty() => format!("Password for '{u}': "),
                    _ => "Password: ".to_string(),
                };
                match invoke_askpass(askpass_cmd, &prompt, &ctx.cwd) {
                    Ok(secret) => {
                        options.password = Some(secret);
                    }
                    Err(err) => {
                        if options.verbosity != Verbosity::Quiet {
                            let _ = writeln!(stderr, "{err}");
                        }
                        return err.exit_code();
                    }
                }
            }

            let all_urls =
                match batch::collect_batch_urls(&urls, &options, &ctx.cwd, ctx.stdin.as_deref()) {
                    Ok(list) => list,
                    Err(err) => {
                        if options.verbosity != Verbosity::Quiet {
                            let _ = writeln!(stderr, "{err}");
                        }
                        return err.exit_code();
                    }
                };

            if let Err(err) = checksum::check_batch(&options, &all_urls) {
                let _ = writeln!(stderr, "{err}");
                return err.exit_code();
            }

            if all_urls.is_empty() {
                if options.verbosity != Verbosity::Quiet {
                    let _ = writeln!(stderr, "rwget: No URLs found in input file.");
                }
                return WgetExitCode::Ok;
            }

            let tls_cfg = match TlsConfig::from_options(&options, &ctx.cwd) {
                Ok(cfg) => cfg,
                Err(err) => {
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(stderr, "{err}");
                    }
                    return err.exit_code();
                }
            };

            let transport_cfg = match TransportConfig::from_options(&options, tls_cfg) {
                Ok(cfg) => cfg,
                Err(err) => {
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(stderr, "{err}");
                    }
                    return err.exit_code();
                }
            };

            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(stderr, "rwget: failed to start async runtime: {err}");
                    }
                    return WgetExitCode::GenericError;
                }
            };

            let client = TransportClient::new(transport_cfg);
            let controls = DownloadControls::system();
            // Installed only now so Ctrl+C still ends the password prompt immediately.
            if handle_signals {
                interrupt::install(controls.cancel.clone());
            }
            let code = runtime.block_on(batch::run_batch_with_controls(
                &client, &options, &all_urls, &ctx.cwd, &controls, stdout, stderr,
            ));
            if controls.cancel.is_cancelled() {
                // Do not wait for an unfinished blocking DNS lookup.
                runtime.shutdown_background();
            }
            code
        }
    }
}

/// Runs `rwget` with explicit arguments (excluding `argv[0]`) and an isolated empty
/// environment/path context, writing output to `stdout` and `stderr`.
pub fn run<O, E>(args: &[OsString], stdout: &mut O, stderr: &mut E) -> WgetExitCode
where
    O: Write,
    E: Write,
{
    let ctx = RunContext::new(
        args.to_vec(),
        EnvSnapshot::new(),
        PathBuf::new(),
        PathBuf::new(),
    );
    run_with_context(&ctx, stdout, stderr)
}

fn read_ask_password(stdin_override: Option<&[u8]>) -> Result<SecretString, RwgetError> {
    let line = match stdin_override {
        Some(buf) => {
            let text = String::from_utf8(buf.to_vec()).map_err(|_| {
                RwgetError::new(
                    WgetExitCode::GenericError,
                    "rwget: password read from stdin is not valid UTF-8",
                )
            })?;
            text.lines().next().unwrap_or("").to_string()
        }
        None => {
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::GenericError,
                    format!("rwget: failed reading password from stdin: {err}"),
                )
            })?;
            line.trim_end_matches(['\r', '\n']).to_string()
        }
    };
    Ok(SecretString::new(line))
}

fn invoke_askpass(cmd: &OsStr, prompt: &str, cwd: &Path) -> Result<SecretString, RwgetError> {
    let effective_cwd = if cwd.as_os_str().is_empty() {
        Path::new(".")
    } else {
        cwd
    };
    let cmd_path = Path::new(cmd);
    let resolved_cmd: OsString = if cmd_path.is_relative()
        && (cmd.to_string_lossy().contains('\\') || cmd.to_string_lossy().contains('/'))
    {
        effective_cwd.join(cmd_path).into_os_string()
    } else {
        cmd.to_os_string()
    };

    let output = Command::new(&resolved_cmd)
        .arg(prompt)
        .current_dir(effective_cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|err| {
            RwgetError::new(
                WgetExitCode::GenericError,
                format!(
                    "rwget: failed to execute askpass command '{}': {err}",
                    cmd.to_string_lossy()
                ),
            )
        })?;

    if !output.status.success() {
        return Err(RwgetError::new(
            WgetExitCode::GenericError,
            format!(
                "rwget: askpass command '{}' exited with status {}",
                cmd.to_string_lossy(),
                output.status
            ),
        ));
    }

    let text = String::from_utf8(output.stdout).map_err(|_| {
        RwgetError::new(
            WgetExitCode::GenericError,
            "rwget: askpass command output is not valid UTF-8",
        )
    })?;
    let trimmed = text.trim_end_matches(['\r', '\n']).to_string();
    Ok(SecretString::new(trimmed))
}

fn spawn_background_child<O: Write, E: Write>(
    ctx: &RunContext,
    options: &Options,
    stdout: &mut O,
    stderr: &mut E,
) -> WgetExitCode {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(err) => {
            let _ = writeln!(stderr, "rwget: Cannot determine current executable: {err}");
            return WgetExitCode::GenericError;
        }
    };

    let effective_cwd = if ctx.cwd.as_os_str().is_empty() {
        Path::new(".")
    } else {
        ctx.cwd.as_path()
    };

    let (logfile_display, inject_logfile) = match &options.logfile {
        Some(existing) => (existing.display().to_string(), None),
        None => {
            let chosen = choose_unique_background_log(effective_cwd);
            (chosen.clone(), Some(chosen))
        }
    };

    let child_args = filter_background_args(&ctx.args, inject_logfile.as_deref());

    let mut cmd = Command::new(exe);
    cmd.args(&child_args)
        .current_dir(effective_cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    match cmd.spawn() {
        Ok(child) => {
            let pid = child.id();
            let _ = writeln!(stdout, "Continuing in background, pid {pid}.");
            let _ = writeln!(stdout, "Output will be written to '{logfile_display}'.");
            WgetExitCode::Ok
        }
        Err(err) => {
            let _ = writeln!(stderr, "rwget: Failed to spawn background process: {err}");
            WgetExitCode::GenericError
        }
    }
}

fn choose_unique_background_log(cwd: &Path) -> String {
    if fs::symlink_metadata(cwd.join("wget-log")).is_err() {
        return "wget-log".to_string();
    }
    for n in 1u64..1_000_000 {
        let name = format!("wget-log.{n}");
        if fs::symlink_metadata(cwd.join(&name)).is_err() {
            return name;
        }
    }
    "wget-log".to_string()
}

/// Filters `-b` / `--background` and `-e background=on` out of `args`, injects
/// `--no-background` (and `-o <logfile>` when provided) before `--` so the detached
/// child never forks recursively, while preserving separate values of value-taking
/// short and long options even when a value literally equals `"-b"` or `"--background"`.
pub(crate) fn filter_background_args(
    args: &[OsString],
    inject_logfile: Option<&str>,
) -> Vec<OsString> {
    let mut out = Vec::with_capacity(args.len() + 3);
    let mut injected = false;
    let mut end_of_opts = false;
    let mut expect_value = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let raw = &args[idx];
        idx += 1;

        if expect_value {
            expect_value = false;
            out.push(raw.clone());
            continue;
        }
        if end_of_opts {
            out.push(raw.clone());
            continue;
        }
        if raw == "--" {
            if !injected {
                out.push(OsString::from("--no-background"));
                if let Some(log) = inject_logfile {
                    out.push(OsString::from("-o"));
                    out.push(OsString::from(log));
                }
                injected = true;
            }
            end_of_opts = true;
            out.push(raw.clone());
            continue;
        }

        if let Some(s) = raw.to_str() {
            if let Some(long_rest) = s.strip_prefix("--") {
                if let Some((name, val)) = long_rest.split_once('=') {
                    if name == "background" {
                        continue;
                    }
                    if name == "execute" && is_background_exec_directive(val) {
                        continue;
                    }
                    out.push(raw.clone());
                    continue;
                }

                if long_rest == "background" {
                    continue;
                }
                if long_rest == "execute" {
                    if idx < args.len()
                        && args[idx].to_str().is_some_and(is_background_exec_directive)
                    {
                        idx += 1;
                        continue;
                    }
                    out.push(raw.clone());
                    expect_value = true;
                    continue;
                }
                if long_opt_takes_separate_value(long_rest) {
                    expect_value = true;
                }
                out.push(raw.clone());
                continue;
            }

            if s.starts_with('-') && s.len() > 1 {
                let next_is_bg_exec = args
                    .get(idx)
                    .and_then(|a| a.to_str())
                    .is_some_and(is_background_exec_directive);
                let action = filter_short_cluster_for_background(s, next_is_bg_exec);
                if let Some(kept) = action.emitted {
                    out.push(OsString::from(kept));
                }
                if action.skip_next_arg {
                    idx += 1;
                } else if action.expect_next_value {
                    expect_value = true;
                }
                continue;
            }
        }

        out.push(raw.clone());
    }

    if !injected {
        out.push(OsString::from("--no-background"));
        if let Some(log) = inject_logfile {
            out.push(OsString::from("-o"));
            out.push(OsString::from(log));
        }
    }

    out
}

fn is_background_exec_directive(val: &str) -> bool {
    val.split_once('=')
        .is_some_and(|(k, _)| normalize_directive_name(k.trim()) == "background")
}

fn short_opt_takes_value(c: char) -> bool {
    matches!(
        c,
        'O' | 'o'
            | 'a'
            | 'e'
            | 'i'
            | 'P'
            | 'U'
            | 't'
            | 'T'
            | 'Y'
            | 'l'
            | 'A'
            | 'R'
            | 'D'
            | 'I'
            | 'X'
            | 'B'
            | 'w'
            | 'Q'
            | 'n'
    )
}

fn long_opt_takes_separate_value(name: &str) -> bool {
    matches!(
        name,
        "config"
            | "execute"
            | "proxy-user"
            | "proxy-password"
            | "proxy-passwd"
            | "output-document"
            | "directory-prefix"
            | "max-redirect"
            | "jobs"
            | "segments"
            | "http-version"
            | "sha256"
            | "header"
            | "user-agent"
            | "referer"
            | "tries"
            | "timeout"
            | "dns-timeout"
            | "connect-timeout"
            | "read-timeout"
            | "waitretry"
            | "retry-on-http-error"
            | "limit-rate"
            | "load-cookies"
            | "save-cookies"
            | "hsts-file"
            | "local-encoding"
            | "remote-encoding"
            | "user"
            | "password"
            | "passwd"
            | "http-user"
            | "http-password"
            | "http-passwd"
            | "post-data"
            | "post-file"
            | "compression"
            | "ca-certificate"
            | "input-file"
            | "ftp-user"
            | "ftp-password"
            | "ftp-passwd"
            | "level"
            | "cut-dirs"
            | "accept"
            | "reject"
            | "accept-regex"
            | "reject-regex"
            | "regex-type"
            | "domains"
            | "exclude-domains"
            | "follow-tags"
            | "ignore-tags"
            | "include-directories"
            | "exclude-directories"
            | "base"
            | "rejected-log"
            | "warc-file"
            | "warc-header"
            | "warc-max-size"
            | "warc-dedup"
            | "warc-tempdir"
            | "default-page"
            | "restrict-file-names"
            | "backups"
            | "method"
            | "body-data"
            | "body-file"
            | "start-pos"
            | "output-file"
            | "append-output"
            | "progress"
            | "report-speed"
            | "wait"
            | "quota"
            | "bind-address"
            | "prefer-family"
            | "certificate"
            | "certificate-type"
            | "private-key"
            | "private-key-type"
            | "ca-directory"
            | "crl-file"
            | "pinnedpubkey"
            | "secure-protocol"
            | "random-file"
            | "ciphers"
    )
}

struct ShortClusterFilterResult {
    emitted: Option<String>,
    expect_next_value: bool,
    skip_next_arg: bool,
}

fn filter_short_cluster_for_background(
    cluster: &str,
    next_is_bg_exec: bool,
) -> ShortClusterFilterResult {
    let body = cluster.strip_prefix('-').unwrap_or("");
    let mut out = String::from("-");
    let mut chars = body.chars();
    let mut expect_next_value = false;
    let mut skip_next_arg = false;

    while let Some(c) = chars.next() {
        if c == 'b' {
            continue;
        }
        if short_opt_takes_value(c) {
            let rest: String = chars.collect();
            if c == 'e' {
                if !rest.is_empty() {
                    if !is_background_exec_directive(&rest) {
                        out.push('e');
                        out.push_str(&rest);
                    }
                } else if next_is_bg_exec {
                    skip_next_arg = true;
                } else {
                    out.push('e');
                    expect_next_value = true;
                }
            } else {
                out.push(c);
                if rest.is_empty() {
                    expect_next_value = true;
                } else {
                    out.push_str(&rest);
                }
            }
            break;
        }
        out.push(c);
    }

    let emitted = if out == "-" { None } else { Some(out) };
    ShortClusterFilterResult {
        emitted,
        expect_next_value,
        skip_next_arg,
    }
}

fn write_version<W: Write>(stdout: &mut W) -> WgetExitCode {
    let result = writeln!(
        stdout,
        "rwget {VERSION}\nRust rewrite of Wget for {} {} (not an official GNU Wget release).",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    if result.is_ok() {
        WgetExitCode::Ok
    } else {
        WgetExitCode::FileIoError
    }
}

fn write_help<W: Write>(stdout: &mut W) -> WgetExitCode {
    let result = write!(
        stdout,
        "rwget {VERSION}, a non-interactive network retriever (Rust rewrite).\n\
Usage: wget [OPTION]... [URL]...\n\
\n\
Startup:\n\
  -V,  --version                   display the version of rwget and exit\n\
  -h,  --help                      print this help\n\
  -b,  --background                go to background after startup\n\
  -e,  --execute=COMMAND           execute a `.wgetrc'-style command\n\
\n\
Logging, input file, progress, and configuration:\n\
  -o,  --output-file=FILE          log messages to FILE\n\
  -a,  --append-output=FILE        append messages to FILE\n\
  -d,  --debug                     print redacted diagnostic debugging information\n\
  -q,  --quiet                     quiet (no output)\n\
  -v,  --verbose                   be verbose (this is the default)\n\
  -nv, --no-verbose                turn off verboseness, without being quiet\n\
       --progress=TYPE             select progress gauge type (bar[:force], dot[:default|binary|mega|giga])\n\
       --show-progress             display the progress bar in any verbosity mode\n\
       --report-speed=TYPE         output bandwidth as TYPE (bits)\n\
  -i,  --input-file=FILE           download URLs listed in local FILE ('-' reads stdin)\n\
       --config=FILE               specify config file to use\n\
       --no-config                 do not read any config file\n\
\n\
Download, resume, timestamping, retries, timeouts, pacing, and networking:\n\
  -c,  --continue                  resume getting a partially-downloaded file safely\n\
       --start-pos=OFFSET          start downloading from zero-based position OFFSET\n\
  -N,  --timestamping              don't re-retrieve files unless newer than local\n\
       --no-if-modified-since      don't use conditional If-Modified-Since in -N mode\n\
       --no-use-server-timestamps  don't set the local file's timestamp by the one on the server\n\
  -t,  --tries=NUMBER              set number of retries (0/inf = unlimited, default 20)\n\
       --waitretry=SECONDS         linear backoff up to SECONDS between retries (default 10)\n\
       --retry-connrefused         retry even if connection is refused\n\
       --retry-on-http-error=CODES comma-separated HTTP status codes (100-599) to retry\n\
       --jobs=N                    download up to N separate files at once (1-32, default 1)\n\
       --segments=N                fetch one large file as up to N ranges at once (1-16, default 1)\n\
       --sha256=HEX                verify the saved file before replacing anything (once per URL)\n\
  -w,  --wait=SECONDS              wait SECONDS between retrievals\n\
       --random-wait               wait from 0.5*WAIT...1.5*WAIT secs between retrievals\n\
  -Q,  --quota=NUMBER              set retrieval quota to NUMBER bytes (0/inf = unlimited)\n\
  -T,  --timeout=SECONDS           set DNS, connect, and read timeouts to SECONDS\n\
       --dns-timeout=SECONDS       set the DNS lookup timeout to SECONDS (0 disables)\n\
       --connect-timeout=SECONDS   set the connect timeout to SECONDS (0 disables)\n\
       --read-timeout=SECONDS      set the read inactivity timeout to SECONDS (default 900)\n\
       --limit-rate=RATE           limit download rate (bytes/s, suffixes k/m/g/t; 0 disables)\n\
       --bind-address=ADDRESS      bind to ADDRESS (hostname or IP) on local host\n\
       --no-dns-cache              disable caching DNS lookups\n\
  -4,  --inet4-only                connect only to IPv4 addresses\n\
  -6,  --inet6-only                connect only to IPv6 addresses\n\
       --prefer-family=FAMILY      connect first to addresses of specified family (IPv6, IPv4, none)\n\
  -O,  --output-document=FILE      write documents to FILE ('-' writes raw bytes to stdout)\n\
  -nc, --no-clobber                skip downloads that would overwrite existing files\n\
  -P,  --directory-prefix=PREFIX   save files to PREFIX/...\n\
       --default-page=NAME         change the default page name (normally `index.html')\n\
       --trust-server-names        use the name specified by the redirection URL's last component\n\
       --content-disposition       honor the Content-Disposition header when choosing local file names\n\
       --restrict-file-names=OS    restrict chars in file names (unix,windows,nocontrol,ascii,lowercase,uppercase)\n\
       --backups=N                 before writing file X, rotate up to N backup files\n\
       --unlink                    remove file before clobber\n\
       --spider                    don't download anything; probe resource availability\n\
       --user=USER                 set origin auth username (overridden by --http-user/--ftp-user)\n\
       --password=PASS             set origin auth password (overridden by --http-password/--ftp-password)\n\
       --ask-password              prompt for passwords\n\
       --use-askpass[=COMMAND]     specify credential handler for requesting password\n\
       --no-netrc                  don't try to obtain credentials from .netrc / _netrc\n\
       --no-iri                    disable IDNA/IRI domain conversion\n\
\n\
HTTP, cookies, auth, scripting, compression, HSTS, and proxy:\n\
       --http-user=USER            set HTTP/HTTPS origin auth username\n\
       --http-password=PASS        set HTTP/HTTPS origin auth password\n\
       --auth-no-challenge         send HTTP Basic credentials without waiting for 401\n\
       --header=STRING             insert/override/remove HTTP header ('Name: val' or 'Name:')\n\
       --compression=TYPE          content compression: auto, gzip, or none (default none)\n\
       --max-redirect=NUMBER       maximum redirections allowed per page (default 20)\n\
       --no-cache                  disallow server-cached data\n\
       --http-version=VERSION      1.1, auto (HTTPS may use HTTP/2), 2 or 3 (default 1.1)\n\
       --no-http-keep-alive        disable HTTP keep-alive (persistent connections)\n\
       --ignore-length             ignore `Content-Length' header field\n\
       --method=HTTPMethod         use method \"HTTPMethod\" in the header\n\
       --body-data=STRING          send STRING as data (--method MUST be set)\n\
       --body-file=FILE            send contents of FILE (--method MUST be set)\n\
       --post-data=STRING          use POST method; send STRING as request body\n\
       --post-file=FILE            use POST method; send contents of FILE as request body\n\
       --save-headers              save the HTTP headers to file\n\
  -S,  --server-response           print server response\n\
       --content-on-error          output the received content on server errors\n\
       --referer=URL               include 'Referer: URL' header in HTTP request\n\
  -U,  --user-agent=AGENT          identify as AGENT instead of rwget/VERSION (\"\" omits)\n\
       --no-cookies                don't use cookies\n\
       --load-cookies=FILE         load cookies from Netscape FILE before session\n\
       --save-cookies=FILE         save cookies to Netscape FILE after session\n\
       --keep-session-cookies      load and save session (non-permanent) cookies\n\
       --no-hsts                   disable HSTS\n\
       --hsts-file=FILE            override path of HSTS known-hosts cache\n\
       --proxy[=on|off]            explicitly enable or disable proxy use\n\
       --no-proxy                  explicitly turn off proxy\n\
       --proxy-user=USER           set USER as proxy username\n\
       --proxy-password=PASS       set PASS as proxy password\n\
\n\
HTTPS (SSL/TLS) options:\n\
       --secure-protocol=PR        choose secure protocol: auto, PFS, TLSv1_2, TLSv1_3\n\
       --ciphers=STR               set allowed TLS cipher suites (colon-separated)\n\
       --ca-certificate=FILE       load custom PEM CA bundle from FILE\n\
       --ca-directory=DIR          directory where hash/PEM list of CAs is stored\n\
       --crl-file=FILE             file with bundle of CRLs\n\
       --certificate=FILE          client certificate file\n\
       --certificate-type=TYPE     client certificate type, PEM or DER\n\
       --private-key=FILE          private key file\n\
       --private-key-type=TYPE     private key type, PEM or DER\n\
       --pinnedpubkey=FILE/HASHES  public key (PEM/DER) file or `sha256//' hashes to verify peer\n\
       --random-file=FILE          file with random data (compatibility option; OS CSPRNG used)\n\
       --no-check-certificate      skip TLS certificate verification (use with caution)\n\
\n\
WARC/1.0 archiving options:\n\
       --warc-file=FILENAME        save request/response data to a .warc.gz/.warc file\n\
       --warc-header=STRING        insert STRING into the warcinfo record\n\
       --warc-max-size=NUMBER      set maximum size of WARC files to NUMBER\n\
       --warc-cdx                  write CDX index files\n\
       --warc-dedup=FILENAME       do not store records listed in this CDX file\n\
       --no-warc-compression       do not compress WARC files with GZIP\n\
       --no-warc-digests           do not calculate SHA1 digests\n\
       --no-warc-keep-log          do not store the log file in a WARC record\n\
       --warc-tempdir=DIRECTORY    location for temporary files created by the WARC writer\n\
\n\
FTP and FTPS options:\n\
       --ftp-user=USER             set FTP/FTPS login username\n\
       --ftp-password=PASS         set FTP/FTPS login password\n\
       --no-remove-listing         don't remove `.listing' files\n\
       --no-glob                   turn off FTP file name globbing\n\
       --no-passive-ftp            disable the `passive' transfer mode (use PORT/EPRT)\n\
       --preserve-permissions      preserve remote file permissions\n\
       --retr-symlinks             when recursing/globbing, get linked-to files\n\
       --no-retr-symlinks          skip symbolic links in FTP listings\n\
       --ftps-implicit             use implicit FTPS (default port 990)\n\
       --ftps-resume-ssl           resume the SSL/TLS session in the data connection\n\
       --no-ftps-resume-ssl        do not resume the SSL/TLS session in the data connection\n\
       --ftps-clear-data-connection cipher the control channel only (PROT C)\n\
       --ftps-fallback-to-ftp      fall back to FTP if FTPS AUTH TLS is not supported\n\
\n\
Recursive download, directories, conversion, and accept/reject:\n\
  -r,  --recursive                 specify recursive download\n\
  -l,  --level=NUMBER              maximum recursion depth (inf or 0 for infinite, default 5)\n\
  -m,  --mirror                    shortcut for -N -r -l inf --no-remove-listing\n\
  -p,  --page-requisites           get all images, CSS, etc. needed to display HTML page\n\
       --delete-after              delete files locally after downloading them\n\
  -k,  --convert-links             make links in downloaded HTML or CSS point to local files\n\
       --convert-file-only         convert the file part of the URLs only (usually basename)\n\
  -K,  --backup-converted          before converting file X, back up as X.orig\n\
       --strict-comments           turn on strict (SGML) handling of HTML comments\n\
  -E,  --adjust-extension          save HTML/CSS documents with proper extensions\n\
  -F,  --force-html                treat input file (-i) as HTML\n\
  -B,  --base=URL                  resolves HTML input-file links (-i -F) relative to URL\n\
  -nd, --no-directories            don't create directories\n\
  -x,  --force-directories         force creation of directories\n\
  -nH, --no-host-directories       don't create host directories\n\
       --protocol-directories      use protocol name in directories\n\
       --cut-dirs=NUMBER           ignore NUMBER remote directory components\n\
  -A,  --accept=LIST               comma-separated list of accepted extensions/globs\n\
  -R,  --reject=LIST               comma-separated list of rejected extensions/globs\n\
       --accept-regex=REGEX        regex matching accepted URLs\n\
       --reject-regex=REGEX        regex matching rejected URLs\n\
       --regex-type=TYPE           regex type (posix|pcre)\n\
  -D,  --domains=LIST              comma-separated list of accepted domains\n\
       --exclude-domains=LIST      comma-separated list of rejected domains\n\
       --follow-ftp                follow FTP links from HTML documents\n\
       --follow-tags=LIST          comma-separated list of followed HTML tags\n\
       --ignore-tags=LIST          comma-separated list of ignored HTML tags\n\
  -H,  --span-hosts                go to foreign hosts when recursive\n\
  -L,  --relative                  follow relative links only\n\
  -I,  --include-directories=LIST  list of allowed directories\n\
  -X,  --exclude-directories=LIST  list of excluded directories\n\
  -np, --no-parent                 don't ascend to the parent directory\n\
       --ignore-case               ignore case when matching files/directories/regexes\n\
       --https-only                only follow secure HTTPS links\n\
       --rejected-log=FILE         log reasons for URL rejection to FILE\n"
    );
    if result.is_ok() {
        WgetExitCode::Ok
    } else {
        WgetExitCode::FileIoError
    }
}

fn write_usage_hint<W: Write>(stderr: &mut W) -> io::Result<()> {
    write!(
        stderr,
        "Usage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n"
    )
}

fn write_missing_url<W: Write>(stderr: &mut W) -> io::Result<()> {
    writeln!(stderr, "wget: missing URL")?;
    write_usage_hint(stderr)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use crate::error::WgetExitCode;
    use crate::{filter_background_args, run, VERSION};

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn version_flag_prints_rust_identity_and_exits_zero() {
        for flag in ["--version", "-V"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&os_args(&[flag]), &mut out, &mut err);
            assert_eq!(code, WgetExitCode::Ok);
            assert!(err.is_empty());
            let stdout = String::from_utf8(out).expect("utf-8 stdout");
            assert!(stdout.starts_with(&format!("rwget {VERSION}")));
            assert!(stdout.contains("Rust rewrite"));
            assert!(!stdout.starts_with("GNU Wget"));
        }
    }

    #[test]
    fn help_flag_prints_usage_and_exits_zero() {
        for flag in ["--help", "-h"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&os_args(&[flag]), &mut out, &mut err);
            assert_eq!(code, WgetExitCode::Ok);
            assert!(err.is_empty());
            let stdout = String::from_utf8(out).expect("utf-8 stdout");
            assert!(stdout.contains("Usage: wget [OPTION]... [URL]..."));
            assert!(stdout.contains("--version"));
            assert!(stdout.contains("--help"));
            assert!(stdout.contains("--warc-file"));
            assert!(stdout.contains("--pinnedpubkey"));
        }
    }

    #[test]
    fn unknown_flag_writes_stderr_and_exits_parse_error() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(&os_args(&["--no-such-flag"]), &mut out, &mut err);
        assert_eq!(code, WgetExitCode::ParseError);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).expect("utf-8 stderr");
        assert!(stderr.contains("--no-such-flag"));
        assert!(stderr.contains("Usage: wget"));
    }

    #[test]
    fn no_arguments_exits_generic_error_like_c_wget() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(&[], &mut out, &mut err);
        assert_eq!(code, WgetExitCode::GenericError);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).expect("utf-8 stderr");
        assert!(stderr.contains("missing URL"));
    }

    #[test]
    fn unsupported_scheme_fails_before_network_with_protocol_error() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(&os_args(&["gopher://127.0.0.1/1"]), &mut out, &mut err);
        assert_eq!(code, WgetExitCode::ProtocolError);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).expect("utf-8 stderr");
        assert!(stderr.contains("unsupported URL scheme"));
    }

    #[test]
    fn double_dash_treats_following_dash_arg_as_positional() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(&os_args(&["--", "--not an option"]), &mut out, &mut err);
        assert_eq!(code, WgetExitCode::ParseError);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).expect("utf-8 stderr");
        assert!(stderr.contains("invalid URL"), "stderr was: {stderr}");
        assert!(
            !stderr.contains("unrecognized option"),
            "stderr must not treat post-`--` arg as an option: {stderr}"
        );
    }

    #[test]
    fn background_arg_filter_strips_background_flags_and_injects_log() {
        let filtered = filter_background_args(
            &os_args(&[
                "-qb",
                "--background",
                "-e",
                "background=on",
                "-Ooutb.bin",
                "--",
                "http://127.0.0.1/file",
            ]),
            Some("wget-log"),
        );
        assert_eq!(
            filtered,
            os_args(&[
                "-q",
                "-Ooutb.bin",
                "--no-background",
                "-o",
                "wget-log",
                "--",
                "http://127.0.0.1/file",
            ])
        );
    }

    #[test]
    fn background_arg_filter_keeps_separate_values_of_download_extensions() {
        for name in ["--jobs", "--segments", "--http-version", "--sha256"] {
            // The value looks like a flag to drop, so only a known option can protect it.
            let args = os_args(&["-b", name, "-b", "--background", "http://127.0.0.1/file"]);
            assert_eq!(
                filter_background_args(&args, None),
                os_args(&[name, "-b", "http://127.0.0.1/file", "--no-background"])
            );
        }
    }

    #[test]
    fn background_arg_filter_preserves_option_values_equal_to_background_flags() {
        let filtered = filter_background_args(
            &os_args(&[
                "-b",
                "-O",
                "-b",
                "-qbU",
                "--background",
                "--user-agent",
                "-b",
                "--output-document",
                "--background",
                "-be",
                "background=on",
                "--execute",
                "user_agent=-b",
                "-ebackground=on",
                "--execute=background=on",
                "http://127.0.0.1/file",
            ]),
            Some("wget-log.1"),
        );
        assert_eq!(
            filtered,
            os_args(&[
                "-O",
                "-b",
                "-qU",
                "--background",
                "--user-agent",
                "-b",
                "--output-document",
                "--background",
                "--execute",
                "user_agent=-b",
                "http://127.0.0.1/file",
                "--no-background",
                "-o",
                "wget-log.1",
            ])
        );
    }
}
