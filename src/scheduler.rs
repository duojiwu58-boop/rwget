//! `--jobs`: overlapping downloads of independent files within one batch.
//!
//! Only plain HTTP(S) `GET` downloads whose output names are known up front and cannot collide
//! overlap. Every other batch keeps the sequential path, so shared outputs, archives and
//! numbered names stay exactly as they are with `--jobs=1`.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use futures_util::stream::{FuturesUnordered, StreamExt};

use crate::config::{Options, Verbosity};
use crate::download::{download_url_with_session, DownloadControls, SessionState};
use crate::error::{ErrorDetail, ExitStatusTracker, WgetExitCode};
use crate::output::{plan_output, OutputPlan};
use crate::resume::{sidecar_part_path, sidecar_state_path};
use crate::retry::cancelled_error;
use crate::transport::TransportClient;
use crate::url_policy::normalize_target_url;

/// Decides whether `raw_urls` may overlap, explaining once in `log` when `--jobs` was requested
/// but the batch has to stay sequential.
pub(crate) fn can_overlap<W: Write>(
    options: &Options,
    raw_urls: &[OsString],
    cwd: &Path,
    log: &mut W,
) -> bool {
    if options.jobs < 2 || raw_urls.len() < 2 {
        return false;
    }
    let reason = sequential_option(options).or_else(|| sequential_targets(options, raw_urls, cwd));
    if let (Some(reason), true) = (reason, options.verbosity != Verbosity::Quiet) {
        let _ = writeln!(
            log,
            "rwget: --jobs ignored, downloading one file at a time: {reason}."
        );
    }
    reason.is_none()
}

fn sequential_option(options: &Options) -> Option<&'static str> {
    let is_get = options.method.as_deref().unwrap_or("GET") == "GET" && !options.has_request_body();
    [
        (
            options.recursive || options.page_requisites,
            "recursive retrieval follows links in order",
        ),
        (
            options.output_document.is_some(),
            "all URLs share the -O output",
        ),
        (
            options.spider || !is_get,
            "only GET downloads without a request body can overlap",
        ),
        (
            options.convert_links || options.convert_file_only,
            "link conversion is enabled",
        ),
        (options.delete_after, "--delete-after is enabled"),
        (options.warc_file.is_some(), "a WARC archive is written"),
        (
            options.wait.is_some() || options.quota.is_some(),
            "--wait or --quota is set",
        ),
        (
            options.trust_server_names || options.content_disposition || options.adjust_extension,
            "file names depend on server responses",
        ),
    ]
    .into_iter()
    .find_map(|(applies, reason)| applies.then_some(reason))
}

fn sequential_targets(
    options: &Options,
    raw_urls: &[OsString],
    cwd: &Path,
) -> Option<&'static str> {
    let mut names = ClaimedNames::default();
    for raw in raw_urls {
        // Invalid URLs and unusable targets fail on their own without touching other files.
        let Ok(url) = normalize_target_url(raw, options.iri) else {
            continue;
        };
        if !matches!(url.scheme(), "http" | "https") {
            return Some("the batch contains FTP URLs");
        }
        if let Ok(plan) = plan_output(options, &url, cwd) {
            if !names.claim(&plan, options) {
                return Some("some URLs save to the same or related file names");
            }
        }
    }
    names
        .has_file_used_as_directory()
        .then_some("one URL's file is another URL's directory")
}

/// Every path a set of downloads may write, compared the way the file system would.
#[derive(Default)]
struct ClaimedNames {
    files: HashSet<PathBuf>,
    /// Names for which `NAME.1`, `NAME.2`, ... may be created as well.
    numbered: HashSet<PathBuf>,
    /// `NAME` of every claimed file called `NAME.<digits>`.
    bases: HashSet<PathBuf>,
}

impl ClaimedNames {
    /// Returns `false` if `plan` could write a path already claimed by an earlier plan.
    fn claim(&mut self, plan: &OutputPlan, options: &Options) -> bool {
        let (target, may_be_numbered) = match plan {
            OutputPlan::UniqueFile {
                target_dir,
                base_name,
                ..
            } => (target_dir.join(base_name), true),
            OutputPlan::OverwriteFile { target_path, .. }
            | OutputPlan::ResumeFile { target_path, .. } => {
                (target_path.clone(), options.backups > 0)
            }
            OutputPlan::SkipExisting { path, .. } => (path.clone(), false),
            OutputPlan::Discard | OutputPlan::Stdout => return false,
        };
        let mut paths = vec![comparable_path(&target)];
        if matches!(plan, OutputPlan::ResumeFile { .. }) {
            paths.push(comparable_path(&sidecar_part_path(&target)));
            paths.push(comparable_path(&sidecar_state_path(&target)));
        }
        if may_be_numbered {
            if self.bases.contains(&paths[0]) {
                return false;
            }
            self.numbered.insert(paths[0].clone());
        }
        paths.into_iter().all(|path| {
            let base = without_number(&path);
            let is_free = base
                .as_ref()
                .is_none_or(|base| !self.numbered.contains(base));
            self.bases.extend(base);
            is_free && self.files.insert(path)
        })
    }

    fn has_file_used_as_directory(&self) -> bool {
        self.files
            .iter()
            .any(|path| path.ancestors().skip(1).any(|dir| self.files.contains(dir)))
    }
}

fn comparable_path(path: &Path) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(path.to_string_lossy().to_lowercase())
    } else {
        path.to_path_buf()
    }
}

/// `NAME` for a path ending in `NAME.<digits>`.
fn without_number(path: &Path) -> Option<PathBuf> {
    let (base, number) = path.file_name()?.to_str()?.rsplit_once('.')?;
    (!base.is_empty() && !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
        .then(|| path.with_file_name(base))
}

/// Downloads `raw_urls` with at most `options.jobs` transfers at a time, starting them in input
/// order. One failure never stops the others; cancellation stops new transfers and waits for
/// the running ones to save their progress.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_overlapping<W: Write>(
    client: &TransportClient,
    options: &Options,
    raw_urls: &[OsString],
    cwd: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    tracker: &mut ExitStatusTracker,
    log: &mut W,
) {
    let log = Mutex::new(log);
    let controls = &controls.sharing_rate(options);
    let mut waiting = raw_urls.iter().enumerate();
    let mut running = FuturesUnordered::new();
    let mut cancel_reported = false;

    loop {
        while running.len() < options.jobs && !controls.cancel.is_cancelled() {
            let Some((index, raw_url)) = waiting.next() else {
                break;
            };
            let mut task_log = TaskLog::new(&log, index + 1);
            let url = match normalize_target_url(raw_url, options.iri) {
                Ok(url) => url,
                Err(err) => {
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(task_log, "{err}");
                    }
                    tracker.inform(err.exit_code());
                    continue;
                }
            };
            let mut task_session = session.for_task();
            let task_options = options.for_url(index);
            running.push(async move {
                download_url_with_session(
                    client,
                    &task_options,
                    url,
                    cwd,
                    controls,
                    &mut task_session,
                    &mut io::sink(),
                    &mut task_log,
                )
                .await
            });
        }
        match running.next().await {
            Some(Ok(outcome)) => {
                session.total_downloaded_bytes = session
                    .total_downloaded_bytes
                    .saturating_add(outcome.bytes_written);
                tracker.inform(WgetExitCode::Ok);
            }
            Some(Err(err)) => {
                cancel_reported |= err.detail() == ErrorDetail::Cancelled;
                tracker.inform(err.exit_code());
            }
            None => break,
        }
    }

    if controls.cancel.is_cancelled() && !cancel_reported && waiting.len() > 0 {
        let err = cancelled_error();
        if options.verbosity != Verbosity::Quiet {
            let _ = writeln!(log.lock().expect("lock batch log"), "{err}");
        }
        tracker.inform(err.exit_code());
    }
}

/// Labels each complete line with its task number so overlapping downloads stay readable.
struct TaskLog<'a, W: Write> {
    shared: &'a Mutex<W>,
    label: String,
    line: Vec<u8>,
}

impl<'a, W: Write> TaskLog<'a, W> {
    fn new(shared: &'a Mutex<W>, number: usize) -> Self {
        Self {
            shared,
            label: format!("[{number}] "),
            line: Vec::new(),
        }
    }

    fn emit(&mut self) -> io::Result<()> {
        let mut out = self.label.clone().into_bytes();
        out.append(&mut self.line);
        self.shared.lock().expect("lock batch log").write_all(&out)
    }
}

impl<W: Write> Write for TaskLog<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for piece in buf.split_inclusive(|&b| b == b'\n') {
            self.line.extend_from_slice(piece);
            if piece.ends_with(b"\n") {
                self.emit()?;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.shared.lock().expect("lock batch log").flush()
    }
}

impl<W: Write> Drop for TaskLog<'_, W> {
    fn drop(&mut self) {
        if !self.line.is_empty() {
            self.line.push(b'\n');
            let _ = self.emit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::SecretString;

    fn overlaps(options: Options, urls: &[&str]) -> bool {
        let urls: Vec<OsString> = urls.iter().map(OsString::from).collect();
        let options = Options { jobs: 4, ..options };
        let cwd = Path::new(env!("CARGO_MANIFEST_DIR"));
        can_overlap(&options, &urls, cwd, &mut io::sink())
    }

    #[test]
    fn numbered_names_conflict_only_when_one_can_become_the_other() {
        let flat = Options::default;
        assert!(overlaps(flat(), &["http://h/pkg-1.2", "http://h/pkg-1.3"]));
        assert!(!overlaps(flat(), &["http://h/a", "http://h/a.1"]));
        assert!(!overlaps(flat(), &["http://h/a.1", "http://h/a"]));
        assert!(!overlaps(flat(), &["http://h/a.1.7", "http://h/a.1"]));
        assert!(!overlaps(flat(), &["http://h/a", "http://other/a"]));
        assert_eq!(
            overlaps(flat(), &["http://h/A", "http://h/a"]),
            !cfg!(windows)
        );

        let timestamping = Options {
            timestamping: true,
            ..flat()
        };
        assert!(overlaps(
            timestamping.clone(),
            &["http://h/a", "http://h/a.1"]
        ));
        let backups = Options {
            backups: 2,
            ..timestamping
        };
        assert!(!overlaps(backups, &["http://h/a", "http://h/a.1"]));
    }

    #[test]
    fn directory_and_resume_file_names_conflict() {
        let tree = Options {
            dirstruct: true,
            ..Options::default()
        };
        assert!(overlaps(tree.clone(), &["http://h/d/a", "http://h/d/b"]));
        assert!(!overlaps(tree, &["http://h/d/a", "http://h/d"]));

        let resume = Options {
            continue_download: true,
            ..Options::default()
        };
        assert!(overlaps(resume.clone(), &["http://h/a", "http://h/b"]));
        assert!(!overlaps(resume, &["http://h/a.rwget.part", "http://h/a"]));
    }

    #[test]
    fn response_dependent_names_stay_sequential() {
        let urls = &["http://h/a", "http://h/b"];
        assert!(overlaps(Options::default(), urls));
        for options in [
            Options {
                trust_server_names: true,
                ..Options::default()
            },
            Options {
                content_disposition: true,
                ..Options::default()
            },
            Options {
                adjust_extension: true,
                ..Options::default()
            },
        ] {
            assert!(!overlaps(options, urls));
        }
    }

    #[test]
    fn requests_with_a_body_stay_sequential() {
        let urls = &["http://h/a", "http://h/b"];
        let get = Options {
            method: Some("GET".to_string()),
            ..Options::default()
        };
        assert!(overlaps(get.clone(), urls));
        assert!(!overlaps(
            Options {
                body_data: Some(SecretString::new("x")),
                ..get.clone()
            },
            urls
        ));
        assert!(!overlaps(
            Options {
                body_file: Some(PathBuf::from("body")),
                ..get
            },
            urls
        ));
    }

    #[test]
    fn task_log_writes_whole_labelled_lines() {
        let shared = Mutex::new(Vec::new());
        let mut first = TaskLog::new(&shared, 1);
        let mut second = TaskLog::new(&shared, 2);
        write!(first, "sav").unwrap();
        writeln!(second, "one\ntwo").unwrap();
        writeln!(first, "ed").unwrap();
        write!(second, "tail").unwrap();
        drop((first, second));
        assert_eq!(
            String::from_utf8(shared.into_inner().unwrap()).unwrap(),
            "[2] one\n[2] two\n[1] saved\n[2] tail\n"
        );
    }
}
