//! Multi-URL and `-i FILE` / `-i -` batch execution (sequential by default), shared session
//! persistence (cookies + HSTS), multi-URL `-O` concatenation, and exit aggregation.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cli::{InputFile, OutputDocument};
use crate::config::{Options, Verbosity};
use crate::convert::ConversionRegistry;
use crate::download::{
    compute_wait_duration, download_url_with_session, sanitize_start_pos_continue,
    warn_unsupported_non_utf8_encodings, DownloadControls, LogWriter, SessionState,
};
use crate::error::{ErrorDetail, ExitStatusTracker, RwgetError, WgetExitCode};
use crate::html_css::{extract_html_links, HtmlExtractOptions};
use crate::mirror;
use crate::output::{
    plan_output, prune_empty_dirs_up_to, resolve_output_root, OutputPlan, StagedFile,
};
use crate::proxy;
use crate::retry::cancelled_error;
use crate::scheduler;
use crate::segments;
use crate::transport::TransportClient;
use crate::url_policy::{normalize_target_url, normalize_target_url_str};

static BATCH_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Combines positional CLI URLs with sequential lines read from `-i FILE` / `-i -`
/// (CLI URLs first, followed by input-file lines in exact appearance order).
///
/// Missing or unreadable `-i FILE` fails cleanly with [`WgetExitCode::FileIoError`] (3).
pub fn collect_batch_urls(
    cli_urls: &[OsString],
    options: &Options,
    cwd: &Path,
    stdin_override: Option<&[u8]>,
) -> Result<Vec<OsString>, RwgetError> {
    let mut combined = cli_urls.to_vec();

    let Some(input_file) = &options.input_file else {
        return Ok(combined);
    };

    let raw_bytes = match input_file {
        InputFile::Stdin => match stdin_override {
            Some(buf) => buf.to_vec(),
            None => {
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf).map_err(|err| {
                    RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!("rwget: Failed reading URLs from stdin ('-i -'): {err}"),
                    )
                })?;
                buf
            }
        },
        InputFile::File(raw_path) => {
            let effective_cwd = if cwd.as_os_str().is_empty() {
                Path::new(".")
            } else {
                cwd
            };
            let resolved = if raw_path.is_absolute() {
                raw_path.clone()
            } else {
                effective_cwd.join(raw_path)
            };
            fs::read(&resolved).map_err(|err| {
                RwgetError::new(
                    WgetExitCode::FileIoError,
                    format!(
                        "rwget: Cannot read input file '{}': {err}",
                        resolved.display()
                    ),
                )
            })?
        }
    };

    let base_url = match options.base.as_deref() {
        Some(raw_base) if !raw_base.is_empty() => {
            Some(normalize_target_url_str(raw_base, options.iri)?)
        }
        _ => None,
    };

    if options.force_html {
        let extract = extract_html_links(
            &raw_bytes,
            base_url.as_ref(),
            &HtmlExtractOptions {
                strict_comments: options.strict_comments,
                follow_tags: &options.follow_tags,
                ignore_tags: &options.ignore_tags,
            },
        );
        for link in extract.links {
            if !link.ignore_when_downloading {
                combined.push(OsString::from(link.resolved_url.as_str()));
            }
        }
        return Ok(combined);
    }

    let text = String::from_utf8(raw_bytes).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            "rwget: Input URL list is not valid UTF-8",
        )
    })?;

    for (idx, raw_line) in text.lines().enumerate() {
        let line = if idx == 0 {
            raw_line.strip_prefix('\u{FEFF}').unwrap_or(raw_line)
        } else {
            raw_line
        };
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            if let Some(base) = &base_url {
                if let Ok(joined) = base.join(trimmed) {
                    combined.push(OsString::from(joined.as_str()));
                    continue;
                }
            }
            combined.push(OsString::from(trimmed));
        }
    }

    Ok(combined)
}

/// Executes a sequential batch of raw URLs sharing one [`SessionState`] (cookie jar and
/// HSTS cache), aggregating final status via [`ExitStatusTracker`] and preserving all
/// successful downloads even when other URLs in the batch fail.
pub async fn run_batch_with_controls<O, E>(
    client: &TransportClient,
    options: &Options,
    raw_urls: &[OsString],
    cwd: &Path,
    controls: &DownloadControls,
    stdout: &mut O,
    stderr: &mut E,
) -> WgetExitCode
where
    O: Write,
    E: Write,
{
    // Stream all response bodies into a sink. A spider may send only HEAD,
    // and a staged file would attempt to replace the device on commit.
    #[cfg(unix)]
    let (mut sink, mut null_options);
    #[cfg(unix)]
    let (options, mut output): (&Options, &mut dyn Write) = if matches!(&options.output_document, Some(OutputDocument::File(path)) if path == Path::new("/dev/null"))
    {
        null_options = options.clone();
        null_options.output_document = Some(OutputDocument::Stdout);
        sink = io::sink();
        (&null_options, &mut sink)
    } else {
        (options, stdout)
    };
    #[cfg(unix)]
    let stdout = &mut output;
    let batch = run_batch_inner(client, options, raw_urls, cwd, controls, stdout, stderr);
    if options.delete_after || !options.accept.is_empty() || !options.reject.is_empty() {
        crate::output::CREATED_DIRS
            .scope(Default::default(), batch)
            .await
    } else {
        batch.await
    }
}

async fn run_batch_inner<O, E>(
    client: &TransportClient,
    options: &Options,
    raw_urls: &[OsString],
    cwd: &Path,
    controls: &DownloadControls,
    stdout: &mut O,
    stderr: &mut E,
) -> WgetExitCode
where
    O: Write,
    E: Write,
{
    if raw_urls.is_empty() {
        return WgetExitCode::Ok;
    }

    let effective_cwd = if cwd.as_os_str().is_empty() {
        Path::new(".")
    } else {
        cwd
    };

    let mut log = match LogWriter::open(options, effective_cwd, stderr) {
        Ok(l) => l,
        Err(err) => {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            return err.exit_code();
        }
    };
    let effective_options = sanitize_start_pos_continue(options, &mut log);
    let options = effective_options.as_ref();
    warn_unsupported_non_utf8_encodings(options, &mut log);

    if options.debug && options.verbosity != Verbosity::Quiet {
        let _ = writeln!(
            log,
            "DEBUG: tls check_certificate={} protocol={:?} pinned={} crl={} client_cert={}",
            options.check_certificate,
            options.secure_protocol,
            options.pinnedpubkey.is_some(),
            options.crl_file.is_some(),
            options.certificate.is_some()
        );
        if options.random_file.is_some() {
            let _ = writeln!(
                log,
                "DEBUG: --random-file noted; modern OS CSPRNG (ring::rand::SystemRandom) is always used"
            );
        }
    }

    // Single-URL fast path: validate target URL and initial proxy route before opening files
    // or creating session state, matching existing single-URL fail-fast behavior.
    if raw_urls.len() == 1 {
        let parsed = match normalize_target_url(&raw_urls[0], options.iri) {
            Ok(u) => u,
            Err(err) => {
                if options.verbosity != Verbosity::Quiet {
                    let _ = writeln!(log, "{err}");
                }
                return err.exit_code();
            }
        };
        if let Err(err) = proxy::route_for(&parsed, options) {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(log, "{err}");
            }
            return err.exit_code();
        }
    }

    let mut tracker = ExitStatusTracker::new();
    let mut session = match SessionState::try_from_options(
        options,
        effective_cwd,
        controls.wall_clock.now(),
        &mut log,
    ) {
        Ok(s) => s,
        Err(err) => {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(log, "{err}");
            }
            return err.exit_code();
        }
    };

    segments::explain_single_stream(options, raw_urls, &mut log);
    let overlapping = scheduler::can_overlap(options, raw_urls, effective_cwd, &mut log);
    if options.recursive || options.page_requisites {
        Box::pin(mirror::run_recursive_batch(
            client,
            options,
            raw_urls,
            effective_cwd,
            controls,
            &mut session,
            &mut tracker,
            stdout,
            &mut log,
        ))
        .await;
    } else {
        // Multi-URL `-O FILE` concatenation: stage each URL safely and append completed bodies
        // sequentially into one atomic sibling `StagedFile`. Skip for `--spider` and
        // `--method=HEAD`, which never produce output files.
        let is_head_method = options
            .method
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("HEAD"));
        let multi_url_output_file = raw_urls.len() > 1
            && !options.spider
            && !is_head_method
            && matches!(options.output_document, Some(OutputDocument::File(_)));

        if multi_url_output_file {
            Box::pin(run_multi_url_concat_file(
                client,
                options,
                raw_urls,
                effective_cwd,
                controls,
                &mut session,
                &mut tracker,
                stdout,
                &mut log,
            ))
            .await;
        } else if overlapping {
            scheduler::run_overlapping(
                client,
                options,
                raw_urls,
                effective_cwd,
                controls,
                &mut session,
                &mut tracker,
                &mut log,
            )
            .await;
        } else {
            let mut conversion = ConversionRegistry::new();
            let output_root = resolve_output_root(options, effective_cwd)
                .ok()
                .map(|(root, _)| root);

            for (idx, raw_url) in raw_urls.iter().enumerate() {
                if controls.cancel.is_cancelled() {
                    let err = cancelled_error();
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(log, "{err}");
                    }
                    tracker.inform(err.exit_code());
                    break;
                }

                if session.quota_exceeded(options) {
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(
                            log,
                            "Download quota of {} bytes EXCEEDED!",
                            options.quota.unwrap_or(0)
                        );
                    }
                    break;
                }

                if idx > 0 {
                    if let Some(base_wait) = options.wait {
                        let dur = compute_wait_duration(base_wait, options.random_wait);
                        if !controls.clock.sleep(dur, &controls.cancel).await {
                            let err = cancelled_error();
                            if options.verbosity != Verbosity::Quiet {
                                let _ = writeln!(log, "{err}");
                            }
                            tracker.inform(err.exit_code());
                            break;
                        }
                    }
                }

                let parsed_url = match normalize_target_url(raw_url, options.iri) {
                    Ok(u) => u,
                    Err(err) => {
                        if options.verbosity != Verbosity::Quiet {
                            let _ = writeln!(log, "{err}");
                        }
                        tracker.inform(err.exit_code());
                        continue;
                    }
                };

                match download_url_with_session(
                    client,
                    &options.for_url(idx),
                    parsed_url,
                    effective_cwd,
                    controls,
                    &mut session,
                    stdout,
                    &mut log,
                )
                .await
                {
                    Ok(outcome) => {
                        session.total_downloaded_bytes = session
                            .total_downloaded_bytes
                            .saturating_add(outcome.bytes_written);
                        tracker.inform(WgetExitCode::Ok);
                        if let Some(saved_path) = outcome.saved_path {
                            if options.delete_after {
                                if !outcome.skipped_existing {
                                    let _ = fs::remove_file(&saved_path);
                                    if options.output_document.is_none() {
                                        if let Some(root) = &output_root {
                                            prune_empty_dirs_up_to(&saved_path, root);
                                        }
                                    }
                                }
                            } else if options.convert_links || options.convert_file_only {
                                let is_css = outcome.content_type.as_deref() == Some("text/css");
                                let is_html = matches!(
                                    outcome.content_type.as_deref(),
                                    Some("text/html" | "application/xhtml+xml")
                                );
                                conversion.register_download(
                                    &[&outcome.initial_url, &outcome.final_url],
                                    saved_path,
                                    outcome.final_url.clone(),
                                    is_html,
                                    is_css,
                                );
                            }
                        }
                    }
                    Err(err) => {
                        let is_cancelled = err.detail() == ErrorDetail::Cancelled;
                        tracker.inform(err.exit_code());
                        if is_cancelled {
                            break;
                        }
                    }
                }
            }

            if (options.convert_links || options.convert_file_only)
                && !options.spider
                && !options.delete_after
            {
                if let Err(err) = conversion.convert_all_links(options, &mut log) {
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(log, "{err}");
                    }
                    tracker.inform(err.exit_code());
                }
            }
        }
    }

    // Always persist `--save-cookies`, dirty HSTS cache, and WARC session metadata at batch
    // completion even if individual URLs failed during the batch.
    let warc_log_bytes = log.finish();
    if let Err(err) = session.finish(
        options,
        effective_cwd,
        controls.wall_clock.now(),
        warc_log_bytes.as_deref(),
    ) {
        if options.verbosity != Verbosity::Quiet {
            let _ = writeln!(stderr, "{err}");
        }
        tracker.inform(err.exit_code());
    }

    tracker.finish()
}

#[allow(clippy::too_many_arguments)]
async fn run_multi_url_concat_file<O, E>(
    client: &TransportClient,
    options: &Options,
    raw_urls: &[OsString],
    effective_cwd: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    tracker: &mut ExitStatusTracker,
    stdout: &mut O,
    stderr: &mut E,
) where
    O: Write,
    E: Write,
{
    let dummy_url = url::Url::parse("http://localhost/").expect("valid dummy url");
    let plan = match plan_output(options, &dummy_url, effective_cwd) {
        Ok(plan) => plan,
        Err(err) => {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            tracker.inform(err.exit_code());
            return;
        }
    };

    let (target_path, target_dir) = match plan {
        OutputPlan::SkipExisting { display_name, .. } => {
            if options.verbosity == Verbosity::Verbose {
                let _ = writeln!(
                    stderr,
                    "File '{display_name}' already there; not retrieving."
                );
            }
            tracker.inform(WgetExitCode::Ok);
            return;
        }
        OutputPlan::OverwriteFile {
            target_path,
            target_dir,
            ..
        }
        | OutputPlan::ResumeFile {
            target_path,
            target_dir,
            ..
        } => (target_path, target_dir),
        _ => unreachable!("multi-URL -O FILE must resolve to a file plan"),
    };

    let mut combined_staged = match StagedFile::open(&target_dir, false) {
        Ok(s) => s,
        Err(err) => {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            tracker.inform(err.exit_code());
            return;
        }
    };

    let mut succeeded_count: usize = 0;

    for (idx, raw_url) in raw_urls.iter().enumerate() {
        if controls.cancel.is_cancelled() {
            let err = cancelled_error();
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            tracker.inform(err.exit_code());
            break;
        }

        if session.quota_exceeded(options) {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(
                    stderr,
                    "Download quota of {} bytes EXCEEDED!",
                    options.quota.unwrap_or(0)
                );
            }
            break;
        }

        if idx > 0 {
            if let Some(base_wait) = options.wait {
                let dur = compute_wait_duration(base_wait, options.random_wait);
                if !controls.clock.sleep(dur, &controls.cancel).await {
                    let err = cancelled_error();
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(stderr, "{err}");
                    }
                    tracker.inform(err.exit_code());
                    break;
                }
            }
        }

        let parsed_url = match normalize_target_url(raw_url, options.iri) {
            Ok(u) => u,
            Err(err) => {
                if options.verbosity != Verbosity::Quiet {
                    let _ = writeln!(stderr, "{err}");
                }
                tracker.inform(err.exit_code());
                continue;
            }
        };

        let part_guard = match BatchPartTarget::allocate(&target_dir) {
            Ok(g) => g,
            Err(err) => {
                if options.verbosity != Verbosity::Quiet {
                    let _ = writeln!(stderr, "{err}");
                }
                tracker.inform(err.exit_code());
                break;
            }
        };

        let mut per_url_opts = options.clone();
        per_url_opts.output_document = Some(OutputDocument::File(part_guard.path().to_path_buf()));
        per_url_opts.no_clobber = false;
        per_url_opts.continue_download = false;
        per_url_opts.backups = 0;
        per_url_opts.unlink = false;
        per_url_opts.delete_after = false;
        per_url_opts.segments = 1;

        match download_url_with_session(
            client,
            &per_url_opts,
            parsed_url,
            effective_cwd,
            controls,
            session,
            stdout,
            stderr,
        )
        .await
        {
            Ok(outcome) => {
                session.total_downloaded_bytes = session
                    .total_downloaded_bytes
                    .saturating_add(outcome.bytes_written);
                tracker.inform(WgetExitCode::Ok);
                if outcome.skipped_existing || outcome.saved_path.is_none() {
                    // Bodiless responses (`HEAD`, `204`, `304`) or skipped targets produce
                    // no part file; do not open `part_guard.path()` or commit an empty `-O`.
                    continue;
                }
                let src_path = outcome
                    .saved_path
                    .as_deref()
                    .unwrap_or_else(|| part_guard.path());
                let copy_res = File::open(src_path)
                    .and_then(|mut src| io::copy(&mut src, &mut combined_staged));
                match copy_res {
                    Ok(_) => {
                        succeeded_count += 1;
                    }
                    Err(io_err) => {
                        let err = RwgetError::new(
                            WgetExitCode::FileIoError,
                            format!(
                                "rwget: Failed appending to combined output '{}': {io_err}",
                                target_path.display()
                            ),
                        );
                        if options.verbosity != Verbosity::Quiet {
                            let _ = writeln!(stderr, "{err}");
                        }
                        tracker.inform(err.exit_code());
                        break;
                    }
                }
            }
            Err(err) => {
                let is_cancelled = err.detail() == ErrorDetail::Cancelled;
                tracker.inform(err.exit_code());
                if is_cancelled {
                    break;
                }
            }
        }
    }

    if succeeded_count > 0 {
        if let Err(err) = combined_staged.commit_replace_with_options(
            &target_path,
            options.backups,
            options.unlink,
            None,
        ) {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            tracker.inform(err.exit_code());
        } else if options.delete_after {
            let _ = fs::remove_file(&target_path);
        }
    }
    // If zero URLs succeeded, dropping `combined_staged` cleans up the temp file and
    // preserves any pre-existing `target_path` untouched.
}

/// Exclusive sibling temporary file target for one URL in a multi-URL `-O FILE` batch.
/// Always removed on drop.
struct BatchPartTarget {
    path: PathBuf,
}

impl BatchPartTarget {
    fn allocate(target_dir: &Path) -> Result<Self, RwgetError> {
        let pid = std::process::id();
        let seq = BATCH_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        for attempt in 0..1024u32 {
            let path = target_dir.join(format!(".rwget.batch.{pid}.{seq}.{attempt}"));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    drop(file);
                    return Ok(Self { path });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(RwgetError::new(
                        WgetExitCode::FileIoError,
                        format!(
                            "rwget: Cannot create temporary batch file in '{}': {err}",
                            target_dir.display()
                        ),
                    ));
                }
            }
        }
        Err(RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Failed to allocate temporary batch file in '{}'",
                target_dir.display()
            ),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BatchPartTarget {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::collect_batch_urls;
    use crate::cli::InputFile;
    use crate::config::Options;
    use crate::error::WgetExitCode;

    #[test]
    fn collect_batch_urls_combines_cli_and_stdin_in_order_and_trims_blanks() {
        let cli = vec![OsString::from("http://first.invalid/a")];
        let opts = Options {
            input_file: Some(InputFile::Stdin),
            ..Options::default()
        };
        let stdin = b"\xEF\xBB\xBF\r\n  http://second.invalid/b  \r\n\nhttp://third.invalid/c\n";
        let urls = collect_batch_urls(&cli, &opts, Path::new("."), Some(stdin)).unwrap();
        assert_eq!(
            urls,
            vec![
                OsString::from("http://first.invalid/a"),
                OsString::from("http://second.invalid/b"),
                OsString::from("http://third.invalid/c"),
            ]
        );
    }

    #[test]
    fn collect_batch_urls_returns_file_io_error_on_missing_input_file() {
        let opts = Options {
            input_file: Some(InputFile::File(
                Path::new("definitely_missing_input_list_12345.txt").to_path_buf(),
            )),
            ..Options::default()
        };
        let err = collect_batch_urls(&[], &opts, Path::new("."), None).unwrap_err();
        assert_eq!(err.exit_code(), WgetExitCode::FileIoError);
    }
}
