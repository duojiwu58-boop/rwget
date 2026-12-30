//! Breadth-first recursive HTTP/HTTPS & FTP/FTPS retrieval engine aligned with
//! GNU Wget 1.20.3 (`src/recur.c::retrieve_tree` and `src/ftp.c::ftp_retrieve_dirs`).
//!
//! Responsibilities:
//! - BFS `VecDeque` crawl queue with canonical URL blacklist (stripping `#fragment`)
//!   guaranteeing termination on cyclic link graphs.
//! - Full `download_child` filter pipeline with structured [`RejectReason`] and optional
//!   tab-separated `--rejected-log=FILE` output.
//! - Depth limiting (`-l` / `--level`, `-m` infinite) plus `-p` (`--page-requisites`)
//!   inline-asset allowance at leaf depths (`depth == reclevel` and `depth == reclevel + 1`).
//! - `robots.txt` per-origin caching (`src/robots.rs`) and `<meta name="robots" content="nofollow">`.
//! - Redirect handling (`descend_redirect`) with pre- and post-redirect URL registration.
//! - `--delete-after` and zero-disk-footprint recursive `--spider`.
//! - Recursive FTP/FTPS directory traversal via `src/ftp.rs` helpers.
//! - Post-session offline link conversion via `src/convert.rs::ConversionRegistry`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use regex::Regex;
use url::Url;

use crate::config::{compile_url_regex, Options, Verbosity};
use crate::convert::{canonical_url_key, ConversionRegistry};
use crate::download::{
    compute_wait_duration, download_url_with_session, fetch_url_bytes_with_session,
    sanitize_url_for_log, DownloadControls, SessionState,
};
use crate::error::{ErrorDetail, ExitStatusTracker, RwgetError, WgetExitCode};
use crate::ftp::{self, FtpListingHint};
use crate::ftp_ls::{has_glob_wildcard, parse_listing_at, FtpEntryType};
use crate::html_css::{
    extract_css_links, extract_html_links, ExtractedLink, HtmlExtractOptions, LinkSpanKind,
    QuoteStyle,
};
use crate::output::{
    display_path_relative, existing_target_metadata, plan_output, prune_empty_dirs_up_to,
    resolve_output_root, OutputPlan,
};
use crate::proxy::{self, ProxyRoute};
use crate::retry::{cancelled_error, system_time_to_unix_secs};
use crate::robots::RobotsCache;
use crate::transport::TransportClient;
use crate::url_policy::normalize_target_url;

/// Structured rejection reason matching GNU Wget `reject_reason` (`src/recur.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    Success,
    Blacklist,
    NotHttps,
    NonHttp,
    Absolute,
    Domain,
    Parent,
    DirList,
    Regex,
    AcceptReject,
    SpannedHost,
    Robots,
}

impl RejectReason {
    /// Tab-separated log label matching C Wget `write_reject_log_reason`.
    pub const fn log_label(self) -> &'static str {
        match self {
            Self::Success => "SUCCESS",
            Self::Blacklist => "BLACKLIST",
            Self::NotHttps => "NOTHTTPS",
            Self::NonHttp => "NONHTTP",
            Self::Absolute => "ABSOLUTE",
            Self::Domain => "DOMAIN",
            Self::Parent => "PARENT",
            Self::DirList => "LIST",
            Self::Regex => "REGEX",
            Self::AcceptReject => "RULES",
            Self::SpannedHost => "SPANNEDHOST",
            Self::Robots => "ROBOTS",
        }
    }
}

struct CompiledRegexFilters {
    accept: Option<Regex>,
    reject: Option<Regex>,
}

impl CompiledRegexFilters {
    fn from_options(options: &Options) -> Result<Self, RwgetError> {
        let accept = match options.accept_regex.as_deref() {
            Some(pat) => Some(compile_url_regex(
                "--accept-regex",
                pat,
                options.ignore_case,
            )?),
            None => None,
        };
        let reject = match options.reject_regex.as_deref() {
            Some(pat) => Some(compile_url_regex(
                "--reject-regex",
                pat,
                options.ignore_case,
            )?),
            None => None,
        };
        Ok(Self { accept, reject })
    }

    fn accepts_url(&self, url_str: &str) -> bool {
        if let Some(re) = &self.accept {
            if !re.is_match(url_str) {
                return false;
            }
        }
        if let Some(re) = &self.reject {
            if re.is_match(url_str) {
                return false;
            }
        }
        true
    }
}

struct RejectedLogWriter {
    writer: BufWriter<File>,
}

impl RejectedLogWriter {
    fn open(path: &Path) -> Result<Self, RwgetError> {
        let file = File::create(path).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Cannot open --rejected-log '{}': {err}",
                    path.display()
                ),
            )
        })?;
        let mut writer = BufWriter::new(file);
        writeln!(
            writer,
            "REASON\tU_URL\tU_SCHEME\tU_HOST\tU_PORT\tU_PATH\tU_PARAMS\tU_QUERY\tU_FRAGMENT\t\
             P_URL\tP_SCHEME\tP_HOST\tP_PORT\tP_PATH\tP_PARAMS\tP_QUERY\tP_FRAGMENT"
        )
        .map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Failed writing --rejected-log header '{}': {err}",
                    path.display()
                ),
            )
        })?;
        Ok(Self { writer })
    }

    fn write_rejection(
        &mut self,
        reason: RejectReason,
        url: &Url,
        parent: &Url,
        options: &Options,
    ) {
        let _ = write!(self.writer, "{}\t", reason.log_label());
        write_log_url(&mut self.writer, url, options);
        let _ = write!(self.writer, "\t");
        write_log_url(&mut self.writer, parent, options);
        let _ = writeln!(self.writer);
    }

    fn flush(&mut self) {
        let _ = self.writer.flush();
    }
}

fn write_log_url<W: Write>(w: &mut W, url: &Url, options: &Options) {
    let safe_url = sanitize_url_for_log(url).replace(['\t', '\r', '\n'], " ");
    let scheme_label = match url.scheme() {
        "http" => "SCHEME_HTTP",
        "https" => "SCHEME_HTTPS",
        "ftp" => "SCHEME_FTP",
        "ftps" => "SCHEME_FTPS",
        _ => "SCHEME_INVALID",
    };
    let host = url.host_str().unwrap_or("");
    let port = effective_port(url, options);
    let path = url.path().strip_prefix('/').unwrap_or(url.path());
    let query = url.query().unwrap_or("");
    let fragment = url.fragment().unwrap_or("");
    let _ = write!(
        w,
        "{safe_url}\t{scheme_label}\t{host}\t{port}\t{path}\t\t{query}\t{fragment}"
    );
}

/// Returns the effective TCP port for `url`, handling non-special `"ftps"`
/// (`990` when `options.ftps_implicit` is set, otherwise `21`).
fn effective_port(url: &Url, options: &Options) -> u16 {
    if let Some(port) = url.port() {
        return port;
    }
    match url.scheme() {
        "http" => 80,
        "https" => 443,
        "ftp" => 21,
        "ftps" => {
            if options.ftps_implicit {
                990
            } else {
                21
            }
        }
        _ => url.port_or_known_default().unwrap_or(0),
    }
}

#[derive(Debug, Clone)]
struct QueueItem {
    url: Url,
    referer: Option<String>,
    depth: u32,
    html_allowed: bool,
    css_allowed: bool,
}

#[derive(Debug, Clone)]
struct DownloadedMeta {
    local_path: PathBuf,
    is_html: bool,
    is_css: bool,
}

/// Runs a recursive / page-requisites crawl session across all `raw_urls`, sharing one
/// [`SessionState`], [`RobotsCache`], and [`ConversionRegistry`].
#[allow(clippy::too_many_arguments)]
pub async fn run_recursive_batch<O, E>(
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
    let regex_filters = match CompiledRegexFilters::from_options(options) {
        Ok(f) => f,
        Err(err) => {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            tracker.inform(err.exit_code());
            return;
        }
    };

    let output_root = match resolve_output_root(options, effective_cwd) {
        Ok((root, _)) => root,
        Err(err) => {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            tracker.inform(err.exit_code());
            return;
        }
    };

    let mut rejected_log = match &options.rejected_log {
        Some(raw_path) => {
            let resolved = if raw_path.is_absolute() || effective_cwd.as_os_str().is_empty() {
                raw_path.clone()
            } else {
                effective_cwd.join(raw_path)
            };
            match RejectedLogWriter::open(&resolved) {
                Ok(w) => Some(w),
                Err(err) => {
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(stderr, "{err}");
                    }
                    tracker.inform(err.exit_code());
                    None
                }
            }
        }
        None => None,
    };

    let mut robots_cache = RobotsCache::new();
    let mut conversion = ConversionRegistry::new();
    let mut downloaded_meta: HashMap<String, DownloadedMeta> = HashMap::new();

    for raw_url in raw_urls {
        if controls.cancel.is_cancelled() {
            let err = cancelled_error();
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            tracker.inform(err.exit_code());
            break;
        }

        let start_url = match normalize_target_url(raw_url, options.iri) {
            Ok(u) => u,
            Err(err) => {
                if options.verbosity != Verbosity::Quiet {
                    let _ = writeln!(stderr, "{err}");
                }
                tracker.inform(err.exit_code());
                continue;
            }
        };

        retrieve_tree(
            client,
            options,
            &start_url,
            effective_cwd,
            &output_root,
            controls,
            session,
            &regex_filters,
            &mut robots_cache,
            &mut conversion,
            &mut downloaded_meta,
            &mut rejected_log,
            tracker,
            stdout,
            stderr,
        )
        .await;
    }

    if let Some(log) = rejected_log.as_mut() {
        log.flush();
    }

    if (options.convert_links || options.convert_file_only)
        && !options.spider
        && !options.delete_after
    {
        if let Err(err) = conversion.convert_all_links(options, stderr) {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            tracker.inform(err.exit_code());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn retrieve_tree<O, E>(
    client: &TransportClient,
    options: &Options,
    start_url: &Url,
    effective_cwd: &Path,
    output_root: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    regex_filters: &CompiledRegexFilters,
    robots_cache: &mut RobotsCache,
    conversion: &mut ConversionRegistry,
    downloaded_meta: &mut HashMap<String, DownloadedMeta>,
    rejected_log: &mut Option<RejectedLogWriter>,
    tracker: &mut ExitStatusTracker,
    stdout: &mut O,
    stderr: &mut E,
) where
    O: Write,
    E: Write,
{
    // Match GNU Wget `src/main.c:2140-2162`: when starting a recursive crawl on an `ftp://` or
    // `ftps://` URL routed through an HTTP proxy, crawl the proxy's HTML directory listings
    // through the HTTP recursive path with `follow_ftp = true`.
    let tree_options_owned: Option<Options> = if matches!(start_url.scheme(), "ftp" | "ftps")
        && matches!(
            proxy::route_for(start_url, options),
            Ok(ProxyRoute::Http(_))
        )
        && !options.follow_ftp
    {
        let mut adjusted = options.clone();
        adjusted.follow_ftp = true;
        Some(adjusted)
    } else {
        None
    };
    let options = tree_options_owned.as_ref().unwrap_or(options);

    let mut queue: VecDeque<QueueItem> = VecDeque::new();
    let mut blacklist: HashSet<String> = HashSet::new();

    blacklist.insert(canonical_url_key(start_url));
    queue.push_back(QueueItem {
        url: start_url.clone(),
        referer: options.referer.clone(),
        depth: 0,
        html_allowed: true,
        css_allowed: false,
    });

    let mut first_request = true;

    while let Some(item) = queue.pop_front() {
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

        if !first_request {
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
        first_request = false;

        // Branch A: FTP / FTPS recursive directory traversal or single file fetch.
        // Always gate through `proxy::route_for` FIRST:
        // - `ProxyRoute::Direct`: native FTP LIST / RETR handler.
        // - `ProxyRoute::Http(_)`: fall through to Branch B (HTTP recursive crawl of the
        //   HTTP proxy's HTML directory listings — NEVER connect directly to FTP origin!).
        // - `Err(err)` / `ProxyRoute::Socks5`: fail immediately with exit 8 (zero DNS/TCP).
        if matches!(item.url.scheme(), "ftp" | "ftps") {
            match proxy::route_for(&item.url, options) {
                Ok(ProxyRoute::Direct) => {
                    let cancelled = Box::pin(handle_ftp_queue_item(
                        client,
                        options,
                        &item,
                        start_url,
                        effective_cwd,
                        output_root,
                        controls,
                        session,
                        regex_filters,
                        conversion,
                        &mut blacklist,
                        &mut queue,
                        rejected_log,
                        tracker,
                        stdout,
                        stderr,
                    ))
                    .await;
                    if cancelled {
                        break;
                    }
                    continue;
                }
                Ok(ProxyRoute::Http(_)) => {
                    // Proceed into Branch B so `download_url_with_session` fetches through
                    // the HTTP proxy and harvests links from proxy-generated HTML listings.
                }
                Ok(ProxyRoute::Socks5 { endpoint, .. }) => {
                    let err = RwgetError::new(
                        WgetExitCode::ServerError,
                        format!(
                            "rwget: Error in proxy URL {endpoint}: SOCKS5 proxy is only supported for HTTP and HTTPS."
                        ),
                    );
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(stderr, "{err}");
                    }
                    tracker.inform(err.exit_code());
                    continue;
                }
                Err(err) => {
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(stderr, "{err}");
                    }
                    tracker.inform(err.exit_code());
                    continue;
                }
            }
        }

        // Branch B: HTTP / HTTPS BFS crawl.
        let key = canonical_url_key(&item.url);
        let depth_allows_all = options.reclevel.is_none_or(|max| item.depth < max);
        let dash_p_leaf_html = !depth_allows_all
            && options.page_requisites
            && options
                .reclevel
                .is_some_and(|max| item.depth == max || item.depth == max.saturating_add(1));
        let will_descend_at_depth = depth_allows_all || dash_p_leaf_html;

        let mut descend = false;
        let mut is_css = false;
        let mut doc_bytes: Option<Vec<u8>> = None;
        let mut effective_url = item.url.clone();
        let mut saved_path_for_cleanup: Option<PathBuf> = None;
        let mut handled_from_cache = false;

        if !options.spider {
            if let Some(meta) = downloaded_meta.get(&key).cloned() {
                if meta.local_path.is_file() {
                    if (item.css_allowed && meta.is_css) || (item.html_allowed && meta.is_html) {
                        descend = true;
                        is_css = item.css_allowed && meta.is_css;
                        if will_descend_at_depth {
                            doc_bytes = fs::read(&meta.local_path).ok();
                        }
                    }
                    handled_from_cache = true;
                }
            }
        }

        if !handled_from_cache {
            if options.spider {
                // Recursive `--spider`: probe existence via HEAD (or GET fallback), then
                // fetch HTML/CSS body strictly in memory if we need to descend — leaving
                // ZERO files or directories on disk!
                let mut probe_opts = options.clone();
                probe_opts.referer = item.referer.clone();
                if item.depth > 0 {
                    probe_opts.post_data = None;
                    probe_opts.post_file = None;
                }

                match download_url_with_session(
                    client,
                    &probe_opts,
                    item.url.clone(),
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
                        effective_url = outcome.final_url.clone();
                        let detected_css = is_css_content_type(outcome.content_type.as_deref())
                            || item.css_allowed;
                        let detected_html = item.html_allowed
                            && !detected_css
                            && is_html_content_type(outcome.content_type.as_deref());

                        if detected_css || detected_html {
                            descend = true;
                            is_css = detected_css;
                        }

                        if descend && outcome.redirects_followed > 0 {
                            match check_descend_redirect(
                                client,
                                options,
                                &outcome.final_url,
                                &outcome.initial_url,
                                item.depth,
                                start_url,
                                &mut blacklist,
                                regex_filters,
                                robots_cache,
                                effective_cwd,
                                controls,
                                session,
                                stdout,
                                stderr,
                            )
                            .await
                            {
                                Ok(r) if r != RejectReason::Success => {
                                    if let Some(log) = rejected_log.as_mut() {
                                        log.write_rejection(
                                            r,
                                            &outcome.final_url,
                                            start_url,
                                            options,
                                        );
                                    }
                                    descend = false;
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    let is_cancelled = err.is_cancelled();
                                    tracker.inform(err.exit_code());
                                    if is_cancelled {
                                        break;
                                    }
                                    descend = false;
                                }
                            }
                        }

                        if descend && will_descend_at_depth {
                            match fetch_url_bytes_with_session(
                                client,
                                &probe_opts,
                                outcome.final_url.clone(),
                                effective_cwd,
                                controls,
                                session,
                                stderr,
                            )
                            .await
                            {
                                Ok(mem) => {
                                    effective_url = mem.final_url;
                                    doc_bytes = Some(mem.body);
                                }
                                Err(err) => {
                                    let is_cancelled = err.detail() == ErrorDetail::Cancelled;
                                    if is_cancelled || err.exit_code() == WgetExitCode::FileIoError
                                    {
                                        tracker.inform(err.exit_code());
                                    }
                                    if is_cancelled {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let is_cancelled = err.detail() == ErrorDetail::Cancelled;
                        tracker.inform(err.exit_code());
                        if is_cancelled {
                            break;
                        }
                        continue;
                    }
                }
            } else {
                let mut req_opts = options.clone();
                req_opts.referer = item.referer.clone();
                if item.depth > 0 {
                    req_opts.post_data = None;
                    req_opts.post_file = None;
                }

                match Box::pin(download_url_with_session(
                    client,
                    &req_opts,
                    item.url.clone(),
                    effective_cwd,
                    controls,
                    session,
                    stdout,
                    stderr,
                ))
                .await
                {
                    Ok(outcome) => {
                        session.total_downloaded_bytes = session
                            .total_downloaded_bytes
                            .saturating_add(outcome.bytes_written);
                        tracker.inform(WgetExitCode::Ok);
                        effective_url = outcome.final_url.clone();

                        if let Some(saved_path) = outcome.saved_path.clone() {
                            let detected_css = is_css_media(
                                outcome.content_type.as_deref(),
                                Some(&saved_path),
                                outcome.skipped_existing,
                            ) || item.css_allowed;
                            let detected_html = item.html_allowed
                                && !detected_css
                                && is_html_media(
                                    outcome.content_type.as_deref(),
                                    Some(&saved_path),
                                    outcome.skipped_existing,
                                );

                            if detected_css || detected_html {
                                descend = true;
                                is_css = detected_css;
                            }

                            let meta = DownloadedMeta {
                                local_path: saved_path.clone(),
                                is_html: detected_html,
                                is_css: detected_css,
                            };
                            downloaded_meta
                                .insert(canonical_url_key(&outcome.initial_url), meta.clone());
                            downloaded_meta.insert(canonical_url_key(&outcome.final_url), meta);

                            conversion.register_download(
                                &[&outcome.initial_url, &outcome.final_url],
                                saved_path.clone(),
                                outcome.final_url.clone(),
                                detected_html,
                                detected_css,
                            );

                            if descend && outcome.redirects_followed > 0 {
                                match check_descend_redirect(
                                    client,
                                    options,
                                    &outcome.final_url,
                                    &outcome.initial_url,
                                    item.depth,
                                    start_url,
                                    &mut blacklist,
                                    regex_filters,
                                    robots_cache,
                                    effective_cwd,
                                    controls,
                                    session,
                                    stdout,
                                    stderr,
                                )
                                .await
                                {
                                    Ok(r) if r != RejectReason::Success => {
                                        if let Some(log) = rejected_log.as_mut() {
                                            log.write_rejection(
                                                r,
                                                &outcome.final_url,
                                                start_url,
                                                options,
                                            );
                                        }
                                        descend = false;
                                    }
                                    Ok(_) => {}
                                    Err(err) => {
                                        let is_cancelled = err.is_cancelled();
                                        tracker.inform(err.exit_code());
                                        if is_cancelled {
                                            break;
                                        }
                                        descend = false;
                                    }
                                }
                            }

                            if descend && will_descend_at_depth {
                                doc_bytes = fs::read(&saved_path).ok();
                            }

                            if !outcome.skipped_existing {
                                saved_path_for_cleanup = Some(saved_path);
                            }
                        }
                    }
                    Err(err) => {
                        let is_cancelled = err.detail() == ErrorDetail::Cancelled;
                        tracker.inform(err.exit_code());
                        if is_cancelled {
                            break;
                        }
                        continue;
                    }
                }
            }
        }

        // Harvest and filter child links from HTML or CSS documents.
        if descend && will_descend_at_depth {
            if let Some(bytes) = doc_bytes.as_deref() {
                let (children, meta_nofollow) = if is_css {
                    (extract_css_links(bytes, Some(&effective_url)), false)
                } else {
                    let res = extract_html_links(
                        bytes,
                        Some(&effective_url),
                        &HtmlExtractOptions {
                            strict_comments: options.strict_comments,
                            follow_tags: &options.follow_tags,
                            ignore_tags: &options.ignore_tags,
                        },
                    );
                    (res.links, res.meta_disallow_follow)
                };

                if !(options.robots && meta_nofollow) {
                    let safe_referer = strip_credentials_for_referer(&effective_url);
                    let mut cancelled_in_children = false;

                    for child in children {
                        if child.ignore_when_downloading {
                            continue;
                        }
                        if dash_p_leaf_html && !child.is_inline {
                            continue;
                        }

                        let reason = match evaluate_download_child(
                            client,
                            options,
                            &child,
                            &effective_url,
                            item.depth,
                            start_url,
                            &mut blacklist,
                            regex_filters,
                            robots_cache,
                            effective_cwd,
                            controls,
                            session,
                            stdout,
                            stderr,
                        )
                        .await
                        {
                            Ok(r) => r,
                            Err(err) => {
                                let is_cancelled = err.is_cancelled();
                                tracker.inform(err.exit_code());
                                if is_cancelled {
                                    cancelled_in_children = true;
                                }
                                break;
                            }
                        };

                        if reason == RejectReason::Success {
                            blacklist.insert(canonical_url_key(&child.resolved_url));
                            let mut enqueue_url = child.resolved_url;
                            enqueue_url.set_fragment(None);
                            queue.push_back(QueueItem {
                                url: enqueue_url,
                                referer: Some(safe_referer.clone()),
                                depth: item.depth.saturating_add(1),
                                html_allowed: child.expect_html,
                                css_allowed: child.expect_css,
                            });
                        } else if let Some(log) = rejected_log.as_mut() {
                            log.write_rejection(
                                reason,
                                &child.resolved_url,
                                &effective_url,
                                options,
                            );
                        }
                    }

                    if cancelled_in_children {
                        break;
                    }
                } else if options.verbosity == Verbosity::Verbose {
                    let _ = writeln!(
                        stderr,
                        "no-follow attribute found in {}; not following links on this page.",
                        sanitize_url_for_log(&effective_url)
                    );
                }
            }
        }

        // Remove downloaded file if `--delete-after` is set OR if it was an intermediate
        // HTML fetched only to harvest links and rejected by `-A` / `-R` (matching `recur.c:505`).
        if !options.spider {
            if let Some(saved_path) = saved_path_for_cleanup {
                let rejected_by_acclist =
                    options.output_document.is_none() && !is_path_acceptable(options, &saved_path);
                if options.delete_after || rejected_by_acclist {
                    if options.verbosity == Verbosity::Verbose {
                        if options.delete_after {
                            let _ = writeln!(stderr, "Removing {}.", saved_path.display());
                        } else {
                            let _ = writeln!(
                                stderr,
                                "Removing {} since it should be rejected.",
                                saved_path.display()
                            );
                        }
                    }
                    let _ = fs::remove_file(&saved_path);
                    conversion.register_delete_file(&saved_path);
                    downloaded_meta.retain(|_, m| m.local_path != saved_path);
                    if options.output_document.is_none() {
                        prune_empty_dirs_up_to(&saved_path, output_root);
                    }
                }
            }
        }
    }
}

// ===========================================================================
// Recursive FTP / FTPS Handler
// ===========================================================================

#[allow(clippy::too_many_arguments)]
async fn handle_ftp_queue_item<O, E>(
    client: &TransportClient,
    options: &Options,
    item: &QueueItem,
    start_url: &Url,
    effective_cwd: &Path,
    output_root: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    regex_filters: &CompiledRegexFilters,
    conversion: &mut ConversionRegistry,
    blacklist: &mut HashSet<String>,
    queue: &mut VecDeque<QueueItem>,
    rejected_log: &mut Option<RejectedLogWriter>,
    tracker: &mut ExitStatusTracker,
    stdout: &mut O,
    stderr: &mut E,
) -> bool
where
    O: Write,
    E: Write,
{
    let raw_path = item.url.path();
    let is_dir = raw_path.is_empty() || raw_path.ends_with('/');
    let last_seg = raw_path.rsplit('/').next().unwrap_or("");
    let is_glob = !is_dir && options.glob && has_glob_wildcard(last_seg);

    // Single FTP file or explicit FTP glob pattern.
    if !is_dir || is_glob {
        let mut file_opts = options.clone();
        if !is_glob {
            file_opts.glob = false;
        }
        match download_url_with_session(
            client,
            &file_opts,
            item.url.clone(),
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
                if let Some(saved_path) = outcome.saved_path {
                    if options.delete_after && !outcome.skipped_existing {
                        let _ = fs::remove_file(&saved_path);
                        if options.output_document.is_none() {
                            prune_empty_dirs_up_to(&saved_path, output_root);
                        }
                    } else if !options.delete_after {
                        conversion.register_download(
                            &[&outcome.initial_url, &outcome.final_url],
                            saved_path,
                            outcome.final_url.clone(),
                            false,
                            false,
                        );
                    }
                }
            }
            Err(err) => {
                let is_cancelled = err.detail() == ErrorDetail::Cancelled;
                tracker.inform(err.exit_code());
                if is_cancelled {
                    return true;
                }
            }
        }
        return false;
    }

    // FTP directory listing & recursive traversal.
    let raw_listing =
        match ftp::list_ftp_directory(client, options, &item.url, controls, stderr).await {
            Ok(bytes) => bytes,
            Err(err) => {
                let is_cancelled = err.detail() == ErrorDetail::Cancelled;
                if options.verbosity != Verbosity::Quiet {
                    let _ = writeln!(stderr, "{err}");
                }
                tracker.inform(err.exit_code());
                return is_cancelled;
            }
        };

    if !options.remove_listing && !options.spider && !options.delete_after {
        if let Err(err) =
            ftp::save_ftp_listing_for_url(options, &item.url, effective_cwd, &raw_listing)
        {
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            tracker.inform(err.exit_code());
        }
    }

    let entries = parse_listing_at(&raw_listing, controls.wall_clock.now());
    let can_descend_subdirs = options
        .reclevel
        .is_none_or(|max| item.depth.saturating_add(1) < max);

    // 1. Download matching regular files (and symlinks if `--retr-symlinks`) in this directory.
    let mut downloaded_in_dir = false;
    for entry in &entries {
        if controls.cancel.is_cancelled() {
            let err = cancelled_error();
            if options.verbosity != Verbosity::Quiet {
                let _ = writeln!(stderr, "{err}");
            }
            tracker.inform(err.exit_code());
            return true;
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

        match entry.entry_type {
            FtpEntryType::File => {}
            FtpEntryType::Symlink if options.retr_symlinks => {}
            _ => continue,
        }

        let Ok(child_url) = ftp::build_ftp_child_url(&item.url, &entry.name, false) else {
            continue;
        };

        let reason = evaluate_ftp_child(
            options,
            &child_url,
            &item.url,
            start_url,
            false,
            &entry.name,
            blacklist,
            regex_filters,
        );
        if reason != RejectReason::Success {
            if let Some(log) = rejected_log.as_mut() {
                log.write_rejection(reason, &child_url, &item.url, options);
            }
            continue;
        }

        blacklist.insert(canonical_url_key(&child_url));

        let mut file_opts = options.clone();
        file_opts.glob = false;

        // Fast-skip locally up-to-date regular files directly from `LIST` metadata without
        // opening a second FTP connection whenever the local mtime is strictly past the
        // listing's precision + max timezone offset (`upper_bound_secs + 14h`) and sizes match.
        if options.timestamping && !options.spider && options.output_document.is_none() {
            match plan_output(&file_opts, &child_url, effective_cwd) {
                Ok(OutputPlan::SkipExisting { path, display_name }) => {
                    if options.verbosity == Verbosity::Verbose {
                        let _ = writeln!(
                            stderr,
                            "File '{display_name}' already there; not retrieving."
                        );
                    }
                    tracker.inform(WgetExitCode::Ok);
                    if !options.delete_after {
                        conversion.register_download(
                            &[&child_url],
                            path,
                            child_url.clone(),
                            false,
                            false,
                        );
                    }
                    continue;
                }
                Ok(plan) if entry.entry_type == FtpEntryType::File => {
                    if let Some((local_path, local_mtime, local_len)) =
                        existing_target_metadata(&plan)
                    {
                        if entry.size == Some(local_len) {
                            if let Some(ts) = &entry.parsed_timestamp {
                                if system_time_to_unix_secs(local_mtime)
                                    > ts.fast_skip_threshold_secs()
                                {
                                    if options.verbosity == Verbosity::Verbose {
                                        let label =
                                            display_path_relative(&local_path, effective_cwd);
                                        let _ = writeln!(
                                            stderr,
                                            "Remote file no newer than local file '{label}' -- not retrieving."
                                        );
                                    }
                                    tracker.inform(WgetExitCode::Ok);
                                    if !options.delete_after {
                                        conversion.register_download(
                                            &[&child_url],
                                            local_path,
                                            child_url.clone(),
                                            false,
                                            false,
                                        );
                                    }
                                    continue;
                                }
                            }
                        }
                    }
                }
                Ok(_) | Err(_) => {}
            }
        }

        let hint = match entry.entry_type {
            FtpEntryType::File => FtpListingHint {
                size: entry.size,
                timestamp: entry.parsed_timestamp,
                permissions: entry.permissions,
            },
            _ => FtpListingHint {
                size: None,
                timestamp: None,
                permissions: entry.permissions,
            },
        };

        if downloaded_in_dir {
            if let Some(base_wait) = options.wait {
                let dur = compute_wait_duration(base_wait, options.random_wait);
                if !controls.clock.sleep(dur, &controls.cancel).await {
                    let err = cancelled_error();
                    if options.verbosity != Verbosity::Quiet {
                        let _ = writeln!(stderr, "{err}");
                    }
                    tracker.inform(err.exit_code());
                    return true;
                }
            }
        }
        downloaded_in_dir = true;

        match ftp::download_ftp_url_with_hint(
            client,
            &file_opts,
            child_url,
            Some(&hint),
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
                if !options.spider {
                    if let Some(saved_path) = outcome.saved_path {
                        if options.delete_after && !outcome.skipped_existing {
                            let _ = fs::remove_file(&saved_path);
                            if options.output_document.is_none() {
                                prune_empty_dirs_up_to(&saved_path, output_root);
                            }
                        } else if !options.delete_after {
                            conversion.register_download(
                                &[&outcome.initial_url, &outcome.final_url],
                                saved_path,
                                outcome.final_url.clone(),
                                false,
                                false,
                            );
                        }
                    }
                }
            }
            Err(err) => {
                let is_cancelled = err.detail() == ErrorDetail::Cancelled;
                tracker.inform(err.exit_code());
                if is_cancelled {
                    return true;
                }
            }
        }
    }

    // 2. Enqueue subdirectories respecting `-l`, `-np`, `-I`/`-X`, `--ignore-case`, regex.
    if can_descend_subdirs {
        for entry in &entries {
            if entry.entry_type != FtpEntryType::Directory {
                continue;
            }
            let Ok(child_dir_url) = ftp::build_ftp_child_url(&item.url, &entry.name, true) else {
                continue;
            };
            let reason = evaluate_ftp_child(
                options,
                &child_dir_url,
                &item.url,
                start_url,
                true,
                &entry.name,
                blacklist,
                regex_filters,
            );
            if reason == RejectReason::Success {
                blacklist.insert(canonical_url_key(&child_dir_url));
                queue.push_back(QueueItem {
                    url: child_dir_url,
                    referer: None,
                    depth: item.depth.saturating_add(1),
                    html_allowed: false,
                    css_allowed: false,
                });
            } else if let Some(log) = rejected_log.as_mut() {
                log.write_rejection(reason, &child_dir_url, &item.url, options);
            }
        }
    }

    false
}

#[allow(clippy::too_many_arguments)]
fn evaluate_ftp_child(
    options: &Options,
    child_url: &Url,
    parent_url: &Url,
    start_url: &Url,
    is_dir: bool,
    entry_name: &str,
    blacklist: &HashSet<String>,
    regex_filters: &CompiledRegexFilters,
) -> RejectReason {
    let key = canonical_url_key(child_url);
    if blacklist.contains(&key) {
        return RejectReason::Blacklist;
    }
    if !accept_domain(options, child_url) {
        return RejectReason::Domain;
    }
    if options.no_parent
        && schemes_are_similar(child_url.scheme(), start_url.scheme())
        && hosts_equal_nocase(child_url, start_url)
        && (child_url.scheme() != start_url.scheme()
            || effective_port(child_url, options) == effective_port(start_url, options))
        && !subdir_p(url_dir(start_url), url_dir(child_url), options.ignore_case)
    {
        return RejectReason::Parent;
    }
    if (!options.include_directories.is_empty() || !options.exclude_directories.is_empty())
        && !accept_dir(options, url_dir(child_url))
    {
        return RejectReason::DirList;
    }
    if !regex_filters.accepts_url(&key) {
        return RejectReason::Regex;
    }
    if !is_dir && !is_filename_acceptable(options, entry_name) {
        return RejectReason::AcceptReject;
    }
    if schemes_are_similar(child_url.scheme(), parent_url.scheme())
        && !options.span_hosts
        && !hosts_equal_nocase(child_url, parent_url)
    {
        return RejectReason::SpannedHost;
    }
    RejectReason::Success
}

// ===========================================================================
// HTTP `download_child` & `descend_redirect` Filter Pipeline
// ===========================================================================

#[allow(clippy::too_many_arguments)]
async fn check_descend_redirect<O, E>(
    client: &TransportClient,
    options: &Options,
    redirected_url: &Url,
    orig_url: &Url,
    depth: u32,
    start_url: &Url,
    blacklist: &mut HashSet<String>,
    regex_filters: &CompiledRegexFilters,
    robots_cache: &mut RobotsCache,
    effective_cwd: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<RejectReason, RwgetError>
where
    O: Write,
    E: Write,
{
    let synthetic = ExtractedLink {
        value_start: 0,
        value_end: 0,
        quote: QuoteStyle::Unquoted,
        kind: LinkSpanKind::HtmlAttribute,
        tag_name: String::new(),
        attr_name: String::new(),
        raw_link: redirected_url.as_str().to_string(),
        resolved_url: redirected_url.clone(),
        is_relative: true, // redirects bypass `-L` relative check
        is_complete: true,
        is_inline: false,
        expect_html: true,
        expect_css: false,
        is_base: false,
        ignore_when_downloading: false,
    };

    let reason = evaluate_download_child(
        client,
        options,
        &synthetic,
        orig_url,
        depth,
        start_url,
        blacklist,
        regex_filters,
        robots_cache,
        effective_cwd,
        controls,
        session,
        stdout,
        stderr,
    )
    .await?;

    // Match C Wget `recur.c:815-822`: allow redirects even if DirList/Regex matched.
    match reason {
        RejectReason::Success | RejectReason::DirList | RejectReason::Regex => {
            blacklist.insert(canonical_url_key(redirected_url));
            Ok(RejectReason::Success)
        }
        other => Ok(other),
    }
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_download_child<O, E>(
    client: &TransportClient,
    options: &Options,
    link: &ExtractedLink,
    parent: &Url,
    depth: u32,
    start_url: &Url,
    blacklist: &mut HashSet<String>,
    regex_filters: &CompiledRegexFilters,
    robots_cache: &mut RobotsCache,
    effective_cwd: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<RejectReason, RwgetError>
where
    O: Write,
    E: Write,
{
    let u = &link.resolved_url;
    let key = canonical_url_key(u);

    // 0. Blacklist deduplication.
    if blacklist.contains(&key) {
        return Ok(RejectReason::Blacklist);
    }

    // 1. `--https-only`.
    if options.https_only && u.scheme() != "https" {
        return Ok(RejectReason::NotHttps);
    }

    // 2. Non-HTTP(S) scheme check (`ftp://`/`ftps://` allowed only with `--follow-ftp`).
    let u_is_http = matches!(u.scheme(), "http" | "https");
    let u_is_ftp = matches!(u.scheme(), "ftp" | "ftps");
    if !u_is_http && !(u_is_ftp && options.follow_ftp) {
        return Ok(RejectReason::NonHttp);
    }

    // 3. `-L` (`--relative`).
    if u_is_http && options.relative_only && !link.is_relative {
        return Ok(RejectReason::Absolute);
    }

    // 4. `-D` (`--domains`) and `--exclude-domains`.
    if !accept_domain(options, u) {
        return Ok(RejectReason::Domain);
    }

    // 5. `-np` (`--no-parent`), waived for inline requisites under `-p` (matching `recur.c:667`).
    if options.no_parent
        && schemes_are_similar(u.scheme(), start_url.scheme())
        && hosts_equal_nocase(u, start_url)
        && (u.scheme() != start_url.scheme()
            || effective_port(u, options) == effective_port(start_url, options))
        && !(options.page_requisites && link.is_inline)
        && !subdir_p(url_dir(start_url), url_dir(u), options.ignore_case)
    {
        return Ok(RejectReason::Parent);
    }

    // 6. `-I` (`--include-directories`) and `-X` (`--exclude-directories`).
    if (!options.include_directories.is_empty() || !options.exclude_directories.is_empty())
        && !accept_dir(options, url_dir(u))
    {
        return Ok(RejectReason::DirList);
    }

    // 7. `--accept-regex` and `--reject-regex`.
    if !regex_filters.accepts_url(&key) {
        return Ok(RejectReason::Regex);
    }

    // 8. `-A` (`--accept`) and `-R` (`--reject`), allowing non-leaf HTML pages to be
    //    fetched for link harvesting and removed afterward if rejected (`recur.c:695-720`).
    let u_file = url_file(u);
    if !u_file.is_empty() {
        let non_leaf = options.reclevel.is_none()
            || options
                .reclevel
                .is_some_and(|max| max > 0 && depth < max - 1)
            || options.page_requisites;
        let maybe_html = has_html_suffix(u_file)
            || (link.expect_html && options.adjust_extension && !u_file.contains('.'));
        if !(maybe_html && non_leaf) && !is_filename_acceptable(options, u_file) {
            return Ok(RejectReason::AcceptReject);
        }
    }

    // 9. Same-host restriction unless `-H` (`--span-hosts`) is enabled.
    if schemes_are_similar(u.scheme(), parent.scheme())
        && !options.span_hosts
        && !hosts_equal_nocase(u, parent)
    {
        return Ok(RejectReason::SpannedHost);
    }

    // 10. `robots.txt` check (memoizing disallowed URLs in `blacklist`).
    if options.robots && u_is_http {
        let allowed = robots_cache
            .is_url_allowed(
                client,
                options,
                u,
                effective_cwd,
                controls,
                session,
                stdout,
                stderr,
            )
            .await?;
        if !allowed {
            blacklist.insert(key);
            return Ok(RejectReason::Robots);
        }
    }

    Ok(RejectReason::Success)
}

// ===========================================================================
// Filter Predicate Helpers (Domains, Dirs, Subdir, Accept/Reject, Globs)
// ===========================================================================

fn schemes_are_similar(a: &str, b: &str) -> bool {
    matches!(
        (a, b),
        ("http" | "https", "http" | "https") | ("ftp" | "ftps", "ftp" | "ftps")
    ) || a.eq_ignore_ascii_case(b)
}

fn hosts_equal_nocase(a: &Url, b: &Url) -> bool {
    match (a.host_str(), b.host_str()) {
        (Some(ha), Some(hb)) => ha.eq_ignore_ascii_case(hb),
        _ => false,
    }
}

/// Checks `-D` (`--domains`) and `--exclude-domains` using case-insensitive domain
/// suffix matching (matching C Wget `host.c::accept_domain` / `sufmatch`).
pub fn accept_domain(options: &Options, url: &Url) -> bool {
    let Some(raw_host) = url.host_str() else {
        return false;
    };
    let host = raw_host.trim_start_matches('[').trim_end_matches(']');
    if !options.domains.is_empty() && !domain_sufmatch(&options.domains, host) {
        return false;
    }
    if !options.exclude_domains.is_empty() && domain_sufmatch(&options.exclude_domains, host) {
        return false;
    }
    true
}

/// Domain suffix match matching `host.c::sufmatch`.
pub fn domain_sufmatch(list: &[String], host: &str) -> bool {
    let host_lower = host.to_ascii_lowercase();
    for item in list {
        let pat = item.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if host_lower.len() < pat.len() {
            continue;
        }
        if !host_lower.ends_with(&pat) {
            continue;
        }
        if host_lower.len() == pat.len() || pat.starts_with('.') {
            return true;
        }
        let boundary_idx = host_lower.len() - pat.len() - 1;
        if host_lower.as_bytes()[boundary_idx] == b'.' {
            return true;
        }
    }
    false
}

/// Extracts URL directory component with leading and trailing slashes stripped.
/// E.g., `/a/b/c.html` -> `"a/b"`, `/a/b/` -> `"a/b"`, `/index.html` -> `""`, `/` -> `""`.
pub fn url_dir(url: &Url) -> &str {
    let path = url.path();
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[..idx],
        None => "",
    }
}

/// Extracts the filename component of `url` (`""` if URL ends with `'/'`).
pub fn url_file(url: &Url) -> &str {
    let path = url.path();
    if path.is_empty() || path.ends_with('/') {
        return "";
    }
    path.rsplit('/').next().unwrap_or("")
}

/// Returns `true` if `d2` is equal to or a subdirectory of `d1` (matching `utils.c::subdir_p`).
pub fn subdir_p(d1: &str, d2: &str, ignore_case: bool) -> bool {
    if d1.is_empty() {
        return true;
    }
    if d2.len() < d1.len() {
        return false;
    }
    let prefix = &d2.as_bytes()[..d1.len()];
    let prefix_match = if ignore_case {
        prefix.eq_ignore_ascii_case(d1.as_bytes())
    } else {
        prefix == d1.as_bytes()
    };
    if !prefix_match {
        return false;
    }
    d2.len() == d1.len() || d2.as_bytes()[d1.len()] == b'/'
}

/// Checks `-I` (`--include-directories`) and `-X` (`--exclude-directories`).
pub fn accept_dir(options: &Options, dir: &str) -> bool {
    let normalized = dir.strip_prefix('/').unwrap_or(dir);
    if !options.include_directories.is_empty()
        && !dir_matches_list(
            &options.include_directories,
            normalized,
            options.ignore_case,
        )
    {
        return false;
    }
    if !options.exclude_directories.is_empty()
        && dir_matches_list(
            &options.exclude_directories,
            normalized,
            options.ignore_case,
        )
    {
        return false;
    }
    true
}

fn dir_matches_list(list: &[String], dir: &str, ignore_case: bool) -> bool {
    for raw in list {
        let pat = raw.strip_prefix('/').unwrap_or(raw).trim_end_matches('/');
        if has_glob_wildcard(pat) {
            if glob_match_opts(pat, dir, ignore_case, true) {
                return true;
            }
        } else if subdir_p(pat, dir, ignore_case) {
            return true;
        }
    }
    false
}

/// Checks `-A` / `-R` against a local saved file path's basename.
pub fn is_path_acceptable(options: &Options, path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return true;
    };
    is_filename_acceptable(options, name)
}

/// Checks `-A` (`--accept`) and `-R` (`--reject`) against a bare filename
/// (matching `utils.c::acceptable`).
pub fn is_filename_acceptable(options: &Options, filename: &str) -> bool {
    let basename = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    if !options.accept.is_empty() && !in_acclist(&options.accept, basename, options.ignore_case) {
        return false;
    }
    if !options.reject.is_empty() && in_acclist(&options.reject, basename, options.ignore_case) {
        return false;
    }
    true
}

fn in_acclist(patterns: &[String], name: &str, ignore_case: bool) -> bool {
    for pat in patterns {
        if has_glob_wildcard(pat) {
            if glob_match_opts(pat, name, ignore_case, false) {
                return true;
            }
        } else if match_tail(name, pat, ignore_case) {
            return true;
        }
    }
    false
}

fn match_tail(s: &str, tail: &str, ignore_case: bool) -> bool {
    // Compare bytes: slicing `s` by length could split a multi-byte character. UTF-8 is
    // self-synchronizing, so a byte-suffix match is always a character-suffix match.
    let (s, tail) = (s.as_bytes(), tail.as_bytes());
    if s.len() < tail.len() {
        return false;
    }
    let suffix = &s[s.len() - tail.len()..];
    if ignore_case {
        suffix.eq_ignore_ascii_case(tail)
    } else {
        suffix == tail
    }
}

fn has_html_suffix(filename: &str) -> bool {
    let Some((_, ext)) = filename.rsplit_once('.') else {
        return false;
    };
    ext.eq_ignore_ascii_case("html")
        || ext.eq_ignore_ascii_case("htm")
        || (ext.len() == 5 && ext.as_bytes()[1..].eq_ignore_ascii_case(b"html"))
}

fn is_html_content_type(ct: Option<&str>) -> bool {
    matches!(ct, Some("text/html" | "application/xhtml+xml"))
}

fn is_css_content_type(ct: Option<&str>) -> bool {
    matches!(ct, Some("text/css"))
}

fn is_html_media(ct: Option<&str>, path: Option<&Path>, skipped_existing: bool) -> bool {
    if is_html_content_type(ct) {
        return true;
    }
    if skipped_existing && ct.is_none() {
        return path
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .is_some_and(has_html_suffix);
    }
    false
}

fn is_css_media(ct: Option<&str>, path: Option<&Path>, skipped_existing: bool) -> bool {
    if is_css_content_type(ct) {
        return true;
    }
    if skipped_existing && ct.is_none() {
        return path
            .and_then(|p| p.extension())
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("css"));
    }
    false
}

fn strip_credentials_for_referer(url: &Url) -> String {
    let mut cloned = url.clone();
    let _ = cloned.set_username("");
    let _ = cloned.set_password(None);
    cloned.set_fragment(None);
    cloned.into()
}

/// Polynomial `O(P * T)` glob matcher supporting `*`, `?`, `[a-z]`/`[!abc]`, `\`,
/// optional ASCII case folding, and optional `FNM_PATHNAME` (`/` barrier).
pub fn glob_match_opts(pattern: &str, text: &str, ignore_case: bool, pathname: bool) -> bool {
    #[derive(Clone)]
    enum Tok {
        Star,
        Question,
        Lit(char),
        Class {
            negated: bool,
            ranges: Vec<(char, char)>,
        },
    }

    let fold = |c: char| -> char {
        if ignore_case {
            c.to_ascii_lowercase()
        } else {
            c
        }
    };

    let pchars: Vec<char> = pattern.chars().collect();
    let mut toks = Vec::with_capacity(pchars.len());
    let mut i = 0usize;
    while i < pchars.len() {
        match pchars[i] {
            '\\' => {
                if i + 1 < pchars.len() {
                    toks.push(Tok::Lit(fold(pchars[i + 1])));
                    i += 2;
                } else {
                    toks.push(Tok::Lit('\\'));
                    i += 1;
                }
            }
            '*' => {
                if !matches!(toks.last(), Some(Tok::Star)) {
                    toks.push(Tok::Star);
                }
                i += 1;
            }
            '?' => {
                toks.push(Tok::Question);
                i += 1;
            }
            '[' => {
                let mut j = i + 1;
                let mut parsed = None;
                if j < pchars.len() {
                    let negated = if matches!(pchars[j], '!' | '^') {
                        j += 1;
                        true
                    } else {
                        false
                    };
                    let first_item = j;
                    let mut ranges = Vec::new();
                    while j < pchars.len() {
                        if pchars[j] == ']' && j > first_item {
                            parsed = Some((Tok::Class { negated, ranges }, j + 1));
                            break;
                        }
                        let lo = if pchars[j] == '\\' && j + 1 < pchars.len() {
                            j += 1;
                            fold(pchars[j])
                        } else {
                            fold(pchars[j])
                        };
                        j += 1;
                        if j + 1 < pchars.len() && pchars[j] == '-' && pchars[j + 1] != ']' {
                            j += 1;
                            let hi = if pchars[j] == '\\' && j + 1 < pchars.len() {
                                j += 1;
                                fold(pchars[j])
                            } else {
                                fold(pchars[j])
                            };
                            j += 1;
                            if lo <= hi {
                                ranges.push((lo, hi));
                            } else {
                                ranges.push((hi, lo));
                            }
                        } else {
                            ranges.push((lo, lo));
                        }
                    }
                }
                if let Some((tok, next_i)) = parsed {
                    toks.push(tok);
                    i = next_i;
                } else {
                    toks.push(Tok::Lit('['));
                    i += 1;
                }
            }
            ch => {
                toks.push(Tok::Lit(fold(ch)));
                i += 1;
            }
        }
    }

    let tchars: Vec<char> = text.chars().map(fold).collect();
    let tlen = tchars.len();
    let mut dp = vec![false; tlen + 1];
    dp[0] = true;

    for tok in &toks {
        let mut next = vec![false; tlen + 1];
        match tok {
            Tok::Star => {
                let mut active = false;
                for idx in 0..=tlen {
                    if dp[idx] {
                        active = true;
                    }
                    if active {
                        next[idx] = true;
                    }
                    if pathname && idx < tlen && tchars[idx] == '/' {
                        active = false;
                    }
                }
            }
            Tok::Question => {
                for idx in 0..tlen {
                    if dp[idx] && !(pathname && tchars[idx] == '/') {
                        next[idx + 1] = true;
                    }
                }
            }
            Tok::Lit(expected) => {
                for idx in 0..tlen {
                    if dp[idx] && tchars[idx] == *expected {
                        next[idx + 1] = true;
                    }
                }
            }
            Tok::Class { negated, ranges } => {
                for idx in 0..tlen {
                    if dp[idx] && !(pathname && tchars[idx] == '/') {
                        let c = tchars[idx];
                        let in_set = ranges.iter().any(|&(lo, hi)| c >= lo && c <= hi);
                        if if *negated { !in_set } else { in_set } {
                            next[idx + 1] = true;
                        }
                    }
                }
            }
        }
        dp = next;
    }

    dp[tlen]
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{
        accept_dir, accept_domain, domain_sufmatch, glob_match_opts, is_filename_acceptable,
        subdir_p, url_dir,
    };
    use crate::config::Options;

    #[test]
    fn accept_and_reject_suffixes_handle_multibyte_names() {
        let mut options = Options {
            accept: vec![".jpeg".to_string(), "图.txt".to_string()],
            ..Options::default()
        };
        assert!(!is_filename_acceptable(&options, "图.htm"));
        assert!(!is_filename_acceptable(&options, "\u{FFFD}.txt"));
        assert!(is_filename_acceptable(&options, "照片.jpeg"));
        assert!(is_filename_acceptable(&options, "大图.txt"));
        options.ignore_case = true;
        assert!(!is_filename_acceptable(&options, "图.htm"));
        assert!(is_filename_acceptable(&options, "照片.JPEG"));

        assert!(!super::has_html_suffix("x.中ab"));
        assert!(super::has_html_suffix("图.shtml"));
        assert!(!subdir_p("ab", "图", false));
    }

    #[test]
    fn domain_matching_handles_exact_subdomain_dot_prefix_and_exclusions() {
        let domains = vec!["example.com".to_string(), ".cdn.net".to_string()];
        assert!(domain_sufmatch(&domains, "example.com"));
        assert!(domain_sufmatch(&domains, "sub.example.com"));
        assert!(domain_sufmatch(&domains, "A.B.EXAMPLE.COM"));
        assert!(!domain_sufmatch(&domains, "notexample.com"));
        assert!(domain_sufmatch(&domains, "img.cdn.net"));
        assert!(!domain_sufmatch(&domains, "cdn.net"));

        let opts = Options {
            domains: vec!["example.com".to_string()],
            exclude_domains: vec!["ads.example.com".to_string()],
            ..Options::default()
        };
        assert!(accept_domain(
            &opts,
            &Url::parse("http://www.example.com/").unwrap()
        ));
        assert!(!accept_domain(
            &opts,
            &Url::parse("http://ads.example.com/").unwrap()
        ));
        assert!(!accept_domain(
            &opts,
            &Url::parse("http://other.org/").unwrap()
        ));
    }

    #[test]
    fn subdir_and_dir_filters_respect_boundaries_wildcards_and_ignore_case() {
        assert_eq!(url_dir(&Url::parse("http://h/").unwrap()), "");
        assert_eq!(url_dir(&Url::parse("http://h/index.html").unwrap()), "");
        assert_eq!(url_dir(&Url::parse("http://h/a/b/c.html").unwrap()), "a/b");
        assert_eq!(url_dir(&Url::parse("http://h/a/b/").unwrap()), "a/b");

        assert!(subdir_p("sub", "sub", false));
        assert!(subdir_p("sub", "sub/nested", false));
        assert!(!subdir_p("sub", "sub2", false));
        assert!(!subdir_p("sub", "SUB/nested", false));
        assert!(subdir_p("sub", "SUB/nested", true));

        let opts = Options {
            include_directories: vec!["/docs".to_string(), "/api/*".to_string()],
            exclude_directories: vec!["/docs/private".to_string()],
            ignore_case: true,
            ..Options::default()
        };
        assert!(accept_dir(&opts, "docs/guide"));
        assert!(accept_dir(&opts, "DOCS/guide"));
        assert!(accept_dir(&opts, "api/v1"));
        assert!(!accept_dir(&opts, "api/v1/deep")); // FNM_PATHNAME: `*` does not cross `/`
        assert!(!accept_dir(&opts, "docs/private/secret"));
        assert!(!accept_dir(&opts, "other"));
    }

    #[test]
    fn accept_reject_and_glob_filters_honor_ignore_case() {
        let opts = Options {
            accept: vec!["png".to_string(), "*.JPG".to_string()],
            reject: vec!["thumb_*".to_string()],
            ignore_case: true,
            ..Options::default()
        };
        assert!(is_filename_acceptable(&opts, "hero.PNG"));
        assert!(is_filename_acceptable(&opts, "photo.jpg"));
        assert!(!is_filename_acceptable(&opts, "THUMB_01.png"));
        assert!(!is_filename_acceptable(&opts, "readme.txt"));

        assert!(glob_match_opts("a/*/c", "a/b/c", false, true));
        assert!(!glob_match_opts("a/*/c", "a/b/d/c", false, true));
        assert!(glob_match_opts("a/*/c", "a/b/d/c", false, false));
    }

    #[test]
    fn effective_port_handles_explicit_and_implicit_ftps_and_log_output() {
        use super::{effective_port, write_log_url};

        let explicit_opts = Options::default();
        let implicit_opts = Options {
            ftps_implicit: true,
            ..Options::default()
        };

        assert_eq!(
            effective_port(
                &Url::parse("http://example.invalid/").unwrap(),
                &explicit_opts
            ),
            80
        );
        assert_eq!(
            effective_port(
                &Url::parse("https://example.invalid/").unwrap(),
                &explicit_opts
            ),
            443
        );
        assert_eq!(
            effective_port(
                &Url::parse("ftp://example.invalid/").unwrap(),
                &explicit_opts
            ),
            21
        );
        assert_eq!(
            effective_port(
                &Url::parse("ftps://example.invalid/pub/").unwrap(),
                &explicit_opts
            ),
            21
        );
        assert_eq!(
            effective_port(
                &Url::parse("ftps://example.invalid/pub/").unwrap(),
                &implicit_opts
            ),
            990
        );
        assert_eq!(
            effective_port(
                &Url::parse("ftps://example.invalid:2121/pub/").unwrap(),
                &implicit_opts
            ),
            2121
        );

        let mut buf = Vec::new();
        write_log_url(
            &mut buf,
            &Url::parse("ftps://example.invalid/pub/a.bin").unwrap(),
            &implicit_opts,
        );
        let line = String::from_utf8(buf).unwrap();
        assert!(line.contains("\tSCHEME_FTPS\texample.invalid\t990\tpub/a.bin\t"));
    }
}
