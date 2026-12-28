//! Robot Exclusion Standard (`robots.txt`) parser and per-origin cache,
//! aligned with GNU Wget 1.20.3 (`src/res.c`).
//!
//! Key semantics:
//! - Parses `User-agent`, `Allow`, `Disallow`, and `#` comments.
//! - Exact `wget` / `rwget` `User-agent` blocks take precedence over wildcard `*`
//!   blocks regardless of record order (pruning `*` rules whenever an exact match
//!   appears, matching `res.c::prune_non_exact`).
//! - Empty `Disallow:` allows everything.
//! - Path prefix matching decodes `%XX` escapes except `%2F` (`/`), matching `res.c::matches`.
//! - Per-origin cache (`(scheme, host, port)` -> [`RobotSpecs`]) fetches `/robots.txt`
//!   at most once per origin through [`TransportClient`] + [`SessionState`] + `proxy::route_for`,
//!   caching an allow-all spec on missing/404/error responses, and deleting local `robots.txt`
//!   under `--delete-after` or `--spider`.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use url::Url;

use crate::config::{Options, Verbosity};
use crate::download::{
    download_url_with_session, fetch_url_bytes_with_session, DownloadControls, SessionState,
};
use crate::error::{RwgetError, WgetExitCode};
use crate::output::{
    plan_directory_for_url, prune_empty_dirs_up_to, resolve_output_root,
    sanitize_filename_with_options, verify_child_path_inside_dir,
};
use crate::transport::TransportClient;

/// Single parsed `Allow` or `Disallow` rule inside a [`RobotSpecs`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct RobotRule {
    /// Path prefix with any single leading `'/'` stripped (matching `res.c::add_path`).
    path: String,
    /// `true` for `Allow` (or empty `Disallow:`), `false` for non-empty `Disallow`.
    allowed: bool,
    /// `true` when originating from an exact `wget`/`rwget` `User-agent` record.
    user_agent_exact: bool,
}

/// Compiled Robot Exclusion Standard rules for a single origin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RobotSpecs {
    rules: Vec<RobotRule>,
}

impl RobotSpecs {
    /// Returns an empty allow-all specification (used when `/robots.txt` is absent).
    pub fn allow_all() -> Self {
        Self { rules: Vec::new() }
    }

    /// Parses a `robots.txt` text document into a [`RobotSpecs`] matching GNU Wget `res.c`.
    pub fn parse(source: &str) -> Self {
        let mut specs = Self { rules: Vec::new() };
        let mut user_agent_applies = false;
        let mut user_agent_exact = false;
        let mut found_exact = false;
        let mut record_count: usize = 0;

        for (line_idx, raw_line) in source.lines().enumerate() {
            let line = if line_idx == 0 {
                raw_line.strip_prefix('\u{FEFF}').unwrap_or(raw_line)
            } else {
                raw_line
            };
            let line = line.trim_end_matches('\r');

            let trimmed_start = line.trim_start_matches(|c: char| c.is_ascii_whitespace());
            if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
                continue;
            }

            // Strip end-of-line comments preceded by whitespace (matching `res.c:269-272`).
            let without_comment = strip_res_comment(trimmed_start);
            let effective = without_comment.trim_end_matches(|c: char| c.is_ascii_whitespace());
            if effective.is_empty() {
                continue;
            }

            let field_end = effective
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .unwrap_or(effective.len());
            if field_end == 0 {
                continue;
            }
            let field = &effective[..field_end];
            let after_field =
                effective[field_end..].trim_start_matches(|c: char| c.is_ascii_whitespace());
            let Some(after_colon) = after_field.strip_prefix(':') else {
                continue;
            };
            let value = after_colon.trim_start_matches(|c: char| c.is_ascii_whitespace());

            if field.eq_ignore_ascii_case("user-agent") {
                if record_count != 0 {
                    user_agent_applies = false;
                    user_agent_exact = false;
                    record_count = 0;
                }
                let (matches, exact) = match_user_agent(value);
                if exact {
                    user_agent_applies = true;
                    user_agent_exact = true;
                    found_exact = true;
                } else if matches {
                    user_agent_applies = true;
                }
            } else if field.eq_ignore_ascii_case("allow") {
                if user_agent_applies {
                    specs.add_rule(value, true, user_agent_exact);
                }
                record_count = record_count.saturating_add(1);
            } else if field.eq_ignore_ascii_case("disallow") {
                if user_agent_applies {
                    let allowed = value.is_empty();
                    specs.add_rule(value, allowed, user_agent_exact);
                }
                record_count = record_count.saturating_add(1);
            }
        }

        if found_exact {
            specs.rules.retain(|r| r.user_agent_exact);
        }

        specs
    }

    fn add_rule(&mut self, raw_path: &str, allowed: bool, user_agent_exact: bool) {
        let stripped = raw_path.strip_prefix('/').unwrap_or(raw_path);
        self.rules.push(RobotRule {
            path: stripped.to_string(),
            allowed,
            user_agent_exact,
        });
    }

    /// Evaluates whether `url_path` (with or without leading `'/'`) is permitted.
    ///
    /// Iterates rules in appearance order; the first matching prefix determines the
    /// allow/disallow outcome. Unmatched paths are allowed by default.
    pub fn is_allowed(&self, url_path: &str) -> bool {
        let normalized = url_path.strip_prefix('/').unwrap_or(url_path);
        for rule in &self.rules {
            if matches_prefix_percent_aware(&rule.path, normalized) {
                return rule.allowed;
            }
        }
        true
    }

    /// Returns `true` if this specification contains no rules.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Origin key `(scheme, lowercase_host, effective_port)` for [`RobotsCache`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OriginKey {
    scheme: String,
    host: String,
    port: u16,
}

impl OriginKey {
    fn from_url(url: &Url) -> Option<Self> {
        let host = url.host_str()?.to_ascii_lowercase();
        let scheme = url.scheme().to_ascii_lowercase();
        let port = url.port_or_known_default()?;
        Some(Self { scheme, host, port })
    }
}

/// Per-session cache of fetched `/robots.txt` specifications keyed by origin.
#[derive(Debug, Default)]
pub struct RobotsCache {
    entries: HashMap<OriginKey, RobotSpecs>,
}

impl RobotsCache {
    /// Creates an empty per-origin robots cache.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Looks up cached specs for `url`'s origin without performing network I/O.
    pub fn get(&self, url: &Url) -> Option<&RobotSpecs> {
        let key = OriginKey::from_url(url)?;
        self.entries.get(&key)
    }

    /// Inserts specs for `url`'s origin directly (useful in tests and pre-seeding).
    pub fn insert(&mut self, url: &Url, specs: RobotSpecs) {
        if let Some(key) = OriginKey::from_url(url) {
            self.entries.insert(key, specs);
        }
    }

    /// Returns `Ok(true)` if `url` is permitted by `url`'s origin `robots.txt`, fetching
    /// `/robots.txt` at most once per origin via the active [`TransportClient`] and
    /// [`SessionState`]. Propagates fatal `FileIoError` and cancellation errors while mapping
    /// HTTP 404/network/protocol errors to an allow-all specification (matching GNU Wget).
    #[allow(clippy::too_many_arguments)]
    pub async fn is_url_allowed<O, E>(
        &mut self,
        client: &TransportClient,
        options: &Options,
        url: &Url,
        effective_cwd: &Path,
        controls: &DownloadControls,
        session: &mut SessionState,
        stdout: &mut O,
        stderr: &mut E,
    ) -> Result<bool, RwgetError>
    where
        O: Write,
        E: Write,
    {
        if !matches!(url.scheme(), "http" | "https") {
            return Ok(true);
        }
        if is_robots_txt_url(url) {
            return Ok(true);
        }
        let Some(key) = OriginKey::from_url(url) else {
            return Ok(true);
        };

        if !self.entries.contains_key(&key) {
            let specs = fetch_origin_robots(
                client,
                options,
                url,
                effective_cwd,
                controls,
                session,
                stdout,
                stderr,
            )
            .await?;
            self.entries.insert(key.clone(), specs);
        }

        Ok(self
            .entries
            .get(&key)
            .is_none_or(|specs| specs.is_allowed(url.path())))
    }
}

/// Returns `true` if `url` points to `/robots.txt` with no query string.
pub fn is_robots_txt_url(url: &Url) -> bool {
    url.path() == "/robots.txt" && url.query().is_none()
}

#[allow(clippy::too_many_arguments)]
async fn fetch_origin_robots<O, E>(
    client: &TransportClient,
    options: &Options,
    sample_url: &Url,
    effective_cwd: &Path,
    controls: &DownloadControls,
    session: &mut SessionState,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<RobotSpecs, RwgetError>
where
    O: Write,
    E: Write,
{
    let mut robots_url = sample_url.clone();
    robots_url.set_path("/robots.txt");
    robots_url.set_query(None);
    robots_url.set_fragment(None);

    if options.verbosity == Verbosity::Verbose {
        let _ = writeln!(stderr, "Loading robots.txt; please ignore errors.");
    }

    let mut robots_opts = options.clone();
    robots_opts.spider = false;
    robots_opts.timestamping = false;
    robots_opts.output_document = None;
    robots_opts.post_data = None;
    robots_opts.post_file = None;
    robots_opts.method = None;
    robots_opts.body_data = None;
    robots_opts.body_file = None;
    robots_opts.start_pos = 0;
    robots_opts.save_headers = false;
    robots_opts.content_on_error = false;
    robots_opts.content_disposition = false;
    robots_opts.continue_download = false;
    robots_opts.no_clobber = false;
    robots_opts.adjust_extension = false;
    robots_opts.referer = None;

    let robots_target_is_readonly =
        plan_directory_for_url(&robots_opts, &robots_url, effective_cwd)
            .ok()
            .and_then(|(dir, _)| {
                let name = sanitize_filename_with_options("robots.txt", &robots_opts);
                verify_child_path_inside_dir(&dir, &name).ok()
            })
            .and_then(|p| fs::metadata(p).ok())
            .is_some_and(|m| m.is_file() && m.permissions().readonly());

    // Under `--spider`, explicit `-O`, `--delete-after`, `-nc`, or a pre-existing read-only
    // `robots.txt`, fetch `/robots.txt` strictly in memory so we never clobber or delete a
    // pre-existing local `robots.txt`, never leave stray files/directories, and still enforce rules.
    if options.spider
        || options.output_document.is_some()
        || options.delete_after
        || options.no_clobber
        || robots_target_is_readonly
    {
        return match fetch_url_bytes_with_session(
            client,
            options,
            robots_url,
            effective_cwd,
            controls,
            session,
            stderr,
        )
        .await
        {
            Ok(outcome) => {
                let text = String::from_utf8_lossy(&outcome.body);
                Ok(RobotSpecs::parse(&text))
            }
            Err(err) if err.is_cancelled() || err.exit_code() == WgetExitCode::FileIoError => {
                Err(err)
            }
            Err(_) => Ok(RobotSpecs::allow_all()),
        };
    }

    match download_url_with_session(
        client,
        &robots_opts,
        robots_url,
        effective_cwd,
        controls,
        session,
        stdout,
        stderr,
    )
    .await
    {
        Ok(outcome) => {
            let specs = if let Some(path) = &outcome.saved_path {
                let parsed = match fs::read(path) {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes);
                        RobotSpecs::parse(&text)
                    }
                    Err(_) => RobotSpecs::allow_all(),
                };
                if (options.delete_after || options.spider) && !outcome.skipped_existing {
                    if options.verbosity == Verbosity::Verbose {
                        let _ = writeln!(stderr, "Removing {}.", path.display());
                    }
                    let _ = fs::remove_file(path);
                    if let Ok((root, _)) = resolve_output_root(options, effective_cwd) {
                        prune_empty_dirs_up_to(path, &root);
                    }
                }
                parsed
            } else {
                RobotSpecs::allow_all()
            };
            Ok(specs)
        }
        Err(err) if err.is_cancelled() || err.exit_code() == WgetExitCode::FileIoError => Err(err),
        Err(_) => Ok(RobotSpecs::allow_all()),
    }
}

fn match_user_agent(agent: &str) -> (bool, bool) {
    if agent == "*" {
        (true, false)
    } else if agent.eq_ignore_ascii_case("wget") || agent.eq_ignore_ascii_case("rwget") {
        (true, true)
    } else {
        (false, false)
    }
}

fn strip_res_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) {
            return &line[..idx];
        }
    }
    line
}

/// Prefix match matching `res.c::matches`: decodes `%XX` on both sides unless the
/// decoded byte is `'/'` (`0x2F`).
fn matches_prefix_percent_aware(record_path: &str, url_path: &str) -> bool {
    let rb = record_path.as_bytes();
    let ub = url_path.as_bytes();
    let mut ri = 0usize;
    let mut ui = 0usize;

    loop {
        if ri >= rb.len() {
            return true;
        }
        if ui >= ub.len() {
            return false;
        }
        let (rc, r_step) = next_decoded_byte(rb, ri);
        let (uc, u_step) = next_decoded_byte(ub, ui);
        if rc != uc {
            return false;
        }
        ri += r_step;
        ui += u_step;
    }
}

fn next_decoded_byte(bytes: &[u8], idx: usize) -> (u8, usize) {
    if bytes[idx] == b'%' && idx + 2 < bytes.len() {
        if let (Some(hi), Some(lo)) = (hex_nibble(bytes[idx + 1]), hex_nibble(bytes[idx + 2])) {
            let decoded = (hi << 4) | lo;
            if decoded != b'/' {
                return (decoded, 3);
            }
        }
    }
    (bytes[idx], 1)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::RobotSpecs;

    #[test]
    fn parses_wildcard_allow_disallow_and_comments() {
        let doc = "\
# Global crawler rules
User-agent: *
Allow: /public/open.html
Disallow: /public/ # inline comment
Disallow: /secret
";
        let specs = RobotSpecs::parse(doc);
        assert!(specs.is_allowed("/index.html"));
        assert!(specs.is_allowed("/public/open.html"));
        assert!(!specs.is_allowed("/public/closed.html"));
        assert!(!specs.is_allowed("/secret/file.txt"));
        assert!(!specs.is_allowed("/secret"));
    }

    #[test]
    fn exact_wget_or_rwget_agent_prunes_wildcard_regardless_of_order() {
        // Exact block AFTER wildcard block
        let doc1 = "\
User-agent: *
Disallow: /

User-agent: googlebot
User-agent: Wget
Disallow: /private/
";
        let specs1 = RobotSpecs::parse(doc1);
        assert!(specs1.is_allowed("/index.html"));
        assert!(specs1.is_allowed("/docs/a.html"));
        assert!(!specs1.is_allowed("/private/top.html"));

        // Exact block BEFORE wildcard block (using rwget)
        let doc2 = "\
User-agent: rwget
Disallow:

User-agent: *
Disallow: /
";
        let specs2 = RobotSpecs::parse(doc2);
        assert!(specs2.is_allowed("/anything.html"));
    }

    #[test]
    fn percent_encoding_matches_except_encoded_slash() {
        let specs = RobotSpecs::parse("User-agent: *\nDisallow: /~joe/secret\nDisallow: /a%2Fb\n");
        assert!(!specs.is_allowed("/%7Ejoe/secret/x.html"));
        assert!(!specs.is_allowed("/~joe/secret/x.html"));
        // `%2F` is NOT decoded to `/`, so `/a/b` does not match `/a%2Fb`.
        assert!(specs.is_allowed("/a/b"));
        assert!(!specs.is_allowed("/a%2Fb"));
    }
}
