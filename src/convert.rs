//! Post-crawl offline link conversion aligned with GNU Wget 1.20.3
//! (`src/convert.c::convert_all_links`).
//!
//! Responsibilities:
//! - Tracks canonical URL (without `#fragment` or credentials) -> saved local path.
//! - Tracks downloaded HTML and CSS documents for post-session link rewriting.
//! - Rewrites downloaded targets under `-k` (`--convert-links`) to POSIX relative paths
//!   (`../sub/page.html`, percent-encoding unsafe chars, preserving `#fragment`), and
//!   under `--convert-file-only` replaces only the basename component while leaving the
//!   directory/scheme prefix intact.
//! - Rewrites non-downloaded relative links under `-k` to complete absolute remote URLs.
//! - Nullifies `<base href="...">` to `""` when converting links.
//! - Skips rewriting files when zero links change; atomically backs up originals to
//!   `<file>.orig` when `-K` (`--backup-converted`) is enabled; commits all changes
//!   atomically via [`StagedFile::commit_replace`].

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use url::Url;

use crate::config::{Options, Verbosity};
use crate::error::{RwgetError, WgetExitCode};
use crate::html_css::{
    extract_css_links, extract_html_links, ExtractedLink, HtmlExtractOptions, LinkSpanKind,
    QuoteStyle,
};
use crate::output::StagedFile;

/// Canonical lookup key for a URL: strips `#fragment` and any embedded userinfo so
/// HTML/CSS link targets match downloaded URLs deterministically.
pub fn canonical_url_key(url: &Url) -> String {
    let mut cloned = url.clone();
    cloned.set_fragment(None);
    let _ = cloned.set_username("");
    let _ = cloned.set_password(None);
    cloned.into()
}

/// A downloaded HTML or CSS document eligible for post-crawl link conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedDoc {
    pub local_path: PathBuf,
    pub base_url: Url,
    pub is_css: bool,
}

/// Session-wide registry of downloaded URLs and HTML/CSS files for `convert_all_links`.
#[derive(Debug, Default)]
pub struct ConversionRegistry {
    url_to_local: HashMap<String, PathBuf>,
    downloaded_docs: Vec<DownloadedDoc>,
    seen_docs: HashSet<(PathBuf, bool)>,
}

impl ConversionRegistry {
    /// Creates an empty conversion registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers one or more URLs (e.g. initial and post-redirect URLs) as saved at
    /// `local_path`, recording `local_path` for conversion if `is_html` or `is_css`.
    pub fn register_download(
        &mut self,
        urls: &[&Url],
        local_path: PathBuf,
        base_url: Url,
        is_html: bool,
        is_css: bool,
    ) {
        for url in urls {
            self.url_to_local
                .insert(canonical_url_key(url), local_path.clone());
        }
        if is_html && self.seen_docs.insert((local_path.clone(), false)) {
            self.downloaded_docs.push(DownloadedDoc {
                local_path: local_path.clone(),
                base_url: base_url.clone(),
                is_css: false,
            });
        }
        if is_css && self.seen_docs.insert((local_path.clone(), true)) {
            self.downloaded_docs.push(DownloadedDoc {
                local_path,
                base_url,
                is_css: true,
            });
        }
    }

    /// Looks up the saved local path for a canonicalized URL (if still on disk).
    pub fn local_path_for(&self, url: &Url) -> Option<&PathBuf> {
        self.url_to_local.get(&canonical_url_key(url))
    }

    /// Removes `local_path` from the registry after deletion (e.g. `--delete-after` or `-R`).
    pub fn register_delete_file(&mut self, local_path: &Path) {
        self.url_to_local.retain(|_, p| p != local_path);
        self.downloaded_docs.retain(|d| d.local_path != local_path);
        self.seen_docs.retain(|(p, _)| p != local_path);
    }

    /// Converts links across all recorded HTML and CSS documents still present on disk.
    ///
    /// Returns the number of files actually modified on disk.
    pub fn convert_all_links<E: Write>(
        &self,
        options: &Options,
        stderr: &mut E,
    ) -> Result<usize, RwgetError> {
        if !options.convert_links && !options.convert_file_only {
            return Ok(0);
        }

        let mut modified_count = 0usize;
        let mut backed_up: HashSet<PathBuf> = HashSet::new();

        for doc in &self.downloaded_docs {
            if !doc.local_path.is_file() {
                continue;
            }
            if convert_single_document(doc, &self.url_to_local, options, &mut backed_up, stderr)? {
                modified_count += 1;
            }
        }

        if options.verbosity == Verbosity::Verbose && !self.downloaded_docs.is_empty() {
            let _ = writeln!(stderr, "Converted links in {modified_count} file(s).");
        }

        Ok(modified_count)
    }
}

fn convert_single_document<E: Write>(
    doc: &DownloadedDoc,
    url_to_local: &HashMap<String, PathBuf>,
    options: &Options,
    backed_up: &mut HashSet<PathBuf>,
    stderr: &mut E,
) -> Result<bool, RwgetError> {
    let orig_bytes = fs::read(&doc.local_path).map_err(|err| {
        RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Cannot read '{}' for link conversion: {err}",
                doc.local_path.display()
            ),
        )
    })?;

    let links: Vec<ExtractedLink> = if doc.is_css {
        extract_css_links(&orig_bytes, Some(&doc.base_url))
    } else {
        extract_html_links(
            &orig_bytes,
            Some(&doc.base_url),
            &HtmlExtractOptions {
                strict_comments: options.strict_comments,
                follow_tags: &[],
                ignore_tags: &[],
            },
        )
        .links
    };

    if links.is_empty() {
        return Ok(false);
    }

    let mut new_bytes = Vec::with_capacity(orig_bytes.len() + 64);
    let mut cursor = 0usize;
    let mut converted_any = false;

    for link in &links {
        if link.value_start < cursor || link.value_end > orig_bytes.len() {
            continue;
        }

        let replacement = decide_replacement(link, &doc.local_path, url_to_local, options);
        let Some(new_target) = replacement else {
            continue;
        };

        new_bytes.extend_from_slice(&orig_bytes[cursor..link.value_start]);
        format_replacement_span(link, &new_target, &mut new_bytes);
        cursor = link.value_end;
        converted_any = true;
    }

    if !converted_any {
        return Ok(false);
    }

    new_bytes.extend_from_slice(&orig_bytes[cursor..]);
    if new_bytes == orig_bytes {
        return Ok(false);
    }

    let parent_dir = doc
        .local_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // `-K` / `--backup-converted`: atomically preserve original bytes in `<file>.orig`
    // before replacing `<file>`.
    if options.backup_converted && backed_up.insert(doc.local_path.clone()) {
        let orig_path = append_orig_suffix(&doc.local_path);
        let mut backup_staged = StagedFile::open(parent_dir, false)?;
        backup_staged.write_all(&orig_bytes).map_err(|err| {
            RwgetError::new(
                WgetExitCode::FileIoError,
                format!(
                    "rwget: Failed writing backup '{}': {err}",
                    orig_path.display()
                ),
            )
        })?;
        let _ = backup_staged.commit_replace(&orig_path)?;
    }

    let mut staged = StagedFile::open(parent_dir, false)?;
    staged.write_all(&new_bytes).map_err(|err| {
        RwgetError::new(
            WgetExitCode::FileIoError,
            format!(
                "rwget: Failed writing converted links to '{}': {err}",
                doc.local_path.display()
            ),
        )
    })?;
    let _ = staged.commit_replace(&doc.local_path)?;

    if options.verbosity == Verbosity::Verbose {
        let _ = writeln!(
            stderr,
            "Converting links in {}... done.",
            doc.local_path.display()
        );
    }

    Ok(true)
}

fn decide_replacement(
    link: &ExtractedLink,
    current_local_file: &Path,
    url_to_local: &HashMap<String, PathBuf>,
    options: &Options,
) -> Option<String> {
    if link.is_base {
        // Nullify `<base href>` so converted relative/complete URLs resolve cleanly.
        if options.convert_links {
            return Some(String::new());
        }
        return None;
    }

    let key = canonical_url_key(&link.resolved_url);
    if let Some(target_local) = url_to_local.get(&key) {
        if options.convert_file_only {
            return Some(convert_basename_only(
                &link.raw_link,
                target_local,
                link.resolved_url.fragment(),
            ));
        }
        if options.convert_links {
            let rel = construct_relative_posix(current_local_file, target_local);
            let mut out = encode_local_href(&rel, link.kind == LinkSpanKind::CssUri);
            if let Some(frag) = link.resolved_url.fragment() {
                out.push('#');
                out.push_str(frag);
            }
            return Some(out);
        }
        return None;
    }

    // Target was NOT downloaded: under `-k`, rewrite non-complete relative URLs to
    // complete absolute remote URLs (stripping any embedded credentials).
    if options.convert_links && !link.is_complete {
        let mut safe = link.resolved_url.clone();
        let _ = safe.set_username("");
        let _ = safe.set_password(None);
        return Some(safe.into());
    }

    None
}

fn format_replacement_span(link: &ExtractedLink, new_target: &str, out: &mut Vec<u8>) {
    match link.kind {
        LinkSpanKind::HtmlAttribute => {
            let q = match link.quote {
                QuoteStyle::Single => '\'',
                QuoteStyle::Double | QuoteStyle::Unquoted => '"',
            };
            out.push(q as u8);
            out.extend_from_slice(html_escape_attr(new_target).as_bytes());
            out.push(q as u8);
        }
        LinkSpanKind::MetaRefresh { timeout_secs } => {
            let q = match link.quote {
                QuoteStyle::Single => '\'',
                QuoteStyle::Double | QuoteStyle::Unquoted => '"',
            };
            let combined = format!("{timeout_secs}; URL={}", html_escape_attr(new_target));
            out.push(q as u8);
            out.extend_from_slice(combined.as_bytes());
            out.push(q as u8);
        }
        LinkSpanKind::HtmlSrcsetItem => {
            out.extend_from_slice(html_escape_attr(new_target).as_bytes());
        }
        LinkSpanKind::CssUri => {
            if link.quote == QuoteStyle::Unquoted {
                out.extend_from_slice(escape_unquoted_css_uri(new_target).as_bytes());
            } else {
                out.extend_from_slice(new_target.as_bytes());
            }
        }
    }
}

/// Computes a POSIX-style relative path from `from_file`'s directory to `to_file`.
///
/// Examples:
/// - `("dir/a.html", "dir/b.html")` -> `"b.html"`
/// - `("dir/a.html", "dir/sub/b.html")` -> `"sub/b.html"`
/// - `("dir/a/x.html", "dir/b/y.html")` -> `"../b/y.html"`
/// - `("dir/a.html", "dir/a.html")` -> `"a.html"`
pub fn construct_relative_posix(from_file: &Path, to_file: &Path) -> String {
    let from_parts = normalized_path_parts(from_file);
    let to_parts = normalized_path_parts(to_file);

    let mut common = 0usize;
    let max_common = from_parts.len().min(to_parts.len());
    while common < max_common && from_parts[common] == to_parts[common] {
        common += 1;
    }

    // Same exact file path.
    if common == from_parts.len() && common == to_parts.len() {
        return to_file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "index.html".to_string());
    }

    let from_rem = &from_parts[common..];
    let to_rem = &to_parts[common..];

    // Remaining directory components in `from_file` (excluding its own filename).
    let up_dirs = from_rem.len().saturating_sub(1);
    let mut segments: Vec<&str> = Vec::with_capacity(up_dirs + to_rem.len());
    segments.extend(std::iter::repeat_n("..", up_dirs));
    for seg in to_rem {
        segments.push(seg.as_str());
    }

    let joined = segments.join("/");
    if up_dirs == 0 {
        if let Some(first_seg) = to_rem.first() {
            if first_seg.contains(':') {
                return format!("./{joined}");
            }
        }
    }
    joined
}

/// Replaces only the basename component of `raw_link` with `target_local`'s filename,
/// preserving scheme, authority, directory prefix, and optional `#fragment`
/// (matching C Wget `CO_CONVERT_BASENAME_ONLY`).
pub fn convert_basename_only(
    raw_link: &str,
    target_local: &Path,
    fragment: Option<&str>,
) -> String {
    let local_basename = target_local
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "index.html".to_string());
    let encoded_base = encode_local_href(&local_basename, false);

    let without_frag = raw_link.split('#').next().unwrap_or(raw_link);

    // Find the last '/' after any `scheme://authority` prefix so `http://host` is not broken.
    let prefix = if let Some(scheme_sep) = without_frag.find("://") {
        let after_scheme = scheme_sep + 3;
        if let Some(rel_slash) = without_frag[after_scheme..].rfind('/') {
            let cut = after_scheme + rel_slash + 1;
            format!("{}{encoded_base}", &without_frag[..cut])
        } else {
            format!("{without_frag}/{encoded_base}")
        }
    } else if let Some(last_slash) = without_frag.rfind('/') {
        format!("{}{encoded_base}", &without_frag[..=last_slash])
    } else {
        encoded_base
    };

    match fragment {
        Some(frag) => format!("{prefix}#{frag}"),
        None => prefix,
    }
}

fn normalized_path_parts(path: &Path) -> Vec<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => parts.push(p.as_os_str().to_string_lossy().into_owned()),
            Component::RootDir => parts.push("/".to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.last().is_some_and(|s| s != "/" && s != "..") {
                    parts.pop();
                } else {
                    parts.push("..".to_string());
                }
            }
            Component::Normal(n) => parts.push(n.to_string_lossy().into_owned()),
        }
    }
    parts
}

fn append_orig_suffix(path: &Path) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(".orig");
    PathBuf::from(os)
}

fn encode_local_href(path: &str, is_css: bool) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '#' => out.push_str("%23"),
            '?' => out.push_str("%3F"),
            ';' => out.push_str("%3B"),
            ' ' => out.push_str("%20"),
            ')' | '(' | '\'' | '"' if is_css => {
                out.push_str(&format!("%{:02X}", ch as u32));
            }
            other => out.push(other),
        }
    }
    out
}

fn escape_unquoted_css_uri(uri: &str) -> String {
    let mut out = String::with_capacity(uri.len());
    for ch in uri.chars() {
        match ch {
            ' ' => out.push_str("%20"),
            ')' => out.push_str("%29"),
            '(' => out.push_str("%28"),
            '\'' => out.push_str("%27"),
            '"' => out.push_str("%22"),
            other => out.push(other),
        }
    }
    out
}

fn html_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use url::Url;

    use super::{construct_relative_posix, convert_basename_only, ConversionRegistry};
    use crate::config::Options;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("rwget-conv-{tag}-{}-{n}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn construct_relative_posix_handles_same_sub_parent_and_self() {
        assert_eq!(
            construct_relative_posix(Path::new("root/a.html"), Path::new("root/b.html")),
            "b.html"
        );
        assert_eq!(
            construct_relative_posix(Path::new("root/a.html"), Path::new("root/sub/b.html")),
            "sub/b.html"
        );
        assert_eq!(
            construct_relative_posix(Path::new("root/x/a.html"), Path::new("root/y/b.html")),
            "../y/b.html"
        );
        assert_eq!(
            construct_relative_posix(Path::new("root/a/b/c.html"), Path::new("root/index.html")),
            "../../index.html"
        );
        assert_eq!(
            construct_relative_posix(Path::new("root/index.html"), Path::new("root/index.html")),
            "index.html"
        );
    }

    #[test]
    fn convert_basename_only_preserves_directory_and_scheme() {
        assert_eq!(
            convert_basename_only(
                "http://127.0.0.1:8080/dir/page",
                Path::new("host/dir/page.html"),
                Some("top"),
            ),
            "http://127.0.0.1:8080/dir/page.html#top"
        );
        assert_eq!(
            convert_basename_only("/dir/page?id=1", Path::new("host/dir/page@id=1.html"), None),
            "/dir/page@id=1.html"
        );
        assert_eq!(
            convert_basename_only("http://example.invalid", Path::new("host/index.html"), None),
            "http://example.invalid/index.html"
        );
    }

    #[test]
    fn converts_html_and_css_links_with_backup_and_base_nullification() {
        let dir = TempDir::new("all");
        let sub = dir.0.join("sub");
        fs::create_dir_all(&sub).unwrap();

        let index_path = dir.0.join("index.html");
        let page_path = sub.join("page.html");
        let css_path = dir.0.join("style.css");
        let img_path = sub.join("bg.png");

        let orig_html = r#"<base href="http://127.0.0.1:8080/"><a href="http://127.0.0.1:8080/sub/page#sec">P</a><a href="missing.html">M</a><link rel="stylesheet" href="style.css">"#;
        let orig_css = r#"body { background: url(http://127.0.0.1:8080/sub/bg.png); }"#;
        fs::write(&index_path, orig_html).unwrap();
        fs::write(&page_path, "<html>ok</html>").unwrap();
        fs::write(&css_path, orig_css).unwrap();
        fs::write(&img_path, b"PNG").unwrap();

        let u_index = Url::parse("http://127.0.0.1:8080/index.html").unwrap();
        let u_page = Url::parse("http://127.0.0.1:8080/sub/page").unwrap();
        let u_css = Url::parse("http://127.0.0.1:8080/style.css").unwrap();
        let u_img = Url::parse("http://127.0.0.1:8080/sub/bg.png").unwrap();

        let mut reg = ConversionRegistry::new();
        reg.register_download(
            &[&u_index],
            index_path.clone(),
            u_index.clone(),
            true,
            false,
        );
        reg.register_download(&[&u_page], page_path.clone(), u_page.clone(), true, false);
        reg.register_download(&[&u_css], css_path.clone(), u_css.clone(), false, true);
        reg.register_download(&[&u_img], img_path.clone(), u_img.clone(), false, false);

        let opts = Options {
            convert_links: true,
            backup_converted: true,
            ..Options::default()
        };
        let mut stderr = Vec::new();
        let count = reg.convert_all_links(&opts, &mut stderr).unwrap();
        assert_eq!(count, 2); // index.html + style.css (page.html had no links -> untouched!)

        let new_html = fs::read_to_string(&index_path).unwrap();
        assert!(new_html.contains(r#"<base href="">"#), "html: {new_html}");
        assert!(
            new_html.contains(r#"href="sub/page.html#sec""#),
            "html: {new_html}"
        );
        assert!(
            new_html.contains(r#"href="http://127.0.0.1:8080/missing.html""#),
            "html: {new_html}"
        );
        assert!(new_html.contains(r#"href="style.css""#), "html: {new_html}");

        let new_css = fs::read_to_string(&css_path).unwrap();
        assert!(new_css.contains("url(sub/bg.png)"), "css: {new_css}");

        // Backups exist for modified files, NOT for unmodified page.html.
        assert_eq!(
            fs::read_to_string(dir.0.join("index.html.orig")).unwrap(),
            orig_html
        );
        assert_eq!(
            fs::read_to_string(dir.0.join("style.css.orig")).unwrap(),
            orig_css
        );
        assert!(!sub.join("page.html.orig").exists());
    }
}
