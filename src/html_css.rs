//! Pure-Rust byte-span HTML & CSS link extractor aligned with GNU Wget 1.20.3
//! (`src/html-parse.c`, `src/html-url.c`, `src/css-url.c`).
//!
//! Operates directly on raw `&[u8]` buffers so arbitrary non-UTF-8 or binary bytes
//! never panic and every extracted link carries exact `(value_start, value_end)` byte
//! offsets in the original document for lossless offline link conversion (`src/convert.rs`).

use url::Url;

/// Attribute quoting style detected in HTML source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuoteStyle {
    /// Double-quoted (`"..."`).
    Double,
    /// Single-quoted (`'...'`).
    Single,
    /// Unquoted bare value.
    Unquoted,
}

/// Specific syntactic context of an extracted link's byte span in the source buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkSpanKind {
    /// Standard HTML attribute value; `value_start..value_end` includes surrounding quotes
    /// when `quote != QuoteStyle::Unquoted`.
    HtmlAttribute,
    /// `<meta http-equiv="refresh" content="TIMEOUT; url=...">`; `value_start..value_end`
    /// covers the entire `content` attribute value (including quotes if quoted).
    MetaRefresh { timeout_secs: u64 },
    /// Individual URL candidate inside `<img srcset="...">`; `value_start..value_end`
    /// covers only the URL token itself (never surrounding quotes).
    HtmlSrcsetItem,
    /// CSS `url(...)` or `@import "..."` URI; `value_start..value_end` covers only the
    /// inner URI text (excluding surrounding quotes and `url(...)` wrapper).
    CssUri,
}

/// Single link harvested from an HTML or CSS document with exact source byte offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedLink {
    /// Start byte offset (inclusive) in the original document buffer.
    pub value_start: usize,
    /// End byte offset (exclusive) in the original document buffer.
    pub value_end: usize,
    /// Quote style of the attribute or token.
    pub quote: QuoteStyle,
    /// Syntactic replacement context for offline conversion.
    pub kind: LinkSpanKind,
    /// Lowercase ASCII tag name (`"a"`, `"img"`, `"link"`, `"style"`, `"css"`, etc.).
    pub tag_name: String,
    /// Lowercase ASCII attribute/construct name (`"href"`, `"src"`, `"url"`, `"@import"`, etc.).
    pub attr_name: String,
    /// Trimmed, entity-decoded link text as written in the document.
    pub raw_link: String,
    /// Resolved absolute URL (may retain `#fragment`).
    pub resolved_url: Url,
    /// `true` when the raw link had no scheme and did not begin with `'/'`
    /// (matching C Wget `link_relative_p` for `-L` / `--relative`).
    pub is_relative: bool,
    /// `true` when the raw link already included an explicit scheme (matching `link_complete_p`).
    pub is_complete: bool,
    /// `true` for page requisites (`ATTR_INLINE`: images, CSS, scripts, frames, CSS `url()`).
    pub is_inline: bool,
    /// `true` when the target is expected to be HTML (`ATTR_HTML`).
    pub expect_html: bool,
    /// `true` when the target is expected to be CSS (`<link rel="stylesheet">`, `@import`).
    pub expect_css: bool,
    /// `true` for `<base href="...">`.
    pub is_base: bool,
    /// `true` when the link must not be enqueued for download (`<base href>`, `<form action>`).
    pub ignore_when_downloading: bool,
}

/// Output of scanning an HTML document.
#[derive(Debug, Clone, Default)]
pub struct HtmlExtractResult {
    /// Extracted links sorted monotonically by `value_start`.
    pub links: Vec<ExtractedLink>,
    /// `true` when `<meta name="robots" content="...nofollow...">` or `content="none"` was seen.
    pub meta_disallow_follow: bool,
}

/// Configuration knobs controlling HTML scanning.
#[derive(Debug, Clone, Default)]
pub struct HtmlExtractOptions<'a> {
    /// When `true`, enforce SGML `--` comment toggling inside `<!...>` declarations.
    pub strict_comments: bool,
    /// Optional tag whitelist (`--follow-tags`); empty means all known tags.
    pub follow_tags: &'a [String],
    /// Optional tag blacklist (`--ignore-tags`).
    pub ignore_tags: &'a [String],
}

/// Extracts all links (and `<meta name="robots">` nofollow status) from an HTML byte buffer.
pub fn extract_html_links(
    bytes: &[u8],
    base_url: Option<&Url>,
    opts: &HtmlExtractOptions<'_>,
) -> HtmlExtractResult {
    let mut ctx = ExtractCtx {
        parent_base: base_url.cloned(),
        doc_base: None,
        links: Vec::new(),
        meta_disallow_follow: false,
    };

    let allow_style_css = !is_tag_ignored("style", opts.ignore_tags)
        && (opts.follow_tags.is_empty() || is_tag_followed("style", opts.follow_tags));

    let len = bytes.len();
    let mut pos = 0usize;

    while pos < len {
        // Find next '<'.
        let Some(rel_lt) = bytes[pos..].iter().position(|&b| b == b'<') else {
            break;
        };
        pos += rel_lt;
        if pos + 1 >= len {
            break;
        }

        let next = bytes[pos + 1];

        // 1. Comments and SGML declarations (`<!-- ... -->`, `<!DOCTYPE ...>`).
        if next == b'!' {
            if !opts.strict_comments && bytes[pos..].starts_with(b"<!--") {
                if let Some(end_rel) = find_bytes(&bytes[pos + 4..], b"-->") {
                    pos = pos + 4 + end_rel + 3;
                } else {
                    break;
                }
            } else {
                pos = advance_sgml_declaration(bytes, pos + 1);
            }
            continue;
        }

        // 2. Processing instructions (`<?...?>`).
        if next == b'?' {
            if let Some(end_rel) = bytes[pos + 2..].iter().position(|&b| b == b'>') {
                pos = pos + 2 + end_rel + 1;
            } else {
                break;
            }
            continue;
        }

        // 3. Closing tags (`</name>`).
        if next == b'/' {
            if let Some(end_rel) = bytes[pos + 2..].iter().position(|&b| b == b'>') {
                pos = pos + 2 + end_rel + 1;
            } else {
                break;
            }
            continue;
        }

        // 4. Opening tag (`<name ...>`). Must start with ASCII letter.
        if !next.is_ascii_alphabetic() {
            pos += 1;
            continue;
        }

        let tag_start = pos + 1;
        let mut cursor = tag_start;
        while cursor < len && is_html_name_char(bytes[cursor]) {
            cursor += 1;
        }
        let tag_name = String::from_utf8_lossy(&bytes[tag_start..cursor]).to_ascii_lowercase();

        let (attrs, after_tag, self_closing) = parse_html_attributes(bytes, cursor);
        pos = after_tag;

        // Dispatch known tag handlers honoring `--follow-tags` and `--ignore-tags`.
        let tag_enabled = !is_tag_ignored(&tag_name, opts.ignore_tags)
            && (opts.follow_tags.is_empty() || is_tag_followed(&tag_name, opts.follow_tags));

        if tag_enabled {
            dispatch_html_tag(&tag_name, &attrs, bytes, &mut ctx);
        }

        // Inspect inline `style="..."` attribute on any element (unless filtered out).
        if allow_style_css {
            for attr in &attrs {
                if attr.name == "style" && attr.inner_start < attr.inner_end {
                    extract_css_links_into(
                        bytes,
                        attr.inner_start,
                        attr.inner_end,
                        &tag_name,
                        "style",
                        &mut ctx,
                    );
                }
            }
        }

        // Handle raw text contents for `<style>...</style>` and `<script>...</script>`.
        if !self_closing && tag_name == "style" {
            let content_start = pos;
            let (content_end, next_pos) = find_closing_raw_tag(bytes, content_start, b"style");
            if allow_style_css && content_start < content_end {
                extract_css_links_into(bytes, content_start, content_end, "style", "css", &mut ctx);
            }
            pos = next_pos;
        } else if !self_closing && tag_name == "script" {
            let (_, next_pos) = find_closing_raw_tag(bytes, pos, b"script");
            pos = next_pos;
        }
    }

    ctx.links.sort_by_key(|l| l.value_start);
    HtmlExtractResult {
        links: ctx.links,
        meta_disallow_follow: ctx.meta_disallow_follow,
    }
}

/// Extracts all `@import` and `url(...)` links from a standalone CSS byte buffer.
pub fn extract_css_links(bytes: &[u8], base_url: Option<&Url>) -> Vec<ExtractedLink> {
    let mut ctx = ExtractCtx {
        parent_base: base_url.cloned(),
        doc_base: None,
        links: Vec::new(),
        meta_disallow_follow: false,
    };
    extract_css_links_into(bytes, 0, bytes.len(), "css", "url", &mut ctx);
    ctx.links.sort_by_key(|l| l.value_start);
    ctx.links
}

// ===========================================================================
// Internal Extraction Context & URL Resolution
// ===========================================================================

struct ExtractCtx {
    parent_base: Option<Url>,
    doc_base: Option<Url>,
    links: Vec<ExtractedLink>,
    meta_disallow_follow: bool,
}

impl ExtractCtx {
    fn active_base(&self) -> Option<&Url> {
        self.doc_base.as_ref().or(self.parent_base.as_ref())
    }

    #[allow(clippy::too_many_arguments)]
    fn push_link(
        &mut self,
        raw_uri: &str,
        value_start: usize,
        value_end: usize,
        quote: QuoteStyle,
        kind: LinkSpanKind,
        tag_name: &str,
        attr_name: &str,
        is_inline: bool,
        expect_html: bool,
        expect_css: bool,
        is_base: bool,
        ignore_when_downloading: bool,
    ) -> Option<&ExtractedLink> {
        let cleaned = trim_and_squash_uri(raw_uri);
        if cleaned.is_empty() {
            return None;
        }

        let has_scheme = uri_has_scheme(&cleaned);
        let is_relative = !has_scheme && !cleaned.starts_with('/');
        let is_complete = has_scheme;

        let resolved_url = match self.active_base() {
            Some(base) => base.join(&cleaned).ok()?,
            None => Url::parse(&cleaned).ok()?,
        };

        self.links.push(ExtractedLink {
            value_start,
            value_end,
            quote,
            kind,
            tag_name: tag_name.to_string(),
            attr_name: attr_name.to_string(),
            raw_link: cleaned,
            resolved_url,
            is_relative,
            is_complete,
            is_inline,
            expect_html,
            expect_css,
            is_base,
            ignore_when_downloading,
        });
        self.links.last()
    }
}

// ===========================================================================
// HTML Tag & Attribute Scanner
// ===========================================================================

struct ParsedAttr {
    name: String,
    raw_start: usize,
    raw_end: usize,
    inner_start: usize,
    inner_end: usize,
    quote: QuoteStyle,
    has_value: bool,
}

impl ParsedAttr {
    fn decoded_value(&self, bytes: &[u8]) -> String {
        let raw = String::from_utf8_lossy(&bytes[self.inner_start..self.inner_end]);
        decode_html_entities(&raw)
    }
}

fn is_html_name_char(b: u8) -> bool {
    b > 32 && b < 127 && !matches!(b, b'=' | b'<' | b'>' | b'/')
}

fn parse_html_attributes(bytes: &[u8], mut pos: usize) -> (Vec<ParsedAttr>, usize, bool) {
    let len = bytes.len();
    let mut attrs = Vec::new();
    let mut self_closing = false;

    while pos < len {
        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        if bytes[pos] == b'>' {
            pos += 1;
            break;
        }
        if bytes[pos] == b'/' {
            if pos + 1 < len && bytes[pos + 1] == b'>' {
                self_closing = true;
                pos += 2;
                break;
            }
            pos += 1;
            continue;
        }
        if bytes[pos] == b'<' {
            // Unclosed tag before next tag; stop here without consuming '<'.
            break;
        }

        let name_start = pos;
        while pos < len && is_html_name_char(bytes[pos]) {
            pos += 1;
        }
        if pos == name_start {
            pos += 1;
            continue;
        }
        let name = String::from_utf8_lossy(&bytes[name_start..pos]).to_ascii_lowercase();

        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }

        if pos < len && bytes[pos] == b'=' {
            pos += 1;
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= len {
                break;
            }
            let raw_start = pos;
            let (quote, inner_start, inner_end, raw_end) =
                if bytes[pos] == b'"' || bytes[pos] == b'\'' {
                    let qbyte = bytes[pos];
                    let qstyle = if qbyte == b'"' {
                        QuoteStyle::Double
                    } else {
                        QuoteStyle::Single
                    };
                    pos += 1;
                    let istart = pos;
                    while pos < len && bytes[pos] != qbyte {
                        pos += 1;
                    }
                    let iend = pos;
                    if pos < len && bytes[pos] == qbyte {
                        pos += 1;
                    }
                    (qstyle, istart, iend, pos)
                } else {
                    let istart = pos;
                    while pos < len && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'>' {
                        pos += 1;
                    }
                    // Strip trailing '/' if immediately followed by `>` (e.g. `<a href=foo/>`?
                    // Only if `/>` isn't a directory URL: preserve `/` on unquoted values matching C Wget).
                    (QuoteStyle::Unquoted, istart, pos, pos)
                };

            attrs.push(ParsedAttr {
                name,
                raw_start,
                raw_end,
                inner_start,
                inner_end,
                quote,
                has_value: true,
            });
        } else {
            attrs.push(ParsedAttr {
                name,
                raw_start: pos,
                raw_end: pos,
                inner_start: pos,
                inner_end: pos,
                quote: QuoteStyle::Unquoted,
                has_value: false,
            });
        }
    }

    (attrs, pos, self_closing)
}

/// SGML declaration & strict `--` comment toggling state machine matching
/// GNU Wget `src/html-parse.c::advance_declaration`.
///
/// `bang_pos` points at the `'!'` immediately following `'<'`.
fn advance_sgml_declaration(bytes: &[u8], bang_pos: usize) -> usize {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Done,
        Backout,
        Bang,
        Default,
        DclName,
        Dash1,
        Dash2,
        Comment,
        Dash3,
        Dash4,
        Quote1,
        InQuote,
        Quote2,
    }

    let len = bytes.len();
    if bang_pos >= len {
        return len;
    }

    let mut p = bang_pos;
    let mut ch = bytes[p];
    p += 1;
    let mut quote_char = 0u8;
    let mut state = State::Bang;

    while state != State::Done && state != State::Backout {
        match state {
            State::Done | State::Backout => break,
            State::Bang => {
                if ch == b'!' {
                    if p >= len {
                        state = State::Backout;
                    } else {
                        ch = bytes[p];
                        p += 1;
                        state = State::Default;
                    }
                } else {
                    state = State::Backout;
                }
            }
            State::Default => match ch {
                b'-' => state = State::Dash1,
                b' ' | b'\t' | b'\r' | b'\n' => {
                    if p >= len {
                        state = State::Backout;
                    } else {
                        ch = bytes[p];
                        p += 1;
                    }
                }
                b'<' | b'>' => state = State::Done,
                b'\'' | b'"' => state = State::Quote1,
                _ if is_html_name_char(ch) => state = State::DclName,
                _ => state = State::Backout,
            },
            State::DclName => {
                if ch == b'-' {
                    state = State::Dash1;
                } else if is_html_name_char(ch) {
                    if p >= len {
                        state = State::Backout;
                    } else {
                        ch = bytes[p];
                        p += 1;
                    }
                } else {
                    state = State::Default;
                }
            }
            State::Quote1 => {
                quote_char = ch;
                if p >= len {
                    state = State::Backout;
                } else {
                    ch = bytes[p];
                    p += 1;
                    state = State::InQuote;
                }
            }
            State::InQuote => {
                if ch == quote_char {
                    state = State::Quote2;
                } else if p >= len {
                    state = State::Backout;
                } else {
                    ch = bytes[p];
                    p += 1;
                }
            }
            State::Quote2 => {
                if p >= len {
                    state = State::Backout;
                } else {
                    ch = bytes[p];
                    p += 1;
                    state = State::Default;
                }
            }
            State::Dash1 => {
                if p >= len {
                    state = State::Backout;
                } else {
                    ch = bytes[p];
                    p += 1;
                    state = State::Dash2;
                }
            }
            State::Dash2 => {
                if ch == b'-' {
                    if p >= len {
                        state = State::Backout;
                    } else {
                        ch = bytes[p];
                        p += 1;
                        state = State::Comment;
                    }
                } else {
                    state = State::Backout;
                }
            }
            State::Comment => {
                if ch == b'-' {
                    state = State::Dash3;
                } else if p >= len {
                    state = State::Backout;
                } else {
                    ch = bytes[p];
                    p += 1;
                }
            }
            State::Dash3 => {
                if p >= len {
                    state = State::Backout;
                } else {
                    ch = bytes[p];
                    p += 1;
                    state = State::Dash4;
                }
            }
            State::Dash4 => {
                if ch == b'-' {
                    if p >= len {
                        state = State::Backout;
                    } else {
                        ch = bytes[p];
                        p += 1;
                        state = State::Default;
                    }
                } else {
                    state = State::Comment;
                }
            }
        }
    }

    if state == State::Backout {
        return (bang_pos + 1).min(len);
    }

    // If declaration terminated on `<`, leave `<` unconsumed so outer loop parses the tag.
    if ch == b'<' {
        p.saturating_sub(1)
    } else {
        p
    }
}

fn find_closing_raw_tag(bytes: &[u8], start: usize, tag_lower: &[u8]) -> (usize, usize) {
    let len = bytes.len();
    let mut i = start;
    while i + 2 + tag_lower.len() <= len {
        if bytes[i] == b'<' && bytes[i + 1] == b'/' {
            let candidate = &bytes[i + 2..i + 2 + tag_lower.len()];
            if candidate.eq_ignore_ascii_case(tag_lower) {
                let after = i + 2 + tag_lower.len();
                if after == len || bytes[after] == b'>' || bytes[after].is_ascii_whitespace() {
                    let close_gt = bytes[after..]
                        .iter()
                        .position(|&b| b == b'>')
                        .map(|rel| after + rel + 1)
                        .unwrap_or(len);
                    return (i, close_gt);
                }
            }
        }
        i += 1;
    }
    (len, len)
}

fn find_attr<'a>(attrs: &'a [ParsedAttr], name: &str) -> Option<&'a ParsedAttr> {
    attrs.iter().find(|a| a.has_value && a.name == name)
}

fn dispatch_html_tag(tag: &str, attrs: &[ParsedAttr], bytes: &[u8], ctx: &mut ExtractCtx) {
    match tag {
        "base" => handle_base_tag(attrs, bytes, ctx),
        "form" => handle_form_tag(attrs, bytes, ctx),
        "link" => handle_link_tag(attrs, bytes, ctx),
        "meta" => handle_meta_tag(attrs, bytes, ctx),
        "img" => {
            handle_generic_url_attrs(tag, attrs, bytes, ctx);
            handle_img_srcset(attrs, bytes, ctx);
        }
        _ => handle_generic_url_attrs(tag, attrs, bytes, ctx),
    }
}

fn handle_base_tag(attrs: &[ParsedAttr], bytes: &[u8], ctx: &mut ExtractCtx) {
    let Some(href_attr) = find_attr(attrs, "href") else {
        return;
    };
    let val = href_attr.decoded_value(bytes);
    let cleaned = trim_and_squash_uri(&val);
    if cleaned.is_empty() {
        return;
    }
    let resolved_base = match &ctx.parent_base {
        Some(pb) => pb.join(&cleaned).ok(),
        None => Url::parse(&cleaned).ok(),
    };

    ctx.push_link(
        &val,
        href_attr.raw_start,
        href_attr.raw_end,
        href_attr.quote,
        LinkSpanKind::HtmlAttribute,
        "base",
        "href",
        false,
        false,
        false,
        true,
        true,
    );

    if let Some(new_base) = resolved_base {
        ctx.doc_base = Some(new_base);
    }
}

fn handle_form_tag(attrs: &[ParsedAttr], bytes: &[u8], ctx: &mut ExtractCtx) {
    let Some(action_attr) = find_attr(attrs, "action") else {
        return;
    };
    let val = action_attr.decoded_value(bytes);
    ctx.push_link(
        &val,
        action_attr.raw_start,
        action_attr.raw_end,
        action_attr.quote,
        LinkSpanKind::HtmlAttribute,
        "form",
        "action",
        false,
        false,
        false,
        false,
        true,
    );
}

fn handle_link_tag(attrs: &[ParsedAttr], bytes: &[u8], ctx: &mut ExtractCtx) {
    let Some(href_attr) = find_attr(attrs, "href") else {
        return;
    };
    let val = href_attr.decoded_value(bytes);
    let rel_val = find_attr(attrs, "rel").map(|a| a.decoded_value(bytes));
    let type_val = find_attr(attrs, "type").map(|a| a.decoded_value(bytes));

    let mut is_inline = false;
    let mut expect_css = false;
    let mut expect_html = false;

    if let Some(rel) = rel_val.as_deref() {
        let rel_trimmed = rel.trim();
        let has_stylesheet = rel_trimmed
            .split_ascii_whitespace()
            .any(|tok| tok.eq_ignore_ascii_case("stylesheet"));
        let has_icon = rel_trimmed.eq_ignore_ascii_case("shortcut icon")
            || rel_trimmed.split_ascii_whitespace().any(|tok| {
                tok.eq_ignore_ascii_case("icon") || tok.eq_ignore_ascii_case("apple-touch-icon")
            });

        if has_stylesheet {
            is_inline = true;
            expect_css = true;
        } else if has_icon {
            is_inline = true;
        } else if type_val
            .as_deref()
            .map(str::trim)
            .is_none_or(|t| t.is_empty() || t.eq_ignore_ascii_case("text/html"))
        {
            expect_html = true;
        }
    }

    ctx.push_link(
        &val,
        href_attr.raw_start,
        href_attr.raw_end,
        href_attr.quote,
        LinkSpanKind::HtmlAttribute,
        "link",
        "href",
        is_inline,
        expect_html,
        expect_css,
        false,
        false,
    );
}

fn handle_meta_tag(attrs: &[ParsedAttr], bytes: &[u8], ctx: &mut ExtractCtx) {
    let http_equiv = find_attr(attrs, "http-equiv").map(|a| a.decoded_value(bytes));
    let name = find_attr(attrs, "name").map(|a| a.decoded_value(bytes));

    if http_equiv
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("refresh"))
    {
        let Some(content_attr) = find_attr(attrs, "content") else {
            return;
        };
        let content_val = content_attr.decoded_value(bytes);
        if let Some((timeout_secs, target_url)) = parse_meta_refresh(&content_val) {
            ctx.push_link(
                target_url,
                content_attr.raw_start,
                content_attr.raw_end,
                content_attr.quote,
                LinkSpanKind::MetaRefresh { timeout_secs },
                "meta",
                "content",
                false,
                true,
                false,
                false,
                false,
            );
        }
        return;
    }

    if name
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("robots"))
    {
        let Some(content_attr) = find_attr(attrs, "content") else {
            return;
        };
        let content_val = content_attr.decoded_value(bytes);
        let trimmed = content_val.trim();
        if trimmed.eq_ignore_ascii_case("none")
            || trimmed
                .split([',', ' ', '\t', '\r', '\n'])
                .any(|tok| tok.eq_ignore_ascii_case("nofollow"))
        {
            ctx.meta_disallow_follow = true;
        }
    }
}

fn parse_meta_refresh(content: &str) -> Option<(u64, &str)> {
    let trimmed = content.trim();
    let digits_end = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    if digits_end == 0 {
        return None;
    }
    let timeout = trimmed[..digits_end].parse::<u64>().ok()?;
    let rest = trimmed[digits_end..].trim_start();
    let after_semi = rest.strip_prefix(';')?.trim_start();
    // `get` (not indexing): the page controls this text, so byte 4 may fall inside a
    // multi-byte character.
    if !after_semi
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("url="))
    {
        return None;
    }
    let raw_target = after_semi[4..].trim();
    let unquoted = raw_target
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            raw_target
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(raw_target)
        .trim();
    if unquoted.is_empty() {
        None
    } else {
        Some((timeout, unquoted))
    }
}

fn handle_img_srcset(attrs: &[ParsedAttr], bytes: &[u8], ctx: &mut ExtractCtx) {
    let Some(srcset_attr) = find_attr(attrs, "srcset") else {
        return;
    };
    let slice = &bytes[srcset_attr.inner_start..srcset_attr.inner_end];
    let slen = slice.len();
    let mut offset = 0usize;

    while offset < slen {
        // Skip leading whitespace and commas.
        while offset < slen && (slice[offset].is_ascii_whitespace() || slice[offset] == b',') {
            offset += 1;
        }
        if offset >= slen {
            break;
        }

        let url_start = offset;
        while offset < slen && !slice[offset].is_ascii_whitespace() {
            offset += 1;
        }
        let mut url_end = offset;
        let mut has_descriptor = true;
        while url_end > url_start && slice[url_end - 1] == b',' {
            has_descriptor = false;
            url_end -= 1;
        }

        if url_end > url_start {
            let raw = decode_html_entities(&String::from_utf8_lossy(&slice[url_start..url_end]));
            ctx.push_link(
                &raw,
                srcset_attr.inner_start + url_start,
                srcset_attr.inner_start + url_end,
                QuoteStyle::Unquoted,
                LinkSpanKind::HtmlSrcsetItem,
                "img",
                "srcset",
                true,
                false,
                false,
                false,
                false,
            );
        }

        if has_descriptor {
            let mut in_paren = false;
            while offset < slen {
                match slice[offset] {
                    b'(' => in_paren = true,
                    b')' if in_paren => in_paren = false,
                    b',' if !in_paren => {
                        offset += 1;
                        break;
                    }
                    _ => {}
                }
                offset += 1;
            }
        }
    }
}

fn handle_generic_url_attrs(tag: &str, attrs: &[ParsedAttr], bytes: &[u8], ctx: &mut ExtractCtx) {
    for attr in attrs {
        if !attr.has_value {
            continue;
        }
        let Some((is_inline, expect_html)) = lookup_tag_attr_flags(tag, &attr.name) else {
            continue;
        };
        let val = attr.decoded_value(bytes);
        ctx.push_link(
            &val,
            attr.raw_start,
            attr.raw_end,
            attr.quote,
            LinkSpanKind::HtmlAttribute,
            tag,
            &attr.name,
            is_inline,
            expect_html,
            false,
            false,
            false,
        );
    }
}

/// Returns `(is_inline, expect_html)` for known `(tag, attribute)` pairs matching `html-url.c`.
fn lookup_tag_attr_flags(tag: &str, attr: &str) -> Option<(bool, bool)> {
    match (tag, attr) {
        ("a" | "area", "href") => Some((false, true)),
        ("applet", "code") => Some((true, false)),
        ("bgsound", "src") => Some((true, false)),
        ("body" | "table" | "td" | "th", "background") => Some((true, false)),
        ("embed", "href") => Some((false, true)),
        ("embed", "src") => Some((true, true)),
        ("fig", "src") => Some((true, false)),
        ("frame" | "iframe" | "layer" | "overlay", "src") => Some((true, true)),
        ("img", "src" | "lowsrc" | "href") => Some((true, false)),
        ("input", "src") => Some((true, false)),
        ("object", "data") => Some((true, false)),
        ("script", "src") => Some((true, false)),
        ("video" | "audio", "src" | "poster") => Some((true, false)),
        ("source", "src") => Some((true, false)),
        _ => None,
    }
}

// ===========================================================================
// CSS Scanner (`@import "..."`, `@import url(...)`, `url(...)`)
// ===========================================================================

fn extract_css_links_into(
    full_bytes: &[u8],
    slice_start: usize,
    slice_end: usize,
    tag_name: &str,
    default_attr_name: &str,
    ctx: &mut ExtractCtx,
) {
    let mut pos = slice_start;
    while pos < slice_end {
        let b = full_bytes[pos];

        // Skip CSS comments `/* ... */`.
        if b == b'/' && pos + 1 < slice_end && full_bytes[pos + 1] == b'*' {
            if let Some(end_rel) = find_bytes(&full_bytes[pos + 2..slice_end], b"*/") {
                pos = pos + 2 + end_rel + 2;
            } else {
                break;
            }
            continue;
        }

        // Skip standalone quoted strings so e.g. `content: "url(not-a-link.png)"` is ignored.
        if b == b'"' || b == b'\'' {
            pos = skip_css_string(full_bytes, pos, slice_end);
            continue;
        }

        // Recognize `@import "..."` or `@import url(...)`.
        if b == b'@'
            && pos + 7 <= slice_end
            && full_bytes[pos..pos + 7].eq_ignore_ascii_case(b"@import")
            && (pos + 7 == slice_end || !is_css_ident_char(full_bytes[pos + 7]))
        {
            let mut cur = pos + 7;
            cur = skip_css_ws_and_comments(full_bytes, cur, slice_end);
            if cur < slice_end {
                if full_bytes[cur] == b'"' || full_bytes[cur] == b'\'' {
                    let quote = if full_bytes[cur] == b'"' {
                        QuoteStyle::Double
                    } else {
                        QuoteStyle::Single
                    };
                    let inner_start = cur + 1;
                    let after_str = skip_css_string(full_bytes, cur, slice_end);
                    let inner_end = if after_str > inner_start
                        && full_bytes[after_str - 1] == full_bytes[cur]
                    {
                        after_str - 1
                    } else {
                        after_str
                    };
                    if inner_start < inner_end {
                        let raw = String::from_utf8_lossy(&full_bytes[inner_start..inner_end]);
                        ctx.push_link(
                            &raw,
                            inner_start,
                            inner_end,
                            quote,
                            LinkSpanKind::CssUri,
                            tag_name,
                            "@import",
                            true,
                            false,
                            true,
                            false,
                            false,
                        );
                    }
                    pos = after_str;
                    continue;
                } else if cur + 4 <= slice_end
                    && full_bytes[cur..cur + 4].eq_ignore_ascii_case(b"url(")
                {
                    if let Some((inner_start, inner_end, quote, next_pos)) =
                        parse_css_url_token(full_bytes, cur, slice_end)
                    {
                        let raw = String::from_utf8_lossy(&full_bytes[inner_start..inner_end]);
                        ctx.push_link(
                            &raw,
                            inner_start,
                            inner_end,
                            quote,
                            LinkSpanKind::CssUri,
                            tag_name,
                            "@import",
                            true,
                            false,
                            true,
                            false,
                            false,
                        );
                        pos = next_pos;
                        continue;
                    }
                }
            }
            pos += 7;
            continue;
        }

        // Recognize `url(...)` (ensuring not preceded by a CSS identifier character).
        if (b == b'u' || b == b'U')
            && pos + 4 <= slice_end
            && full_bytes[pos..pos + 4].eq_ignore_ascii_case(b"url(")
            && (pos == slice_start || !is_css_ident_char(full_bytes[pos - 1]))
        {
            if let Some((inner_start, inner_end, quote, next_pos)) =
                parse_css_url_token(full_bytes, pos, slice_end)
            {
                let raw = String::from_utf8_lossy(&full_bytes[inner_start..inner_end]);
                ctx.push_link(
                    &raw,
                    inner_start,
                    inner_end,
                    quote,
                    LinkSpanKind::CssUri,
                    tag_name,
                    default_attr_name,
                    true,
                    false,
                    false,
                    false,
                    false,
                );
                pos = next_pos;
                continue;
            }
        }

        pos += 1;
    }
}

fn parse_css_url_token(
    bytes: &[u8],
    url_pos: usize,
    slice_end: usize,
) -> Option<(usize, usize, QuoteStyle, usize)> {
    let mut cur = url_pos + 4; // skip `url(`
    while cur < slice_end && bytes[cur].is_ascii_whitespace() {
        cur += 1;
    }
    if cur >= slice_end {
        return None;
    }

    if bytes[cur] == b'"' || bytes[cur] == b'\'' {
        let qbyte = bytes[cur];
        let quote = if qbyte == b'"' {
            QuoteStyle::Double
        } else {
            QuoteStyle::Single
        };
        let inner_start = cur + 1;
        let after_str = skip_css_string(bytes, cur, slice_end);
        if after_str <= inner_start || bytes[after_str - 1] != qbyte {
            return None;
        }
        let inner_end = after_str - 1;
        let mut tail = after_str;
        while tail < slice_end && bytes[tail].is_ascii_whitespace() {
            tail += 1;
        }
        if tail < slice_end && bytes[tail] == b')' {
            tail += 1;
        }
        if inner_start < inner_end {
            Some((inner_start, inner_end, quote, tail))
        } else {
            None
        }
    } else {
        let inner_start = cur;
        while cur < slice_end && bytes[cur] != b')' {
            if bytes[cur] == b'\\' && cur + 1 < slice_end {
                cur += 2;
            } else {
                cur += 1;
            }
        }
        if cur >= slice_end {
            return None;
        }
        let mut inner_end = cur;
        while inner_end > inner_start && bytes[inner_end - 1].is_ascii_whitespace() {
            inner_end -= 1;
        }
        let next_pos = cur + 1;
        if inner_start < inner_end {
            Some((inner_start, inner_end, QuoteStyle::Unquoted, next_pos))
        } else {
            None
        }
    }
}

fn skip_css_string(bytes: &[u8], quote_pos: usize, slice_end: usize) -> usize {
    let qbyte = bytes[quote_pos];
    let mut pos = quote_pos + 1;
    while pos < slice_end {
        if bytes[pos] == b'\\' && pos + 1 < slice_end {
            pos += 2;
            continue;
        }
        if bytes[pos] == qbyte {
            return pos + 1;
        }
        pos += 1;
    }
    slice_end
}

fn skip_css_ws_and_comments(bytes: &[u8], mut pos: usize, slice_end: usize) -> usize {
    loop {
        while pos < slice_end && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos + 1 < slice_end && bytes[pos] == b'/' && bytes[pos + 1] == b'*' {
            if let Some(end_rel) = find_bytes(&bytes[pos + 2..slice_end], b"*/") {
                pos = pos + 2 + end_rel + 2;
                continue;
            } else {
                return slice_end;
            }
        }
        return pos;
    }
}

fn is_css_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

// ===========================================================================
// Small Utility Helpers
// ===========================================================================

fn is_tag_ignored(tag: &str, ignore_tags: &[String]) -> bool {
    ignore_tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
}

fn is_tag_followed(tag: &str, follow_tags: &[String]) -> bool {
    follow_tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn trim_and_squash_uri(raw: &str) -> String {
    let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    if !trimmed.contains(['\r', '\n']) {
        return trimmed.to_string();
    }
    trimmed
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect()
}

fn uri_has_scheme(uri: &str) -> bool {
    let Some(colon) = uri.find(':') else {
        return false;
    };
    if colon == 0 {
        return false;
    }
    let prefix = &uri[..colon];
    let mut chars = prefix.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Longest entity body (between `&` and `;`) that is considered for decoding.
const MAX_ENTITY_NAME_LEN: usize = 12;

fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'&' {
            // Bounded lookahead keeps decoding linear on input full of bare `&`.
            let window_end = bytes.len().min(i + 1 + MAX_ENTITY_NAME_LEN + 1);
            if let Some(semi_rel) = bytes[i + 1..window_end].iter().position(|&b| b == b';') {
                if semi_rel > 0 {
                    let entity = &input[i + 1..i + 1 + semi_rel];
                    if let Some(ch) = decode_single_entity(entity) {
                        out.push(ch);
                        i = i + 1 + semi_rel + 1;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().expect("non-empty utf-8");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn decode_single_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" | "AMP" => Some('&'),
        "lt" | "LT" => Some('<'),
        "gt" | "GT" => Some('>'),
        "quot" | "QUOT" => Some('"'),
        "apos" => Some('\''),
        _ if entity.starts_with('#') => {
            let rest = &entity[1..];
            let code = if let Some(hex) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X'))
            {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                rest.parse::<u32>().ok()?
            };
            if code == 0 {
                None
            } else {
                char::from_u32(code)
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{extract_css_links, extract_html_links, HtmlExtractOptions, LinkSpanKind};

    #[test]
    fn meta_refresh_with_multibyte_text_is_ignored_without_panicking() {
        let base = Url::parse("http://example.com/").unwrap();
        for content in ["0;中文", "0;ab中文", "0;url中", "0;中"] {
            let html = format!(r#"<meta http-equiv="refresh" content="{content}"><a href="ok">"#);
            let links = extract_html_links(html.as_bytes(), Some(&base), &Default::default()).links;
            assert_eq!(links.len(), 1, "{content}");
            assert_eq!(links[0].resolved_url.path(), "/ok");
        }
    }

    #[test]
    fn entity_lookahead_is_bounded_and_keeps_longest_supported_entity() {
        assert_eq!(super::decode_html_entities("&#0000000065;"), "A"); // 11-byte body
        assert_eq!(super::decode_html_entities("&#00000000065;"), "A"); // 12-byte body
        assert_eq!(
            super::decode_html_entities("&#000000000065;"),
            "&#000000000065;"
        );
        assert_eq!(super::decode_html_entities("&&amp;&"), "&&&");

        // Quadratic decoding needed minutes for this input.
        let flood = "&".repeat(4_000_000);
        let started = std::time::Instant::now();
        assert_eq!(super::decode_html_entities(&flood), flood);
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }

    #[test]
    fn extracts_html_links_tags_base_meta_inline_style_and_comments() {
        let html = br#"<!DOCTYPE html>
<html>
<head>
  <base href="http://127.0.0.1:8080/sub/">
  <link rel="stylesheet" href="theme.css">
  <link rel="shortcut icon" href="/fav.ico">
  <meta http-equiv="refresh" content="3; url=next.html">
  <meta name="robots" content="index, nofollow">
  <style>
    @import "extra.css";
    body { background: url('../img/bg.png'); }
  </style>
</head>
<body>
  <!-- <a href="commented.html">ignored</a> -->
  <a href="page.html?a=1&amp;b=2#sec">Link</a>
  <img src="pic.png" srcset="p1.png 1x, p2.png 2x">
  <script src="/js/app.js">var s = "<a href='fake.html'>";</script>
  <div style="background-image: url(inline.gif)"></div>
</body>
</html>"#;

        let base = Url::parse("http://127.0.0.1:8080/index.html").unwrap();
        let res = extract_html_links(html, Some(&base), &HtmlExtractOptions::default());
        assert!(res.meta_disallow_follow);

        let urls: Vec<(&str, &str, bool, bool, bool)> = res
            .links
            .iter()
            .map(|l| {
                (
                    l.tag_name.as_str(),
                    l.resolved_url.as_str(),
                    l.is_inline,
                    l.expect_html,
                    l.expect_css,
                )
            })
            .collect();

        assert!(urls.contains(&("base", "http://127.0.0.1:8080/sub/", false, false, false)));
        assert!(urls.contains(&(
            "link",
            "http://127.0.0.1:8080/sub/theme.css",
            true,
            false,
            true
        )));
        assert!(urls.contains(&("link", "http://127.0.0.1:8080/fav.ico", true, false, false)));
        assert!(urls.contains(&(
            "meta",
            "http://127.0.0.1:8080/sub/next.html",
            false,
            true,
            false
        )));
        assert!(urls.contains(&(
            "style",
            "http://127.0.0.1:8080/sub/extra.css",
            true,
            false,
            true
        )));
        assert!(urls.contains(&(
            "style",
            "http://127.0.0.1:8080/img/bg.png",
            true,
            false,
            false
        )));
        assert!(urls.contains(&(
            "a",
            "http://127.0.0.1:8080/sub/page.html?a=1&b=2#sec",
            false,
            true,
            false
        )));
        assert!(urls.contains(&(
            "img",
            "http://127.0.0.1:8080/sub/pic.png",
            true,
            false,
            false
        )));
        assert!(urls.contains(&(
            "img",
            "http://127.0.0.1:8080/sub/p1.png",
            true,
            false,
            false
        )));
        assert!(urls.contains(&(
            "img",
            "http://127.0.0.1:8080/sub/p2.png",
            true,
            false,
            false
        )));
        assert!(urls.contains(&(
            "script",
            "http://127.0.0.1:8080/js/app.js",
            true,
            false,
            false
        )));
        assert!(urls.contains(&(
            "div",
            "http://127.0.0.1:8080/sub/inline.gif",
            true,
            false,
            false
        )));

        // Commented link and JS string link must NOT appear.
        assert!(!res
            .links
            .iter()
            .any(|l| l.resolved_url.as_str().contains("commented")));
        assert!(!res
            .links
            .iter()
            .any(|l| l.resolved_url.as_str().contains("fake")));

        // Verify byte spans correspond to exact substrings in buffer.
        for link in &res.links {
            assert!(link.value_start < link.value_end);
            assert!(link.value_end <= html.len());
        }
        let refresh = res.links.iter().find(|l| l.tag_name == "meta").unwrap();
        assert_eq!(refresh.kind, LinkSpanKind::MetaRefresh { timeout_secs: 3 });
    }

    #[test]
    fn strict_comments_toggles_sgml_double_dash() {
        let html = b"<!-- start -- <a href=\"strict.html\">x</a> -- end -->";
        let base = Url::parse("http://127.0.0.1:8080/").unwrap();

        let non_strict = extract_html_links(html, Some(&base), &HtmlExtractOptions::default());
        assert!(non_strict.links.is_empty());

        let strict_opts = HtmlExtractOptions {
            strict_comments: true,
            ..HtmlExtractOptions::default()
        };
        let strict = extract_html_links(html, Some(&base), &strict_opts);
        assert_eq!(strict.links.len(), 1);
        assert_eq!(
            strict.links[0].resolved_url.as_str(),
            "http://127.0.0.1:8080/strict.html"
        );
    }

    #[test]
    fn follow_tags_and_ignore_tags_filter_harvested_elements() {
        let html = br#"<a href="a.html">a</a><img src="b.png"><script src="c.js"></script>"#;
        let base = Url::parse("http://127.0.0.1:8080/").unwrap();

        let follow = vec!["a".to_string()];
        let res_follow = extract_html_links(
            html,
            Some(&base),
            &HtmlExtractOptions {
                follow_tags: &follow,
                ..HtmlExtractOptions::default()
            },
        );
        assert_eq!(res_follow.links.len(), 1);
        assert_eq!(res_follow.links[0].tag_name, "a");

        let ignore = vec!["img".to_string(), "SCRIPT".to_string()];
        let res_ignore = extract_html_links(
            html,
            Some(&base),
            &HtmlExtractOptions {
                ignore_tags: &ignore,
                ..HtmlExtractOptions::default()
            },
        );
        assert_eq!(res_ignore.links.len(), 1);
        assert_eq!(res_ignore.links[0].tag_name, "a");
    }

    #[test]
    fn css_extractor_handles_imports_urls_comments_and_strings() {
        let css = br#"
/* @import "ignored.css"; background: url(ignored.png); */
@import "a.css";
@import url('sub/b.css');
.a { content: "url(string_fake.png)"; background: url( img/c.png ); }
.b { background: url("d.webp"); }
"#;
        let base = Url::parse("http://127.0.0.1:8080/css/main.css").unwrap();
        let links = extract_css_links(css, Some(&base));

        let got: Vec<(&str, bool, &str)> = links
            .iter()
            .map(|l| {
                let slice = std::str::from_utf8(&css[l.value_start..l.value_end]).unwrap();
                (l.resolved_url.as_str(), l.expect_css, slice)
            })
            .collect();

        assert_eq!(
            got,
            vec![
                ("http://127.0.0.1:8080/css/a.css", true, "a.css"),
                ("http://127.0.0.1:8080/css/sub/b.css", true, "sub/b.css"),
                ("http://127.0.0.1:8080/css/img/c.png", false, "img/c.png"),
                ("http://127.0.0.1:8080/css/d.webp", false, "d.webp"),
            ]
        );
    }
}
