//! Strictly read-only loader and validator for frozen compatibility fixtures
//! stored under `tests/fixtures/compat/*.json`.
//!
//! By design this module provides ZERO file-writing APIs so tests can never
//! mutate or auto-rewrite frozen expectations.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::support::sandbox::assert_no_sensitive_leaks;
use crate::support::sha256::{baseline_payload_sha256, BASELINE_PAYLOAD_LEN};

/// Top-level frozen compatibility fixture document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatFixture {
    pub schema_version: u32,
    pub id: String,
    pub description: String,
    pub reference_wget_version: String,
    pub reference_binary_sha256: String,
    pub scenarios: Vec<ScenarioExpectation>,
}

/// Expected observable behavior for a single baseline scenario or subcase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioExpectation {
    pub name: String,
    pub description: String,
    pub exit_code: i32,
    pub stdout_empty: bool,
    pub stderr_non_empty: bool,
    pub expected_file: Option<String>,
    pub expected_file_len: Option<usize>,
    pub expected_file_sha256: Option<String>,
    pub expected_work_file_count: usize,
    pub expected_origin_requests: usize,
    pub expected_origin_method: Option<String>,
    pub expected_origin_target: Option<String>,
    pub expected_proxy_requests: Option<usize>,
    pub expected_socks5: Option<Socks5Expectation>,
}

/// Expected SOCKS5 handshake/connect metadata recorded by the local SOCKS5 test proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Expectation {
    pub greeting_methods: Vec<u8>,
    pub selected_method: Option<u8>,
    pub auth_attempted: bool,
    pub auth_succeeded: Option<bool>,
    pub command: Option<u8>,
    pub atyp: Option<u8>,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub reply_code: Option<u8>,
}

impl CompatFixture {
    /// Looks up a scenario by exact name within this fixture.
    pub fn scenario(&self, name: &str) -> &ScenarioExpectation {
        self.scenarios
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("scenario {name:?} not found in fixture {:?}", self.id))
    }
}

/// Returns the read-only directory path containing frozen compatibility fixtures.
pub fn compat_fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("compat")
}

/// Returns the read-only directory path containing frozen M7a FTP/FTPS fixtures.
#[allow(dead_code)]
pub fn m7a_fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("m7a")
}

/// Returns the read-only directory path containing frozen M7b recursive/mirror fixtures.
#[allow(dead_code)]
pub fn m7b_fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("m7b")
}

/// Returns the read-only directory path containing frozen M7c archive/CLI fixtures.
#[allow(dead_code)]
pub fn m7c_fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("m7c")
}

/// Top-level frozen M7c WARC/timestamping/HTTP-scripting compatibility fixture document.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct M7cArchiveFixture {
    pub schema_version: u32,
    pub id: String,
    pub description: String,
    pub reference_wget_version: String,
    pub reference_binary_sha256: String,
    pub scenarios: Vec<M7cArchiveScenario>,
}

/// Expected observable behavior for a single M7c scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct M7cArchiveScenario {
    pub name: String,
    pub description: String,
    pub exit_code: i32,
    pub stdout_empty: bool,
    pub stderr_non_empty: bool,
    pub expected_warc_record_types: Vec<String>,
    pub expected_payload_sha1_base32: Option<String>,
    pub expected_http_method: Option<String>,
    pub expected_header_seen: Option<String>,
    pub expected_saved_file: Option<String>,
    pub expected_file_must_contain: Vec<String>,
    pub expected_file_exact: Option<String>,
}

#[allow(dead_code)]
impl M7cArchiveFixture {
    pub fn scenario(&self, name: &str) -> &M7cArchiveScenario {
        self.scenarios
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("scenario {name:?} not found in M7c fixture {:?}", self.id))
    }
}

/// Loads and parses a single M7c fixture file by ID (without `.json` extension).
#[allow(dead_code)]
pub fn load_m7c_fixture(id: &str) -> M7cArchiveFixture {
    let path = m7c_fixtures_dir().join(format!("{id}.json"));
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read frozen M7c fixture {}: {e}", path.display()));
    parse_m7c_fixture(&raw)
        .unwrap_or_else(|e| panic!("parse frozen M7c fixture {}: {e}", path.display()))
}

/// Loads all `.json` fixtures from `tests/fixtures/m7c/` in deterministic filename order.
#[allow(dead_code)]
pub fn load_all_m7c_fixtures() -> Vec<(String, String, M7cArchiveFixture)> {
    let dir = m7c_fixtures_dir();
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("list M7c fixtures dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("read dir entry").path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort();

    entries
        .into_iter()
        .map(|path| {
            let filename = path
                .file_name()
                .expect("fixture filename")
                .to_string_lossy()
                .into_owned();
            let raw = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read frozen M7c fixture {}: {e}", path.display()));
            let parsed = parse_m7c_fixture(&raw)
                .unwrap_or_else(|e| panic!("parse frozen M7c fixture {}: {e}", path.display()));
            (filename, raw, parsed)
        })
        .collect()
}

/// Validates structural invariants, SHA-256 format, exit codes, and zero sensitive leaks
/// for a frozen M7c fixture.
#[allow(dead_code)]
pub fn validate_m7c_fixture(filename: &str, raw_text: &str, fixture: &M7cArchiveFixture) {
    assert_no_sensitive_leaks(filename, raw_text);
    assert_eq!(
        fixture.schema_version, 1,
        "{filename}: unsupported schema_version"
    );
    let expected_stem = filename.strip_suffix(".json").unwrap_or(filename);
    assert_eq!(
        fixture.id, expected_stem,
        "{filename}: fixture id must match filename stem"
    );
    assert!(
        !fixture.description.trim().is_empty(),
        "{filename}: description must be non-empty"
    );
    assert!(
        !fixture.reference_wget_version.trim().is_empty(),
        "{filename}: reference_wget_version must be non-empty"
    );
    assert!(
        is_lower_sha256_hex(&fixture.reference_binary_sha256),
        "{filename}: reference_binary_sha256 must be 64 lowercase hex characters"
    );
    assert!(
        !fixture.scenarios.is_empty(),
        "{filename}: scenarios array must not be empty"
    );

    let mut seen_names = HashSet::new();
    for scenario in &fixture.scenarios {
        assert!(
            !scenario.name.trim().is_empty(),
            "{filename}: scenario name must be non-empty"
        );
        assert!(
            seen_names.insert(scenario.name.as_str()),
            "{filename}: duplicate scenario name {:?}",
            scenario.name
        );
        assert!(
            (0..=8).contains(&scenario.exit_code),
            "{filename}/{}: exit_code {} outside 0..=8",
            scenario.name,
            scenario.exit_code
        );
    }
}

/// Top-level frozen M7b recursive/mirror compatibility fixture document.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct M7bMirrorFixture {
    pub schema_version: u32,
    pub id: String,
    pub description: String,
    pub reference_wget_version: String,
    pub reference_binary_sha256: String,
    pub scenarios: Vec<M7bMirrorScenario>,
}

/// Expected file-content substring assertions for converted offline links.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct M7bLinkAssertion {
    pub file: String,
    pub must_contain: Vec<String>,
    pub must_not_contain: Vec<String>,
}

/// Expected observable behavior for a single M7b recursive/mirror scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct M7bMirrorScenario {
    pub name: String,
    pub description: String,
    pub exit_code: i32,
    pub stdout_empty: bool,
    pub stderr_non_empty: bool,
    pub expected_relative_files: Vec<String>,
    pub expected_requested_paths: Vec<String>,
    pub expected_forbidden_paths: Vec<String>,
    pub expected_link_assertions: Vec<M7bLinkAssertion>,
}

#[allow(dead_code)]
impl M7bMirrorFixture {
    pub fn scenario(&self, name: &str) -> &M7bMirrorScenario {
        self.scenarios
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("scenario {name:?} not found in M7b fixture {:?}", self.id))
    }
}

/// Loads and parses a single M7b mirror fixture file by ID (without `.json` extension).
#[allow(dead_code)]
pub fn load_m7b_fixture(id: &str) -> M7bMirrorFixture {
    let path = m7b_fixtures_dir().join(format!("{id}.json"));
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read frozen M7b fixture {}: {e}", path.display()));
    parse_m7b_fixture(&raw)
        .unwrap_or_else(|e| panic!("parse frozen M7b fixture {}: {e}", path.display()))
}

/// Loads all `.json` fixtures from `tests/fixtures/m7b/` in deterministic filename order.
#[allow(dead_code)]
pub fn load_all_m7b_fixtures() -> Vec<(String, String, M7bMirrorFixture)> {
    let dir = m7b_fixtures_dir();
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("list M7b fixtures dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("read dir entry").path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort();

    entries
        .into_iter()
        .map(|path| {
            let filename = path
                .file_name()
                .expect("fixture filename")
                .to_string_lossy()
                .into_owned();
            let raw = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read frozen M7b fixture {}: {e}", path.display()));
            let parsed = parse_m7b_fixture(&raw)
                .unwrap_or_else(|e| panic!("parse frozen M7b fixture {}: {e}", path.display()));
            (filename, raw, parsed)
        })
        .collect()
}

/// Validates structural invariants, SHA-256 format, exit codes, and zero sensitive leaks
/// for a frozen M7b mirror fixture.
#[allow(dead_code)]
pub fn validate_m7b_fixture(filename: &str, raw_text: &str, fixture: &M7bMirrorFixture) {
    assert_no_sensitive_leaks(filename, raw_text);
    assert_eq!(
        fixture.schema_version, 1,
        "{filename}: unsupported schema_version"
    );
    let expected_stem = filename.strip_suffix(".json").unwrap_or(filename);
    assert_eq!(
        fixture.id, expected_stem,
        "{filename}: fixture id must match filename stem"
    );
    assert!(
        !fixture.description.trim().is_empty(),
        "{filename}: description must be non-empty"
    );
    assert!(
        !fixture.reference_wget_version.trim().is_empty(),
        "{filename}: reference_wget_version must be non-empty"
    );
    assert!(
        is_lower_sha256_hex(&fixture.reference_binary_sha256),
        "{filename}: reference_binary_sha256 must be 64 lowercase hex characters"
    );
    assert!(
        !fixture.scenarios.is_empty(),
        "{filename}: scenarios array must not be empty"
    );

    let mut seen_names = HashSet::new();
    for scenario in &fixture.scenarios {
        assert!(
            !scenario.name.trim().is_empty(),
            "{filename}: scenario name must be non-empty"
        );
        assert!(
            seen_names.insert(scenario.name.as_str()),
            "{filename}: duplicate scenario name {:?}",
            scenario.name
        );
        assert!(
            (0..=8).contains(&scenario.exit_code),
            "{filename}/{}: exit_code {} outside 0..=8",
            scenario.name,
            scenario.exit_code
        );
        for rel in &scenario.expected_relative_files {
            assert!(
                !rel.is_empty() && !rel.starts_with('/') && !rel.contains(".."),
                "{filename}/{}: unsafe expected relative file {rel:?}",
                scenario.name
            );
        }
    }
}

/// Loads and parses a single fixture file by ID (without `.json` extension).
pub fn load_fixture(id: &str) -> CompatFixture {
    load_fixture_from_dir(&compat_fixtures_dir(), id)
}

/// Loads and parses a single M7a fixture file by ID (without `.json` extension).
#[allow(dead_code)]
pub fn load_m7a_fixture(id: &str) -> CompatFixture {
    load_fixture_from_dir(&m7a_fixtures_dir(), id)
}

fn load_fixture_from_dir(dir: &Path, id: &str) -> CompatFixture {
    let path = dir.join(format!("{id}.json"));
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read frozen fixture {}: {e}", path.display()));
    parse_fixture(&raw).unwrap_or_else(|e| panic!("parse frozen fixture {}: {e}", path.display()))
}

/// Loads all `.json` fixtures from `tests/fixtures/compat/` in deterministic filename order.
pub fn load_all_fixtures() -> Vec<(String, String, CompatFixture)> {
    load_all_fixtures_from_dir(&compat_fixtures_dir())
}

/// Loads all `.json` fixtures from `tests/fixtures/m7a/` in deterministic filename order.
#[allow(dead_code)]
pub fn load_all_m7a_fixtures() -> Vec<(String, String, CompatFixture)> {
    load_all_fixtures_from_dir(&m7a_fixtures_dir())
}

fn load_all_fixtures_from_dir(dir: &Path) -> Vec<(String, String, CompatFixture)> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("list fixtures dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("read dir entry").path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort();

    entries
        .into_iter()
        .map(|path| {
            let filename = path
                .file_name()
                .expect("fixture filename")
                .to_string_lossy()
                .into_owned();
            let raw = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read frozen fixture {}: {e}", path.display()));
            let parsed = parse_fixture(&raw)
                .unwrap_or_else(|e| panic!("parse frozen fixture {}: {e}", path.display()));
            (filename, raw, parsed)
        })
        .collect()
}

/// Validates structural invariants, SHA-256 consistency, exit codes, and zero sensitive leaks.
pub fn validate_fixture(filename: &str, raw_text: &str, fixture: &CompatFixture) {
    assert_no_sensitive_leaks(filename, raw_text);

    assert_eq!(
        fixture.schema_version, 1,
        "{filename}: unsupported schema_version"
    );
    let expected_stem = filename.strip_suffix(".json").unwrap_or(filename);
    assert_eq!(
        fixture.id, expected_stem,
        "{filename}: fixture id must match filename stem"
    );
    assert!(
        !fixture.description.trim().is_empty(),
        "{filename}: description must be non-empty"
    );
    assert!(
        !fixture.reference_wget_version.trim().is_empty(),
        "{filename}: reference_wget_version must be non-empty"
    );
    assert!(
        is_lower_sha256_hex(&fixture.reference_binary_sha256),
        "{filename}: reference_binary_sha256 must be 64 lowercase hex characters"
    );
    assert!(
        !fixture.scenarios.is_empty(),
        "{filename}: scenarios array must not be empty"
    );

    let expected_payload_sha = baseline_payload_sha256();
    let mut seen_names = HashSet::new();

    for scenario in &fixture.scenarios {
        assert!(
            !scenario.name.trim().is_empty(),
            "{filename}: scenario name must be non-empty"
        );
        assert!(
            seen_names.insert(scenario.name.as_str()),
            "{filename}: duplicate scenario name {:?}",
            scenario.name
        );
        assert!(
            !scenario.description.trim().is_empty(),
            "{filename}/{}: description must be non-empty",
            scenario.name
        );
        assert!(
            (0..=8).contains(&scenario.exit_code),
            "{filename}/{}: exit_code {} outside GNU Wget range 0..=8",
            scenario.name,
            scenario.exit_code
        );

        match &scenario.expected_file {
            Some(file_name) => {
                assert!(
                    !file_name.is_empty() && !file_name.contains('/') && !file_name.contains('\\'),
                    "{filename}/{}: expected_file must be a safe basename, got {file_name:?}",
                    scenario.name
                );
                let len = scenario.expected_file_len.unwrap_or_else(|| {
                    panic!(
                        "{filename}/{}: expected_file_len required when expected_file is set",
                        scenario.name
                    )
                });
                let sha = scenario.expected_file_sha256.as_deref().unwrap_or_else(|| {
                    panic!(
                        "{filename}/{}: expected_file_sha256 required when expected_file is set",
                        scenario.name
                    )
                });
                assert!(
                    is_lower_sha256_hex(sha),
                    "{filename}/{}: expected_file_sha256 must be 64 lowercase hex chars",
                    scenario.name
                );
                assert!(
                    scenario.expected_work_file_count >= 1,
                    "{filename}/{}: expected_work_file_count must be >= 1 when file is expected",
                    scenario.name
                );
                if file_name == "payload.bin" {
                    assert_eq!(
                        len, BASELINE_PAYLOAD_LEN,
                        "{filename}/{}: payload.bin length mismatch",
                        scenario.name
                    );
                    assert_eq!(
                        sha, expected_payload_sha,
                        "{filename}/{}: payload.bin SHA-256 mismatch with baseline_payload()",
                        scenario.name
                    );
                }
            }
            None => {
                assert!(
                    scenario.expected_file_len.is_none(),
                    "{filename}/{}: expected_file_len must be null when expected_file is null",
                    scenario.name
                );
                assert!(
                    scenario.expected_file_sha256.is_none(),
                    "{filename}/{}: expected_file_sha256 must be null when expected_file is null",
                    scenario.name
                );
            }
        }

        if let Some(socks) = &scenario.expected_socks5 {
            if let Some(atyp) = socks.atyp {
                assert!(
                    matches!(atyp, 0x01 | 0x03 | 0x04),
                    "{filename}/{}: invalid SOCKS5 ATYP {atyp:#x}",
                    scenario.name
                );
            }
        }
    }
}

fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ---------------------------------------------------------------------------
// Minimal strict RFC 8259 JSON parser (std-only, zero external dependencies)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn parse_root(mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing characters at byte {}", self.pos));
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(ch) => Err(format!(
                "unexpected byte 0x{ch:02x} at position {}",
                self.pos
            )),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn parse_int(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(format!("invalid integer at byte {start}"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_string())?;
        let n = slice
            .parse::<i64>()
            .map_err(|e| format!("invalid integer {slice:?}: {e}"))?;
        Ok(JsonValue::Int(n))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape sequence".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\u escape".to_string());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid UTF-8 in \\u escape".to_string())?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| format!("invalid hex in \\u{hex}"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| format!("invalid Unicode scalar \\u{hex}"))?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        other => return Err(format!("unsupported escape \\0x{other:02x}")),
                    }
                }
                b if b < 0x20 => return Err(format!("unescaped control byte 0x{b:02x}")),
                _ => {
                    let ch_start = self.pos - 1;
                    let s = std::str::from_utf8(&self.bytes[ch_start..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let ch = s.chars().next().expect("non-empty UTF-8 slice");
                    out.push(ch);
                    self.pos = ch_start + ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // skip '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after key {key:?} at byte {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate JSON object key {key:?}"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

fn parse_fixture(raw: &str) -> Result<CompatFixture, String> {
    let root = JsonParser::new(raw).parse_root()?;
    let obj = as_object(&root, "root")?;

    let schema_version = u32::try_from(req_int(obj, "schema_version")?)
        .map_err(|_| "schema_version out of range".to_string())?;
    let id = req_string(obj, "id")?;
    let description = req_string(obj, "description")?;
    let reference_wget_version = req_string(obj, "reference_wget_version")?;
    let reference_binary_sha256 = req_string(obj, "reference_binary_sha256")?;

    let scenarios_val = obj
        .get("scenarios")
        .ok_or_else(|| "missing field 'scenarios'".to_string())?;
    let scenarios_arr = as_array(scenarios_val, "scenarios")?;
    let mut scenarios = Vec::with_capacity(scenarios_arr.len());
    for (idx, item) in scenarios_arr.iter().enumerate() {
        let s_obj = as_object(item, &format!("scenarios[{idx}]"))?;
        scenarios.push(parse_scenario(s_obj)?);
    }

    Ok(CompatFixture {
        schema_version,
        id,
        description,
        reference_wget_version,
        reference_binary_sha256,
        scenarios,
    })
}

fn parse_scenario(obj: &BTreeMap<String, JsonValue>) -> Result<ScenarioExpectation, String> {
    let name = req_string(obj, "name")?;
    let description = req_string(obj, "description")?;
    let exit_code = i32::try_from(req_int(obj, "exit_code")?)
        .map_err(|_| format!("{name}: exit_code out of range"))?;
    let stdout_empty = req_bool(obj, "stdout_empty")?;
    let stderr_non_empty = req_bool(obj, "stderr_non_empty")?;
    let expected_file = opt_string(obj, "expected_file")?;
    let expected_file_len = opt_usize(obj, "expected_file_len")?;
    let expected_file_sha256 = opt_string(obj, "expected_file_sha256")?;
    let expected_work_file_count = req_usize(obj, "expected_work_file_count")?;
    let expected_origin_requests = req_usize(obj, "expected_origin_requests")?;
    let expected_origin_method = opt_string(obj, "expected_origin_method")?;
    let expected_origin_target = opt_string(obj, "expected_origin_target")?;
    let expected_proxy_requests = opt_usize(obj, "expected_proxy_requests")?;

    let expected_socks5 = match obj.get("expected_socks5") {
        None | Some(JsonValue::Null) => None,
        Some(val) => Some(parse_socks5(as_object(val, "expected_socks5")?)?),
    };

    Ok(ScenarioExpectation {
        name,
        description,
        exit_code,
        stdout_empty,
        stderr_non_empty,
        expected_file,
        expected_file_len,
        expected_file_sha256,
        expected_work_file_count,
        expected_origin_requests,
        expected_origin_method,
        expected_origin_target,
        expected_proxy_requests,
        expected_socks5,
    })
}

fn parse_socks5(obj: &BTreeMap<String, JsonValue>) -> Result<Socks5Expectation, String> {
    let methods_val = obj
        .get("greeting_methods")
        .ok_or_else(|| "expected_socks5: missing 'greeting_methods'".to_string())?;
    let methods_arr = as_array(methods_val, "greeting_methods")?;
    let mut greeting_methods = Vec::with_capacity(methods_arr.len());
    for item in methods_arr {
        match item {
            JsonValue::Int(n) => {
                let b = u8::try_from(*n)
                    .map_err(|_| format!("greeting_methods entry {n} out of u8 range"))?;
                greeting_methods.push(b);
            }
            _ => return Err("greeting_methods elements must be integers".to_string()),
        }
    }

    Ok(Socks5Expectation {
        greeting_methods,
        selected_method: opt_u8(obj, "selected_method")?,
        auth_attempted: req_bool(obj, "auth_attempted")?,
        auth_succeeded: opt_bool(obj, "auth_succeeded")?,
        command: opt_u8(obj, "command")?,
        atyp: opt_u8(obj, "atyp")?,
        target_host: opt_string(obj, "target_host")?,
        target_port: opt_u16(obj, "target_port")?,
        reply_code: opt_u8(obj, "reply_code")?,
    })
}

fn as_object<'a>(val: &'a JsonValue, ctx: &str) -> Result<&'a BTreeMap<String, JsonValue>, String> {
    match val {
        JsonValue::Object(map) => Ok(map),
        _ => Err(format!("{ctx}: expected JSON object")),
    }
}

fn as_array<'a>(val: &'a JsonValue, ctx: &str) -> Result<&'a [JsonValue], String> {
    match val {
        JsonValue::Array(arr) => Ok(arr),
        _ => Err(format!("{ctx}: expected JSON array")),
    }
}

fn req_string(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<String, String> {
    match obj.get(key) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        Some(_) => Err(format!("field {key:?} must be a string")),
        None => Err(format!("missing required field {key:?}")),
    }
}

fn opt_string(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("field {key:?} must be string or null")),
    }
}

fn req_bool(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<bool, String> {
    match obj.get(key) {
        Some(JsonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("field {key:?} must be a boolean")),
        None => Err(format!("missing required field {key:?}")),
    }
}

fn opt_bool(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<bool>, String> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("field {key:?} must be boolean or null")),
    }
}

fn req_int(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<i64, String> {
    match obj.get(key) {
        Some(JsonValue::Int(n)) => Ok(*n),
        Some(_) => Err(format!("field {key:?} must be an integer")),
        None => Err(format!("missing required field {key:?}")),
    }
}

fn req_usize(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<usize, String> {
    usize::try_from(req_int(obj, key)?).map_err(|_| format!("field {key:?} out of usize range"))
}

fn opt_usize(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<usize>, String> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Int(n)) => usize::try_from(*n)
            .map(Some)
            .map_err(|_| format!("field {key:?} out of usize range")),
        Some(_) => Err(format!("field {key:?} must be integer or null")),
    }
}

fn opt_u8(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<u8>, String> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Int(n)) => u8::try_from(*n)
            .map(Some)
            .map_err(|_| format!("field {key:?} out of u8 range")),
        Some(_) => Err(format!("field {key:?} must be integer or null")),
    }
}

fn opt_u16(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<u16>, String> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Int(n)) => u16::try_from(*n)
            .map(Some)
            .map_err(|_| format!("field {key:?} out of u16 range")),
        Some(_) => Err(format!("field {key:?} must be integer or null")),
    }
}

#[allow(dead_code)]
fn parse_m7b_fixture(raw: &str) -> Result<M7bMirrorFixture, String> {
    let root = JsonParser::new(raw).parse_root()?;
    let obj = as_object(&root, "root")?;

    let schema_version = u32::try_from(req_int(obj, "schema_version")?)
        .map_err(|_| "schema_version out of range".to_string())?;
    let id = req_string(obj, "id")?;
    let description = req_string(obj, "description")?;
    let reference_wget_version = req_string(obj, "reference_wget_version")?;
    let reference_binary_sha256 = req_string(obj, "reference_binary_sha256")?;

    let scenarios_val = obj
        .get("scenarios")
        .ok_or_else(|| "missing field 'scenarios'".to_string())?;
    let scenarios_arr = as_array(scenarios_val, "scenarios")?;
    let mut scenarios = Vec::with_capacity(scenarios_arr.len());
    for (idx, item) in scenarios_arr.iter().enumerate() {
        let s_obj = as_object(item, &format!("scenarios[{idx}]"))?;
        scenarios.push(parse_m7b_scenario(s_obj)?);
    }

    Ok(M7bMirrorFixture {
        schema_version,
        id,
        description,
        reference_wget_version,
        reference_binary_sha256,
        scenarios,
    })
}

#[allow(dead_code)]
fn parse_m7b_scenario(obj: &BTreeMap<String, JsonValue>) -> Result<M7bMirrorScenario, String> {
    let name = req_string(obj, "name")?;
    let description = req_string(obj, "description")?;
    let exit_code = i32::try_from(req_int(obj, "exit_code")?)
        .map_err(|_| format!("{name}: exit_code out of range"))?;
    let stdout_empty = req_bool(obj, "stdout_empty")?;
    let stderr_non_empty = req_bool(obj, "stderr_non_empty")?;
    let expected_relative_files = req_string_array(obj, "expected_relative_files")?;
    let expected_requested_paths = req_string_array(obj, "expected_requested_paths")?;
    let expected_forbidden_paths = req_string_array(obj, "expected_forbidden_paths")?;

    let mut expected_link_assertions = Vec::new();
    if let Some(val) = obj.get("expected_link_assertions") {
        if !matches!(val, JsonValue::Null) {
            for (idx, item) in as_array(val, "expected_link_assertions")?
                .iter()
                .enumerate()
            {
                let a_obj = as_object(item, &format!("expected_link_assertions[{idx}]"))?;
                expected_link_assertions.push(M7bLinkAssertion {
                    file: req_string(a_obj, "file")?,
                    must_contain: req_string_array(a_obj, "must_contain")?,
                    must_not_contain: req_string_array(a_obj, "must_not_contain")?,
                });
            }
        }
    }

    Ok(M7bMirrorScenario {
        name,
        description,
        exit_code,
        stdout_empty,
        stderr_non_empty,
        expected_relative_files,
        expected_requested_paths,
        expected_forbidden_paths,
        expected_link_assertions,
    })
}

#[allow(dead_code)]
fn parse_m7c_fixture(raw: &str) -> Result<M7cArchiveFixture, String> {
    let root = JsonParser::new(raw).parse_root()?;
    let obj = as_object(&root, "root")?;

    let schema_version = u32::try_from(req_int(obj, "schema_version")?)
        .map_err(|_| "schema_version out of range".to_string())?;
    let id = req_string(obj, "id")?;
    let description = req_string(obj, "description")?;
    let reference_wget_version = req_string(obj, "reference_wget_version")?;
    let reference_binary_sha256 = req_string(obj, "reference_binary_sha256")?;

    let scenarios_val = obj
        .get("scenarios")
        .ok_or_else(|| "missing field 'scenarios'".to_string())?;
    let scenarios_arr = as_array(scenarios_val, "scenarios")?;
    let mut scenarios = Vec::with_capacity(scenarios_arr.len());
    for (idx, item) in scenarios_arr.iter().enumerate() {
        let s_obj = as_object(item, &format!("scenarios[{idx}]"))?;
        scenarios.push(parse_m7c_scenario(s_obj)?);
    }

    Ok(M7cArchiveFixture {
        schema_version,
        id,
        description,
        reference_wget_version,
        reference_binary_sha256,
        scenarios,
    })
}

#[allow(dead_code)]
fn parse_m7c_scenario(obj: &BTreeMap<String, JsonValue>) -> Result<M7cArchiveScenario, String> {
    let name = req_string(obj, "name")?;
    let description = req_string(obj, "description")?;
    let exit_code = i32::try_from(req_int(obj, "exit_code")?)
        .map_err(|_| format!("{name}: exit_code out of range"))?;
    let stdout_empty = req_bool(obj, "stdout_empty")?;
    let stderr_non_empty = req_bool(obj, "stderr_non_empty")?;
    let expected_warc_record_types = opt_string_array(obj, "expected_warc_record_types")?;
    let expected_payload_sha1_base32 = opt_string(obj, "expected_payload_sha1_base32")?;
    let expected_http_method = opt_string(obj, "expected_http_method")?;
    let expected_header_seen = opt_string(obj, "expected_header_seen")?;
    let expected_saved_file = opt_string(obj, "expected_saved_file")?;
    let expected_file_must_contain = opt_string_array(obj, "expected_file_must_contain")?;
    let expected_file_exact = opt_string(obj, "expected_file_exact")?;

    Ok(M7cArchiveScenario {
        name,
        description,
        exit_code,
        stdout_empty,
        stderr_non_empty,
        expected_warc_record_types,
        expected_payload_sha1_base32,
        expected_http_method,
        expected_header_seen,
        expected_saved_file,
        expected_file_must_contain,
        expected_file_exact,
    })
}

#[allow(dead_code)]
fn opt_string_array(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Vec<String>, String> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(val) => {
            let arr = as_array(val, key)?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item {
                    JsonValue::String(s) => out.push(s.clone()),
                    _ => return Err(format!("field {key:?} elements must be strings")),
                }
            }
            Ok(out)
        }
    }
}

#[allow(dead_code)]
fn req_string_array(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Vec<String>, String> {
    let val = obj
        .get(key)
        .ok_or_else(|| format!("missing required field {key:?}"))?;
    let arr = as_array(val, key)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        match item {
            JsonValue::String(s) => out.push(s.clone()),
            _ => return Err(format!("field {key:?} elements must be strings")),
        }
    }
    Ok(out)
}
