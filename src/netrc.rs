//! `.netrc` (and Windows `_netrc`) origin credential lookup.
//!
//! Security invariants:
//! - Passwords are ALWAYS stored in [`SecretString`] and NEVER exposed via `Debug`,
//!   `Display`, logs, or error messages.
//! - Used strictly as a fallback below explicit CLI options (`--http-user`/`--ftp-user`/`--user`)
//!   and embedded URL credentials, and completely disabled when `--no-netrc` is set.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::SecretString;
use crate::config::Options;

/// Parsed credential entry from a `.netrc` / `_netrc` file.
#[derive(Clone, PartialEq, Eq)]
pub struct NetrcCredentials {
    pub login: Option<String>,
    pub password: Option<SecretString>,
}

impl fmt::Debug for NetrcCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetrcCredentials")
            .field("login", &self.login)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Locates the user's `.netrc` (or Windows `_netrc` fallback) inside `home_dir`.
pub fn find_netrc_path(home_dir: &Path) -> Option<PathBuf> {
    let dot_netrc = home_dir.join(".netrc");
    if dot_netrc.is_file() {
        return Some(dot_netrc);
    }
    let underscore_netrc = home_dir.join("_netrc");
    if underscore_netrc.is_file() {
        return Some(underscore_netrc);
    }
    None
}

/// Looks up `.netrc` / `_netrc` credentials for `host` when `options.netrc` is enabled.
///
/// Missing or unreadable `.netrc` files silently return `None` (matching GNU Wget).
pub fn lookup_netrc_for_host(options: &Options, host: &str) -> Option<NetrcCredentials> {
    if !options.netrc || host.is_empty() {
        return None;
    }
    let home = options.home_dir.as_deref()?;
    let path = find_netrc_path(home)?;
    let content = fs::read_to_string(&path).ok()?;
    parse_netrc_for_host(&content, host)
}

/// Parses `.netrc` text and returns the first `machine <host>` match (ASCII case-insensitive),
/// falling back to the `default` entry if present.
pub fn parse_netrc_for_host(content: &str, target_host: &str) -> Option<NetrcCredentials> {
    let normalized_target = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if normalized_target.is_empty() {
        return None;
    }

    let entries = parse_netrc_entries(content);
    let mut default_entry: Option<NetrcCredentials> = None;

    for entry in entries {
        match entry.machine {
            Some(ref m)
                if m.eq_ignore_ascii_case(normalized_target)
                    && (entry.creds.login.is_some() || entry.creds.password.is_some()) =>
            {
                return Some(entry.creds);
            }
            None if default_entry.is_none()
                && (entry.creds.login.is_some() || entry.creds.password.is_some()) =>
            {
                default_entry = Some(entry.creds);
            }
            _ => {}
        }
    }

    default_entry
}

struct NetrcEntry {
    /// `Some(host)` for `machine <host>`, `None` for `default`.
    machine: Option<String>,
    creds: NetrcCredentials,
}

fn parse_netrc_entries(content: &str) -> Vec<NetrcEntry> {
    let tokens = tokenize_netrc(content);
    let mut entries: Vec<NetrcEntry> = Vec::new();
    let mut current: Option<NetrcEntry> = None;
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = &tokens[i];
        i += 1;

        match tok.as_str() {
            "machine" => {
                if let Some(prev) = current.take() {
                    entries.push(prev);
                }
                if i < tokens.len() {
                    let host = tokens[i].clone();
                    i += 1;
                    current = Some(NetrcEntry {
                        machine: Some(host),
                        creds: NetrcCredentials {
                            login: None,
                            password: None,
                        },
                    });
                }
            }
            "default" => {
                if let Some(prev) = current.take() {
                    entries.push(prev);
                }
                current = Some(NetrcEntry {
                    machine: None,
                    creds: NetrcCredentials {
                        login: None,
                        password: None,
                    },
                });
            }
            "login" => {
                if i < tokens.len() {
                    let val = tokens[i].clone();
                    i += 1;
                    if let Some(entry) = current.as_mut() {
                        entry.creds.login = Some(val);
                    }
                }
            }
            "password" | "passwd" => {
                if i < tokens.len() {
                    let val = tokens[i].clone();
                    i += 1;
                    if let Some(entry) = current.as_mut() {
                        entry.creds.password = Some(SecretString::new(val));
                    }
                }
            }
            "account" | "macdef" if i < tokens.len() => {
                // Skip account argument / macro name token (macro body already skipped by tokenizer).
                i += 1;
            }
            _ => {}
        }
    }

    if let Some(last) = current {
        entries.push(last);
    }

    entries
}

/// Tokenizes `.netrc` supporting `#` comments, `"..."` quoted values, backslash escapes,
/// and skipping `macdef <name> ...` macro bodies up to the next blank line.
fn tokenize_netrc(content: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut in_macdef = false;

    for raw_line in content.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if in_macdef {
            if line.trim().is_empty() {
                in_macdef = false;
            }
            continue;
        }

        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let mut chars = trimmed.chars().peekable();
        let mut saw_macdef_on_line = false;

        while let Some(&ch) = chars.peek() {
            if ch.is_ascii_whitespace() {
                chars.next();
                continue;
            }
            if ch == '#' {
                break;
            }
            if ch == '"' {
                chars.next(); // opening quote
                let mut val = String::new();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        if let Some(esc) = chars.next() {
                            val.push(esc);
                        }
                    } else if c == '"' {
                        break;
                    } else {
                        val.push(c);
                    }
                }
                tokens.push(val);
            } else {
                let mut val = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_ascii_whitespace() {
                        break;
                    }
                    chars.next();
                    if c == '\\' {
                        if let Some(esc) = chars.next() {
                            val.push(esc);
                        }
                    } else {
                        val.push(c);
                    }
                }
                if val == "macdef" {
                    saw_macdef_on_line = true;
                }
                tokens.push(val);
            }
        }

        if saw_macdef_on_line {
            in_macdef = true;
        }
    }

    tokens
}

#[cfg(test)]
mod tests {
    use super::{parse_netrc_for_host, NetrcCredentials};
    use crate::cli::SecretString;

    #[test]
    fn parses_machine_default_comments_quotes_and_macdef() {
        let sample = r#"
# Example netrc
machine Example.Invalid
  login alice
  password "pass with spaces"

machine other.invalid login bob password secret2
macdef init
  cd /pub
  ls

default
  login fallback_user
  password fallback_pass
"#;

        let m1 = parse_netrc_for_host(sample, "example.invalid").unwrap();
        assert_eq!(m1.login.as_deref(), Some("alice"));
        assert_eq!(
            m1.password.as_ref().map(SecretString::as_str),
            Some("pass with spaces")
        );

        let m2 = parse_netrc_for_host(sample, "OTHER.INVALID").unwrap();
        assert_eq!(m2.login.as_deref(), Some("bob"));
        assert_eq!(
            m2.password.as_ref().map(SecretString::as_str),
            Some("secret2")
        );

        let def = parse_netrc_for_host(sample, "unknown.invalid").unwrap();
        assert_eq!(def.login.as_deref(), Some("fallback_user"));
        assert_eq!(
            def.password.as_ref().map(SecretString::as_str),
            Some("fallback_pass")
        );
    }

    #[test]
    fn debug_redacts_netrc_password() {
        let creds = NetrcCredentials {
            login: Some("alice".to_string()),
            password: Some(SecretString::new("TopSecretNetrc99!")),
        };
        let rendered = format!("{creds:?}");
        assert!(!rendered.contains("TopSecretNetrc99!"));
        assert!(rendered.contains("<redacted>"));
    }
}
