//! `--sha256`: compares a finished file with a trusted digest before it replaces anything.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::cli::{OutputDocument, UserHeader};
use crate::config::Options;
use crate::error::{ErrorDetail, RwgetError, WgetExitCode};
use crate::ftp_ls::has_glob_wildcard;
use crate::retry::{cancelled_error, CancellationToken};
use crate::url_policy::normalize_target_url;

const READ_BUF_SIZE: usize = 256 * 1024;

/// A SHA-256 digest, displayed as lowercase hexadecimal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sha256Digest(pub [u8; 32]);

impl Sha256Digest {
    /// Parses exactly 64 hexadecimal digits in either case.
    pub fn parse(option_label: &str, value: &str) -> Result<Self, RwgetError> {
        let digits: Option<Vec<u8>> = value
            .chars()
            .map(|c| c.to_digit(16).map(|digit| digit as u8))
            .collect();
        digits
            .and_then(|digits| {
                let bytes: Vec<u8> = digits
                    .chunks(2)
                    .map(|p| p[0] << 4 | p[p.len() - 1])
                    .collect();
                (digits.len() == 64).then(|| Self(bytes.try_into().expect("32 bytes")))
            })
            .ok_or_else(|| {
                RwgetError::new(
                    WgetExitCode::ParseError,
                    format!(
                        "rwget: {option_label}: expected 64 hexadecimal digits, got '{value}'."
                    ),
                )
            })
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The digest bound to one URL of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedSha256 {
    /// One-based position of the URL in the batch, used in messages.
    pub url_number: usize,
    pub digest: Sha256Digest,
}

fn conflict(message: impl fmt::Display) -> RwgetError {
    RwgetError::new(
        WgetExitCode::ParseError,
        format!("rwget: --sha256 {message}."),
    )
}

/// Rejects options under which no complete downloaded file exists to be checked.
pub(crate) fn check_options(options: &Options) -> Result<(), RwgetError> {
    let sends_range = options
        .user_headers
        .iter()
        .any(|h| matches!(h, UserHeader::Set { name, .. } if name == http::header::RANGE));
    let is_head = options
        .method
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("HEAD"));
    let no_file = match &options.output_document {
        Some(OutputDocument::Stdout) => true,
        Some(OutputDocument::File(path)) => is_null_device(path),
        None => false,
    };
    let conflicts = [
        (options.recursive, "--recursive"),
        (options.page_requisites, "--page-requisites"),
        (options.spider, "--spider"),
        (is_head, "--method=HEAD"),
        (no_file, "-O with standard output or a null device"),
        (options.convert_links, "--convert-links"),
        (options.convert_file_only, "--convert-file-only"),
        (options.delete_after, "--delete-after"),
        (options.save_headers, "--save-headers"),
        (options.content_on_error, "--content-on-error"),
        (options.start_pos > 0, "--start-pos"),
        (sends_range, "a Range header"),
    ];
    match conflicts.into_iter().find(|(applies, _)| *applies) {
        Some((_, name)) => Err(conflict(format_args!("cannot be combined with {name}"))),
        None => Ok(()),
    }
}

/// Checks that every URL of the final batch has its own digest and saves exactly one file.
pub(crate) fn check_batch(options: &Options, raw_urls: &[OsString]) -> Result<(), RwgetError> {
    if options.sha256.is_empty() {
        return Ok(());
    }
    if options.sha256.len() != raw_urls.len() {
        return Err(conflict(format_args!(
            "was given {} time(s) for {} URL(s); each URL needs exactly one digest",
            options.sha256.len(),
            raw_urls.len()
        )));
    }
    if raw_urls.len() > 1 && options.output_document.is_some() {
        return Err(conflict("cannot check several URLs combined by -O"));
    }
    let several_files = raw_urls
        .iter()
        .filter_map(|raw| normalize_target_url(raw, options.iri).ok())
        .filter(|url| matches!(url.scheme(), "ftp" | "ftps"))
        .any(|url| {
            let name = url.path().rsplit('/').next().unwrap_or("");
            name.is_empty() || (options.glob && has_glob_wildcard(name))
        });
    if several_files {
        return Err(conflict("cannot check FTP directories or wildcards"));
    }
    Ok(())
}

fn is_null_device(path: &Path) -> bool {
    if cfg!(windows) {
        let text = path.to_string_lossy();
        let name = text.rsplit(['\\', '/']).next().unwrap_or("");
        name.trim_end_matches([' ', '.', ':'])
            .eq_ignore_ascii_case("nul")
    } else {
        path == Path::new("/dev/null")
    }
}

/// Hashes `file` from its start and returns it, positioned at its end, with the verdict.
///
/// Waits for the blocking reader even when cancelled: Windows cannot clean up a file while
/// another thread still holds it.
pub(crate) async fn verify_open_file(
    mut file: File,
    expected: ExpectedSha256,
    cancel: &CancellationToken,
) -> (Option<File>, Result<(), RwgetError>) {
    let cancel = cancel.clone();
    let hashing = tokio::task::spawn_blocking(move || {
        let verdict = hash_all(&mut file, &cancel).and_then(|actual| compare(expected, actual));
        (file, verdict)
    });
    match hashing.await {
        Ok((file, verdict)) => (Some(file), verdict),
        Err(err) => (None, Err(read_error(&io::Error::other(err)))),
    }
}

/// Checks a file that an earlier run left in place, without modifying it.
pub(crate) async fn verify_saved_file(
    path: &Path,
    expected: ExpectedSha256,
    cancel: &CancellationToken,
) -> Result<(), RwgetError> {
    let file = File::open(path).map_err(|err| read_error(&err))?;
    verify_open_file(file, expected, cancel).await.1
}

/// The server reported success without sending anything that could be checked.
pub(crate) fn nothing_to_verify(expected: ExpectedSha256) -> RwgetError {
    RwgetError::new(
        WgetExitCode::ServerError,
        format!(
            "rwget: no file to compare with --sha256 for URL {}.",
            expected.url_number
        ),
    )
}

fn hash_all(file: &mut File, cancel: &CancellationToken) -> Result<Sha256Digest, RwgetError> {
    file.seek(SeekFrom::Start(0)).map_err(|e| read_error(&e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; READ_BUF_SIZE];
    loop {
        if cancel.is_cancelled() {
            return Err(cancelled_error());
        }
        match file.read(&mut buf) {
            Ok(0) => return Ok(Sha256Digest(hasher.finalize().into())),
            Ok(n) => hasher.update(&buf[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(read_error(&err)),
        }
    }
}

fn compare(expected: ExpectedSha256, actual: Sha256Digest) -> Result<(), RwgetError> {
    if expected.digest == actual {
        return Ok(());
    }
    Err(RwgetError::with_detail(
        WgetExitCode::ServerError,
        ErrorDetail::ChecksumMismatch,
        format!(
            "rwget: SHA-256 mismatch for URL {}: expected {}, got {actual}.",
            expected.url_number, expected.digest
        ),
    ))
}

fn read_error(err: &io::Error) -> RwgetError {
    RwgetError::new(
        WgetExitCode::FileIoError,
        format!("rwget: cannot read the downloaded file for --sha256: {err}"),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[tokio::test]
    async fn cancelled_check_returns_the_file_handle() {
        let path = std::env::temp_dir().join(format!("rwget-sha256-{}", std::process::id()));
        let mut file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        file.write_all(b"abc").unwrap();
        let expected = ExpectedSha256 {
            url_number: 1,
            digest: Sha256Digest([0; 32]),
        };
        let cancel = CancellationToken::new();
        let (file, verdict) = verify_open_file(file, expected, &cancel).await;
        assert_eq!(verdict.unwrap_err().detail(), ErrorDetail::ChecksumMismatch);

        cancel.cancel();
        let (file, verdict) = verify_open_file(file.unwrap(), expected, &cancel).await;
        assert!(verdict.unwrap_err().is_cancelled());
        drop(file.expect("handle is returned"));
        std::fs::remove_file(path).unwrap();
    }
}
