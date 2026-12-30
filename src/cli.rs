//! Ordered GNU-Wget-compatible command-line argument parser operating on `&[OsString]`.
//!
//! Key semantics matched to C Wget 1.20.3 (`src/main.c`):
//! - Preserves exact appearance order of flags and `-e`/`--execute` commands so later
//!   arguments override earlier ones.
//! - Records the **first** `--config` or `--no-config` encountered before `--` for
//!   config-file pre-loading (ignoring option values like `--proxy-user --no-config`).
//! - Supports GNU bundled short options (`-qv`, `-qV`, `-qe cmd`, `-qO-` readiness),
//!   special `-n*` multi-char options (`-nv`, `-nc`, `-nvc`), `--opt=val` / `--opt val`,
//!   optional `=` arguments on boolean long options (`--proxy`, `--proxy=off`),
//!   negated `--no-*` flags (rejecting attached `=` arguments), and `--` end-of-options.
//! - Preserves lossless Windows `OsString` paths on `--config`, `-e`, and URL arguments.
//! - Never leaks plaintext passwords or URL userinfo via `Debug`, `Display`, or errors.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use http::header::{HeaderName, HeaderValue};

use crate::checksum::Sha256Digest;
use crate::error::{RwgetError, WgetExitCode};

/// Highest accepted `--jobs` value.
pub const MAX_JOBS: usize = 32;

/// HTTP version selected with `--http-version`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HttpVersionPolicy {
    /// `1.1`: never offer anything newer.
    #[default]
    Http1,
    /// `auto`: let HTTPS servers choose HTTP/2 or HTTP/1.1.
    Auto,
    /// `2`: fail instead of falling back to HTTP/1.1.
    Http2,
    /// `3`: use QUIC and never fall back to TCP.
    Http3,
}

impl HttpVersionPolicy {
    /// Returns `true` if a specific version is mandatory, which needs HTTPS.
    pub fn is_required(self) -> bool {
        matches!(self, Self::Http2 | Self::Http3)
    }
}

/// Parses `--http-version=1.1|auto|2|3` (case-insensitive).
pub fn parse_http_version(
    option_label: &str,
    value: &str,
) -> Result<HttpVersionPolicy, RwgetError> {
    match value.to_ascii_lowercase().as_str() {
        "1.1" => Ok(HttpVersionPolicy::Http1),
        "auto" => Ok(HttpVersionPolicy::Auto),
        "2" => Ok(HttpVersionPolicy::Http2),
        "3" => Ok(HttpVersionPolicy::Http3),
        _ => Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!(
                "rwget: {option_label}: Invalid HTTP version '{value}'; use 1.1, auto, 2 or 3."
            ),
        )),
    }
}

/// Highest accepted `--segments` value.
pub const MAX_SEGMENTS: usize = 16;

/// Target selected by `-O` / `--output-document` / `.wgetrc` `output_document`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputDocument {
    /// `-O -`: stream raw response bytes directly to standard output.
    Stdout,
    /// `-O FILE`: write to an explicit file path (preserving lossless Windows `OsString`).
    File(PathBuf),
}

impl OutputDocument {
    /// Constructs an [`OutputDocument`] from a raw `OsString` (`"-"` -> `Stdout`).
    pub fn from_os_string(raw: OsString) -> Self {
        if raw == OsStr::new("-") {
            Self::Stdout
        } else {
            Self::File(PathBuf::from(raw))
        }
    }
}

/// Target selected by `-i` / `--input-file` / `.wgetrc` `input` / `input_file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputFile {
    /// `-i -`: read newline-separated URLs from standard input.
    Stdin,
    /// `-i FILE`: read newline-separated URLs from `FILE` (lossless Windows `OsString`).
    File(PathBuf),
}

impl InputFile {
    /// Constructs an [`InputFile`] from a raw `OsString` (`"-"` -> `Stdin`).
    pub fn from_os_string(raw: OsString) -> Self {
        if raw == OsStr::new("-") {
            Self::Stdin
        } else {
            Self::File(PathBuf::from(raw))
        }
    }
}

/// Content compression mode selected by `--compression=TYPE` / `.wgetrc` `compression`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum CompressionMode {
    /// Default: do not send `Accept-Encoding: gzip` and write raw transfer bytes verbatim.
    #[default]
    None,
    /// Send `Accept-Encoding: gzip` and streamingly decompress `Content-Encoding: gzip`.
    Gzip,
    /// Send `Accept-Encoding: gzip, deflate` and streamingly decompress `gzip` or `deflate`.
    Auto,
}

/// Regular expression dialect selected by `--regex-type=TYPE` / `.wgetrc` `regex_type`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RegexType {
    /// POSIX extended regular expressions (default).
    #[default]
    Posix,
    /// Perl-compatible regular expressions.
    Pcre,
}

/// Filename restriction modes selected by `--restrict-file-names=MODES`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct RestrictFileNames {
    pub unix: bool,
    pub windows: bool,
    pub nocontrol: bool,
    pub ascii: bool,
    pub lowercase: bool,
    pub uppercase: bool,
}

/// Progress indicator style selected by `--progress=TYPE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProgressStyle {
    /// Graphical progress bar (`bar`, `bar:force`, `bar:noscroll`).
    Bar { force: bool, noscroll: bool },
    /// Dot-style progress (`dot`, `dot:default`, `dot:binary`, `dot:mega`, `dot:giga`).
    Dot(DotProgressStyle),
}

impl Default for ProgressStyle {
    fn default() -> Self {
        Self::Bar {
            force: false,
            noscroll: false,
        }
    }
}

/// Dot size variant for `--progress=dot[:STYLE]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum DotProgressStyle {
    /// 1 KiB per dot, 10 dots per cluster, 50 dots per line.
    #[default]
    Default,
    /// 8 KiB per dot, 16 dots per cluster, 48 dots per line.
    Binary,
    /// 64 KiB per dot, 8 dots per cluster, 48 dots per line.
    Mega,
    /// 1 MiB per dot, 8 dots per cluster, 32 dots per line.
    Giga,
}

/// Preferred IP address family selected by `--prefer-family=FAMILY`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum PreferFamily {
    #[default]
    None,
    Ipv4,
    Ipv6,
}

/// Certificate / private key file encoding (`--certificate-type`, `--private-key-type`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum CertFileType {
    #[default]
    Pem,
    Der,
}

/// TLS protocol version selection (`--secure-protocol=PR`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum SecureProtocol {
    /// TLS 1.2 + TLS 1.3 (`auto` / `PFS`).
    #[default]
    Auto,
    /// TLS 1.2 only (`TLSv1_2`).
    Tls12,
    /// TLS 1.3 only (`TLSv1_3`).
    Tls13,
    /// Deprecated protocol (`SSLv2`, `SSLv3`, `TLSv1`, `TLSv1_1`) rejected cleanly with `SslVerifyError` (5).
    Deprecated(String),
}

/// Validated custom HTTP header action from `--header` or `.wgetrc` `header`.
///
/// Sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`) are always
/// redacted in `Debug` and `Display` output.
#[derive(Clone, PartialEq, Eq)]
pub enum UserHeader {
    /// Set or replace `name` with `value` (`--header="Name: Value"`).
    Set {
        name: HeaderName,
        value: HeaderValue,
    },
    /// Remove/suppress `name` (`--header="Name:"`).
    Remove { name: HeaderName },
}

impl UserHeader {
    /// Returns the HTTP header name.
    pub fn name(&self) -> &HeaderName {
        match self {
            Self::Set { name, .. } | Self::Remove { name } => name,
        }
    }
}

impl fmt::Debug for UserHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Set { name, value } => {
                let display_val = if is_sensitive_header_name(name.as_str()) {
                    "<redacted>"
                } else {
                    value.to_str().unwrap_or("<non-utf8>")
                };
                f.debug_struct("Set")
                    .field("name", &name.as_str())
                    .field("value", &display_val)
                    .finish()
            }
            Self::Remove { name } => f
                .debug_struct("Remove")
                .field("name", &name.as_str())
                .finish(),
        }
    }
}

impl fmt::Display for UserHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Set { name, value } => {
                if is_sensitive_header_name(name.as_str()) {
                    write!(f, "{}: <redacted>", name.as_str())
                } else {
                    write!(
                        f,
                        "{}: {}",
                        name.as_str(),
                        value.to_str().unwrap_or("<non-utf8>")
                    )
                }
            }
            Self::Remove { name } => write!(f, "{}:", name.as_str()),
        }
    }
}

/// Secret string wrapper whose plaintext value is never exposed by `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SecretString(String);

impl SecretString {
    /// Creates a new secret string wrapper.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Returns the raw secret string for authentication wire encoding only.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the secret string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Configuration file loading mode chosen by pre-scanning for the first
/// `--config` or `--no-config` option before `--`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigMode {
    /// Default lookup: `SYSTEM_WGETRC` (if present) followed by at most one user config.
    Default,
    /// Skip all configuration files (`--no-config`), while keeping env vars and CLI/`-e`.
    NoConfig,
    /// Load ONLY the specified file (`--config=FILE`), skipping system and default user configs.
    ExplicitFile(PathBuf),
}

/// Ordered command-line actions and configuration overrides in appearance order.
#[derive(Clone, PartialEq, Eq)]
pub enum CliAction {
    /// `-V` / `--version`
    Version,
    /// `-h` / `--help`
    Help,
    /// `-e COMMAND` / `--execute=COMMAND`
    Execute(OsString),
    /// `--proxy[=BOOL]` / `--no-proxy` / `-Y BOOL`
    SetUseProxy(bool),
    /// `--proxy-user=USER`
    SetProxyUser(String),
    /// `--proxy-password=PASS` / `--proxy-passwd=PASS`
    SetProxyPassword(SecretString),
    /// `-q` / `--quiet[=BOOL]` / `--no-quiet`
    SetQuiet(bool),
    /// `-v` / `--verbose[=BOOL]` / `-nv` / `--no-verbose`
    SetVerbose(bool),
    /// `--hsts[=BOOL]` / `--no-hsts`
    SetHsts(bool),
    /// `-nc` / `--no-clobber` / `--clobber[=BOOL]`
    SetNoClobber(bool),
    /// `-O FILE` / `--output-document=FILE` (`-` means stdout)
    SetOutputDocument(OutputDocument),
    /// `-P PREFIX` / `--directory-prefix=PREFIX`
    SetDirectoryPrefix(PathBuf),
    /// `--spider[=BOOL]` / `--no-spider`
    SetSpider(bool),
    /// `--max-redirect=NUMBER`
    SetMaxRedirect(usize),
    /// `--jobs=N`
    SetJobs(usize),
    /// `--segments=N`
    SetSegments(usize),
    /// `--http-version=1.1|auto|2|3`
    SetHttpVersion(HttpVersionPolicy),
    /// `--sha256=HEX` (one per URL, in order)
    AddSha256(Sha256Digest),
    /// `--header=STRING` (`None` clears all previously configured headers)
    AddHeader(Option<UserHeader>),
    /// `-U AGENT` / `--user-agent=AGENT` (`""` omits `User-Agent`)
    SetUserAgent(String),
    /// `--referer=URL`
    SetReferer(String),
    /// `-t NUMBER` / `--tries=NUMBER` (`0` / `inf` = infinite)
    SetTries(usize),
    /// `-c` / `--continue[=BOOL]` / `--no-continue`
    SetContinue(bool),
    /// `-T SECONDS` / `--timeout=SECONDS` (`None` = disabled; sets dns, connect, read timeouts)
    SetTimeout(Option<Duration>),
    /// `--dns-timeout=SECONDS` (`None` = disabled)
    SetDnsTimeout(Option<Duration>),
    /// `--connect-timeout=SECONDS` (`None` = disabled)
    SetConnectTimeout(Option<Duration>),
    /// `--read-timeout=SECONDS` (`None` = disabled)
    SetReadTimeout(Option<Duration>),
    /// `--waitretry=SECONDS` (`Duration::ZERO` = disabled)
    SetWaitRetry(Duration),
    /// `--retry-connrefused[=BOOL]` / `--no-retry-connrefused`
    SetRetryConnRefused(bool),
    /// `--retry-on-http-error=ERRORS` (comma-separated HTTP status codes `100..=599`)
    SetRetryOnHttpError(Vec<u16>),
    /// `--limit-rate=AMOUNT` (`None` = unlimited, `Some(bytes_per_sec)`)
    SetLimitRate(Option<u64>),
    /// `--cookies[=BOOL]` / `--no-cookies`
    SetCookies(bool),
    /// `--load-cookies=FILE`
    SetLoadCookies(PathBuf),
    /// `--save-cookies=FILE`
    SetSaveCookies(PathBuf),
    /// `--keep-session-cookies[=BOOL]` / `--no-keep-session-cookies`
    SetKeepSessionCookies(bool),
    /// `--hsts-file=FILE`
    SetHstsFile(PathBuf),
    /// `--iri[=BOOL]` / `--no-iri`
    SetIri(bool),
    /// `--local-encoding=ENC`
    SetLocalEncoding(String),
    /// `--remote-encoding=ENC`
    SetRemoteEncoding(String),
    /// `--user=USER`
    SetUser(String),
    /// `--password=PASS`
    SetPassword(SecretString),
    /// `--http-user=USER`
    SetHttpUser(String),
    /// `--http-password=PASS` / `--http-passwd=PASS`
    SetHttpPassword(SecretString),
    /// `--auth-no-challenge[=BOOL]` / `--no-auth-no-challenge`
    SetAuthNoChallenge(bool),
    /// `--post-data=STRING`
    SetPostData(String),
    /// `--post-file=FILE`
    SetPostFile(PathBuf),
    /// `--compression=auto|gzip|none`
    SetCompression(CompressionMode),
    /// `--ca-certificate=FILE`
    SetCaCertificate(PathBuf),
    /// `--check-certificate[=BOOL]` / `--no-check-certificate`
    SetCheckCertificate(bool),
    /// `-i FILE` / `--input-file=FILE` (`-` means stdin)
    SetInputFile(InputFile),
    /// `--ftp-user=USER`
    SetFtpUser(String),
    /// `--ftp-password=PASS` / `--ftp-passwd=PASS`
    SetFtpPassword(SecretString),
    /// `--remove-listing[=BOOL]` / `--no-remove-listing` / `--dont-remove-listing`
    SetRemoveListing(bool),
    /// `--glob[=BOOL]` / `--no-glob`
    SetGlob(bool),
    /// `--passive-ftp[=BOOL]` / `--no-passive-ftp`
    SetPassiveFtp(bool),
    /// `--preserve-permissions[=BOOL]` / `--no-preserve-permissions`
    SetPreservePermissions(bool),
    /// `--retr-symlinks[=BOOL]` / `--no-retr-symlinks`
    SetRetrSymlinks(bool),
    /// `--ftps-implicit[=BOOL]` / `--no-ftps-implicit`
    SetFtpsImplicit(bool),
    /// `--ftps-resume-ssl[=BOOL]` / `--no-ftps-resume-ssl`
    SetFtpsResumeSsl(bool),
    /// `--ftps-clear-data-connection[=BOOL]` / `--no-ftps-clear-data-connection`
    SetFtpsClearDataConnection(bool),
    /// `--ftps-fallback-to-ftp[=BOOL]` / `--no-ftps-fallback-to-ftp`
    SetFtpsFallbackToFtp(bool),
    /// `-r` / `--recursive[=BOOL]` / `--no-recursive`
    SetRecursive(bool),
    /// `-l NUMBER` / `--level=NUMBER` (`None` = unlimited / `0` / `inf`)
    SetRecLevel(Option<u32>),
    /// `-m` / `--mirror[=BOOL]` / `--no-mirror`
    SetMirror(bool),
    /// `-p` / `--page-requisites[=BOOL]` / `--no-page-requisites`
    SetPageRequisites(bool),
    /// `--delete-after[=BOOL]` / `--no-delete-after`
    SetDeleteAfter(bool),
    /// `-k` / `--convert-links[=BOOL]` / `--no-convert-links`
    SetConvertLinks(bool),
    /// `--convert-file-only[=BOOL]` / `--no-convert-file-only`
    SetConvertFileOnly(bool),
    /// `-K` / `--backup-converted[=BOOL]` / `--no-backup-converted`
    SetBackupConverted(bool),
    /// `--strict-comments[=BOOL]` / `--no-strict-comments`
    SetStrictComments(bool),
    /// `-nd` / `--no-directories` (`false`) or `-x` / `--force-directories` / `--directories` (`true`)
    SetDirStruct(bool),
    /// `-nH` / `--no-host-directories` (`false`) or `--host-directories` (`true`)
    SetAddHostdir(bool),
    /// `--protocol-directories[=BOOL]` / `--no-protocol-directories`
    SetProtocolDirectories(bool),
    /// `--cut-dirs=NUMBER`
    SetCutDirs(usize),
    /// `-A LIST` / `--accept=LIST` (`None` clears)
    SetAccept(Option<Vec<String>>),
    /// `-R LIST` / `--reject=LIST` (`None` clears)
    SetReject(Option<Vec<String>>),
    /// `--accept-regex=REGEX` (`None` clears)
    SetAcceptRegex(Option<String>),
    /// `--reject-regex=REGEX` (`None` clears)
    SetRejectRegex(Option<String>),
    /// `--regex-type=TYPE`
    SetRegexType(RegexType),
    /// `-D LIST` / `--domains=LIST` (`None` clears)
    SetDomains(Option<Vec<String>>),
    /// `--exclude-domains=LIST` (`None` clears)
    SetExcludeDomains(Option<Vec<String>>),
    /// `--follow-ftp[=BOOL]` / `--no-follow-ftp`
    SetFollowFtp(bool),
    /// `--follow-tags=LIST` (`None` clears)
    SetFollowTags(Option<Vec<String>>),
    /// `--ignore-tags=LIST` (`None` clears)
    SetIgnoreTags(Option<Vec<String>>),
    /// `-H` / `--span-hosts[=BOOL]` / `--no-span-hosts`
    SetSpanHosts(bool),
    /// `-L` / `--relative[=BOOL]` / `--no-relative`
    SetRelativeOnly(bool),
    /// `-I LIST` / `--include-directories=LIST` (`None` clears)
    SetIncludeDirectories(Option<Vec<String>>),
    /// `-X LIST` / `--exclude-directories=LIST` (`None` clears)
    SetExcludeDirectories(Option<Vec<String>>),
    /// `-np` / `--no-parent` (`true`) or `--parent[=BOOL]` (`!flag`)
    SetNoParent(bool),
    /// `--ignore-case[=BOOL]` / `--no-ignore-case`
    SetIgnoreCase(bool),
    /// `--https-only[=BOOL]` / `--no-https-only`
    SetHttpsOnly(bool),
    /// `-E` / `--adjust-extension[=BOOL]` / `--html-extension[=BOOL]` / `--no-adjust-extension`
    SetAdjustExtension(bool),
    /// `-F` / `--force-html[=BOOL]` / `--no-force-html`
    SetForceHtml(bool),
    /// `-B URL` / `--base=URL` (`None` clears)
    SetBase(Option<String>),
    /// `--rejected-log=FILE` (`None` clears)
    SetRejectedLog(Option<PathBuf>),
    // --- M7c Group A: WARC/1.0 Archiving ---
    /// `--warc-file=FILENAME`
    SetWarcFile(Option<PathBuf>),
    /// `--warc-header=STRING` (`None` clears accumulated headers)
    AddWarcHeader(Option<String>),
    /// `--warc-max-size=NUMBER` (`0` disables rotation)
    SetWarcMaxSize(u64),
    /// `--warc-cdx[=BOOL]` / `--no-warc-cdx`
    SetWarcCdx(bool),
    /// `--warc-dedup=FILENAME`
    SetWarcCdxDedup(Option<PathBuf>),
    /// `--warc-compression[=BOOL]` / `--no-warc-compression`
    SetWarcCompression(bool),
    /// `--warc-digests[=BOOL]` / `--no-warc-digests`
    SetWarcDigests(bool),
    /// `--warc-keep-log[=BOOL]` / `--no-warc-keep-log`
    SetWarcKeepLog(bool),
    /// `--warc-tempdir=DIRECTORY`
    SetWarcTempdir(Option<PathBuf>),
    // --- M7c Group B: Timestamping, Filenames, Backups & HTTP Scripting ---
    /// `-N` / `--timestamping[=BOOL]` / `--no-timestamping`
    SetTimestamping(bool),
    /// `--if-modified-since[=BOOL]` / `--no-if-modified-since`
    SetIfModifiedSince(bool),
    /// `--use-server-timestamps[=BOOL]` / `--no-use-server-timestamps`
    SetUseServerTimestamps(bool),
    /// `--trust-server-names[=BOOL]` / `--no-trust-server-names`
    SetTrustServerNames(bool),
    /// `--content-disposition[=BOOL]` / `--no-content-disposition`
    SetContentDisposition(bool),
    /// `--content-on-error[=BOOL]` / `--no-content-on-error`
    SetContentOnError(bool),
    /// `--save-headers[=BOOL]` / `--no-save-headers`
    SetSaveHeaders(bool),
    /// `--default-page=NAME` (`None` resets to `"index.html"`)
    SetDefaultPage(Option<String>),
    /// `--restrict-file-names=MODES`
    SetRestrictFileNames(RestrictFileNames),
    /// `--backups=N`
    SetBackups(usize),
    /// `--unlink[=BOOL]` / `--no-unlink`
    SetUnlink(bool),
    /// `--cache[=BOOL]` / `--no-cache`
    SetCache(bool),
    /// `--http-keep-alive[=BOOL]` / `--no-http-keep-alive`
    SetHttpKeepAlive(bool),
    /// `--ignore-length[=BOOL]` / `--no-ignore-length`
    SetIgnoreLength(bool),
    /// `--method=HTTPMethod` (`None` resets to default)
    SetMethod(Option<String>),
    /// `--body-data=STRING`
    SetBodyData(SecretString),
    /// `--body-file=FILE`
    SetBodyFile(Option<PathBuf>),
    /// `--start-pos=OFFSET`
    SetStartPos(u64),
    /// `-S` / `--server-response[=BOOL]` / `--no-server-response`
    SetServerResponse(bool),
    // --- M7c Group C: Logging, Progress, Pacing, Quota, Networking & Auth Helpers ---
    /// `-o FILE` / `--output-file=FILE`
    SetOutputFile(Option<PathBuf>),
    /// `-a FILE` / `--append-output=FILE`
    SetAppendOutput(Option<PathBuf>),
    /// `-d` / `--debug[=BOOL]` / `--no-debug`
    SetDebug(bool),
    /// `-b` / `--background[=BOOL]` / `--no-background`
    SetBackground(bool),
    /// `--progress=TYPE`
    SetProgress(ProgressStyle),
    /// `--show-progress[=BOOL]` / `--no-show-progress`
    SetShowProgress(bool),
    /// `--report-speed=TYPE` (`true` = bits)
    SetReportSpeedBits(bool),
    /// `-w SECONDS` / `--wait=SECONDS`
    SetWait(Option<Duration>),
    /// `--random-wait[=BOOL]` / `--no-random-wait`
    SetRandomWait(bool),
    /// `-Q NUMBER` / `--quota=NUMBER` (`None` = unlimited)
    SetQuota(Option<u64>),
    /// `--bind-address=ADDRESS`
    SetBindAddress(Option<String>),
    /// `--dns-cache[=BOOL]` / `--no-dns-cache`
    SetDnsCache(bool),
    /// `-4` / `--inet4-only[=BOOL]` / `--no-inet4-only`
    SetInet4Only(bool),
    /// `-6` / `--inet6-only[=BOOL]` / `--no-inet6-only`
    SetInet6Only(bool),
    /// `--prefer-family=FAMILY`
    SetPreferFamily(PreferFamily),
    /// `--netrc[=BOOL]` / `--no-netrc`
    SetNetrc(bool),
    /// `--ask-password[=BOOL]` / `--no-ask-password`
    SetAskPassword(bool),
    /// `--use-askpass[=COMMAND]` (`Some("")` = look up `WGET_ASKPASS` / `SSH_ASKPASS`)
    SetUseAskpass(Option<OsString>),
    // --- M7c Group D: Advanced TLS ---
    /// `--certificate=FILE`
    SetCertificate(Option<PathBuf>),
    /// `--certificate-type=PEM|DER`
    SetCertificateType(CertFileType),
    /// `--private-key=FILE`
    SetPrivateKey(Option<PathBuf>),
    /// `--private-key-type=PEM|DER`
    SetPrivateKeyType(CertFileType),
    /// `--ca-directory=DIR`
    SetCaDirectory(Option<PathBuf>),
    /// `--crl-file=FILE`
    SetCrlFile(Option<PathBuf>),
    /// `--pinnedpubkey=SPEC`
    SetPinnedPubKey(Option<String>),
    /// `--secure-protocol=PR`
    SetSecureProtocol(SecureProtocol),
    /// `--random-file=FILE`
    SetRandomFile(Option<PathBuf>),
    /// `--ciphers=STR`
    SetCiphers(Option<String>),
}

impl fmt::Debug for CliAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version => f.write_str("Version"),
            Self::Help => f.write_str("Help"),
            Self::Execute(raw) => f
                .debug_tuple("Execute")
                .field(&redact_directive_for_debug(&raw.to_string_lossy()))
                .finish(),
            Self::SetUseProxy(v) => f.debug_tuple("SetUseProxy").field(v).finish(),
            Self::SetProxyUser(v) => f.debug_tuple("SetProxyUser").field(v).finish(),
            Self::SetProxyPassword(_) => f
                .debug_tuple("SetProxyPassword")
                .field(&"<redacted>")
                .finish(),
            Self::SetQuiet(v) => f.debug_tuple("SetQuiet").field(v).finish(),
            Self::SetVerbose(v) => f.debug_tuple("SetVerbose").field(v).finish(),
            Self::SetHsts(v) => f.debug_tuple("SetHsts").field(v).finish(),
            Self::SetNoClobber(v) => f.debug_tuple("SetNoClobber").field(v).finish(),
            Self::SetOutputDocument(v) => f.debug_tuple("SetOutputDocument").field(v).finish(),
            Self::SetDirectoryPrefix(v) => f.debug_tuple("SetDirectoryPrefix").field(v).finish(),
            Self::SetSpider(v) => f.debug_tuple("SetSpider").field(v).finish(),
            Self::SetMaxRedirect(v) => f.debug_tuple("SetMaxRedirect").field(v).finish(),
            Self::SetJobs(v) => f.debug_tuple("SetJobs").field(v).finish(),
            Self::SetSegments(v) => f.debug_tuple("SetSegments").field(v).finish(),
            Self::SetHttpVersion(v) => f.debug_tuple("SetHttpVersion").field(v).finish(),
            Self::AddSha256(v) => f.debug_tuple("AddSha256").field(v).finish(),
            Self::AddHeader(v) => f.debug_tuple("AddHeader").field(v).finish(),
            Self::SetUserAgent(v) => f.debug_tuple("SetUserAgent").field(v).finish(),
            Self::SetReferer(v) => f
                .debug_tuple("SetReferer")
                .field(&redact_url_userinfo_text(v))
                .finish(),
            Self::SetTries(v) => f.debug_tuple("SetTries").field(v).finish(),
            Self::SetContinue(v) => f.debug_tuple("SetContinue").field(v).finish(),
            Self::SetTimeout(v) => f.debug_tuple("SetTimeout").field(v).finish(),
            Self::SetDnsTimeout(v) => f.debug_tuple("SetDnsTimeout").field(v).finish(),
            Self::SetConnectTimeout(v) => f.debug_tuple("SetConnectTimeout").field(v).finish(),
            Self::SetReadTimeout(v) => f.debug_tuple("SetReadTimeout").field(v).finish(),
            Self::SetWaitRetry(v) => f.debug_tuple("SetWaitRetry").field(v).finish(),
            Self::SetRetryConnRefused(v) => f.debug_tuple("SetRetryConnRefused").field(v).finish(),
            Self::SetRetryOnHttpError(v) => f.debug_tuple("SetRetryOnHttpError").field(v).finish(),
            Self::SetLimitRate(v) => f.debug_tuple("SetLimitRate").field(v).finish(),
            Self::SetCookies(v) => f.debug_tuple("SetCookies").field(v).finish(),
            Self::SetLoadCookies(v) => f.debug_tuple("SetLoadCookies").field(v).finish(),
            Self::SetSaveCookies(v) => f.debug_tuple("SetSaveCookies").field(v).finish(),
            Self::SetKeepSessionCookies(v) => {
                f.debug_tuple("SetKeepSessionCookies").field(v).finish()
            }
            Self::SetHstsFile(v) => f.debug_tuple("SetHstsFile").field(v).finish(),
            Self::SetIri(v) => f.debug_tuple("SetIri").field(v).finish(),
            Self::SetLocalEncoding(v) => f.debug_tuple("SetLocalEncoding").field(v).finish(),
            Self::SetRemoteEncoding(v) => f.debug_tuple("SetRemoteEncoding").field(v).finish(),
            Self::SetUser(v) => f.debug_tuple("SetUser").field(v).finish(),
            Self::SetPassword(_) => f.debug_tuple("SetPassword").field(&"<redacted>").finish(),
            Self::SetHttpUser(v) => f.debug_tuple("SetHttpUser").field(v).finish(),
            Self::SetHttpPassword(_) => f
                .debug_tuple("SetHttpPassword")
                .field(&"<redacted>")
                .finish(),
            Self::SetAuthNoChallenge(v) => f.debug_tuple("SetAuthNoChallenge").field(v).finish(),
            Self::SetPostData(v) => f
                .debug_tuple("SetPostData")
                .field(&format!("<{} bytes>", v.len()))
                .finish(),
            Self::SetPostFile(v) => f.debug_tuple("SetPostFile").field(v).finish(),
            Self::SetCompression(v) => f.debug_tuple("SetCompression").field(v).finish(),
            Self::SetCaCertificate(v) => f.debug_tuple("SetCaCertificate").field(v).finish(),
            Self::SetCheckCertificate(v) => f.debug_tuple("SetCheckCertificate").field(v).finish(),
            Self::SetInputFile(v) => f.debug_tuple("SetInputFile").field(v).finish(),
            Self::SetFtpUser(v) => f.debug_tuple("SetFtpUser").field(v).finish(),
            Self::SetFtpPassword(_) => f
                .debug_tuple("SetFtpPassword")
                .field(&"<redacted>")
                .finish(),
            Self::SetRemoveListing(v) => f.debug_tuple("SetRemoveListing").field(v).finish(),
            Self::SetGlob(v) => f.debug_tuple("SetGlob").field(v).finish(),
            Self::SetPassiveFtp(v) => f.debug_tuple("SetPassiveFtp").field(v).finish(),
            Self::SetPreservePermissions(v) => {
                f.debug_tuple("SetPreservePermissions").field(v).finish()
            }
            Self::SetRetrSymlinks(v) => f.debug_tuple("SetRetrSymlinks").field(v).finish(),
            Self::SetFtpsImplicit(v) => f.debug_tuple("SetFtpsImplicit").field(v).finish(),
            Self::SetFtpsResumeSsl(v) => f.debug_tuple("SetFtpsResumeSsl").field(v).finish(),
            Self::SetFtpsClearDataConnection(v) => f
                .debug_tuple("SetFtpsClearDataConnection")
                .field(v)
                .finish(),
            Self::SetFtpsFallbackToFtp(v) => {
                f.debug_tuple("SetFtpsFallbackToFtp").field(v).finish()
            }
            Self::SetRecursive(v) => f.debug_tuple("SetRecursive").field(v).finish(),
            Self::SetRecLevel(v) => f.debug_tuple("SetRecLevel").field(v).finish(),
            Self::SetMirror(v) => f.debug_tuple("SetMirror").field(v).finish(),
            Self::SetPageRequisites(v) => f.debug_tuple("SetPageRequisites").field(v).finish(),
            Self::SetDeleteAfter(v) => f.debug_tuple("SetDeleteAfter").field(v).finish(),
            Self::SetConvertLinks(v) => f.debug_tuple("SetConvertLinks").field(v).finish(),
            Self::SetConvertFileOnly(v) => f.debug_tuple("SetConvertFileOnly").field(v).finish(),
            Self::SetBackupConverted(v) => f.debug_tuple("SetBackupConverted").field(v).finish(),
            Self::SetStrictComments(v) => f.debug_tuple("SetStrictComments").field(v).finish(),
            Self::SetDirStruct(v) => f.debug_tuple("SetDirStruct").field(v).finish(),
            Self::SetAddHostdir(v) => f.debug_tuple("SetAddHostdir").field(v).finish(),
            Self::SetProtocolDirectories(v) => {
                f.debug_tuple("SetProtocolDirectories").field(v).finish()
            }
            Self::SetCutDirs(v) => f.debug_tuple("SetCutDirs").field(v).finish(),
            Self::SetAccept(v) => f.debug_tuple("SetAccept").field(v).finish(),
            Self::SetReject(v) => f.debug_tuple("SetReject").field(v).finish(),
            Self::SetAcceptRegex(v) => f.debug_tuple("SetAcceptRegex").field(v).finish(),
            Self::SetRejectRegex(v) => f.debug_tuple("SetRejectRegex").field(v).finish(),
            Self::SetRegexType(v) => f.debug_tuple("SetRegexType").field(v).finish(),
            Self::SetDomains(v) => f.debug_tuple("SetDomains").field(v).finish(),
            Self::SetExcludeDomains(v) => f.debug_tuple("SetExcludeDomains").field(v).finish(),
            Self::SetFollowFtp(v) => f.debug_tuple("SetFollowFtp").field(v).finish(),
            Self::SetFollowTags(v) => f.debug_tuple("SetFollowTags").field(v).finish(),
            Self::SetIgnoreTags(v) => f.debug_tuple("SetIgnoreTags").field(v).finish(),
            Self::SetSpanHosts(v) => f.debug_tuple("SetSpanHosts").field(v).finish(),
            Self::SetRelativeOnly(v) => f.debug_tuple("SetRelativeOnly").field(v).finish(),
            Self::SetIncludeDirectories(v) => {
                f.debug_tuple("SetIncludeDirectories").field(v).finish()
            }
            Self::SetExcludeDirectories(v) => {
                f.debug_tuple("SetExcludeDirectories").field(v).finish()
            }
            Self::SetNoParent(v) => f.debug_tuple("SetNoParent").field(v).finish(),
            Self::SetIgnoreCase(v) => f.debug_tuple("SetIgnoreCase").field(v).finish(),
            Self::SetHttpsOnly(v) => f.debug_tuple("SetHttpsOnly").field(v).finish(),
            Self::SetAdjustExtension(v) => f.debug_tuple("SetAdjustExtension").field(v).finish(),
            Self::SetForceHtml(v) => f.debug_tuple("SetForceHtml").field(v).finish(),
            Self::SetBase(v) => f
                .debug_tuple("SetBase")
                .field(&v.as_deref().map(redact_url_userinfo_text))
                .finish(),
            Self::SetRejectedLog(v) => f.debug_tuple("SetRejectedLog").field(v).finish(),
            Self::SetWarcFile(v) => f.debug_tuple("SetWarcFile").field(v).finish(),
            Self::AddWarcHeader(v) => f
                .debug_tuple("AddWarcHeader")
                .field(&v.as_deref().map(redact_header_text))
                .finish(),
            Self::SetWarcMaxSize(v) => f.debug_tuple("SetWarcMaxSize").field(v).finish(),
            Self::SetWarcCdx(v) => f.debug_tuple("SetWarcCdx").field(v).finish(),
            Self::SetWarcCdxDedup(v) => f.debug_tuple("SetWarcCdxDedup").field(v).finish(),
            Self::SetWarcCompression(v) => f.debug_tuple("SetWarcCompression").field(v).finish(),
            Self::SetWarcDigests(v) => f.debug_tuple("SetWarcDigests").field(v).finish(),
            Self::SetWarcKeepLog(v) => f.debug_tuple("SetWarcKeepLog").field(v).finish(),
            Self::SetWarcTempdir(v) => f.debug_tuple("SetWarcTempdir").field(v).finish(),
            Self::SetTimestamping(v) => f.debug_tuple("SetTimestamping").field(v).finish(),
            Self::SetIfModifiedSince(v) => f.debug_tuple("SetIfModifiedSince").field(v).finish(),
            Self::SetUseServerTimestamps(v) => {
                f.debug_tuple("SetUseServerTimestamps").field(v).finish()
            }
            Self::SetTrustServerNames(v) => f.debug_tuple("SetTrustServerNames").field(v).finish(),
            Self::SetContentDisposition(v) => {
                f.debug_tuple("SetContentDisposition").field(v).finish()
            }
            Self::SetContentOnError(v) => f.debug_tuple("SetContentOnError").field(v).finish(),
            Self::SetSaveHeaders(v) => f.debug_tuple("SetSaveHeaders").field(v).finish(),
            Self::SetDefaultPage(v) => f.debug_tuple("SetDefaultPage").field(v).finish(),
            Self::SetRestrictFileNames(v) => {
                f.debug_tuple("SetRestrictFileNames").field(v).finish()
            }
            Self::SetBackups(v) => f.debug_tuple("SetBackups").field(v).finish(),
            Self::SetUnlink(v) => f.debug_tuple("SetUnlink").field(v).finish(),
            Self::SetCache(v) => f.debug_tuple("SetCache").field(v).finish(),
            Self::SetHttpKeepAlive(v) => f.debug_tuple("SetHttpKeepAlive").field(v).finish(),
            Self::SetIgnoreLength(v) => f.debug_tuple("SetIgnoreLength").field(v).finish(),
            Self::SetMethod(v) => f.debug_tuple("SetMethod").field(v).finish(),
            Self::SetBodyData(_) => f.debug_tuple("SetBodyData").field(&"<redacted>").finish(),
            Self::SetBodyFile(v) => f.debug_tuple("SetBodyFile").field(v).finish(),
            Self::SetStartPos(v) => f.debug_tuple("SetStartPos").field(v).finish(),
            Self::SetServerResponse(v) => f.debug_tuple("SetServerResponse").field(v).finish(),
            Self::SetOutputFile(v) => f.debug_tuple("SetOutputFile").field(v).finish(),
            Self::SetAppendOutput(v) => f.debug_tuple("SetAppendOutput").field(v).finish(),
            Self::SetDebug(v) => f.debug_tuple("SetDebug").field(v).finish(),
            Self::SetBackground(v) => f.debug_tuple("SetBackground").field(v).finish(),
            Self::SetProgress(v) => f.debug_tuple("SetProgress").field(v).finish(),
            Self::SetShowProgress(v) => f.debug_tuple("SetShowProgress").field(v).finish(),
            Self::SetReportSpeedBits(v) => f.debug_tuple("SetReportSpeedBits").field(v).finish(),
            Self::SetWait(v) => f.debug_tuple("SetWait").field(v).finish(),
            Self::SetRandomWait(v) => f.debug_tuple("SetRandomWait").field(v).finish(),
            Self::SetQuota(v) => f.debug_tuple("SetQuota").field(v).finish(),
            Self::SetBindAddress(v) => f.debug_tuple("SetBindAddress").field(v).finish(),
            Self::SetDnsCache(v) => f.debug_tuple("SetDnsCache").field(v).finish(),
            Self::SetInet4Only(v) => f.debug_tuple("SetInet4Only").field(v).finish(),
            Self::SetInet6Only(v) => f.debug_tuple("SetInet6Only").field(v).finish(),
            Self::SetPreferFamily(v) => f.debug_tuple("SetPreferFamily").field(v).finish(),
            Self::SetNetrc(v) => f.debug_tuple("SetNetrc").field(v).finish(),
            Self::SetAskPassword(v) => f.debug_tuple("SetAskPassword").field(v).finish(),
            Self::SetUseAskpass(v) => f.debug_tuple("SetUseAskpass").field(v).finish(),
            Self::SetCertificate(v) => f.debug_tuple("SetCertificate").field(v).finish(),
            Self::SetCertificateType(v) => f.debug_tuple("SetCertificateType").field(v).finish(),
            Self::SetPrivateKey(v) => f.debug_tuple("SetPrivateKey").field(v).finish(),
            Self::SetPrivateKeyType(v) => f.debug_tuple("SetPrivateKeyType").field(v).finish(),
            Self::SetCaDirectory(v) => f.debug_tuple("SetCaDirectory").field(v).finish(),
            Self::SetCrlFile(v) => f.debug_tuple("SetCrlFile").field(v).finish(),
            Self::SetPinnedPubKey(v) => f.debug_tuple("SetPinnedPubKey").field(v).finish(),
            Self::SetSecureProtocol(v) => f.debug_tuple("SetSecureProtocol").field(v).finish(),
            Self::SetRandomFile(v) => f.debug_tuple("SetRandomFile").field(v).finish(),
            Self::SetCiphers(v) => f.debug_tuple("SetCiphers").field(v).finish(),
        }
    }
}

/// Structured result of parsing command-line arguments (`argv[1..]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCli {
    /// Config loading strategy from the first `--config` or `--no-config` encountered.
    pub config_mode: ConfigMode,
    /// Ordered CLI actions and overrides in exact appearance order.
    pub actions: Vec<CliAction>,
    /// Positional URL arguments in exact appearance order.
    pub urls: Vec<OsString>,
}

/// Parses a GNU Wget boolean string (`on`/`off`/`yes`/`no`/`1`/`0`, ASCII case-insensitive).
///
/// Matches C Wget 1.20.3 `src/init.c::cmd_boolean_internal` strictly: values such as
/// `y`, `n`, `true`, and `false` are rejected with [`WgetExitCode::ParseError`] (2).
pub fn parse_wget_bool(option_label: &str, value: &str) -> Result<bool, RwgetError> {
    if value.eq_ignore_ascii_case("on") || value.eq_ignore_ascii_case("yes") || value == "1" {
        Ok(true)
    } else if value.eq_ignore_ascii_case("off") || value.eq_ignore_ascii_case("no") || value == "0"
    {
        Ok(false)
    } else {
        Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid boolean '{value}'; use `on' or `off'."),
        ))
    }
}

/// Parses `--compression` / `.wgetrc` `compression` (`auto`, `gzip`, `none`, case-insensitive).
pub fn parse_compression_mode(
    option_label: &str,
    value: &str,
) -> Result<CompressionMode, RwgetError> {
    if value.eq_ignore_ascii_case("none") {
        Ok(CompressionMode::None)
    } else if value.eq_ignore_ascii_case("gzip") {
        Ok(CompressionMode::Gzip)
    } else if value.eq_ignore_ascii_case("auto") {
        Ok(CompressionMode::Auto)
    } else {
        Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!(
                "rwget: {option_label}: Invalid compression mode '{value}'; use `auto', `gzip', or `none'."
            ),
        ))
    }
}

/// Parses `--regex-type` / `.wgetrc` `regex_type` (`posix` or `pcre`, ASCII case-insensitive).
pub fn parse_regex_type(option_label: &str, value: &str) -> Result<RegexType, RwgetError> {
    if value.eq_ignore_ascii_case("posix") {
        Ok(RegexType::Posix)
    } else if value.eq_ignore_ascii_case("pcre") {
        Ok(RegexType::Pcre)
    } else {
        Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid regex type '{value}'; use `posix' or `pcre'."),
        ))
    }
}

/// Parses `-l` / `--level` / `.wgetrc` `reclevel` (`0` or `inf` => `None` unlimited,
/// positive integer => `Some(level)`).
pub fn parse_wget_reclevel(option_label: &str, value: &str) -> Result<Option<u32>, RwgetError> {
    let n = parse_wget_number_inf(option_label, value)?;
    if n == 0 {
        Ok(None)
    } else {
        Ok(Some(n as u32))
    }
}

/// Splits a comma-separated option list (`-A`, `-R`, `-D`, `--follow-tags`, etc.).
/// Empty string returns `None` (clearing any previously set items, matching C Wget `cmd_vector`).
pub fn parse_comma_list_opt(value: &str) -> Option<Vec<String>> {
    if value.is_empty() {
        return None;
    }
    Some(
        value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
    )
}

/// Splits a comma-separated directory list (`-I`, `-X`), stripping trailing slashes from
/// entries longer than 1 character (matching C Wget `cmd_directory_vector`).
pub fn parse_directory_list_opt(value: &str) -> Option<Vec<String>> {
    if value.is_empty() {
        return None;
    }
    Some(
        value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|item| {
                if item.len() > 1 {
                    item.trim_end_matches('/').to_string()
                } else {
                    item.to_string()
                }
            })
            .collect(),
    )
}

/// Parses `--check-certificate` / `.wgetrc` `check_certificate` (`on`/`off`/`yes`/`no`/`1`/`0`/`quiet`).
pub fn parse_check_certificate(option_label: &str, value: &str) -> Result<bool, RwgetError> {
    if value.eq_ignore_ascii_case("quiet") {
        return Ok(false);
    }
    parse_wget_bool(option_label, value)
}

/// Validates an IRI character encoding name (`--local-encoding` / `--remote-encoding`),
/// matching C Wget `src/iri.c::check_encoding_name` (non-empty ASCII without whitespace).
pub fn validate_encoding_name(option_label: &str, value: &str) -> Result<(), RwgetError> {
    if value.is_empty() || !value.is_ascii() || value.chars().any(|c| c.is_ascii_whitespace()) {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Encoding '{value}' isn't valid."),
        ));
    }
    Ok(())
}

/// Parses a non-negative GNU Wget integer option (`0..=i32::MAX`) strictly.
///
/// Rejects empty strings, negative numbers, non-ASCII digits, and overflowing values
/// with [`WgetExitCode::ParseError`] (2).
pub fn parse_wget_number(option_label: &str, value: &str) -> Result<usize, RwgetError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid number '{value}'."),
        ));
    }
    let parsed = value.parse::<u32>().map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid number '{value}'."),
        )
    })?;
    if parsed > i32::MAX as u32 {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid number '{value}'."),
        ));
    }
    Ok(parsed as usize)
}

/// Parses a decimal count in `1..=max` for `rwget` extension options such as `--jobs`.
pub fn parse_count(option_label: &str, value: &str, max: usize) -> Result<usize, RwgetError> {
    parse_wget_number(option_label, value)
        .ok()
        .filter(|count| (1..=max).contains(count))
        .ok_or_else(|| {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: {option_label}: Invalid count '{value}'; use 1 to {max}."),
            )
        })
}

/// Parses a GNU Wget non-negative integer or `"inf"` (case-insensitive -> `0`),
/// matching C Wget `src/init.c::cmd_number_inf`.
pub fn parse_wget_number_inf(option_label: &str, value: &str) -> Result<usize, RwgetError> {
    if value.eq_ignore_ascii_case("inf") {
        return Ok(0);
    }
    parse_wget_number(option_label, value)
}

/// Parses a non-negative ASCII decimal number (`digits`, `digits.digits`, `.digits`, `digits.`),
/// rejecting signs, whitespace, scientific notation, `NaN`, and `inf`.
fn parse_non_negative_decimal(s: &str) -> Option<f64> {
    if s.is_empty() {
        return None;
    }
    let mut seen_dot = false;
    let mut seen_digit = false;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            seen_digit = true;
        } else if b == b'.' && !seen_dot {
            seen_dot = true;
        } else {
            return None;
        }
    }
    if !seen_digit {
        return None;
    }
    let val = s.parse::<f64>().ok()?;
    if val.is_finite() && val >= 0.0 {
        Some(val)
    } else {
        None
    }
}

/// Parses a GNU Wget time period (`src/init.c::cmd_time`): non-negative decimal seconds
/// with optional suffix `s` (seconds), `m` (minutes), `h` (hours), `d` (days), or `w` (weeks).
///
/// Returns `Ok(None)` when the value is `0` (disabling the timeout/wait), or `Ok(Some(duration))`.
/// Rejects negative numbers, NaN, `inf`, overflows, and invalid suffixes with [`WgetExitCode::ParseError`] (2).
pub fn parse_wget_time(option_label: &str, value: &str) -> Result<Option<Duration>, RwgetError> {
    let trimmed = value.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid time period '{value}'."),
        ));
    }

    let (num_part, mult) = match trimmed.as_bytes().last().copied() {
        Some(b's' | b'S') => (&trimmed[..trimmed.len() - 1], 1.0_f64),
        Some(b'm' | b'M') => (&trimmed[..trimmed.len() - 1], 60.0_f64),
        Some(b'h' | b'H') => (&trimmed[..trimmed.len() - 1], 3600.0_f64),
        Some(b'd' | b'D') => (&trimmed[..trimmed.len() - 1], 86_400.0_f64),
        Some(b'w' | b'W') => (&trimmed[..trimmed.len() - 1], 604_800.0_f64),
        _ => (trimmed, 1.0_f64),
    };

    let num_trimmed = num_part.trim_matches(|c: char| c.is_ascii_whitespace());
    let Some(num) = parse_non_negative_decimal(num_trimmed) else {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid time period '{value}'."),
        ));
    };

    let secs = num * mult;
    // Cap at 1000 years so `Duration::try_from_secs_f64` can never overflow or panic.
    if !secs.is_finite() || !(0.0..=31_536_000_000.0).contains(&secs) {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid time period '{value}'."),
        ));
    }

    if secs == 0.0 {
        return Ok(None);
    }

    let dur = Duration::try_from_secs_f64(secs).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid time period '{value}'."),
        )
    })?;
    Ok(Some(dur))
}

/// Parses a GNU Wget byte rate (`src/init.c::cmd_bytes`) for `--limit-rate`:
/// non-negative decimal bytes/sec with optional binary suffix `k`/`K` (`* 1024`),
/// `m`/`M` (`* 1024^2`), `g`/`G` (`* 1024^3`), or `t`/`T` (`* 1024^4`).
///
/// `0` (e.g. `0`, `0k`) and `inf` (case-insensitive) return `Ok(None)` (unlimited).
/// Positive rates `< 1.0` clamp to `Some(1)` byte/sec so rate limiting is never silently disabled.
pub fn parse_wget_rate(option_label: &str, value: &str) -> Result<Option<u64>, RwgetError> {
    let trimmed = value.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.eq_ignore_ascii_case("inf") {
        return Ok(None);
    }
    if trimmed.is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid byte value '{value}'."),
        ));
    }

    let (num_part, mult) = match trimmed.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&trimmed[..trimmed.len() - 1], 1024.0_f64),
        Some(b'm' | b'M') => (&trimmed[..trimmed.len() - 1], 1_048_576.0_f64),
        Some(b'g' | b'G') => (&trimmed[..trimmed.len() - 1], 1_073_741_824.0_f64),
        Some(b't' | b'T') => (&trimmed[..trimmed.len() - 1], 1_099_511_627_776.0_f64),
        _ => (trimmed, 1.0_f64),
    };

    let num_trimmed = num_part.trim_matches(|c: char| c.is_ascii_whitespace());
    let Some(num) = parse_non_negative_decimal(num_trimmed) else {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid byte value '{value}'."),
        ));
    };

    let bytes = num * mult;
    if !bytes.is_finite() || !(0.0..=(i64::MAX as f64)).contains(&bytes) {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid byte value '{value}'."),
        ));
    }

    if bytes == 0.0 {
        return Ok(None);
    }
    if bytes < 1.0 {
        return Ok(Some(1));
    }

    Ok(Some(bytes.floor() as u64))
}

/// Parses a GNU Wget byte count with optional `k`/`m`/`g`/`t` binary suffix
/// (rejecting negative numbers, `inf`, NaN, and invalid suffixes).
pub fn parse_wget_bytes(option_label: &str, value: &str) -> Result<u64, RwgetError> {
    let trimmed = value.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid byte value '{value}'."),
        ));
    }

    let (num_part, mult) = match trimmed.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&trimmed[..trimmed.len() - 1], 1024.0_f64),
        Some(b'm' | b'M') => (&trimmed[..trimmed.len() - 1], 1_048_576.0_f64),
        Some(b'g' | b'G') => (&trimmed[..trimmed.len() - 1], 1_073_741_824.0_f64),
        Some(b't' | b'T') => (&trimmed[..trimmed.len() - 1], 1_099_511_627_776.0_f64),
        _ => (trimmed, 1.0_f64),
    };

    let num_trimmed = num_part.trim_matches(|c: char| c.is_ascii_whitespace());
    let Some(num) = parse_non_negative_decimal(num_trimmed) else {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid byte value '{value}'."),
        ));
    };

    let bytes = num * mult;
    if !bytes.is_finite() || !(0.0..=(i64::MAX as f64)).contains(&bytes) {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid byte value '{value}'."),
        ));
    }

    Ok(bytes.floor() as u64)
}

/// Parses `--warc-header` / `.wgetrc` `warc_header`: empty string clears (`Ok(None)`),
/// non-empty string must contain `:` and no CR/LF/NUL.
pub fn parse_warc_header(option_label: &str, raw: &str) -> Result<Option<String>, RwgetError> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.contains('\r') || raw.contains('\n') || raw.contains('\0') || !raw.contains(':') {
        let safe = redact_header_text(raw);
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid WARC header '{safe}'."),
        ));
    }
    let Some((name, _)) = raw.split_once(':') else {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid WARC header '{raw}'."),
        ));
    };
    if name.trim().is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid WARC header '{raw}'."),
        ));
    }
    Ok(Some(raw.to_string()))
}

/// Parses `--restrict-file-names=MODES` (`unix`, `windows`, `nocontrol`, `ascii`,
/// `lowercase`, `uppercase`, comma-separated).
pub fn parse_restrict_file_names(
    option_label: &str,
    value: &str,
) -> Result<RestrictFileNames, RwgetError> {
    if value.trim().is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid restriction '{value}'."),
        ));
    }
    let mut modes = RestrictFileNames::default();
    for raw_tok in value.split(',') {
        let tok = raw_tok.trim();
        if tok.eq_ignore_ascii_case("unix") {
            modes.unix = true;
            modes.windows = false;
        } else if tok.eq_ignore_ascii_case("windows") {
            modes.windows = true;
            modes.unix = false;
        } else if tok.eq_ignore_ascii_case("nocontrol") {
            modes.nocontrol = true;
        } else if tok.eq_ignore_ascii_case("ascii") {
            modes.ascii = true;
        } else if tok.eq_ignore_ascii_case("lowercase") {
            modes.lowercase = true;
            modes.uppercase = false;
        } else if tok.eq_ignore_ascii_case("uppercase") {
            modes.uppercase = true;
            modes.lowercase = false;
        } else {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: {option_label}: Invalid restriction '{raw_tok}'."),
            ));
        }
    }
    Ok(modes)
}

/// Validates and normalizes `--method=HTTPMethod` to an uppercase RFC 9110 HTTP token.
/// Empty string resets to `Ok(None)`.
pub fn parse_http_method(option_label: &str, value: &str) -> Result<Option<String>, RwgetError> {
    if value.is_empty() {
        return Ok(None);
    }
    let is_tchar = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    };
    if !value.bytes().all(is_tchar) {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid HTTP method '{value}'."),
        ));
    }
    let upper = value.to_ascii_uppercase();
    http::Method::from_bytes(upper.as_bytes()).map_err(|_| {
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid HTTP method '{value}'."),
        )
    })?;
    Ok(Some(upper))
}

/// Parses `--progress=TYPE` (`bar[:force|:noscroll]`, `dot[:default|:binary|:mega|:giga]`).
pub fn parse_progress_style(option_label: &str, value: &str) -> Result<ProgressStyle, RwgetError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid progress type '{value}'."),
        ));
    }
    let mut parts = trimmed.split(':');
    let kind = parts.next().unwrap_or("");
    if kind.eq_ignore_ascii_case("bar") {
        let mut force = false;
        let mut noscroll = false;
        for param in parts {
            if param.eq_ignore_ascii_case("force") {
                force = true;
            } else if param.eq_ignore_ascii_case("noscroll") {
                noscroll = true;
            } else {
                return Err(RwgetError::new(
                    WgetExitCode::ParseError,
                    format!("rwget: {option_label}: Invalid progress parameter '{param}'."),
                ));
            }
        }
        Ok(ProgressStyle::Bar { force, noscroll })
    } else if kind.eq_ignore_ascii_case("dot") {
        let style = match parts.next() {
            None => DotProgressStyle::Default,
            Some(s) if s.eq_ignore_ascii_case("default") => DotProgressStyle::Default,
            Some(s) if s.eq_ignore_ascii_case("binary") => DotProgressStyle::Binary,
            Some(s) if s.eq_ignore_ascii_case("mega") => DotProgressStyle::Mega,
            Some(s) if s.eq_ignore_ascii_case("giga") => DotProgressStyle::Giga,
            Some(other) => {
                return Err(RwgetError::new(
                    WgetExitCode::ParseError,
                    format!("rwget: {option_label}: Invalid dot progress style '{other}'."),
                ));
            }
        };
        if parts.next().is_some() {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: {option_label}: Invalid progress type '{value}'."),
            ));
        }
        Ok(ProgressStyle::Dot(style))
    } else {
        Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid progress type '{value}'."),
        ))
    }
}

/// Parses `--report-speed=TYPE` (`bits` case-insensitive -> `true`, empty -> `false`).
pub fn parse_report_speed(option_label: &str, value: &str) -> Result<bool, RwgetError> {
    if value.is_empty() {
        Ok(false)
    } else if value.eq_ignore_ascii_case("bits") {
        Ok(true)
    } else {
        Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid speed unit '{value}'; use `bits'."),
        ))
    }
}

/// Parses `--prefer-family=FAMILY` (`IPv4`, `IPv6`, `none`, case-insensitive).
pub fn parse_prefer_family(option_label: &str, value: &str) -> Result<PreferFamily, RwgetError> {
    if value.eq_ignore_ascii_case("ipv4") {
        Ok(PreferFamily::Ipv4)
    } else if value.eq_ignore_ascii_case("ipv6") {
        Ok(PreferFamily::Ipv6)
    } else if value.eq_ignore_ascii_case("none") {
        Ok(PreferFamily::None)
    } else {
        Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!(
                "rwget: {option_label}: Invalid family '{value}'; use `IPv4', `IPv6', or `none'."
            ),
        ))
    }
}

/// Parses `--certificate-type` / `--private-key-type` (`PEM` or `DER`, case-insensitive).
pub fn parse_cert_file_type(option_label: &str, value: &str) -> Result<CertFileType, RwgetError> {
    if value.eq_ignore_ascii_case("pem") {
        Ok(CertFileType::Pem)
    } else if value.eq_ignore_ascii_case("der") || value.eq_ignore_ascii_case("asn1") {
        Ok(CertFileType::Der)
    } else {
        Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid type '{value}'; use `PEM' or `DER'."),
        ))
    }
}

/// Parses `--secure-protocol=PR` (`auto`, `PFS`, `TLSv1_2`, `TLSv1_3`, or deprecated
/// `SSLv2`/`SSLv3`/`TLSv1`/`TLSv1_1` which will fail with `SslVerifyError` 5).
pub fn parse_secure_protocol(
    option_label: &str,
    value: &str,
) -> Result<SecureProtocol, RwgetError> {
    if value.eq_ignore_ascii_case("auto") || value.eq_ignore_ascii_case("pfs") {
        Ok(SecureProtocol::Auto)
    } else if value.eq_ignore_ascii_case("tlsv1_2") || value.eq_ignore_ascii_case("tlsv1.2") {
        Ok(SecureProtocol::Tls12)
    } else if value.eq_ignore_ascii_case("tlsv1_3") || value.eq_ignore_ascii_case("tlsv1.3") {
        Ok(SecureProtocol::Tls13)
    } else if value.eq_ignore_ascii_case("sslv2")
        || value.eq_ignore_ascii_case("sslv3")
        || value.eq_ignore_ascii_case("tlsv1")
        || value.eq_ignore_ascii_case("tlsv1_0")
        || value.eq_ignore_ascii_case("tlsv1.0")
        || value.eq_ignore_ascii_case("tlsv1_1")
        || value.eq_ignore_ascii_case("tlsv1.1")
    {
        Ok(SecureProtocol::Deprecated(value.to_string()))
    } else {
        Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid secure protocol '{value}'."),
        ))
    }
}

fn is_short_no_arg_flag(ch: char) -> bool {
    matches!(
        ch,
        'V' | 'h'
            | 'q'
            | 'v'
            | 'c'
            | 'r'
            | 'm'
            | 'p'
            | 'k'
            | 'K'
            | 'E'
            | 'x'
            | 'H'
            | 'L'
            | 'F'
            | 'N'
            | 'S'
            | 'd'
            | 'b'
            | '4'
            | '6'
    )
}

fn is_short_value_flag(ch: char) -> bool {
    matches!(
        ch,
        'o' | 'a'
            | 'w'
            | 'Q'
            | 'l'
            | 'A'
            | 'R'
            | 'D'
            | 'I'
            | 'X'
            | 'B'
            | 'i'
            | 'O'
            | 'P'
            | 'U'
            | 't'
            | 'T'
            | 'Y'
            | 'n'
    )
}

/// Formats command-line arguments safely for WARC `warcinfo` / `wget_arguments.txt` records,
/// redacting all passwords, auth headers, cookies, POST/body data, and URL credentials.
pub fn format_redacted_cli_args(args: &[OsString]) -> String {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next_full = false;
    let mut redact_next_header = false;
    let mut redact_next_exec = false;
    let mut consume_next_plain = false;
    let mut after_double_dash = false;

    for raw in args {
        let s = raw.to_string_lossy();
        if redact_next_full {
            out.push("<redacted>".to_string());
            redact_next_full = false;
            continue;
        }
        if redact_next_header {
            out.push(redact_header_text(&s));
            redact_next_header = false;
            continue;
        }
        if redact_next_exec {
            out.push(redact_directive_for_debug(&s));
            redact_next_exec = false;
            continue;
        }
        if consume_next_plain {
            out.push(redact_url_userinfo_text(&s));
            consume_next_plain = false;
            continue;
        }
        if after_double_dash {
            out.push(redact_url_userinfo_text(&s));
            continue;
        }
        if s == "--" {
            after_double_dash = true;
            out.push("--".to_string());
            continue;
        }
        if let Some(rest) = s.strip_prefix("--") {
            if let Some((name, val)) = rest.split_once('=') {
                let norm = normalize_directive_name(name);
                if is_sensitive_directive_name(&norm) {
                    out.push(format!("--{name}=<redacted>"));
                } else if norm == "header" || norm == "warcheader" {
                    out.push(format!("--{name}={}", redact_header_text(val)));
                } else if norm == "execute" {
                    out.push(format!("--{name}={}", redact_directive_for_debug(val)));
                } else {
                    out.push(format!("--{name}={}", redact_url_userinfo_text(val)));
                }
            } else {
                let norm = normalize_directive_name(rest);
                if matches!(
                    norm.as_str(),
                    "password"
                        | "passwd"
                        | "httppassword"
                        | "httppasswd"
                        | "proxypassword"
                        | "proxypasswd"
                        | "ftppassword"
                        | "ftppasswd"
                        | "postdata"
                        | "bodydata"
                ) {
                    redact_next_full = true;
                } else if norm == "header" || norm == "warcheader" {
                    redact_next_header = true;
                } else if norm == "execute" {
                    redact_next_exec = true;
                }
                out.push(s.into_owned());
            }
        } else if s.starts_with('-') && s.len() > 1 {
            // Walk bundled short flag cluster accurately matching `parse_short_cluster`.
            let mut rendered: Option<String> = None;
            for (byte_idx, ch) in s[1..].char_indices() {
                let after_ch = 1 + byte_idx + ch.len_utf8();
                if is_short_no_arg_flag(ch) {
                    continue;
                }
                if ch == 'e' {
                    let prefix = &s[..after_ch];
                    let attached = &s[after_ch..];
                    if attached.is_empty() {
                        redact_next_exec = true;
                        rendered = Some(s.to_string());
                    } else {
                        rendered =
                            Some(format!("{prefix}{}", redact_directive_for_debug(attached)));
                    }
                    break;
                }
                if is_short_value_flag(ch) {
                    let prefix = &s[..after_ch];
                    let attached = &s[after_ch..];
                    if attached.is_empty() {
                        consume_next_plain = true;
                        rendered = Some(s.to_string());
                    } else {
                        rendered = Some(format!("{prefix}{}", redact_url_userinfo_text(attached)));
                    }
                    break;
                }
                break;
            }
            out.push(rendered.unwrap_or_else(|| redact_url_userinfo_text(&s)));
        } else {
            out.push(redact_url_userinfo_text(&s));
        }
    }

    out.join(" ")
}

/// Parses a comma-separated list of HTTP status codes (`100..=599`) for
/// `--retry-on-http-error` / `.wgetrc` `retry_on_http_error`.
///
/// Rejects empty strings, empty items (e.g. `"429,"`), non-digits, and codes outside `100..=599`
/// with [`WgetExitCode::ParseError`] (2). Deduplicates codes while preserving appearance order.
pub fn parse_retry_on_http_error(option_label: &str, value: &str) -> Result<Vec<u16>, RwgetError> {
    if value.trim().is_empty() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid HTTP status code list '{value}'."),
        ));
    }

    let mut codes = Vec::new();
    for raw_item in value.split(',') {
        let item = raw_item.trim_matches(|c: char| c.is_ascii_whitespace());
        if item.is_empty() || !item.bytes().all(|b| b.is_ascii_digit()) {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: {option_label}: Invalid HTTP status code '{raw_item}'."),
            ));
        }
        let code = item.parse::<u16>().map_err(|_| {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: {option_label}: Invalid HTTP status code '{item}'."),
            )
        })?;
        if !(100..=599).contains(&code) {
            return Err(RwgetError::new(
                WgetExitCode::ParseError,
                format!(
                    "rwget: {option_label}: HTTP status code '{code}' out of range (100..=599)."
                ),
            ));
        }
        if !codes.contains(&code) {
            codes.push(code);
        }
    }

    Ok(codes)
}

/// Returns `true` if the HTTP header name carries credentials or session cookies
/// that must never be exposed in logs, errors, or `Debug` output.
pub(crate) fn is_sensitive_header_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("set-cookie")
}

/// Validates a single-line HTTP header value (for `-U` / `--user-agent` and `--referer`).
///
/// Empty strings are permitted (empty `-U ""` suppresses `User-Agent`).
pub fn validate_header_value(option_label: &str, value: &str) -> Result<(), RwgetError> {
    if value.is_empty() {
        return Ok(());
    }
    if value.contains('\r') || value.contains('\n') || HeaderValue::from_str(value).is_err() {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!(
                "rwget: {option_label}: Invalid header value '{}'.",
                redact_url_userinfo_text(value)
            ),
        ));
    }
    Ok(())
}

/// Parses a `--header` / `.wgetrc` `header` directive value.
///
/// Semantics:
/// - Empty string `""`: returns `Ok(None)`, clearing previously configured user headers
///   (matching C Wget `src/init.c::cmd_spec_header`).
/// - `"Name:"` (empty value after `:`): returns `Ok(Some(UserHeader::Remove { name }))`,
///   suppressing the header (including default `User-Agent`, `Referer`, or `Accept`).
/// - `"Name: Value"`: returns `Ok(Some(UserHeader::Set { name, value }))`.
/// - Missing `:`, whitespace in header name, control chars / newlines, or invalid header
///   syntax returns [`WgetExitCode::ParseError`] (2) without leaking sensitive values.
pub fn parse_user_header(option_label: &str, raw: &str) -> Result<Option<UserHeader>, RwgetError> {
    if raw.is_empty() {
        return Ok(None);
    }

    if raw.contains('\r') || raw.contains('\n') || raw.contains('\0') {
        let safe = redact_header_text(raw);
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid header '{safe}'."),
        ));
    }

    let Some((raw_name, raw_value)) = raw.split_once(':') else {
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid header '{raw}'."),
        ));
    };

    if raw_name.is_empty() || raw_name.chars().any(|c| c.is_ascii_whitespace()) {
        let safe = redact_header_text(raw);
        return Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid header '{safe}'."),
        ));
    }

    let name = HeaderName::from_bytes(raw_name.as_bytes()).map_err(|_| {
        let safe = redact_header_text(raw);
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid header '{safe}'."),
        )
    })?;

    let trimmed_val = raw_value.trim_matches(|c: char| c == ' ' || c == '\t');
    if trimmed_val.is_empty() {
        return Ok(Some(UserHeader::Remove { name }));
    }

    let value = HeaderValue::from_str(trimmed_val).map_err(|_| {
        let safe = redact_header_text(raw);
        RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: {option_label}: Invalid header '{safe}'."),
        )
    })?;

    Ok(Some(UserHeader::Set { name, value }))
}

pub(crate) fn redact_header_text(raw: &str) -> String {
    if let Some((name, _)) = raw.split_once(':') {
        if is_sensitive_header_name(name.trim()) {
            return format!("{}: <redacted>", name.trim());
        }
    }
    redact_url_userinfo_text(raw)
}

/// Normalizes a `.wgetrc` / `-e` directive name identically to C Wget `dehyphen()` + `c_strcasecmp`:
/// strips `-` and `_` and lowercases ASCII characters.
pub(crate) fn normalize_directive_name(name: &str) -> String {
    name.chars()
        .filter(|&c| c != '_' && c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_plausible_url_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((ipv6, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return false;
        }
        return after_bracket.is_empty()
            || after_bracket
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok());
    }
    let (hostname, port_opt) = match host.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host, None),
    };
    if hostname.is_empty()
        || !hostname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return false;
    }
    if let Some(port) = port_opt {
        if port.is_empty() || port.parse::<u16>().is_err() {
            return false;
        }
    }
    true
}

fn is_valid_host_with_port(tok: &str) -> bool {
    if tok.starts_with('[') {
        return is_plausible_url_host(tok) && tok.contains("]:");
    }
    let Some((host, port)) = tok.rsplit_once(':') else {
        return false;
    };
    if host.is_empty()
        || port.is_empty()
        || port.parse::<u16>().is_err()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    host.contains('.') || host.eq_ignore_ascii_case("localhost")
}

fn is_plausible_complete_host(host: &str) -> bool {
    is_plausible_url_host(host)
        && (host.contains('.')
            || host.contains(':')
            || host.starts_with('[')
            || host.eq_ignore_ascii_case("localhost"))
}

/// Redacts embedded URL credentials from every `scheme://...` segment in `input`,
/// including passwords containing whitespace, while preserving unrelated `@` text.
pub(crate) fn redact_scheme_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut is_start_of_input = true;

    while let Some(scheme_sep) = rest.find("://") {
        let starts_at_zero = is_start_of_input
            && scheme_sep > 0
            && !rest[..scheme_sep].contains(char::is_whitespace);
        is_start_of_input = false;

        let after_scheme = scheme_sep + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];

        let struct_end = tail.find(['/', '?', '#', '\r', '\n']).unwrap_or(tail.len());
        let segment = &tail[..struct_end];
        let ends_at_url_delim =
            struct_end < tail.len() && matches!(tail.as_bytes()[struct_end], b'/' | b'?' | b'#');

        let first_ws = segment.find(char::is_whitespace);
        let first_tok = match first_ws {
            Some(ws_idx) => &segment[..ws_idx],
            None => segment,
        };
        let first_tok_clean = first_tok.trim_end_matches([')', '"', '\'', '>', ',', ';']);

        let mut ws_userinfo_match: Option<(usize, usize)> = None;
        if let Some(ws_idx) = first_ws {
            let first_tok_has_complete_at_host = first_tok_clean
                .rfind('@')
                .is_some_and(|at| is_plausible_complete_host(&first_tok_clean[at + 1..]));
            let first_tok_has_colon = first_tok_clean.contains(':');
            let first_tok_is_host_port = is_valid_host_with_port(first_tok_clean);

            for (at_pos, _) in segment.match_indices('@').rev() {
                if at_pos <= ws_idx {
                    break;
                }
                let after_at = &segment[at_pos + 1..];
                let host_len = after_at
                    .find(|c: char| {
                        c.is_whitespace() || matches!(c, ')' | '"' | '\'' | '<' | '>' | ',' | ';')
                    })
                    .unwrap_or(after_at.len());
                let host_part = &after_at[..host_len];
                if !is_plausible_url_host(host_part) {
                    continue;
                }
                let authority_end = at_pos + 1 + host_len;
                let host_reaches_segment_end = authority_end == segment.len()
                    || segment[authority_end..]
                        .chars()
                        .all(|c| matches!(c, ')' | '"' | '\'' | '>' | ',' | ';'));
                let strong_url_host =
                    host_part.contains(':') || (host_reaches_segment_end && ends_at_url_delim);

                let allow_extend = if first_tok_has_complete_at_host {
                    strong_url_host
                } else if first_tok_has_colon {
                    !first_tok_is_host_port
                        || strong_url_host
                        || (host_reaches_segment_end && starts_at_zero)
                } else {
                    segment[..at_pos].contains(':')
                        && host_reaches_segment_end
                        && (ends_at_url_delim || (starts_at_zero && !first_tok_clean.contains('.')))
                };

                if allow_extend {
                    ws_userinfo_match = Some((at_pos, authority_end));
                    break;
                }
            }
        }

        if let Some((at_pos, authority_end)) = ws_userinfo_match {
            out.push_str("<redacted>@");
            out.push_str(&segment[at_pos + 1..authority_end]);
            rest = &tail[authority_end..];
        } else if let Some(at_pos) = first_tok.rfind('@') {
            out.push_str("<redacted>@");
            out.push_str(&first_tok[at_pos + 1..]);
            rest = &tail[first_tok.len()..];
        } else {
            out.push_str(first_tok);
            rest = &tail[first_tok.len()..];
        }
    }

    out.push_str(rest);
    out
}

/// Redacts embedded URL credentials (`scheme://userinfo@host` or bare `user:pass@host`)
/// from a string before placing it in errors or `Debug` output.
pub(crate) fn redact_url_userinfo_text(input: &str) -> String {
    if input.contains("://") {
        redact_scheme_url_userinfo(input)
    } else {
        let authority_end = input
            .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
            .unwrap_or(input.len());
        let authority = &input[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            format!(
                "<redacted>@{}{}",
                &authority[at_pos + 1..],
                &input[authority_end..]
            )
        } else {
            input.to_string()
        }
    }
}

/// Redacts sensitive directive values (passwords, auth tokens, sensitive headers, proxy URL credentials)
/// for safe inclusion in `Debug` output or diagnostics.
pub(crate) fn redact_directive_for_debug(raw: &str) -> String {
    if let Some((left, right)) = raw.split_once('=') {
        let normalized = normalize_directive_name(left.trim());
        if is_sensitive_directive_name(&normalized) {
            format!("{}=<redacted>", left.trim())
        } else if normalized == "header" || normalized == "warcheader" {
            format!("{}={}", left.trim(), redact_header_text(right.trim()))
        } else {
            format!("{}={}", left.trim(), redact_url_userinfo_text(right.trim()))
        }
    } else {
        redact_url_userinfo_text(raw)
    }
}

pub(crate) fn is_sensitive_directive_name(normalized_name: &str) -> bool {
    normalized_name.contains("pass")
        || normalized_name.contains("auth")
        || normalized_name.contains("token")
        || normalized_name.contains("secret")
        || normalized_name.contains("cookie")
        || normalized_name == "postdata"
        || normalized_name == "bodydata"
}

/// Parses command-line arguments (excluding `argv[0]`) into a [`ParsedCli`].
pub fn parse_args(args: &[OsString]) -> Result<ParsedCli, RwgetError> {
    let mut config_mode = ConfigMode::Default;
    let mut actions = Vec::new();
    let mut urls = Vec::new();
    let mut end_of_options = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let raw_arg = &args[idx];
        idx += 1;

        if end_of_options {
            urls.push(raw_arg.clone());
            continue;
        }

        if raw_arg == "--" {
            end_of_options = true;
            continue;
        }

        if raw_arg == "-" {
            urls.push(raw_arg.clone());
            continue;
        }

        if starts_with_ascii(raw_arg, "--") {
            parse_long_option(raw_arg, args, &mut idx, &mut config_mode, &mut actions)?;
        } else if starts_with_ascii(raw_arg, "-") {
            parse_short_cluster(raw_arg, args, &mut idx, &mut actions)?;
        } else {
            urls.push(raw_arg.clone());
        }
    }

    Ok(ParsedCli {
        config_mode,
        actions,
        urls,
    })
}

fn parse_long_option(
    raw_arg: &OsStr,
    args: &[OsString],
    idx: &mut usize,
    config_mode: &mut ConfigMode,
    actions: &mut Vec<CliAction>,
) -> Result<(), RwgetError> {
    let Some((name, attached_val)) = split_long_option(raw_arg) else {
        return Err(unrecognized_option_error(&raw_arg.to_string_lossy()));
    };

    if name.is_empty() {
        return Err(unrecognized_option_error(&raw_arg.to_string_lossy()));
    }

    match name.as_str() {
        "version" => {
            reject_attached_value("version", &attached_val)?;
            actions.push(CliAction::Version);
        }
        "help" => {
            reject_attached_value("help", &attached_val)?;
            actions.push(CliAction::Help);
        }
        "no-config" => {
            reject_attached_value("no-config", &attached_val)?;
            if *config_mode == ConfigMode::Default {
                *config_mode = ConfigMode::NoConfig;
            }
        }
        "config" => {
            let val = take_required_long_value("config", attached_val, args, idx)?;
            if *config_mode == ConfigMode::Default {
                *config_mode = ConfigMode::ExplicitFile(PathBuf::from(val));
            }
        }
        "execute" => {
            let val = take_required_long_value("execute", attached_val, args, idx)?;
            actions.push(CliAction::Execute(val));
        }
        "proxy" => {
            let flag = parse_optional_bool_long("proxy", attached_val)?;
            actions.push(CliAction::SetUseProxy(flag));
        }
        "no-proxy" => {
            reject_attached_value("no-proxy", &attached_val)?;
            actions.push(CliAction::SetUseProxy(false));
        }
        "proxy-user" => {
            let val = take_required_long_value("proxy-user", attached_val, args, idx)?;
            let user = os_to_utf8("--proxy-user", &val, false)?;
            actions.push(CliAction::SetProxyUser(user));
        }
        "proxy-password" | "proxy-passwd" => {
            let val = take_required_long_value(&name, attached_val, args, idx)?;
            let pass = os_to_utf8(&format!("--{name}"), &val, true)?;
            actions.push(CliAction::SetProxyPassword(SecretString::new(pass)));
        }
        "quiet" => {
            let flag = parse_optional_bool_long("quiet", attached_val)?;
            actions.push(CliAction::SetQuiet(flag));
        }
        "no-quiet" => {
            reject_attached_value("no-quiet", &attached_val)?;
            actions.push(CliAction::SetQuiet(false));
        }
        "verbose" => {
            let flag = parse_optional_bool_long("verbose", attached_val)?;
            actions.push(CliAction::SetVerbose(flag));
        }
        "no-verbose" => {
            reject_attached_value("no-verbose", &attached_val)?;
            actions.push(CliAction::SetVerbose(false));
        }
        "hsts" => {
            let flag = parse_optional_bool_long("hsts", attached_val)?;
            actions.push(CliAction::SetHsts(flag));
        }
        "no-hsts" => {
            reject_attached_value("no-hsts", &attached_val)?;
            actions.push(CliAction::SetHsts(false));
        }
        "no-clobber" => {
            reject_attached_value("no-clobber", &attached_val)?;
            actions.push(CliAction::SetNoClobber(true));
        }
        "clobber" => {
            let flag = parse_optional_bool_long("clobber", attached_val)?;
            actions.push(CliAction::SetNoClobber(!flag));
        }
        "output-document" => {
            let val = take_required_long_value("output-document", attached_val, args, idx)?;
            actions.push(CliAction::SetOutputDocument(
                OutputDocument::from_os_string(val),
            ));
        }
        "directory-prefix" => {
            let val = take_required_long_value("directory-prefix", attached_val, args, idx)?;
            actions.push(CliAction::SetDirectoryPrefix(PathBuf::from(val)));
        }
        "spider" => {
            let flag = parse_optional_bool_long("spider", attached_val)?;
            actions.push(CliAction::SetSpider(flag));
        }
        "no-spider" => {
            reject_attached_value("no-spider", &attached_val)?;
            actions.push(CliAction::SetSpider(false));
        }
        "jobs" => {
            let val = take_required_long_value("jobs", attached_val, args, idx)?;
            let text = os_to_utf8("--jobs", &val, false)?;
            actions.push(CliAction::SetJobs(parse_count("--jobs", &text, MAX_JOBS)?));
        }
        "segments" => {
            let val = take_required_long_value("segments", attached_val, args, idx)?;
            let text = os_to_utf8("--segments", &val, false)?;
            actions.push(CliAction::SetSegments(parse_count(
                "--segments",
                &text,
                MAX_SEGMENTS,
            )?));
        }
        "http-version" => {
            let val = take_required_long_value("http-version", attached_val, args, idx)?;
            let text = os_to_utf8("--http-version", &val, false)?;
            actions.push(CliAction::SetHttpVersion(parse_http_version(
                "--http-version",
                &text,
            )?));
        }
        "sha256" => {
            let val = take_required_long_value("sha256", attached_val, args, idx)?;
            let text = os_to_utf8("--sha256", &val, false)?;
            actions.push(CliAction::AddSha256(Sha256Digest::parse(
                "--sha256", &text,
            )?));
        }
        "max-redirect" => {
            let val = take_required_long_value("max-redirect", attached_val, args, idx)?;
            let text = os_to_utf8("--max-redirect", &val, false)?;
            let limit = parse_wget_number("--max-redirect", &text)?;
            actions.push(CliAction::SetMaxRedirect(limit));
        }
        "header" => {
            let val = take_required_long_value("header", attached_val, args, idx)?;
            let text = os_to_utf8("--header", &val, true)?;
            let parsed = parse_user_header("--header", &text)?;
            actions.push(CliAction::AddHeader(parsed));
        }
        "user-agent" => {
            let val = take_required_long_value("user-agent", attached_val, args, idx)?;
            let text = os_to_utf8("--user-agent", &val, false)?;
            validate_header_value("--user-agent", &text)?;
            actions.push(CliAction::SetUserAgent(text));
        }
        "referer" => {
            let val = take_required_long_value("referer", attached_val, args, idx)?;
            let text = os_to_utf8("--referer", &val, false)?;
            validate_header_value("--referer", &text)?;
            actions.push(CliAction::SetReferer(text));
        }
        "tries" => {
            let val = take_required_long_value("tries", attached_val, args, idx)?;
            let text = os_to_utf8("--tries", &val, false)?;
            let tries = parse_wget_number_inf("--tries", &text)?;
            actions.push(CliAction::SetTries(tries));
        }
        "continue" => {
            let flag = parse_optional_bool_long("continue", attached_val)?;
            actions.push(CliAction::SetContinue(flag));
        }
        "no-continue" => {
            reject_attached_value("no-continue", &attached_val)?;
            actions.push(CliAction::SetContinue(false));
        }
        "timeout" => {
            let val = take_required_long_value("timeout", attached_val, args, idx)?;
            let text = os_to_utf8("--timeout", &val, false)?;
            let timeout = parse_wget_time("--timeout", &text)?;
            actions.push(CliAction::SetTimeout(timeout));
        }
        "dns-timeout" => {
            let val = take_required_long_value("dns-timeout", attached_val, args, idx)?;
            let text = os_to_utf8("--dns-timeout", &val, false)?;
            let timeout = parse_wget_time("--dns-timeout", &text)?;
            actions.push(CliAction::SetDnsTimeout(timeout));
        }
        "connect-timeout" => {
            let val = take_required_long_value("connect-timeout", attached_val, args, idx)?;
            let text = os_to_utf8("--connect-timeout", &val, false)?;
            let timeout = parse_wget_time("--connect-timeout", &text)?;
            actions.push(CliAction::SetConnectTimeout(timeout));
        }
        "read-timeout" => {
            let val = take_required_long_value("read-timeout", attached_val, args, idx)?;
            let text = os_to_utf8("--read-timeout", &val, false)?;
            let timeout = parse_wget_time("--read-timeout", &text)?;
            actions.push(CliAction::SetReadTimeout(timeout));
        }
        "waitretry" => {
            let val = take_required_long_value("waitretry", attached_val, args, idx)?;
            let text = os_to_utf8("--waitretry", &val, false)?;
            let wait = parse_wget_time("--waitretry", &text)?.unwrap_or(Duration::ZERO);
            actions.push(CliAction::SetWaitRetry(wait));
        }
        "retry-connrefused" => {
            let flag = parse_optional_bool_long("retry-connrefused", attached_val)?;
            actions.push(CliAction::SetRetryConnRefused(flag));
        }
        "no-retry-connrefused" => {
            reject_attached_value("no-retry-connrefused", &attached_val)?;
            actions.push(CliAction::SetRetryConnRefused(false));
        }
        "retry-on-http-error" => {
            let val = take_required_long_value("retry-on-http-error", attached_val, args, idx)?;
            let text = os_to_utf8("--retry-on-http-error", &val, false)?;
            let codes = parse_retry_on_http_error("--retry-on-http-error", &text)?;
            actions.push(CliAction::SetRetryOnHttpError(codes));
        }
        "limit-rate" => {
            let val = take_required_long_value("limit-rate", attached_val, args, idx)?;
            let text = os_to_utf8("--limit-rate", &val, false)?;
            let rate = parse_wget_rate("--limit-rate", &text)?;
            actions.push(CliAction::SetLimitRate(rate));
        }
        "cookies" => {
            let flag = parse_optional_bool_long("cookies", attached_val)?;
            actions.push(CliAction::SetCookies(flag));
        }
        "no-cookies" => {
            reject_attached_value("no-cookies", &attached_val)?;
            actions.push(CliAction::SetCookies(false));
        }
        "load-cookies" => {
            let val = take_required_long_value("load-cookies", attached_val, args, idx)?;
            actions.push(CliAction::SetLoadCookies(PathBuf::from(val)));
        }
        "save-cookies" => {
            let val = take_required_long_value("save-cookies", attached_val, args, idx)?;
            actions.push(CliAction::SetSaveCookies(PathBuf::from(val)));
        }
        "keep-session-cookies" => {
            let flag = parse_optional_bool_long("keep-session-cookies", attached_val)?;
            actions.push(CliAction::SetKeepSessionCookies(flag));
        }
        "no-keep-session-cookies" => {
            reject_attached_value("no-keep-session-cookies", &attached_val)?;
            actions.push(CliAction::SetKeepSessionCookies(false));
        }
        "hsts-file" => {
            let val = take_required_long_value("hsts-file", attached_val, args, idx)?;
            actions.push(CliAction::SetHstsFile(PathBuf::from(val)));
        }
        "iri" => {
            let flag = parse_optional_bool_long("iri", attached_val)?;
            actions.push(CliAction::SetIri(flag));
        }
        "no-iri" => {
            reject_attached_value("no-iri", &attached_val)?;
            actions.push(CliAction::SetIri(false));
        }
        "local-encoding" => {
            let val = take_required_long_value("local-encoding", attached_val, args, idx)?;
            let text = os_to_utf8("--local-encoding", &val, false)?;
            validate_encoding_name("--local-encoding", &text)?;
            actions.push(CliAction::SetLocalEncoding(text));
        }
        "remote-encoding" => {
            let val = take_required_long_value("remote-encoding", attached_val, args, idx)?;
            let text = os_to_utf8("--remote-encoding", &val, false)?;
            validate_encoding_name("--remote-encoding", &text)?;
            actions.push(CliAction::SetRemoteEncoding(text));
        }
        "user" => {
            let val = take_required_long_value("user", attached_val, args, idx)?;
            let user = os_to_utf8("--user", &val, false)?;
            actions.push(CliAction::SetUser(user));
        }
        "password" | "passwd" => {
            let val = take_required_long_value(&name, attached_val, args, idx)?;
            let pass = os_to_utf8(&format!("--{name}"), &val, true)?;
            actions.push(CliAction::SetPassword(SecretString::new(pass)));
        }
        "http-user" => {
            let val = take_required_long_value("http-user", attached_val, args, idx)?;
            let user = os_to_utf8("--http-user", &val, false)?;
            actions.push(CliAction::SetHttpUser(user));
        }
        "http-password" | "http-passwd" => {
            let val = take_required_long_value(&name, attached_val, args, idx)?;
            let pass = os_to_utf8(&format!("--{name}"), &val, true)?;
            actions.push(CliAction::SetHttpPassword(SecretString::new(pass)));
        }
        "auth-no-challenge" => {
            let flag = parse_optional_bool_long("auth-no-challenge", attached_val)?;
            actions.push(CliAction::SetAuthNoChallenge(flag));
        }
        "no-auth-no-challenge" => {
            reject_attached_value("no-auth-no-challenge", &attached_val)?;
            actions.push(CliAction::SetAuthNoChallenge(false));
        }
        "post-data" => {
            let val = take_required_long_value("post-data", attached_val, args, idx)?;
            let text = os_to_utf8("--post-data", &val, true)?;
            actions.push(CliAction::SetPostData(text));
        }
        "post-file" => {
            let val = take_required_long_value("post-file", attached_val, args, idx)?;
            actions.push(CliAction::SetPostFile(PathBuf::from(val)));
        }
        "compression" => {
            let val = take_required_long_value("compression", attached_val, args, idx)?;
            let text = os_to_utf8("--compression", &val, false)?;
            let mode = parse_compression_mode("--compression", &text)?;
            actions.push(CliAction::SetCompression(mode));
        }
        "ca-certificate" => {
            let val = take_required_long_value("ca-certificate", attached_val, args, idx)?;
            actions.push(CliAction::SetCaCertificate(PathBuf::from(val)));
        }
        "check-certificate" => {
            let flag = match attached_val {
                None => true,
                Some(raw) => {
                    let text = os_to_utf8("--check-certificate", &raw, false)?;
                    parse_check_certificate("--check-certificate", &text)?
                }
            };
            actions.push(CliAction::SetCheckCertificate(flag));
        }
        "no-check-certificate" => {
            reject_attached_value("no-check-certificate", &attached_val)?;
            actions.push(CliAction::SetCheckCertificate(false));
        }
        "input-file" => {
            let val = take_required_long_value("input-file", attached_val, args, idx)?;
            actions.push(CliAction::SetInputFile(InputFile::from_os_string(val)));
        }
        "ftp-user" => {
            let val = take_required_long_value("ftp-user", attached_val, args, idx)?;
            let user = os_to_utf8("--ftp-user", &val, false)?;
            actions.push(CliAction::SetFtpUser(user));
        }
        "ftp-password" | "ftp-passwd" => {
            let val = take_required_long_value(&name, attached_val, args, idx)?;
            let pass = os_to_utf8(&format!("--{name}"), &val, true)?;
            actions.push(CliAction::SetFtpPassword(SecretString::new(pass)));
        }
        "remove-listing" => {
            let flag = parse_optional_bool_long("remove-listing", attached_val)?;
            actions.push(CliAction::SetRemoveListing(flag));
        }
        "no-remove-listing" | "dont-remove-listing" => {
            reject_attached_value(&name, &attached_val)?;
            actions.push(CliAction::SetRemoveListing(false));
        }
        "glob" => {
            let flag = parse_optional_bool_long("glob", attached_val)?;
            actions.push(CliAction::SetGlob(flag));
        }
        "no-glob" => {
            reject_attached_value("no-glob", &attached_val)?;
            actions.push(CliAction::SetGlob(false));
        }
        "passive-ftp" => {
            let flag = parse_optional_bool_long("passive-ftp", attached_val)?;
            actions.push(CliAction::SetPassiveFtp(flag));
        }
        "no-passive-ftp" => {
            reject_attached_value("no-passive-ftp", &attached_val)?;
            actions.push(CliAction::SetPassiveFtp(false));
        }
        "preserve-permissions" => {
            let flag = parse_optional_bool_long("preserve-permissions", attached_val)?;
            actions.push(CliAction::SetPreservePermissions(flag));
        }
        "no-preserve-permissions" => {
            reject_attached_value("no-preserve-permissions", &attached_val)?;
            actions.push(CliAction::SetPreservePermissions(false));
        }
        "retr-symlinks" => {
            let flag = parse_optional_bool_long("retr-symlinks", attached_val)?;
            actions.push(CliAction::SetRetrSymlinks(flag));
        }
        "no-retr-symlinks" => {
            reject_attached_value("no-retr-symlinks", &attached_val)?;
            actions.push(CliAction::SetRetrSymlinks(false));
        }
        "ftps-implicit" => {
            let flag = parse_optional_bool_long("ftps-implicit", attached_val)?;
            actions.push(CliAction::SetFtpsImplicit(flag));
        }
        "no-ftps-implicit" => {
            reject_attached_value("no-ftps-implicit", &attached_val)?;
            actions.push(CliAction::SetFtpsImplicit(false));
        }
        "ftps-resume-ssl" => {
            let flag = parse_optional_bool_long("ftps-resume-ssl", attached_val)?;
            actions.push(CliAction::SetFtpsResumeSsl(flag));
        }
        "no-ftps-resume-ssl" => {
            reject_attached_value("no-ftps-resume-ssl", &attached_val)?;
            actions.push(CliAction::SetFtpsResumeSsl(false));
        }
        "ftps-clear-data-connection" => {
            let flag = parse_optional_bool_long("ftps-clear-data-connection", attached_val)?;
            actions.push(CliAction::SetFtpsClearDataConnection(flag));
        }
        "no-ftps-clear-data-connection" => {
            reject_attached_value("no-ftps-clear-data-connection", &attached_val)?;
            actions.push(CliAction::SetFtpsClearDataConnection(false));
        }
        "ftps-fallback-to-ftp" => {
            let flag = parse_optional_bool_long("ftps-fallback-to-ftp", attached_val)?;
            actions.push(CliAction::SetFtpsFallbackToFtp(flag));
        }
        "no-ftps-fallback-to-ftp" => {
            reject_attached_value("no-ftps-fallback-to-ftp", &attached_val)?;
            actions.push(CliAction::SetFtpsFallbackToFtp(false));
        }
        "recursive" => {
            let flag = parse_optional_bool_long("recursive", attached_val)?;
            actions.push(CliAction::SetRecursive(flag));
        }
        "no-recursive" => {
            reject_attached_value("no-recursive", &attached_val)?;
            actions.push(CliAction::SetRecursive(false));
        }
        "level" => {
            let val = take_required_long_value("level", attached_val, args, idx)?;
            let text = os_to_utf8("--level", &val, false)?;
            let level = parse_wget_reclevel("--level", &text)?;
            actions.push(CliAction::SetRecLevel(level));
        }
        "mirror" => {
            let flag = parse_optional_bool_long("mirror", attached_val)?;
            actions.push(CliAction::SetMirror(flag));
        }
        "no-mirror" => {
            reject_attached_value("no-mirror", &attached_val)?;
            actions.push(CliAction::SetMirror(false));
        }
        "page-requisites" => {
            let flag = parse_optional_bool_long("page-requisites", attached_val)?;
            actions.push(CliAction::SetPageRequisites(flag));
        }
        "no-page-requisites" => {
            reject_attached_value("no-page-requisites", &attached_val)?;
            actions.push(CliAction::SetPageRequisites(false));
        }
        "delete-after" => {
            let flag = parse_optional_bool_long("delete-after", attached_val)?;
            actions.push(CliAction::SetDeleteAfter(flag));
        }
        "no-delete-after" => {
            reject_attached_value("no-delete-after", &attached_val)?;
            actions.push(CliAction::SetDeleteAfter(false));
        }
        "convert-links" => {
            let flag = parse_optional_bool_long("convert-links", attached_val)?;
            actions.push(CliAction::SetConvertLinks(flag));
        }
        "no-convert-links" => {
            reject_attached_value("no-convert-links", &attached_val)?;
            actions.push(CliAction::SetConvertLinks(false));
        }
        "convert-file-only" => {
            let flag = parse_optional_bool_long("convert-file-only", attached_val)?;
            actions.push(CliAction::SetConvertFileOnly(flag));
        }
        "no-convert-file-only" => {
            reject_attached_value("no-convert-file-only", &attached_val)?;
            actions.push(CliAction::SetConvertFileOnly(false));
        }
        "backup-converted" => {
            let flag = parse_optional_bool_long("backup-converted", attached_val)?;
            actions.push(CliAction::SetBackupConverted(flag));
        }
        "no-backup-converted" => {
            reject_attached_value("no-backup-converted", &attached_val)?;
            actions.push(CliAction::SetBackupConverted(false));
        }
        "strict-comments" => {
            let flag = parse_optional_bool_long("strict-comments", attached_val)?;
            actions.push(CliAction::SetStrictComments(flag));
        }
        "no-strict-comments" => {
            reject_attached_value("no-strict-comments", &attached_val)?;
            actions.push(CliAction::SetStrictComments(false));
        }
        "no-directories" => {
            reject_attached_value("no-directories", &attached_val)?;
            actions.push(CliAction::SetDirStruct(false));
        }
        "force-directories" | "directories" => {
            let flag = parse_optional_bool_long(&name, attached_val)?;
            actions.push(CliAction::SetDirStruct(flag));
        }
        "no-host-directories" => {
            reject_attached_value("no-host-directories", &attached_val)?;
            actions.push(CliAction::SetAddHostdir(false));
        }
        "host-directories" => {
            let flag = parse_optional_bool_long("host-directories", attached_val)?;
            actions.push(CliAction::SetAddHostdir(flag));
        }
        "protocol-directories" => {
            let flag = parse_optional_bool_long("protocol-directories", attached_val)?;
            actions.push(CliAction::SetProtocolDirectories(flag));
        }
        "no-protocol-directories" => {
            reject_attached_value("no-protocol-directories", &attached_val)?;
            actions.push(CliAction::SetProtocolDirectories(false));
        }
        "cut-dirs" => {
            let val = take_required_long_value("cut-dirs", attached_val, args, idx)?;
            let text = os_to_utf8("--cut-dirs", &val, false)?;
            let n = parse_wget_number("--cut-dirs", &text)?;
            actions.push(CliAction::SetCutDirs(n));
        }
        "accept" => {
            let val = take_required_long_value("accept", attached_val, args, idx)?;
            let text = os_to_utf8("--accept", &val, false)?;
            actions.push(CliAction::SetAccept(parse_comma_list_opt(&text)));
        }
        "reject" => {
            let val = take_required_long_value("reject", attached_val, args, idx)?;
            let text = os_to_utf8("--reject", &val, false)?;
            actions.push(CliAction::SetReject(parse_comma_list_opt(&text)));
        }
        "accept-regex" => {
            let val = take_required_long_value("accept-regex", attached_val, args, idx)?;
            let text = os_to_utf8("--accept-regex", &val, false)?;
            actions.push(CliAction::SetAcceptRegex(if text.is_empty() {
                None
            } else {
                Some(text)
            }));
        }
        "reject-regex" => {
            let val = take_required_long_value("reject-regex", attached_val, args, idx)?;
            let text = os_to_utf8("--reject-regex", &val, false)?;
            actions.push(CliAction::SetRejectRegex(if text.is_empty() {
                None
            } else {
                Some(text)
            }));
        }
        "regex-type" => {
            let val = take_required_long_value("regex-type", attached_val, args, idx)?;
            let text = os_to_utf8("--regex-type", &val, false)?;
            let rt = parse_regex_type("--regex-type", &text)?;
            actions.push(CliAction::SetRegexType(rt));
        }
        "domains" => {
            let val = take_required_long_value("domains", attached_val, args, idx)?;
            let text = os_to_utf8("--domains", &val, false)?;
            actions.push(CliAction::SetDomains(parse_comma_list_opt(&text)));
        }
        "exclude-domains" => {
            let val = take_required_long_value("exclude-domains", attached_val, args, idx)?;
            let text = os_to_utf8("--exclude-domains", &val, false)?;
            actions.push(CliAction::SetExcludeDomains(parse_comma_list_opt(&text)));
        }
        "follow-ftp" => {
            let flag = parse_optional_bool_long("follow-ftp", attached_val)?;
            actions.push(CliAction::SetFollowFtp(flag));
        }
        "no-follow-ftp" => {
            reject_attached_value("no-follow-ftp", &attached_val)?;
            actions.push(CliAction::SetFollowFtp(false));
        }
        "follow-tags" => {
            let val = take_required_long_value("follow-tags", attached_val, args, idx)?;
            let text = os_to_utf8("--follow-tags", &val, false)?;
            actions.push(CliAction::SetFollowTags(parse_comma_list_opt(&text)));
        }
        "ignore-tags" => {
            let val = take_required_long_value("ignore-tags", attached_val, args, idx)?;
            let text = os_to_utf8("--ignore-tags", &val, false)?;
            actions.push(CliAction::SetIgnoreTags(parse_comma_list_opt(&text)));
        }
        "span-hosts" => {
            let flag = parse_optional_bool_long("span-hosts", attached_val)?;
            actions.push(CliAction::SetSpanHosts(flag));
        }
        "no-span-hosts" => {
            reject_attached_value("no-span-hosts", &attached_val)?;
            actions.push(CliAction::SetSpanHosts(false));
        }
        "relative" => {
            let flag = parse_optional_bool_long("relative", attached_val)?;
            actions.push(CliAction::SetRelativeOnly(flag));
        }
        "no-relative" => {
            reject_attached_value("no-relative", &attached_val)?;
            actions.push(CliAction::SetRelativeOnly(false));
        }
        "include-directories" => {
            let val = take_required_long_value("include-directories", attached_val, args, idx)?;
            let text = os_to_utf8("--include-directories", &val, false)?;
            actions.push(CliAction::SetIncludeDirectories(parse_directory_list_opt(
                &text,
            )));
        }
        "exclude-directories" => {
            let val = take_required_long_value("exclude-directories", attached_val, args, idx)?;
            let text = os_to_utf8("--exclude-directories", &val, false)?;
            actions.push(CliAction::SetExcludeDirectories(parse_directory_list_opt(
                &text,
            )));
        }
        "no-parent" => {
            reject_attached_value("no-parent", &attached_val)?;
            actions.push(CliAction::SetNoParent(true));
        }
        "parent" => {
            let flag = parse_optional_bool_long("parent", attached_val)?;
            actions.push(CliAction::SetNoParent(!flag));
        }
        "ignore-case" => {
            let flag = parse_optional_bool_long("ignore-case", attached_val)?;
            actions.push(CliAction::SetIgnoreCase(flag));
        }
        "no-ignore-case" => {
            reject_attached_value("no-ignore-case", &attached_val)?;
            actions.push(CliAction::SetIgnoreCase(false));
        }
        "https-only" => {
            let flag = parse_optional_bool_long("https-only", attached_val)?;
            actions.push(CliAction::SetHttpsOnly(flag));
        }
        "no-https-only" => {
            reject_attached_value("no-https-only", &attached_val)?;
            actions.push(CliAction::SetHttpsOnly(false));
        }
        "adjust-extension" | "html-extension" => {
            let flag = parse_optional_bool_long(&name, attached_val)?;
            actions.push(CliAction::SetAdjustExtension(flag));
        }
        "no-adjust-extension" | "no-html-extension" => {
            reject_attached_value(&name, &attached_val)?;
            actions.push(CliAction::SetAdjustExtension(false));
        }
        "force-html" => {
            let flag = parse_optional_bool_long("force-html", attached_val)?;
            actions.push(CliAction::SetForceHtml(flag));
        }
        "no-force-html" => {
            reject_attached_value("no-force-html", &attached_val)?;
            actions.push(CliAction::SetForceHtml(false));
        }
        "base" => {
            let val = take_required_long_value("base", attached_val, args, idx)?;
            let text = os_to_utf8("--base", &val, false)?;
            actions.push(CliAction::SetBase(if text.is_empty() {
                None
            } else {
                Some(text)
            }));
        }
        "rejected-log" => {
            let val = take_required_long_value("rejected-log", attached_val, args, idx)?;
            actions.push(CliAction::SetRejectedLog(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        // --- M7c Group A: WARC/1.0 Archiving ---
        "warc-file" => {
            let val = take_required_long_value("warc-file", attached_val, args, idx)?;
            actions.push(CliAction::SetWarcFile(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        "warc-header" => {
            let val = take_required_long_value("warc-header", attached_val, args, idx)?;
            let text = os_to_utf8("--warc-header", &val, true)?;
            let parsed = parse_warc_header("--warc-header", &text)?;
            actions.push(CliAction::AddWarcHeader(parsed));
        }
        "warc-max-size" => {
            let val = take_required_long_value("warc-max-size", attached_val, args, idx)?;
            let text = os_to_utf8("--warc-max-size", &val, false)?;
            let max_sz = parse_wget_rate("--warc-max-size", &text)?.unwrap_or(0);
            actions.push(CliAction::SetWarcMaxSize(max_sz));
        }
        "warc-cdx" => {
            let flag = parse_optional_bool_long("warc-cdx", attached_val)?;
            actions.push(CliAction::SetWarcCdx(flag));
        }
        "no-warc-cdx" => {
            reject_attached_value("no-warc-cdx", &attached_val)?;
            actions.push(CliAction::SetWarcCdx(false));
        }
        "warc-dedup" => {
            let val = take_required_long_value("warc-dedup", attached_val, args, idx)?;
            actions.push(CliAction::SetWarcCdxDedup(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        "warc-compression" => {
            let flag = parse_optional_bool_long("warc-compression", attached_val)?;
            actions.push(CliAction::SetWarcCompression(flag));
        }
        "no-warc-compression" => {
            reject_attached_value("no-warc-compression", &attached_val)?;
            actions.push(CliAction::SetWarcCompression(false));
        }
        "warc-digests" => {
            let flag = parse_optional_bool_long("warc-digests", attached_val)?;
            actions.push(CliAction::SetWarcDigests(flag));
        }
        "no-warc-digests" => {
            reject_attached_value("no-warc-digests", &attached_val)?;
            actions.push(CliAction::SetWarcDigests(false));
        }
        "warc-keep-log" => {
            let flag = parse_optional_bool_long("warc-keep-log", attached_val)?;
            actions.push(CliAction::SetWarcKeepLog(flag));
        }
        "no-warc-keep-log" => {
            reject_attached_value("no-warc-keep-log", &attached_val)?;
            actions.push(CliAction::SetWarcKeepLog(false));
        }
        "warc-tempdir" => {
            let val = take_required_long_value("warc-tempdir", attached_val, args, idx)?;
            actions.push(CliAction::SetWarcTempdir(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        // --- M7c Group B: Timestamping, Filenames, Backups & HTTP Scripting ---
        "timestamping" => {
            let flag = parse_optional_bool_long("timestamping", attached_val)?;
            actions.push(CliAction::SetTimestamping(flag));
        }
        "no-timestamping" => {
            reject_attached_value("no-timestamping", &attached_val)?;
            actions.push(CliAction::SetTimestamping(false));
        }
        "if-modified-since" => {
            let flag = parse_optional_bool_long("if-modified-since", attached_val)?;
            actions.push(CliAction::SetIfModifiedSince(flag));
        }
        "no-if-modified-since" => {
            reject_attached_value("no-if-modified-since", &attached_val)?;
            actions.push(CliAction::SetIfModifiedSince(false));
        }
        "use-server-timestamps" => {
            let flag = parse_optional_bool_long("use-server-timestamps", attached_val)?;
            actions.push(CliAction::SetUseServerTimestamps(flag));
        }
        "no-use-server-timestamps" => {
            reject_attached_value("no-use-server-timestamps", &attached_val)?;
            actions.push(CliAction::SetUseServerTimestamps(false));
        }
        "trust-server-names" => {
            let flag = parse_optional_bool_long("trust-server-names", attached_val)?;
            actions.push(CliAction::SetTrustServerNames(flag));
        }
        "no-trust-server-names" => {
            reject_attached_value("no-trust-server-names", &attached_val)?;
            actions.push(CliAction::SetTrustServerNames(false));
        }
        "content-disposition" => {
            let flag = parse_optional_bool_long("content-disposition", attached_val)?;
            actions.push(CliAction::SetContentDisposition(flag));
        }
        "no-content-disposition" => {
            reject_attached_value("no-content-disposition", &attached_val)?;
            actions.push(CliAction::SetContentDisposition(false));
        }
        "content-on-error" => {
            let flag = parse_optional_bool_long("content-on-error", attached_val)?;
            actions.push(CliAction::SetContentOnError(flag));
        }
        "no-content-on-error" => {
            reject_attached_value("no-content-on-error", &attached_val)?;
            actions.push(CliAction::SetContentOnError(false));
        }
        "save-headers" => {
            let flag = parse_optional_bool_long("save-headers", attached_val)?;
            actions.push(CliAction::SetSaveHeaders(flag));
        }
        "no-save-headers" => {
            reject_attached_value("no-save-headers", &attached_val)?;
            actions.push(CliAction::SetSaveHeaders(false));
        }
        "default-page" => {
            let val = take_required_long_value("default-page", attached_val, args, idx)?;
            let text = os_to_utf8("--default-page", &val, false)?;
            actions.push(CliAction::SetDefaultPage(if text.is_empty() {
                None
            } else {
                Some(text)
            }));
        }
        "restrict-file-names" => {
            let val = take_required_long_value("restrict-file-names", attached_val, args, idx)?;
            let text = os_to_utf8("--restrict-file-names", &val, false)?;
            let modes = parse_restrict_file_names("--restrict-file-names", &text)?;
            actions.push(CliAction::SetRestrictFileNames(modes));
        }
        "backups" => {
            let val = take_required_long_value("backups", attached_val, args, idx)?;
            let text = os_to_utf8("--backups", &val, false)?;
            let n = parse_wget_number("--backups", &text)?;
            actions.push(CliAction::SetBackups(n));
        }
        "unlink" => {
            let flag = parse_optional_bool_long("unlink", attached_val)?;
            actions.push(CliAction::SetUnlink(flag));
        }
        "no-unlink" => {
            reject_attached_value("no-unlink", &attached_val)?;
            actions.push(CliAction::SetUnlink(false));
        }
        "cache" => {
            let flag = parse_optional_bool_long("cache", attached_val)?;
            actions.push(CliAction::SetCache(flag));
        }
        "no-cache" => {
            reject_attached_value("no-cache", &attached_val)?;
            actions.push(CliAction::SetCache(false));
        }
        "http-keep-alive" => {
            let flag = parse_optional_bool_long("http-keep-alive", attached_val)?;
            actions.push(CliAction::SetHttpKeepAlive(flag));
        }
        "no-http-keep-alive" => {
            reject_attached_value("no-http-keep-alive", &attached_val)?;
            actions.push(CliAction::SetHttpKeepAlive(false));
        }
        "ignore-length" => {
            let flag = parse_optional_bool_long("ignore-length", attached_val)?;
            actions.push(CliAction::SetIgnoreLength(flag));
        }
        "no-ignore-length" => {
            reject_attached_value("no-ignore-length", &attached_val)?;
            actions.push(CliAction::SetIgnoreLength(false));
        }
        "method" => {
            let val = take_required_long_value("method", attached_val, args, idx)?;
            let text = os_to_utf8("--method", &val, false)?;
            let method = parse_http_method("--method", &text)?;
            actions.push(CliAction::SetMethod(method));
        }
        "body-data" => {
            let val = take_required_long_value("body-data", attached_val, args, idx)?;
            let text = os_to_utf8("--body-data", &val, true)?;
            actions.push(CliAction::SetBodyData(SecretString::new(text)));
        }
        "body-file" => {
            let val = take_required_long_value("body-file", attached_val, args, idx)?;
            actions.push(CliAction::SetBodyFile(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        "start-pos" => {
            let val = take_required_long_value("start-pos", attached_val, args, idx)?;
            let text = os_to_utf8("--start-pos", &val, false)?;
            let offset = parse_wget_bytes("--start-pos", &text)?;
            actions.push(CliAction::SetStartPos(offset));
        }
        "server-response" => {
            let flag = parse_optional_bool_long("server-response", attached_val)?;
            actions.push(CliAction::SetServerResponse(flag));
        }
        "no-server-response" => {
            reject_attached_value("no-server-response", &attached_val)?;
            actions.push(CliAction::SetServerResponse(false));
        }
        // --- M7c Group C: Logging, Progress, Pacing, Quota, Networking & Auth Helpers ---
        "output-file" => {
            let val = take_required_long_value("output-file", attached_val, args, idx)?;
            actions.push(CliAction::SetOutputFile(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        "append-output" => {
            let val = take_required_long_value("append-output", attached_val, args, idx)?;
            actions.push(CliAction::SetAppendOutput(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        "debug" => {
            let flag = parse_optional_bool_long("debug", attached_val)?;
            actions.push(CliAction::SetDebug(flag));
        }
        "no-debug" => {
            reject_attached_value("no-debug", &attached_val)?;
            actions.push(CliAction::SetDebug(false));
        }
        "background" => {
            let flag = parse_optional_bool_long("background", attached_val)?;
            actions.push(CliAction::SetBackground(flag));
        }
        "no-background" => {
            reject_attached_value("no-background", &attached_val)?;
            actions.push(CliAction::SetBackground(false));
        }
        "progress" => {
            let val = take_required_long_value("progress", attached_val, args, idx)?;
            let text = os_to_utf8("--progress", &val, false)?;
            let style = parse_progress_style("--progress", &text)?;
            actions.push(CliAction::SetProgress(style));
        }
        "show-progress" => {
            let flag = parse_optional_bool_long("show-progress", attached_val)?;
            actions.push(CliAction::SetShowProgress(flag));
        }
        "no-show-progress" => {
            reject_attached_value("no-show-progress", &attached_val)?;
            actions.push(CliAction::SetShowProgress(false));
        }
        "report-speed" => {
            let val = take_required_long_value("report-speed", attached_val, args, idx)?;
            let text = os_to_utf8("--report-speed", &val, false)?;
            let bits = parse_report_speed("--report-speed", &text)?;
            actions.push(CliAction::SetReportSpeedBits(bits));
        }
        "wait" => {
            let val = take_required_long_value("wait", attached_val, args, idx)?;
            let text = os_to_utf8("--wait", &val, false)?;
            let dur = parse_wget_time("--wait", &text)?;
            actions.push(CliAction::SetWait(dur));
        }
        "random-wait" => {
            let flag = parse_optional_bool_long("random-wait", attached_val)?;
            actions.push(CliAction::SetRandomWait(flag));
        }
        "no-random-wait" => {
            reject_attached_value("no-random-wait", &attached_val)?;
            actions.push(CliAction::SetRandomWait(false));
        }
        "quota" => {
            let val = take_required_long_value("quota", attached_val, args, idx)?;
            let text = os_to_utf8("--quota", &val, false)?;
            let q = parse_wget_rate("--quota", &text)?;
            actions.push(CliAction::SetQuota(q));
        }
        "bind-address" => {
            let val = take_required_long_value("bind-address", attached_val, args, idx)?;
            let text = os_to_utf8("--bind-address", &val, false)?;
            actions.push(CliAction::SetBindAddress(if text.is_empty() {
                None
            } else {
                Some(text)
            }));
        }
        "dns-cache" => {
            let flag = parse_optional_bool_long("dns-cache", attached_val)?;
            actions.push(CliAction::SetDnsCache(flag));
        }
        "no-dns-cache" => {
            reject_attached_value("no-dns-cache", &attached_val)?;
            actions.push(CliAction::SetDnsCache(false));
        }
        "inet4-only" => {
            let flag = parse_optional_bool_long("inet4-only", attached_val)?;
            actions.push(CliAction::SetInet4Only(flag));
        }
        "no-inet4-only" => {
            reject_attached_value("no-inet4-only", &attached_val)?;
            actions.push(CliAction::SetInet4Only(false));
        }
        "inet6-only" => {
            let flag = parse_optional_bool_long("inet6-only", attached_val)?;
            actions.push(CliAction::SetInet6Only(flag));
        }
        "no-inet6-only" => {
            reject_attached_value("no-inet6-only", &attached_val)?;
            actions.push(CliAction::SetInet6Only(false));
        }
        "prefer-family" => {
            let val = take_required_long_value("prefer-family", attached_val, args, idx)?;
            let text = os_to_utf8("--prefer-family", &val, false)?;
            let fam = parse_prefer_family("--prefer-family", &text)?;
            actions.push(CliAction::SetPreferFamily(fam));
        }
        "netrc" => {
            let flag = parse_optional_bool_long("netrc", attached_val)?;
            actions.push(CliAction::SetNetrc(flag));
        }
        "no-netrc" => {
            reject_attached_value("no-netrc", &attached_val)?;
            actions.push(CliAction::SetNetrc(false));
        }
        "ask-password" => {
            let flag = parse_optional_bool_long("ask-password", attached_val)?;
            actions.push(CliAction::SetAskPassword(flag));
        }
        "no-ask-password" => {
            reject_attached_value("no-ask-password", &attached_val)?;
            actions.push(CliAction::SetAskPassword(false));
        }
        "use-askpass" => {
            let cmd = attached_val.unwrap_or_default();
            actions.push(CliAction::SetUseAskpass(Some(cmd)));
        }
        // --- M7c Group D: Advanced TLS ---
        "certificate" => {
            let val = take_required_long_value("certificate", attached_val, args, idx)?;
            actions.push(CliAction::SetCertificate(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        "certificate-type" => {
            let val = take_required_long_value("certificate-type", attached_val, args, idx)?;
            let text = os_to_utf8("--certificate-type", &val, false)?;
            let ty = parse_cert_file_type("--certificate-type", &text)?;
            actions.push(CliAction::SetCertificateType(ty));
        }
        "private-key" => {
            let val = take_required_long_value("private-key", attached_val, args, idx)?;
            actions.push(CliAction::SetPrivateKey(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        "private-key-type" => {
            let val = take_required_long_value("private-key-type", attached_val, args, idx)?;
            let text = os_to_utf8("--private-key-type", &val, false)?;
            let ty = parse_cert_file_type("--private-key-type", &text)?;
            actions.push(CliAction::SetPrivateKeyType(ty));
        }
        "ca-directory" => {
            let val = take_required_long_value("ca-directory", attached_val, args, idx)?;
            actions.push(CliAction::SetCaDirectory(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        "crl-file" => {
            let val = take_required_long_value("crl-file", attached_val, args, idx)?;
            actions.push(CliAction::SetCrlFile(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        "pinnedpubkey" => {
            let val = take_required_long_value("pinnedpubkey", attached_val, args, idx)?;
            let text = os_to_utf8("--pinnedpubkey", &val, false)?;
            actions.push(CliAction::SetPinnedPubKey(if text.is_empty() {
                None
            } else {
                Some(text)
            }));
        }
        "secure-protocol" => {
            let val = take_required_long_value("secure-protocol", attached_val, args, idx)?;
            let text = os_to_utf8("--secure-protocol", &val, false)?;
            let proto = parse_secure_protocol("--secure-protocol", &text)?;
            actions.push(CliAction::SetSecureProtocol(proto));
        }
        "random-file" => {
            let val = take_required_long_value("random-file", attached_val, args, idx)?;
            actions.push(CliAction::SetRandomFile(if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            }));
        }
        "ciphers" => {
            let val = take_required_long_value("ciphers", attached_val, args, idx)?;
            let text = os_to_utf8("--ciphers", &val, false)?;
            actions.push(CliAction::SetCiphers(if text.is_empty() {
                None
            } else {
                Some(text)
            }));
        }
        _ => {
            return Err(unrecognized_option_error(&format!("--{name}")));
        }
    }

    Ok(())
}

fn parse_short_cluster(
    raw_arg: &OsStr,
    args: &[OsString],
    idx: &mut usize,
    actions: &mut Vec<CliAction>,
) -> Result<(), RwgetError> {
    // Strip leading '-'.
    let mut pos = 1usize;
    let total_units = os_unit_len(raw_arg);

    while pos < total_units {
        let Some(ch) = os_ascii_char_at(raw_arg, pos) else {
            return Err(unrecognized_option_error(&raw_arg.to_string_lossy()));
        };
        pos += 1;

        match ch {
            'V' => actions.push(CliAction::Version),
            'h' => actions.push(CliAction::Help),
            'q' => actions.push(CliAction::SetQuiet(true)),
            'v' => actions.push(CliAction::SetVerbose(true)),
            'c' => actions.push(CliAction::SetContinue(true)),
            'r' => actions.push(CliAction::SetRecursive(true)),
            'm' => actions.push(CliAction::SetMirror(true)),
            'p' => actions.push(CliAction::SetPageRequisites(true)),
            'k' => actions.push(CliAction::SetConvertLinks(true)),
            'K' => actions.push(CliAction::SetBackupConverted(true)),
            'E' => actions.push(CliAction::SetAdjustExtension(true)),
            'x' => actions.push(CliAction::SetDirStruct(true)),
            'H' => actions.push(CliAction::SetSpanHosts(true)),
            'L' => actions.push(CliAction::SetRelativeOnly(true)),
            'F' => actions.push(CliAction::SetForceHtml(true)),
            'N' => actions.push(CliAction::SetTimestamping(true)),
            'S' => actions.push(CliAction::SetServerResponse(true)),
            'd' => actions.push(CliAction::SetDebug(true)),
            'b' => actions.push(CliAction::SetBackground(true)),
            '4' => actions.push(CliAction::SetInet4Only(true)),
            '6' => actions.push(CliAction::SetInet6Only(true)),
            'o' => {
                let val = take_required_short_value('o', raw_arg, pos, total_units, args, idx)?;
                actions.push(CliAction::SetOutputFile(if val.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(val))
                }));
                break;
            }
            'a' => {
                let val = take_required_short_value('a', raw_arg, pos, total_units, args, idx)?;
                actions.push(CliAction::SetAppendOutput(if val.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(val))
                }));
                break;
            }
            'w' => {
                let val = take_required_short_value('w', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-w", &val, false)?;
                let dur = parse_wget_time("-w", &text)?;
                actions.push(CliAction::SetWait(dur));
                break;
            }
            'Q' => {
                let val = take_required_short_value('Q', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-Q", &val, false)?;
                let q = parse_wget_rate("-Q", &text)?;
                actions.push(CliAction::SetQuota(q));
                break;
            }
            'l' => {
                let val = take_required_short_value('l', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-l", &val, false)?;
                let level = parse_wget_reclevel("-l", &text)?;
                actions.push(CliAction::SetRecLevel(level));
                break;
            }
            'A' => {
                let val = take_required_short_value('A', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-A", &val, false)?;
                actions.push(CliAction::SetAccept(parse_comma_list_opt(&text)));
                break;
            }
            'R' => {
                let val = take_required_short_value('R', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-R", &val, false)?;
                actions.push(CliAction::SetReject(parse_comma_list_opt(&text)));
                break;
            }
            'D' => {
                let val = take_required_short_value('D', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-D", &val, false)?;
                actions.push(CliAction::SetDomains(parse_comma_list_opt(&text)));
                break;
            }
            'I' => {
                let val = take_required_short_value('I', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-I", &val, false)?;
                actions.push(CliAction::SetIncludeDirectories(parse_directory_list_opt(
                    &text,
                )));
                break;
            }
            'X' => {
                let val = take_required_short_value('X', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-X", &val, false)?;
                actions.push(CliAction::SetExcludeDirectories(parse_directory_list_opt(
                    &text,
                )));
                break;
            }
            'B' => {
                let val = take_required_short_value('B', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-B", &val, false)?;
                actions.push(CliAction::SetBase(if text.is_empty() {
                    None
                } else {
                    Some(text)
                }));
                break;
            }
            'e' => {
                let val = take_required_short_value('e', raw_arg, pos, total_units, args, idx)?;
                actions.push(CliAction::Execute(val));
                break;
            }
            'i' => {
                let val = take_required_short_value('i', raw_arg, pos, total_units, args, idx)?;
                actions.push(CliAction::SetInputFile(InputFile::from_os_string(val)));
                break;
            }
            'O' => {
                let val = take_required_short_value('O', raw_arg, pos, total_units, args, idx)?;
                actions.push(CliAction::SetOutputDocument(
                    OutputDocument::from_os_string(val),
                ));
                break;
            }
            'P' => {
                let val = take_required_short_value('P', raw_arg, pos, total_units, args, idx)?;
                actions.push(CliAction::SetDirectoryPrefix(PathBuf::from(val)));
                break;
            }
            'U' => {
                let val = take_required_short_value('U', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-U", &val, false)?;
                validate_header_value("-U", &text)?;
                actions.push(CliAction::SetUserAgent(text));
                break;
            }
            't' => {
                let val = take_required_short_value('t', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-t", &val, false)?;
                let tries = parse_wget_number_inf("-t", &text)?;
                actions.push(CliAction::SetTries(tries));
                break;
            }
            'T' => {
                let val = take_required_short_value('T', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-T", &val, false)?;
                let timeout = parse_wget_time("-T", &text)?;
                actions.push(CliAction::SetTimeout(timeout));
                break;
            }
            'Y' => {
                let val = take_required_short_value('Y', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-Y", &val, false)?;
                let flag = parse_wget_bool("-Y", &text)?;
                actions.push(CliAction::SetUseProxy(flag));
                break;
            }
            'n' => {
                let val = take_required_short_value('n', raw_arg, pos, total_units, args, idx)?;
                let text = os_to_utf8("-n", &val, false)?;
                if text.is_empty() {
                    return Err(missing_argument_error("-n"));
                }
                for sub in text.chars() {
                    match sub {
                        'v' => actions.push(CliAction::SetVerbose(false)),
                        'c' => actions.push(CliAction::SetNoClobber(true)),
                        'd' => actions.push(CliAction::SetDirStruct(false)),
                        'H' => actions.push(CliAction::SetAddHostdir(false)),
                        'p' => actions.push(CliAction::SetNoParent(true)),
                        other => {
                            return Err(unrecognized_option_error(&format!("-n{other}")));
                        }
                    }
                }
                break;
            }
            other => {
                return Err(unrecognized_option_error(&format!("-{other}")));
            }
        }
    }

    Ok(())
}

fn reject_attached_value(name: &str, attached: &Option<OsString>) -> Result<(), RwgetError> {
    if attached.is_some() {
        Err(RwgetError::new(
            WgetExitCode::ParseError,
            format!("rwget: option '--{name}' doesn't allow an argument"),
        ))
    } else {
        Ok(())
    }
}

fn parse_optional_bool_long(name: &str, attached: Option<OsString>) -> Result<bool, RwgetError> {
    match attached {
        None => Ok(true),
        Some(raw) => {
            let label = format!("--{name}");
            let text = os_to_utf8(&label, &raw, false)?;
            parse_wget_bool(&label, &text)
        }
    }
}

fn take_required_long_value(
    name: &str,
    attached: Option<OsString>,
    args: &[OsString],
    idx: &mut usize,
) -> Result<OsString, RwgetError> {
    if let Some(val) = attached {
        return Ok(val);
    }
    if *idx < args.len() {
        let val = args[*idx].clone();
        *idx += 1;
        Ok(val)
    } else {
        Err(missing_argument_error(&format!("--{name}")))
    }
}

fn take_required_short_value(
    opt: char,
    raw_arg: &OsStr,
    pos: usize,
    total_units: usize,
    args: &[OsString],
    idx: &mut usize,
) -> Result<OsString, RwgetError> {
    if pos < total_units {
        Ok(os_slice_from(raw_arg, pos))
    } else if *idx < args.len() {
        let val = args[*idx].clone();
        *idx += 1;
        Ok(val)
    } else {
        Err(missing_argument_error(&format!("-{opt}")))
    }
}

fn os_to_utf8(option_label: &str, raw: &OsStr, redact: bool) -> Result<String, RwgetError> {
    raw.to_str().map(ToOwned::to_owned).ok_or_else(|| {
        if redact {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!("rwget: {option_label}: value is not valid UTF-8"),
            )
        } else {
            RwgetError::new(
                WgetExitCode::ParseError,
                format!(
                    "rwget: {option_label}: value '{}' is not valid UTF-8",
                    raw.to_string_lossy()
                ),
            )
        }
    })
}

fn unrecognized_option_error(opt: &str) -> RwgetError {
    RwgetError::new(
        WgetExitCode::ParseError,
        format!("rwget: unrecognized option '{opt}'"),
    )
}

fn missing_argument_error(opt: &str) -> RwgetError {
    RwgetError::new(
        WgetExitCode::ParseError,
        format!("rwget: option '{opt}' requires an argument"),
    )
}

// ===========================================================================
// Safe, lossless OsStr ASCII-boundary helpers (zero `unsafe`)
// ===========================================================================

#[cfg(windows)]
fn starts_with_ascii(raw: &OsStr, prefix: &str) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let mut wide = raw.encode_wide();
    for b in prefix.bytes() {
        if wide.next() != Some(u16::from(b)) {
            return false;
        }
    }
    true
}

#[cfg(unix)]
fn starts_with_ascii(raw: &OsStr, prefix: &str) -> bool {
    use std::os::unix::ffi::OsStrExt;
    raw.as_bytes().starts_with(prefix.as_bytes())
}

#[cfg(windows)]
fn split_long_option(raw: &OsStr) -> Option<(String, Option<OsString>)> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let units: Vec<u16> = raw.encode_wide().collect();
    if units.len() < 3 || units[0] != u16::from(b'-') || units[1] != u16::from(b'-') {
        return None;
    }
    let body = &units[2..];
    if let Some(eq_idx) = body.iter().position(|&u| u == u16::from(b'=')) {
        let name = String::from_utf16(&body[..eq_idx]).ok()?;
        let val = OsString::from_wide(&body[eq_idx + 1..]);
        Some((name, Some(val)))
    } else {
        let name = String::from_utf16(body).ok()?;
        Some((name, None))
    }
}

#[cfg(unix)]
fn split_long_option(raw: &OsStr) -> Option<(String, Option<OsString>)> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let bytes = raw.as_bytes();
    if bytes.len() < 3 || !bytes.starts_with(b"--") {
        return None;
    }
    let body = &bytes[2..];
    if let Some(eq_idx) = body.iter().position(|&b| b == b'=') {
        let name = std::str::from_utf8(&body[..eq_idx]).ok()?.to_string();
        let val = OsString::from_vec(body[eq_idx + 1..].to_vec());
        Some((name, Some(val)))
    } else {
        let name = std::str::from_utf8(body).ok()?.to_string();
        Some((name, None))
    }
}

#[cfg(windows)]
fn os_unit_len(raw: &OsStr) -> usize {
    use std::os::windows::ffi::OsStrExt;
    raw.encode_wide().count()
}

#[cfg(unix)]
fn os_unit_len(raw: &OsStr) -> usize {
    use std::os::unix::ffi::OsStrExt;
    raw.as_bytes().len()
}

#[cfg(windows)]
fn os_ascii_char_at(raw: &OsStr, index: usize) -> Option<char> {
    use std::os::windows::ffi::OsStrExt;
    let unit = raw.encode_wide().nth(index)?;
    if unit <= 0x7F {
        Some(unit as u8 as char)
    } else {
        None
    }
}

#[cfg(unix)]
fn os_ascii_char_at(raw: &OsStr, index: usize) -> Option<char> {
    use std::os::unix::ffi::OsStrExt;
    let byte = *raw.as_bytes().get(index)?;
    if byte.is_ascii() {
        Some(byte as char)
    } else {
        None
    }
}

#[cfg(windows)]
fn os_slice_from(raw: &OsStr, start: usize) -> OsString {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let units: Vec<u16> = raw.encode_wide().skip(start).collect();
    OsString::from_wide(&units)
}

#[cfg(unix)]
fn os_slice_from(raw: &OsStr, start: usize) -> OsString {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let bytes = raw.as_bytes();
    OsString::from_vec(bytes[start.min(bytes.len())..].to_vec())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{
        format_redacted_cli_args, parse_args, parse_retry_on_http_error, parse_user_header,
        parse_wget_bool, parse_wget_number, parse_wget_number_inf, parse_wget_rate,
        parse_wget_time, redact_directive_for_debug, redact_url_userinfo_text, CliAction,
        ConfigMode, OutputDocument, SecretString, UserHeader,
    };
    use crate::error::WgetExitCode;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parse_wget_bool_matches_c_cmd_boolean_strictly() {
        for truthy in ["on", "ON", "On", "yes", "YES", "1"] {
            assert!(parse_wget_bool("use_proxy", truthy).unwrap());
        }
        for falsy in ["off", "OFF", "Off", "no", "NO", "0"] {
            assert!(!parse_wget_bool("use_proxy", falsy).unwrap());
        }
        for invalid in ["y", "n", "true", "false", "", "2", "maybe"] {
            let err = parse_wget_bool("use_proxy", invalid).unwrap_err();
            assert_eq!(err.exit_code(), WgetExitCode::ParseError);
        }
    }

    #[test]
    fn preserves_exact_appearance_order_for_flags_and_execute() {
        let parsed = parse_args(&args(&[
            "-e",
            "use_proxy=off",
            "--proxy=on",
            "--no-proxy",
            "-euse_proxy=on",
            "--proxy",
            "http://example.invalid/file.bin",
        ]))
        .unwrap();

        assert_eq!(parsed.config_mode, ConfigMode::Default);
        assert_eq!(
            parsed.actions,
            vec![
                CliAction::Execute(OsString::from("use_proxy=off")),
                CliAction::SetUseProxy(true),
                CliAction::SetUseProxy(false),
                CliAction::Execute(OsString::from("use_proxy=on")),
                CliAction::SetUseProxy(true),
            ]
        );
        assert_eq!(
            parsed.urls,
            vec![OsString::from("http://example.invalid/file.bin")]
        );
    }

    #[test]
    fn prescans_first_config_or_no_config_and_ignores_option_values() {
        let p1 = parse_args(&args(&[
            "--proxy-user",
            "--no-config",
            "--config=first.rc",
            "--config=second.rc",
            "--no-config",
        ]))
        .unwrap();
        assert_eq!(
            p1.config_mode,
            ConfigMode::ExplicitFile(PathBuf::from("first.rc"))
        );

        let p2 = parse_args(&args(&["--no-config", "--config=later.rc"])).unwrap();
        assert_eq!(p2.config_mode, ConfigMode::NoConfig);

        let p3 = parse_args(&args(&["--", "--config=positional.rc"])).unwrap();
        assert_eq!(p3.config_mode, ConfigMode::Default);
        assert_eq!(p3.urls, vec![OsString::from("--config=positional.rc")]);
    }

    #[test]
    fn bundled_short_flags_and_special_n_flags_work() {
        let p = parse_args(&args(&["-qnv", "-nc", "-nvc", "-qe", "use_proxy=off"])).unwrap();
        assert_eq!(
            p.actions,
            vec![
                CliAction::SetQuiet(true),
                CliAction::SetVerbose(false),
                CliAction::SetNoClobber(true),
                CliAction::SetVerbose(false),
                CliAction::SetNoClobber(true),
                CliAction::SetQuiet(true),
                CliAction::Execute(OsString::from("use_proxy=off")),
            ]
        );
    }

    #[test]
    fn debug_redacts_proxy_password_and_execute_secrets() {
        let secret = "Sup3r$ecretPass!42";
        let a1 = CliAction::SetProxyPassword(SecretString::new(secret));
        let a2 = CliAction::Execute(OsString::from(format!("proxy_password={secret}")));
        let a3 = CliAction::Execute(OsString::from(format!(
            "http_proxy=socks5h://alice:{secret}@127.0.0.1:1080"
        )));

        for rendered in [format!("{a1:?}"), format!("{a2:?}"), format!("{a3:?}")] {
            assert!(
                !rendered.contains(secret),
                "secret leaked in Debug output: {rendered}"
            );
            assert!(rendered.contains("<redacted>"));
        }

        assert_eq!(
            redact_url_userinfo_text("socks5h://alice:p@ss:1@127.0.0.1:1080/x"),
            "socks5h://<redacted>@127.0.0.1:1080/x"
        );
    }

    #[cfg(windows)]
    #[test]
    fn preserves_non_utf8_windows_config_path_losslessly() {
        use std::os::windows::ffi::OsStringExt;

        // Build `--config=foo\<unpaired-surrogate>.rc`
        let mut raw_units: Vec<u16> = "--config=foo\\".encode_utf16().collect();
        raw_units.push(0xD800); // lone high surrogate (invalid UTF-8, valid Windows OsString)
        raw_units.extend(".rc".encode_utf16());
        let arg = OsString::from_wide(&raw_units);

        let mut expected_units: Vec<u16> = "foo\\".encode_utf16().collect();
        expected_units.push(0xD800);
        expected_units.extend(".rc".encode_utf16());
        let expected_path = PathBuf::from(OsString::from_wide(&expected_units));

        let parsed = parse_args(&[arg]).unwrap();
        assert_eq!(parsed.config_mode, ConfigMode::ExplicitFile(expected_path));
    }

    #[test]
    fn parses_m3_options_bundled_short_flags_and_numbers() {
        let parsed = parse_args(&args(&[
            "-qO-",
            "-Pout_dir",
            "--spider",
            "--max-redirect=5",
            "-t1",
            "-UCustomAgent/1.0",
            "--referer=http://ref.invalid/page",
            "--header=X-One: alpha",
            "--header",
            "User-Agent:",
            "http://example.invalid/a",
        ]))
        .unwrap();

        assert_eq!(parsed.actions.len(), 10);
        assert_eq!(parsed.actions[0], CliAction::SetQuiet(true));
        assert_eq!(
            parsed.actions[1],
            CliAction::SetOutputDocument(OutputDocument::Stdout)
        );
        assert_eq!(
            parsed.actions[2],
            CliAction::SetDirectoryPrefix(PathBuf::from("out_dir"))
        );
        assert_eq!(parsed.actions[3], CliAction::SetSpider(true));
        assert_eq!(parsed.actions[4], CliAction::SetMaxRedirect(5));
        assert_eq!(parsed.actions[5], CliAction::SetTries(1));
        assert_eq!(
            parsed.actions[6],
            CliAction::SetUserAgent("CustomAgent/1.0".to_string())
        );
        assert_eq!(
            parsed.actions[7],
            CliAction::SetReferer("http://ref.invalid/page".to_string())
        );
        assert!(matches!(
            parsed.actions[8],
            CliAction::AddHeader(Some(UserHeader::Set { .. }))
        ));
        assert!(matches!(
            parsed.actions[9],
            CliAction::AddHeader(Some(UserHeader::Remove { .. }))
        ));

        assert_eq!(parse_wget_number("--max-redirect", "0").unwrap(), 0);
        assert_eq!(parse_wget_number("--max-redirect", "20").unwrap(), 20);
        assert_eq!(parse_wget_number_inf("--tries", "inf").unwrap(), 0);
        assert_eq!(parse_wget_number_inf("--tries", "INF").unwrap(), 0);
        for bad in ["", "-1", "+1", "abc", "12x", "99999999999"] {
            assert_eq!(
                parse_wget_number("--max-redirect", bad)
                    .unwrap_err()
                    .exit_code(),
                WgetExitCode::ParseError
            );
        }
    }

    #[test]
    fn user_header_parsing_and_redaction_cover_auth_cookie_and_clear() {
        assert_eq!(parse_user_header("--header", "").unwrap(), None);

        let secret = "Bearer SuperSecretToken999";
        let auth = parse_user_header("--header", &format!("Authorization: {secret}"))
            .unwrap()
            .unwrap();
        let cookie = parse_user_header("--header", "Cookie: sid=SecretSessionVal")
            .unwrap()
            .unwrap();
        let proxy_auth = parse_user_header("--header", "Proxy-Authorization: Basic c2VjcmV0")
            .unwrap()
            .unwrap();
        let exec_auth =
            CliAction::Execute(OsString::from(format!("header=Authorization: {secret}")));

        for rendered in [
            format!("{auth:?}"),
            format!("{auth}"),
            format!("{cookie:?}"),
            format!("{cookie}"),
            format!("{proxy_auth:?}"),
            format!("{proxy_auth}"),
            format!("{exec_auth:?}"),
        ] {
            assert!(
                !rendered.contains("SuperSecretToken999"),
                "leaked: {rendered}"
            );
            assert!(!rendered.contains("SecretSessionVal"), "leaked: {rendered}");
            assert!(!rendered.contains("c2VjcmV0"), "leaked: {rendered}");
            assert!(
                rendered.contains("<redacted>"),
                "missing redaction: {rendered}"
            );
        }

        for bad in [
            "NoColon",
            ": value",
            "Bad Name: value",
            "X-A: val\r\nX-B: 2",
        ] {
            assert_eq!(
                parse_user_header("--header", bad).unwrap_err().exit_code(),
                WgetExitCode::ParseError
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn preserves_non_utf8_windows_output_and_prefix_paths() {
        use std::os::windows::ffi::OsStringExt;

        let mut o_units: Vec<u16> = "-Oout_".encode_utf16().collect();
        o_units.push(0xD801);
        let mut p_units: Vec<u16> = "--directory-prefix=dir_".encode_utf16().collect();
        p_units.push(0xD802);

        let parsed =
            parse_args(&[OsString::from_wide(&o_units), OsString::from_wide(&p_units)]).unwrap();
        let mut exp_o: Vec<u16> = "out_".encode_utf16().collect();
        exp_o.push(0xD801);
        let mut exp_p: Vec<u16> = "dir_".encode_utf16().collect();
        exp_p.push(0xD802);

        assert_eq!(
            parsed.actions,
            vec![
                CliAction::SetOutputDocument(OutputDocument::File(PathBuf::from(
                    OsString::from_wide(&exp_o)
                ))),
                CliAction::SetDirectoryPrefix(PathBuf::from(OsString::from_wide(&exp_p))),
            ]
        );
    }

    #[test]
    fn parses_m4_flags_bundled_shorts_time_rate_and_http_retry_codes() {
        let parsed = parse_args(&args(&[
            "-ct3",
            "-T0.25",
            "--no-continue",
            "--continue",
            "--dns-timeout=1.5",
            "--connect-timeout=2s",
            "--read-timeout=0",
            "--waitretry=3",
            "--retry-connrefused",
            "--no-retry-connrefused",
            "--retry-on-http-error=429,503,429",
            "--limit-rate=1.5k",
            "http://example.invalid/file.bin",
        ]))
        .unwrap();

        assert_eq!(
            parsed.actions,
            vec![
                CliAction::SetContinue(true),
                CliAction::SetTries(3),
                CliAction::SetTimeout(Some(Duration::from_millis(250))),
                CliAction::SetContinue(false),
                CliAction::SetContinue(true),
                CliAction::SetDnsTimeout(Some(Duration::from_millis(1500))),
                CliAction::SetConnectTimeout(Some(Duration::from_secs(2))),
                CliAction::SetReadTimeout(None),
                CliAction::SetWaitRetry(Duration::from_secs(3)),
                CliAction::SetRetryConnRefused(true),
                CliAction::SetRetryConnRefused(false),
                CliAction::SetRetryOnHttpError(vec![429, 503]),
                CliAction::SetLimitRate(Some(1536)),
            ]
        );

        assert_eq!(parse_wget_time("-T", "0").unwrap(), None);
        assert_eq!(
            parse_wget_time("-T", "2m").unwrap(),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_wget_time("-T", "0.5h").unwrap(),
            Some(Duration::from_secs(1800))
        );
        for bad in ["", "-1", "+1", "abc", "inf", "NaN", "1.2.3", "10x", "."] {
            assert_eq!(
                parse_wget_time("-T", bad).unwrap_err().exit_code(),
                WgetExitCode::ParseError,
                "expected ParseError for time '{bad}'"
            );
        }

        assert_eq!(parse_wget_rate("--limit-rate", "0").unwrap(), None);
        assert_eq!(parse_wget_rate("--limit-rate", "0k").unwrap(), None);
        assert_eq!(parse_wget_rate("--limit-rate", "inf").unwrap(), None);
        assert_eq!(
            parse_wget_rate("--limit-rate", "16K").unwrap(),
            Some(16_384)
        );
        assert_eq!(
            parse_wget_rate("--limit-rate", "2m").unwrap(),
            Some(2 * 1024 * 1024)
        );
        assert_eq!(
            parse_wget_rate("--limit-rate", "1G").unwrap(),
            Some(1024 * 1024 * 1024)
        );
        for bad in ["", "-5k", "+5k", "abc", "10kb", "NaN", ".", "k"] {
            assert_eq!(
                parse_wget_rate("--limit-rate", bad)
                    .unwrap_err()
                    .exit_code(),
                WgetExitCode::ParseError,
                "expected ParseError for rate '{bad}'"
            );
        }

        assert_eq!(
            parse_retry_on_http_error("--retry-on-http-error", "429, 503").unwrap(),
            vec![429, 503]
        );
        for bad in ["", "99", "600", "abc", "429,", ",429", "429,,503", "-500"] {
            assert_eq!(
                parse_retry_on_http_error("--retry-on-http-error", bad)
                    .unwrap_err()
                    .exit_code(),
                WgetExitCode::ParseError,
                "expected ParseError for retry-on-http-error '{bad}'"
            );
        }
    }

    #[test]
    fn parses_ftp_and_ftps_cli_flags_in_order_and_redacts_ftp_password() {
        let secret = "FtpS3cr3t!Pass99";
        let parsed = parse_args(&args(&[
            "--ftp-user=alice",
            &format!("--ftp-password={secret}"),
            "--ftp-passwd",
            secret,
            "--no-remove-listing",
            "--dont-remove-listing",
            "--remove-listing",
            "--no-glob",
            "--glob=on",
            "--no-passive-ftp",
            "--passive-ftp",
            "--preserve-permissions",
            "--no-preserve-permissions",
            "--no-retr-symlinks",
            "--retr-symlinks",
            "--ftps-implicit",
            "--no-ftps-implicit",
            "--no-ftps-resume-ssl",
            "--ftps-resume-ssl",
            "--ftps-clear-data-connection",
            "--no-ftps-clear-data-connection",
            "--ftps-fallback-to-ftp",
            "--no-ftps-fallback-to-ftp",
            "ftps://example.invalid/pub/file.bin",
        ]))
        .unwrap();

        let debug_str = format!("{:?}", parsed.actions);
        assert!(
            !debug_str.contains(secret),
            "FTP password leaked in CliAction Debug: {debug_str}"
        );
        assert!(debug_str.contains("<redacted>"));

        assert_eq!(
            parsed.actions,
            vec![
                CliAction::SetFtpUser("alice".to_string()),
                CliAction::SetFtpPassword(SecretString::new(secret)),
                CliAction::SetFtpPassword(SecretString::new(secret)),
                CliAction::SetRemoveListing(false),
                CliAction::SetRemoveListing(false),
                CliAction::SetRemoveListing(true),
                CliAction::SetGlob(false),
                CliAction::SetGlob(true),
                CliAction::SetPassiveFtp(false),
                CliAction::SetPassiveFtp(true),
                CliAction::SetPreservePermissions(true),
                CliAction::SetPreservePermissions(false),
                CliAction::SetRetrSymlinks(false),
                CliAction::SetRetrSymlinks(true),
                CliAction::SetFtpsImplicit(true),
                CliAction::SetFtpsImplicit(false),
                CliAction::SetFtpsResumeSsl(false),
                CliAction::SetFtpsResumeSsl(true),
                CliAction::SetFtpsClearDataConnection(true),
                CliAction::SetFtpsClearDataConnection(false),
                CliAction::SetFtpsFallbackToFtp(true),
                CliAction::SetFtpsFallbackToFtp(false),
            ]
        );
    }

    #[test]
    fn parses_m7b_recursive_directory_filter_and_html_flags_with_redaction() {
        use super::RegexType;

        let secret = "BaseUrlS3cr3t!55";
        let parsed = parse_args(&args(&[
            "-rmpkKEHLFx",
            "-l0",
            "-nd",
            "-nH",
            "-np",
            "-rnp",
            "--level=inf",
            "--level=3",
            "--no-page-requisites",
            "--delete-after",
            "--no-delete-after",
            "--convert-file-only",
            "--no-convert-file-only",
            "--no-convert-links",
            "--no-backup-converted",
            "--strict-comments",
            "--no-strict-comments",
            "--no-directories",
            "--force-directories",
            "--directories=off",
            "--no-host-directories",
            "--host-directories=on",
            "--protocol-directories",
            "--no-protocol-directories",
            "--cut-dirs=2",
            "-A",
            "html,png",
            "-R*.tmp",
            "--accept-regex=^https://",
            "--reject-regex=logout",
            "--regex-type=PCRE",
            "-D",
            "example.com,cdn.example.com",
            "--exclude-domains=ads.example.com",
            "--follow-ftp",
            "--no-follow-ftp",
            "--follow-tags=a,link",
            "--ignore-tags=script",
            "--no-span-hosts",
            "--no-relative",
            "-I",
            "/docs/,/api/",
            "-X",
            "/docs/private/",
            "--parent=on",
            "--ignore-case",
            "--no-ignore-case",
            "--https-only",
            "--no-https-only",
            "--html-extension",
            "--no-adjust-extension",
            "--no-force-html",
            "-B",
            &format!("https://alice:{secret}@example.invalid/base/"),
            "--rejected-log=rejected.tsv",
        ]))
        .unwrap();

        let dbg = format!("{:?}", parsed.actions);
        assert!(!dbg.contains(secret), "base URL password leaked: {dbg}");
        assert!(dbg.contains("<redacted>"));

        assert!(parsed.actions.contains(&CliAction::SetRecursive(true)));
        assert!(parsed.actions.contains(&CliAction::SetMirror(true)));
        assert!(parsed.actions.contains(&CliAction::SetRecLevel(None)));
        assert!(parsed.actions.contains(&CliAction::SetRecLevel(Some(3))));
        assert!(parsed.actions.contains(&CliAction::SetDirStruct(false)));
        assert!(parsed.actions.contains(&CliAction::SetDirStruct(true)));
        assert!(parsed.actions.contains(&CliAction::SetAddHostdir(false)));
        assert!(parsed.actions.contains(&CliAction::SetNoParent(true)));
        assert!(parsed.actions.contains(&CliAction::SetNoParent(false)));
        assert!(parsed.actions.contains(&CliAction::SetCutDirs(2)));
        assert!(parsed
            .actions
            .contains(&CliAction::SetRegexType(RegexType::Pcre)));
        assert!(parsed
            .actions
            .contains(&CliAction::SetIncludeDirectories(Some(vec![
                "/docs".to_string(),
                "/api".to_string(),
            ]))));
        assert!(parsed
            .actions
            .contains(&CliAction::SetExcludeDirectories(Some(vec![
                "/docs/private".to_string(),
            ]))));
        assert!(parsed
            .actions
            .contains(&CliAction::SetRejectedLog(Some(PathBuf::from(
                "rejected.tsv"
            )))));

        // Invalid `--regex-type` and invalid `--level` return ParseError (2).
        assert_eq!(
            parse_args(&args(&["--regex-type=bogus"]))
                .unwrap_err()
                .exit_code(),
            WgetExitCode::ParseError
        );
        assert_eq!(
            parse_args(&args(&["-l", "-2"])).unwrap_err().exit_code(),
            WgetExitCode::ParseError
        );
    }

    #[test]
    fn format_redacted_cli_args_redacts_bundled_short_exec_clusters_and_warcheader() {
        let rendered = format_redacted_cli_args(&args(&[
            "-qe",
            "password=TopSecret1",
            "-qepassword=TopSecret2",
            "-ve",
            "proxy_password=SecretProxy3",
            "-de",
            "header=Authorization: Bearer Tok4",
            "-qe",
            "warc_header=Authorization: Bearer WarcTok5",
            "-qewarcheader=Proxy-Authorization: Basic c2VjcmV0Ng==",
            "-de",
            "warc-header=Cookie: sid=WarcCookie7",
            "-qe",
            "warc_header=Set-Cookie: sid=WarcSetCookie8",
            "--warc-header=Set-Cookie: sid=LongSetCookie9",
            "--warc-header",
            "Set-Cookie: sid=NextSetCookie10",
            "-qOmy_e_file",
            "-O",
            "my_file",
            "-Umy_e_agent",
            "-B",
            "https://alice:BaseSecret11@example.invalid/base/",
            "-O",
            "-e",
            "http://example.invalid/doc",
        ]));

        for leak in [
            "TopSecret1",
            "TopSecret2",
            "SecretProxy3",
            "Tok4",
            "WarcTok5",
            "c2VjcmV0Ng==",
            "WarcCookie7",
            "WarcSetCookie8",
            "LongSetCookie9",
            "NextSetCookie10",
            "BaseSecret11",
        ] {
            assert!(
                !rendered.contains(leak),
                "secret '{leak}' leaked in format_redacted_cli_args: {rendered}"
            );
        }

        assert!(rendered.contains("-qe password=<redacted>"), "{rendered}");
        assert!(rendered.contains("-qepassword=<redacted>"), "{rendered}");
        assert!(
            rendered.contains("-ve proxy_password=<redacted>"),
            "{rendered}"
        );
        assert!(
            rendered.contains("-de header=Authorization: <redacted>"),
            "{rendered}"
        );
        assert!(
            rendered.contains("-qe warc_header=Authorization: <redacted>"),
            "{rendered}"
        );
        assert!(
            rendered.contains("-qewarcheader=Proxy-Authorization: <redacted>"),
            "{rendered}"
        );
        assert!(
            rendered.contains("-de warc-header=Cookie: <redacted>"),
            "{rendered}"
        );
        assert!(
            rendered.contains("-qe warc_header=Set-Cookie: <redacted>"),
            "{rendered}"
        );
        assert!(
            rendered.contains("--warc-header=Set-Cookie: <redacted>"),
            "{rendered}"
        );
        assert!(
            rendered.contains("--warc-header Set-Cookie: <redacted>"),
            "{rendered}"
        );
        // Value-taking short flags (`-O`, `-U`) MUST NOT misinterpret `e` inside attached value as `-e`.
        assert!(rendered.contains("-qOmy_e_file"), "{rendered}");
        assert!(rendered.contains("-Umy_e_agent"), "{rendered}");
        assert!(
            rendered.contains("-B https://<redacted>@example.invalid/base/"),
            "{rendered}"
        );
        // `-O -e` consumes `-e` as filename, NOT as execute flag!
        assert!(
            rendered.contains("-O -e http://example.invalid/doc"),
            "{rendered}"
        );

        // Direct `redact_directive_for_debug` checks for `warcheader` variants.
        assert_eq!(
            redact_directive_for_debug("warcheader=Authorization: Bearer Tok"),
            "warcheader=Authorization: <redacted>"
        );
        assert_eq!(
            redact_directive_for_debug("warc_header=Proxy-Authorization: Basic abc"),
            "warc_header=Proxy-Authorization: <redacted>"
        );
        assert_eq!(
            redact_directive_for_debug("warc-header=Cookie: sid=xyz"),
            "warc-header=Cookie: <redacted>"
        );
        assert_eq!(
            redact_directive_for_debug("warc_header=Set-Cookie: sid=xyz"),
            "warc_header=Set-Cookie: <redacted>"
        );
        assert_eq!(
            redact_directive_for_debug("warc_header=operator: alice@example.com"),
            "warc_header=operator: alice@example.com"
        );
    }

    #[test]
    fn redact_url_userinfo_text_handles_passwords_with_spaces_multiple_urls_and_emails() {
        // Normal URLs
        assert_eq!(
            redact_url_userinfo_text("http://alice:secret@example.invalid/a"),
            "http://<redacted>@example.invalid/a"
        );
        assert_eq!(
            redact_url_userinfo_text("socks5h://alice:p@ss:1@127.0.0.1:1080/x"),
            "socks5h://<redacted>@127.0.0.1:1080/x"
        );

        // Passwords containing whitespace
        assert_eq!(
            redact_url_userinfo_text("socks5h://alice:my secret@127.0.0.1:1080"),
            "socks5h://<redacted>@127.0.0.1:1080"
        );
        assert_eq!(
            redact_url_userinfo_text("http://alice:my secret@example.invalid/a"),
            "http://<redacted>@example.invalid/a"
        );
        assert_eq!(
            redact_url_userinfo_text("http://alice:my  big\tsecret@example.invalid:8080/a?x=1#f"),
            "http://<redacted>@example.invalid:8080/a?x=1#f"
        );
        assert_eq!(
            redact_url_userinfo_text("socks5h://alice:p@ss word@127.0.0.1:1080/x"),
            "socks5h://<redacted>@127.0.0.1:1080/x"
        );
        assert_eq!(
            redact_url_userinfo_text("http://alice:1234 secret@127.0.0.1:1080"),
            "http://<redacted>@127.0.0.1:1080"
        );
        assert_eq!(
            redact_url_userinfo_text("http://alice:my secret@[::1]:8080/a"),
            "http://<redacted>@[::1]:8080/a"
        );
        assert_eq!(
            redact_url_userinfo_text(
                "connect failed via http://alice:my secret@127.0.0.1:8080/path (timeout)"
            ),
            "connect failed via http://<redacted>@127.0.0.1:8080/path (timeout)"
        );
        assert_eq!(
            redact_url_userinfo_text("http://alice:my (secret)'s@example.invalid/a"),
            "http://<redacted>@example.invalid/a"
        );
        assert_eq!(
            redact_url_userinfo_text("(via socks5h://alice:my secret@127.0.0.1:1080)"),
            "(via socks5h://<redacted>@127.0.0.1:1080)"
        );

        // Multiple URLs in one string
        assert_eq!(
            redact_url_userinfo_text(
                "http://alice:pass 1@host1.invalid/a and https://bob:pass 2@host2.invalid/b"
            ),
            "http://<redacted>@host1.invalid/a and https://<redacted>@host2.invalid/b"
        );
        assert_eq!(
            redact_url_userinfo_text(
                "http://alice:pass 1@host1.invalid and https://bob:pass 2@host2.invalid/b"
            ),
            "http://<redacted>@host1.invalid and https://<redacted>@host2.invalid/b"
        );

        // Non-URL text with unrelated `@` (email addresses) must NOT be corrupted!
        assert_eq!(
            redact_url_userinfo_text("Contact alice@example.com for support"),
            "Contact alice@example.com for support"
        );
        assert_eq!(
            redact_url_userinfo_text("operator: alice@example.com"),
            "operator: alice@example.com"
        );
        assert_eq!(
            redact_url_userinfo_text("See http://example.invalid or email bob@corp.invalid"),
            "See http://example.invalid or email bob@corp.invalid"
        );
        assert_eq!(
            redact_url_userinfo_text("Visit http://example.invalid/docs or email bob@corp.invalid"),
            "Visit http://example.invalid/docs or email bob@corp.invalid"
        );
        assert_eq!(
            redact_url_userinfo_text("Failed http://example.invalid:8080 contact bob@corp.invalid"),
            "Failed http://example.invalid:8080 contact bob@corp.invalid"
        );
        assert_eq!(
            redact_url_userinfo_text(
                "http://alice:secret@example.invalid contact bob@corp.invalid"
            ),
            "http://<redacted>@example.invalid contact bob@corp.invalid"
        );
    }
}
