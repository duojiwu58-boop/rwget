//! Exit codes and error types aligned with GNU Wget (`src/exits.h` and `src/exits.c`).

use std::fmt;
use std::process::ExitCode;

/// Process exit codes matching GNU Wget 1.20.3 (`src/exits.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WgetExitCode {
    /// `WGET_EXIT_SUCCESS` (0): No problems occurred.
    Ok = 0,
    /// `WGET_EXIT_GENERIC_ERROR` (1): Generic error code.
    GenericError = 1,
    /// `WGET_EXIT_PARSE_ERROR` (2): Parse error (command line, `.wgetrc`, or `.netrc`).
    ParseError = 2,
    /// `WGET_EXIT_IO_FAIL` (3): File I/O error.
    FileIoError = 3,
    /// `WGET_EXIT_NETWORK_FAIL` (4): Network failure.
    NetworkError = 4,
    /// `WGET_EXIT_SSL_AUTH_FAIL` (5): SSL/TLS certificate verification failure.
    SslVerifyError = 5,
    /// `WGET_EXIT_SERVER_AUTH_FAIL` (6): Username/password authentication failure.
    AuthError = 6,
    /// `WGET_EXIT_PROTOCOL_ERROR` (7): Protocol error.
    ProtocolError = 7,
    /// `WGET_EXIT_SERVER_ERROR` (8): Server issued an error response (also used for proxy/range errors).
    ServerError = 8,
}

impl WgetExitCode {
    /// Returns the numeric exit status code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Returns a short description of the exit status category.
    pub const fn description(self) -> &'static str {
        match self {
            Self::Ok => "no error",
            Self::GenericError => "generic error",
            Self::ParseError => "parse error",
            Self::FileIoError => "file I/O error",
            Self::NetworkError => "network failure",
            Self::SslVerifyError => "SSL verification failure",
            Self::AuthError => "authentication failure",
            Self::ProtocolError => "protocol error",
            Self::ServerError => "server error response",
        }
    }
}

impl From<WgetExitCode> for ExitCode {
    fn from(value: WgetExitCode) -> Self {
        ExitCode::from(value.code())
    }
}

impl fmt::Display for WgetExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.code(), self.description())
    }
}

/// Internal tracking state matching `final_exit_status` in GNU Wget (`src/exits.c`).
///
/// Known non-zero statuses (3..=8, or direct 1..=2) follow lowest-nonzero precedence,
/// while an uncategorized error (`WGET_EXIT_UNKNOWN`) yields to any known error and maps
/// to [`WgetExitCode::GenericError`] (1) if no known error occurred.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatusTracker {
    raw_status: u8,
}

impl ExitStatusTracker {
    /// Sentinel value matching `WGET_EXIT_UNKNOWN` in `src/exits.h`.
    const UNKNOWN_SENTINEL: u8 = 9;

    /// Creates a new tracker initialized to [`WgetExitCode::Ok`].
    pub const fn new() -> Self {
        Self { raw_status: 0 }
    }

    /// Records a known Wget exit status, keeping the lowest non-zero status seen so far.
    pub fn inform(&mut self, status: WgetExitCode) {
        let new_status = status.code();
        if new_status != 0 && (self.raw_status == 0 || new_status < self.raw_status) {
            self.raw_status = new_status;
        }
    }

    /// Records an uncategorized error (`WGET_EXIT_UNKNOWN` in `src/exits.c`).
    ///
    /// Any known non-zero status takes precedence over this; otherwise [`Self::finish`]
    /// resolves it to [`WgetExitCode::GenericError`] (1).
    pub fn inform_unknown(&mut self) {
        if self.raw_status == 0 {
            self.raw_status = Self::UNKNOWN_SENTINEL;
        }
    }

    /// Resolves the final [`WgetExitCode`] matching `get_exit_status()` in `src/exits.c`.
    pub const fn finish(self) -> WgetExitCode {
        match self.raw_status {
            0 => WgetExitCode::Ok,
            1 => WgetExitCode::GenericError,
            2 => WgetExitCode::ParseError,
            3 => WgetExitCode::FileIoError,
            4 => WgetExitCode::NetworkError,
            5 => WgetExitCode::SslVerifyError,
            6 => WgetExitCode::AuthError,
            7 => WgetExitCode::ProtocolError,
            8 => WgetExitCode::ServerError,
            _ => WgetExitCode::GenericError,
        }
    }
}

/// Fine-grained failure subcategory carried by [`RwgetError`] for retry policy decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ErrorDetail {
    /// No retry-specific subcategory (default).
    #[default]
    General,
    /// Active TCP connection refusal or host/network unreachable error.
    ConnectionRefused,
    /// DNS, connect, or read inactivity timeout.
    Timeout,
    /// Transient transport/network I/O failure (EOF, connection reset, broken pipe, etc.).
    TransientNetwork,
    /// Received a complete 206 response, but another range is needed to finish the file.
    RangeContinuation,
    /// HTTP non-2xx status code returned by the origin server.
    HttpStatus(u16),
    /// The complete file does not have the digest requested with `--sha256`.
    ChecksumMismatch,
    /// Operation cancelled via `CancellationToken`.
    Cancelled,
}

/// Categorized error carrying a Wget exit code and sanitized user-facing message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RwgetError {
    code: WgetExitCode,
    detail: ErrorDetail,
    message: String,
}

impl RwgetError {
    /// Constructs a new error with the given exit code and message.
    pub fn new(code: WgetExitCode, message: impl Into<String>) -> Self {
        Self {
            code,
            detail: ErrorDetail::General,
            message: message.into(),
        }
    }

    /// Constructs a new error with an explicit retry-classification [`ErrorDetail`].
    pub fn with_detail(
        code: WgetExitCode,
        detail: ErrorDetail,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            detail,
            message: message.into(),
        }
    }

    /// Returns the associated [`WgetExitCode`].
    pub const fn exit_code(&self) -> WgetExitCode {
        self.code
    }

    /// Returns the structured [`ErrorDetail`] subcategory.
    pub const fn detail(&self) -> ErrorDetail {
        self.detail
    }

    /// Returns `true` if this error represents operation cancellation.
    pub const fn is_cancelled(&self) -> bool {
        matches!(self.detail, ErrorDetail::Cancelled)
    }

    /// Returns the error message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for RwgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RwgetError {}

#[cfg(test)]
mod tests {
    use super::{ExitStatusTracker, RwgetError, WgetExitCode};

    #[test]
    fn exit_code_numbers_match_c_wget_exits_h() {
        assert_eq!(WgetExitCode::Ok.code(), 0);
        assert_eq!(WgetExitCode::GenericError.code(), 1);
        assert_eq!(WgetExitCode::ParseError.code(), 2);
        assert_eq!(WgetExitCode::FileIoError.code(), 3);
        assert_eq!(WgetExitCode::NetworkError.code(), 4);
        assert_eq!(WgetExitCode::SslVerifyError.code(), 5);
        assert_eq!(WgetExitCode::AuthError.code(), 6);
        assert_eq!(WgetExitCode::ProtocolError.code(), 7);
        assert_eq!(WgetExitCode::ServerError.code(), 8);
    }

    #[test]
    fn tracker_keeps_lowest_nonzero_status() {
        let mut tracker = ExitStatusTracker::new();
        assert_eq!(tracker.finish(), WgetExitCode::Ok);

        tracker.inform(WgetExitCode::Ok);
        assert_eq!(tracker.finish(), WgetExitCode::Ok);

        tracker.inform(WgetExitCode::ServerError);
        assert_eq!(tracker.finish(), WgetExitCode::ServerError);

        tracker.inform(WgetExitCode::NetworkError);
        assert_eq!(tracker.finish(), WgetExitCode::NetworkError);

        tracker.inform(WgetExitCode::ProtocolError);
        assert_eq!(tracker.finish(), WgetExitCode::NetworkError);

        tracker.inform(WgetExitCode::FileIoError);
        assert_eq!(tracker.finish(), WgetExitCode::FileIoError);
    }

    #[test]
    fn tracker_unknown_maps_to_generic_unless_known_error_occurs() {
        let mut only_unknown = ExitStatusTracker::new();
        only_unknown.inform_unknown();
        assert_eq!(only_unknown.finish(), WgetExitCode::GenericError);

        let mut unknown_then_known = ExitStatusTracker::new();
        unknown_then_known.inform_unknown();
        unknown_then_known.inform(WgetExitCode::ServerError);
        assert_eq!(unknown_then_known.finish(), WgetExitCode::ServerError);

        let mut known_then_unknown = ExitStatusTracker::new();
        known_then_unknown.inform(WgetExitCode::SslVerifyError);
        known_then_unknown.inform_unknown();
        assert_eq!(known_then_unknown.finish(), WgetExitCode::SslVerifyError);
    }

    #[test]
    fn rwget_error_preserves_code_and_display() {
        let err = RwgetError::new(WgetExitCode::ParseError, "bad option");
        assert_eq!(err.exit_code(), WgetExitCode::ParseError);
        assert_eq!(err.message(), "bad option");
        assert_eq!(err.to_string(), "bad option");
    }
}
