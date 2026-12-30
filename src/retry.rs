//! Retry policy, linear backoff, download clock abstraction, cancellation token,
//! and clock-driven bandwidth rate limiter.
//!
//! Design goals:
//! - Deterministic, instant unit and integration testing via [`DownloadClock`] without
//!   real multi-second sleeps.
//! - Zero busy-loops under `-t 0` infinite retries: every retry sleeps according to
//!   `--waitretry` (or a minimal non-zero floor when `waitretry == 0`) and checks
//!   [`CancellationToken`] before every attempt and throughout every sleep.
//! - Strict safety invariants: never retries `ParseError`, `FileIoError`, `SslVerifyError`,
//!   `AuthError`, `ProtocolError`, cancellation, or any transfer after bytes have already
//!   been emitted to `-O -` stdout.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::Options;
use crate::error::{ErrorDetail, RwgetError, WgetExitCode};

/// Minimum non-zero backoff floor enforced for `-t 0` infinite retries when `--waitretry=0`
/// so infinite retry loops can never spin CPU in a tight busy-loop.
pub const INFINITE_RETRY_MIN_BACKOFF: Duration = Duration::from_millis(50);

/// Default HTTP error status retried automatically by C Wget 1.20.3 (`src/http.c:4377`):
/// `504 Gateway Timeout` (`HTTP_STATUS_GATEWAY_TIMEOUT`).
pub const DEFAULT_RETRYABLE_HTTP_STATUS: u16 = 504;

/// Boxed future returned by [`DownloadClock::sleep`], yielding `true` if the sleep
/// completed normally or `false` if interrupted by [`CancellationToken`].
pub type SleepFuture<'a> = Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

/// Lightweight, cloneable, async-aware cancellation token with zero external dependencies.
#[derive(Clone, Default)]
pub struct CancellationToken {
    inner: Arc<CancelInner>,
}

#[derive(Default)]
struct CancelInner {
    cancelled: AtomicBool,
    waiters: Mutex<Waiters>,
}

/// Wakers of the pending [`CancelledFuture`]s, each removed again when its future is dropped.
#[derive(Default)]
struct Waiters {
    next_id: u64,
    wakers: HashMap<u64, Waker>,
}

impl CancellationToken {
    /// Creates a new uncancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Triggers cancellation and wakes all tasks currently awaiting [`Self::cancelled`].
    pub fn cancel(&self) {
        if !self.inner.cancelled.swap(true, Ordering::SeqCst) {
            let wakers = {
                let mut waiters = self.inner.waiters.lock().expect("cancel wakers lock");
                std::mem::take(&mut waiters.wakers)
            };
            for waker in wakers.into_values() {
                waker.wake();
            }
        }
    }

    /// Returns `true` if [`Self::cancel`] has been called.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Returns a future that resolves as soon as this token is cancelled.
    pub fn cancelled(&self) -> CancelledFuture {
        CancelledFuture {
            inner: Arc::clone(&self.inner),
            id: None,
        }
    }
}

impl fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Future returned by [`CancellationToken::cancelled`].
pub struct CancelledFuture {
    inner: Arc<CancelInner>,
    id: Option<u64>,
}

impl Future for CancelledFuture {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.inner.cancelled.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }

        let inner = Arc::clone(&self.inner);
        let mut waiters = inner.waiters.lock().expect("cancel wakers lock");
        // Re-check after acquiring the lock so `cancel()` can never race and lose our waker.
        if self.inner.cancelled.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }
        let id = *self.id.get_or_insert_with(|| {
            waiters.next_id += 1;
            waiters.next_id
        });
        waiters.wakers.insert(id, cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for CancelledFuture {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            if let Ok(mut waiters) = self.inner.waiters.lock() {
                waiters.wakers.remove(&id);
            }
        }
    }
}

/// Builds the canonical non-retryable cancellation [`RwgetError`].
pub fn cancelled_error() -> RwgetError {
    RwgetError::with_detail(
        WgetExitCode::GenericError,
        ErrorDetail::Cancelled,
        "rwget: download cancelled",
    )
}

/// Monotonic time and cancellable sleep abstraction for retry backoff and bandwidth throttling.
pub trait DownloadClock: Send + Sync {
    /// Returns monotonic elapsed time since the clock's fixed epoch.
    fn now(&self) -> Duration;

    /// Sleeps for `duration` unless `cancel` triggers first.
    ///
    /// Returns `true` when the full duration elapsed, or `false` when cancelled.
    fn sleep<'a>(&'a self, duration: Duration, cancel: &'a CancellationToken) -> SleepFuture<'a>;
}

/// Production [`DownloadClock`] backed by `tokio::time::Instant` and `tokio::time::sleep`.
#[derive(Debug)]
pub struct SystemClock {
    origin: tokio::time::Instant,
}

impl SystemClock {
    /// Creates a new [`SystemClock`] anchored at the current monotonic instant.
    pub fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl DownloadClock for SystemClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    fn sleep<'a>(&'a self, duration: Duration, cancel: &'a CancellationToken) -> SleepFuture<'a> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return false;
            }
            if duration.is_zero() {
                tokio::task::yield_now().await;
                return !cancel.is_cancelled();
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => false,
                _ = tokio::time::sleep(duration) => !cancel.is_cancelled(),
            }
        })
    }
}

/// Injectable UTC wall-clock abstraction for deterministic cookie and HSTS expiration tests.
pub trait WallClock: Send + Sync {
    /// Returns the current wall-clock time.
    fn now(&self) -> SystemTime;
}

/// Production [`WallClock`] backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWallClock;

impl SystemWallClock {
    /// Creates a new system wall clock.
    pub const fn new() -> Self {
        Self
    }
}

impl WallClock for SystemWallClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Converts a [`SystemTime`] into signed seconds since `1970-01-01T00:00:00Z`.
pub fn system_time_to_unix_secs(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(err) => {
            let d = err.duration();
            let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
            if d.subsec_nanos() > 0 {
                secs.saturating_neg().saturating_sub(1)
            } else {
                secs.saturating_neg()
            }
        }
    }
}

/// Retry and linear backoff policy matching GNU Wget 1.20.3 (`src/http.c` & `src/retr.c`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts allowed (`0` = infinite retries, `1` = single attempt with no retries).
    pub tries: usize,
    /// Upper bound for linear retry backoff (`min(failed_attempt, waitretry)`).
    pub waitretry: Duration,
    /// Whether active connection refusals (`ConnectionRefused`) are retried.
    pub retry_connrefused: bool,
    /// Explicit HTTP status codes retried via `--retry-on-http-error`.
    pub retry_on_http_error: Vec<u16>,
}

impl RetryPolicy {
    /// Constructs a [`RetryPolicy`] from resolved runtime [`Options`].
    pub fn from_options(options: &Options) -> Self {
        Self {
            tries: options.tries,
            waitretry: options.waitretry,
            retry_connrefused: options.retry_connrefused,
            retry_on_http_error: options.retry_on_http_error.clone(),
        }
    }

    /// Returns `true` if `failed_attempt` (1-based) may be followed by another retry attempt.
    ///
    /// Enforces all non-retryable invariants:
    /// - NEVER retries after any bytes have been emitted to `-O -` stdout.
    /// - NEVER retries cancellation, `ParseError` (2), `FileIoError` (3), `SslVerifyError` (5),
    ///   `AuthError` (6), `ProtocolError` (7), or `GenericError` (1).
    /// - Retries `NetworkError` (4) on transient resets/EOFs/timeouts; retries
    ///   `ConnectionRefused` ONLY when `retry_connrefused` is `true`.
    /// - Retries HTTP status errors (`ServerError` 8 with `ErrorDetail::HttpStatus(code)`) ONLY
    ///   when `code == 504` (C Wget `GATEWAYTIMEOUT` default) or `code` is listed in
    ///   `retry_on_http_error`.
    pub fn should_retry(
        &self,
        err: &RwgetError,
        failed_attempt: usize,
        stdout_bytes_emitted: bool,
    ) -> bool {
        if stdout_bytes_emitted {
            return false;
        }
        if err.detail() == ErrorDetail::Cancelled {
            return false;
        }
        if self.tries > 0 && failed_attempt >= self.tries {
            return false;
        }

        match err.exit_code() {
            WgetExitCode::NetworkError => match err.detail() {
                ErrorDetail::ConnectionRefused => self.retry_connrefused,
                ErrorDetail::Timeout
                | ErrorDetail::TransientNetwork
                | ErrorDetail::RangeContinuation
                | ErrorDetail::General => true,
                ErrorDetail::Cancelled
                | ErrorDetail::ChecksumMismatch
                | ErrorDetail::HttpStatus(_) => false,
            },
            WgetExitCode::ServerError => match err.detail() {
                ErrorDetail::HttpStatus(code) => {
                    code == DEFAULT_RETRYABLE_HTTP_STATUS
                        || self.retry_on_http_error.contains(&code)
                }
                _ => false,
            },
            WgetExitCode::Ok
            | WgetExitCode::GenericError
            | WgetExitCode::ParseError
            | WgetExitCode::FileIoError
            | WgetExitCode::SslVerifyError
            | WgetExitCode::AuthError
            | WgetExitCode::ProtocolError => false,
        }
    }

    /// Computes the backoff sleep duration after `failed_attempt` (1-based).
    ///
    /// Matches C Wget `src/retr.c::sleep_between_retrievals`:
    /// - When `waitretry > 0`: `min(failed_attempt seconds, waitretry)` (e.g. `1s, 2s, 3s, 3s`
    ///   for `waitretry = 3s`, `tries = 5`).
    /// - When `waitretry == 0` and `tries == 0` (infinite): enforces
    ///   [`INFINITE_RETRY_MIN_BACKOFF`] so infinite retry loops never spin CPU.
    /// - When `waitretry == 0` and `tries > 0`: `Duration::ZERO`.
    pub fn backoff_for_failed_attempt(&self, failed_attempt: usize) -> Duration {
        let attempt = failed_attempt.max(1) as u64;
        if !self.waitretry.is_zero() {
            Duration::from_secs(attempt).min(self.waitretry)
        } else if self.tries == 0 {
            INFINITE_RETRY_MIN_BACKOFF
        } else {
            Duration::ZERO
        }
    }
}

/// Clock-driven average-rate bandwidth throttle (`--limit-rate`).
///
/// Must always be invoked OUTSIDE any per-chunk `read_timeout` future so intentional
/// throttling sleep can never trigger a false read inactivity timeout.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    limit_bytes_per_sec: Option<u64>,
    transfer_start: Duration,
    bytes_transferred: u64,
    shared: Option<Arc<RateBudget>>,
}

/// One `--limit-rate` timeline shared by overlapping transfers, so their combined rate stays
/// within the limit no matter how many run.
#[derive(Debug)]
pub struct RateBudget {
    bytes_per_sec: u64,
    busy_until: Mutex<Duration>,
}

impl RateBudget {
    /// Creates a budget, or `None` when `bytes_per_sec` means "unlimited".
    pub fn new(bytes_per_sec: Option<u64>) -> Option<Arc<Self>> {
        bytes_per_sec.filter(|&rate| rate > 0).map(|bytes_per_sec| {
            Arc::new(Self {
                bytes_per_sec,
                busy_until: Mutex::new(Duration::ZERO),
            })
        })
    }

    /// Books `bytes` after everything already booked and returns how long to wait from `now`.
    fn book(&self, bytes: u64, now: Duration) -> Duration {
        let cost = Duration::try_from_secs_f64(bytes as f64 / self.bytes_per_sec as f64)
            .unwrap_or(Duration::MAX);
        let mut busy_until = self.busy_until.lock().expect("rate budget lock");
        *busy_until = now.max(*busy_until).saturating_add(cost);
        *busy_until - now
    }
}

impl RateLimiter {
    /// Creates a limiter that draws from a budget shared with other transfers.
    pub fn sharing(budget: Arc<RateBudget>) -> Self {
        Self {
            limit_bytes_per_sec: Some(budget.bytes_per_sec),
            transfer_start: Duration::ZERO,
            bytes_transferred: 0,
            shared: Some(budget),
        }
    }

    /// Creates a new [`RateLimiter`] anchored at `transfer_start` (from `clock.now()`).
    pub fn new(limit_bytes_per_sec: Option<u64>, transfer_start: Duration) -> Self {
        Self {
            limit_bytes_per_sec: limit_bytes_per_sec.filter(|&rate| rate > 0),
            transfer_start,
            bytes_transferred: 0,
            shared: None,
        }
    }

    /// Accounts for `chunk_bytes` received and sleeps via `clock` for the exact deficit
    /// whenever the average transfer rate exceeds `limit_bytes_per_sec`.
    ///
    /// Returns `Err(cancelled_error())` immediately if `cancel` fires before or during sleep.
    pub async fn throttle(
        &mut self,
        chunk_bytes: u64,
        clock: &dyn DownloadClock,
        cancel: &CancellationToken,
    ) -> Result<(), RwgetError> {
        let Some(rate) = self.limit_bytes_per_sec else {
            return Ok(());
        };
        if chunk_bytes == 0 {
            return Ok(());
        }

        if let Some(budget) = &self.shared {
            let wait = budget.book(chunk_bytes, clock.now());
            return match clock.sleep(wait, cancel).await {
                true => Ok(()),
                false => Err(cancelled_error()),
            };
        }

        self.bytes_transferred = self.bytes_transferred.saturating_add(chunk_bytes);
        let expected_secs = (self.bytes_transferred as f64) / (rate as f64);
        let expected = Duration::try_from_secs_f64(expected_secs).unwrap_or(Duration::MAX);
        let elapsed = clock.now().saturating_sub(self.transfer_start);

        if expected > elapsed {
            let deficit = expected - elapsed;
            if !clock.sleep(deficit, cancel).await {
                return Err(cancelled_error());
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::{
        cancelled_error, CancellationToken, DownloadClock, RateBudget, RateLimiter, RetryPolicy,
        SleepFuture, SystemClock, INFINITE_RETRY_MIN_BACKOFF,
    };
    use crate::error::{ErrorDetail, RwgetError, WgetExitCode};

    struct UnitMockClock {
        now: Mutex<Duration>,
        sleeps: Mutex<Vec<Duration>>,
    }

    impl UnitMockClock {
        fn new() -> Self {
            Self {
                now: Mutex::new(Duration::ZERO),
                sleeps: Mutex::new(Vec::new()),
            }
        }

        fn sleeps(&self) -> Vec<Duration> {
            self.sleeps.lock().unwrap().clone()
        }
    }

    impl DownloadClock for UnitMockClock {
        fn now(&self) -> Duration {
            *self.now.lock().unwrap()
        }

        fn sleep<'a>(
            &'a self,
            duration: Duration,
            cancel: &'a CancellationToken,
        ) -> SleepFuture<'a> {
            Box::pin(async move {
                if cancel.is_cancelled() {
                    return false;
                }
                self.sleeps.lock().unwrap().push(duration);
                *self.now.lock().unwrap() += duration;
                !cancel.is_cancelled()
            })
        }
    }

    #[test]
    fn retry_policy_enforces_non_retryable_classes_stdout_and_backoff() {
        let policy = RetryPolicy {
            tries: 5,
            waitretry: Duration::from_secs(3),
            retry_connrefused: false,
            retry_on_http_error: vec![429, 503],
        };

        // Backoff sequence for 5 tries with waitretry=3s: [1s, 2s, 3s, 3s]
        let backoffs: Vec<Duration> = (1..=4)
            .map(|a| policy.backoff_for_failed_attempt(a))
            .collect();
        assert_eq!(
            backoffs,
            vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(3),
                Duration::from_secs(3),
            ]
        );

        // Transient network and timeout errors retry up to tries - 1 times.
        let transient = RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::TransientNetwork,
            "eof",
        );
        assert!(policy.should_retry(&transient, 1, false));
        assert!(policy.should_retry(&transient, 4, false));
        assert!(!policy.should_retry(&transient, 5, false));
        // Never retry after stdout emitted bytes!
        assert!(!policy.should_retry(&transient, 1, true));

        // ConnectionRefused obeys retry_connrefused.
        let refused = RwgetError::with_detail(
            WgetExitCode::NetworkError,
            ErrorDetail::ConnectionRefused,
            "refused",
        );
        assert!(!policy.should_retry(&refused, 1, false));
        let mut allow_refused = policy.clone();
        allow_refused.retry_connrefused = true;
        assert!(allow_refused.should_retry(&refused, 1, false));

        // HTTP statuses: 504 (default) + 429/503 (configured) retry; 403/404/500 do not.
        for retryable in [429, 503, 504] {
            let err = RwgetError::with_detail(
                WgetExitCode::ServerError,
                ErrorDetail::HttpStatus(retryable),
                "http err",
            );
            assert!(
                policy.should_retry(&err, 1, false),
                "expected {retryable} to retry"
            );
        }
        for fatal_http in [403, 404, 416, 500, 502] {
            let err = RwgetError::with_detail(
                WgetExitCode::ServerError,
                ErrorDetail::HttpStatus(fatal_http),
                "http err",
            );
            assert!(
                !policy.should_retry(&err, 1, false),
                "expected {fatal_http} NOT to retry"
            );
        }

        // Fatal error classes & cancellation never retry.
        for fatal in [
            RwgetError::new(WgetExitCode::ParseError, "parse"),
            RwgetError::new(WgetExitCode::FileIoError, "io"),
            RwgetError::new(WgetExitCode::SslVerifyError, "ssl"),
            RwgetError::new(WgetExitCode::AuthError, "auth"),
            RwgetError::new(WgetExitCode::ProtocolError, "proto"),
            RwgetError::new(WgetExitCode::GenericError, "generic"),
            RwgetError::new(WgetExitCode::ServerError, "bad content-range"),
            cancelled_error(),
        ] {
            assert!(!policy.should_retry(&fatal, 1, false));
        }

        // Infinite retries with waitretry=0 enforce non-zero floor (no CPU busy-loop).
        let inf_zero = RetryPolicy {
            tries: 0,
            waitretry: Duration::ZERO,
            retry_connrefused: false,
            retry_on_http_error: Vec::new(),
        };
        assert_eq!(
            inf_zero.backoff_for_failed_attempt(1),
            INFINITE_RETRY_MIN_BACKOFF
        );
        assert!(inf_zero.should_retry(&transient, 1000, false));
    }

    #[tokio::test]
    async fn rate_limiter_sleeps_exact_deficit_on_mock_clock_and_respects_cancel() {
        let clock = UnitMockClock::new();
        let cancel = CancellationToken::new();
        let mut limiter = RateLimiter::new(Some(16 * 1024), clock.now());

        // 4 chunks of 16 KiB = 64 KiB at 16 KiB/s => 4.0 seconds total sleep.
        for _ in 0..4 {
            limiter.throttle(16 * 1024, &clock, &cancel).await.unwrap();
        }
        let total_sleep: Duration = clock.sleeps().into_iter().sum();
        assert_eq!(total_sleep, Duration::from_secs(4));

        // Cancellation stops throttling immediately.
        cancel.cancel();
        let err = limiter
            .throttle(16 * 1024, &clock, &cancel)
            .await
            .unwrap_err();
        assert_eq!(err.detail(), ErrorDetail::Cancelled);
    }

    #[tokio::test(start_paused = true)]
    async fn shared_budget_caps_the_combined_rate_of_overlapping_transfers() {
        const RATE: u64 = 16 * 1024;
        let clock = std::sync::Arc::new(SystemClock::new());
        let budget = RateBudget::new(Some(RATE)).unwrap();
        let received = std::sync::Arc::new(Mutex::new(0u64));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..3 {
            let (clock, received) = (clock.clone(), received.clone());
            let mut limiter = RateLimiter::sharing(budget.clone());
            tasks.spawn(async move {
                let cancel = CancellationToken::new();
                for _ in 0..4 {
                    limiter.throttle(RATE, &*clock, &cancel).await.unwrap();
                    let mut total = received.lock().unwrap();
                    *total += RATE;
                    let allowed = clock.now().as_secs_f64() * RATE as f64;
                    assert!(*total as f64 <= allowed + 1.0, "{total} > {allowed}");
                }
            });
        }
        while let Some(done) = tasks.join_next().await {
            done.unwrap();
        }
        let elapsed = clock.now();
        assert!(elapsed >= Duration::from_secs(12), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(12_100), "{elapsed:?}");
    }

    #[tokio::test]
    async fn dropped_cancellation_waits_leave_no_wakers_behind() {
        let token = CancellationToken::new();
        for _ in 0..100 {
            tokio::select! {
                biased;
                _ = token.cancelled() => unreachable!(),
                _ = tokio::task::yield_now() => {}
            }
        }
        assert!(token.inner.waiters.lock().unwrap().wakers.is_empty());
    }

    #[tokio::test]
    async fn cancellation_token_wakes_awaiter_promptly() {
        let token = CancellationToken::new();
        let waiter = token.clone();
        let handle = tokio::spawn(async move {
            waiter.cancelled().await;
        });
        tokio::task::yield_now().await;
        token.cancel();
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("cancel future must wake promptly")
            .unwrap();
    }
}
