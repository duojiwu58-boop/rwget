//! Ctrl+C / termination handling for the command-line process.
//!
//! The first signal triggers the session's [`CancellationToken`], so the active transfer
//! stops at its next await point and `-c` progress, cookies, HSTS and WARC files are saved.
//! A second signal terminates at once. After cleanup the process still ends the way an
//! unhandled signal would, so calling shells and scripts notice the interruption.

use std::sync::atomic::{AtomicI32, Ordering};

use crate::retry::CancellationToken;

/// Platform status of the first received signal; `0` while none has arrived.
static INTERRUPTED: AtomicI32 = AtomicI32::new(0);

fn on_signal(status: i32, cancel: &CancellationToken) {
    if INTERRUPTED.swap(status, Ordering::SeqCst) == 0 {
        cancel.cancel();
    } else {
        terminate(status);
    }
}

/// Ends the process with the interrupted status if a signal arrived; otherwise returns.
pub(crate) fn exit_if_interrupted() {
    let status = INTERRUPTED.load(Ordering::SeqCst);
    if status != 0 {
        terminate(status);
    }
}

/// Starts listening for termination signals on a dedicated thread, so a second signal
/// works even while the main thread is busy. Failure leaves the default behavior in place.
#[cfg(windows)]
pub(crate) fn install(cancel: CancellationToken) {
    use tokio::signal::windows;

    /// `STATUS_CONTROL_C_EXIT`, the exit code Windows itself uses for Ctrl+C.
    const CONTROL_C_EXIT: i32 = 0xC000_013A_u32 as i32;

    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().build() else {
        return;
    };
    let (Ok(mut ctrl_c), Ok(mut ctrl_break), Ok(mut close), Ok(mut shutdown)) = (
        windows::ctrl_c(),
        windows::ctrl_break(),
        windows::ctrl_close(),
        windows::ctrl_shutdown(),
    ) else {
        return;
    };
    std::thread::spawn(move || {
        runtime.block_on(async move {
            loop {
                tokio::select! {
                    Some(()) = ctrl_c.recv() => {}
                    Some(()) = ctrl_break.recv() => {}
                    Some(()) = close.recv() => {}
                    Some(()) = shutdown.recv() => {}
                    else => return,
                }
                on_signal(CONTROL_C_EXIT, &cancel);
            }
        });
    });
}

/// Starts listening for termination signals on a dedicated thread, so a second signal
/// works even while the main thread is busy. Failure leaves the default behavior in place.
#[cfg(unix)]
pub(crate) fn install(cancel: CancellationToken) {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;

    // `nohup` and shell background jobs rely on signals staying ignored.
    let ignored = ignored_signals();
    let wanted = [SIGHUP, SIGINT, SIGTERM]
        .into_iter()
        .filter(|signal| ignored & (1u64 << (signal - 1)) == 0);
    let Ok(mut signals) = Signals::new(wanted) else {
        return;
    };
    std::thread::spawn(move || {
        for signal in signals.forever() {
            on_signal(signal, &cancel);
        }
    });
}

/// Bit mask of ignored signals (bit `n - 1` for signal `n`), or `0` when unavailable.
#[cfg(unix)]
fn ignored_signals() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("SigIgn:"))
                .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        })
        .unwrap_or(0)
}

#[cfg(windows)]
fn terminate(status: i32) -> ! {
    std::process::exit(status)
}

#[cfg(unix)]
fn terminate(signal: i32) -> ! {
    // Dying from the signal itself lets a shell loop stop on Ctrl+C.
    let _ = signal_hook::low_level::emulate_default_handler(signal);
    std::process::exit(128 + signal)
}
