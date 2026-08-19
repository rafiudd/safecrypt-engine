//! Engine log file plumbing.
//!
//! Writes `tracing` output to
//! `%LOCALAPPDATA%\DataLocker\SafeCrypt\logs\safecrypt-service.log`,
//! the same file `vault_mount_cli::log_line` has always appended to, so
//! nothing that already reads that log has to change. The MFC UI opens
//! it via Settings -> "..." -> View Service Log.
//!
//! Modelled on PortBlockerService's `logging.rs` (see the safepoint
//! repo), which solves the same problem: a service with no console that
//! needs to be turned up to DEBUG after the fact, on a machine you can't
//! attach a debugger to, without redeploying a different build.
//!
//! ## Level
//!
//! Two filters, swapped by the UI's "Enable Debug Logs" toggle:
//!
//! * **quiet** (`info`) — the default. Mount attempts, registration
//!   results, failures.
//! * **debug** (`info,ncryptor_sample=debug`) — adds per-request
//!   SafeConsole HTTP lines (method, URL, status, elapsed) and the
//!   step-by-step detail around mount/registration.
//!
//! The toggle is read from the registry rather than a config file
//! because that's where the UI already writes it — see
//! [`crate::safeconsole::vault_registry::debug_logging_enabled`]. It's
//! read once at process start: each mount runs as its own SafeCrypt.exe,
//! so a toggle takes effect on the next mount rather than needing the
//! live-reload handle PortBlocker's long-lived service requires.
//!
//! `RUST_LOG` overrides both, so a developer running the binary directly
//! keeps full control.
//!
//! ## Where output goes
//!
//! File only — deliberately NOT stderr. The MFC UI captures this
//! process's stderr and shows it verbatim as the mount-failure message
//! (see `ShowMountError`/`InstallFileSystem` in CallbackFS.cpp), so
//! anything written there becomes user-facing dialog text. `log_line`
//! still echoes its own messages to stderr for exactly that reason;
//! `tracing::debug!` output must not, or turning on debug logging would
//! start pasting diagnostics into error dialogs.

use std::path::PathBuf;
use std::sync::OnceLock;

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::fmt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

/// Filter once debug logging is on. `ncryptor_sample` is this crate
/// (Cargo's `[lib] name`), which covers the SafeConsole client modules
/// where the HTTP request/response lines live.
const DEBUG_FILTER: &str = "info,ncryptor_sample=debug";
/// Filter while debug logging is off.
const QUIET_FILTER: &str = "info";

/// Holds the background writer thread alive. `tracing_appender`'s
/// non-blocking writer stops flushing when this is dropped, so it has to
/// outlive every log call — hence the static rather than returning it to
/// a caller who'd have to thread it through `main`.
static GUARD: OnceLock<WorkerGuard> = OnceLock::new();

/// `%LOCALAPPDATA%\DataLocker\SafeCrypt\logs\safecrypt-service.log`
pub fn log_path() -> PathBuf {
    log_dir().join("safecrypt-service.log")
}

/// `%LOCALAPPDATA%\DataLocker\SafeCrypt` — the per-user data root for
/// everything this product writes outside the registry. Mirrors the
/// registry layout (`Software\DataLocker\SafeCrypt`) so both halves sit
/// under the same vendor folder rather than SafeCrypt squatting at the
/// top level of LocalAppData.
pub fn data_root() -> PathBuf {
    dirs_next::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("DataLocker")
        .join("SafeCrypt")
}

fn log_dir() -> PathBuf {
    data_root().join("logs")
}

/// Installs the file logger. Safe to call more than once — the second
/// call is a no-op, since `tracing`'s global subscriber can only be set
/// once and both engine binaries route through here.
pub fn init() {
    if GUARD.get().is_some() {
        return;
    }

    let dir = log_dir();
    let _ = std::fs::create_dir_all(&dir);

    // `never` = a single file we append to, matching the log's existing
    // shape (one continuous file the UI opens). Rotation would break the
    // "View Service Log" menu item's fixed filename.
    let appender = tracing_appender::rolling::never(&dir, "safecrypt-service.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);

    let debug_on = crate::safeconsole::vault_registry::debug_logging_enabled();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(if debug_on { DEBUG_FILTER } else { QUIET_FILTER })
    });

    let layer = fmt::layer()
        .with_writer(writer)
        .with_ansi(false) // it's a file, not a terminal
        .with_target(true)
        .with_level(true);

    // try_init, not init: a second call (or a test harness that already
    // set a subscriber) shouldn't abort the process over logging.
    let _ = tracing_subscriber::registry().with(filter).with(layer).try_init();

    let _ = GUARD.set(guard);

    tracing::info!(
        debug_logging = debug_on,
        "engine logging started (debug logging {})",
        if debug_on { "ON" } else { "off" }
    );
}
