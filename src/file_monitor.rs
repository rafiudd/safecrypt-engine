//! File-activity monitoring for a mounted vault.
//!
//! Unlike `unlocker` (`C:\Users\admin\Desktop\_PROJECTS\unlocker`,
//! `src/main.rs::watch_directory`/`src/fswatcher_mac.rs`), which watches
//! an *already-mounted, externally-visible* drive via
//! `ReadDirectoryChangesW`/FSEvents, this engine's mount **is** a
//! virtual filesystem (CBFS Connect) — the driver calls straight into
//! our own CBFS event handlers (`vault_mount_cbfs.rs`'s `on_create_file`/
//! `on_write_file`/`on_close_file`/`on_rename_or_move_file`) for every
//! operation, so there's no external volume to poll or subscribe to.
//! Those handlers call into this module directly instead.
//!
//! What *is* reused from `unlocker`: its debounce/dedup shape (idle
//! writes coalesce into one `Modified` event; the same path can't
//! re-report within a short window) — same problem (a single "save"
//! from most apps is many small writes, or a delete-then-recreate), same
//! proven fix, just fed by CBFS callbacks instead of OS notifications.
//!
//! What's deliberately NOT here yet: copy-out detection and real
//! execute detection. CBFS only sees I/O on *our own* mounted volume —
//! copying a file elsewhere looks identical to opening it in an editor
//! or an AV scan (open + reads, no write on our side; the write lands
//! on the destination volume, invisible to us), and running an `.exe`
//! off the vault looks identical to any other open+read (Windows maps
//! the PE image the same way regardless of who's reading it). Both need
//! a signal CBFS structurally can't provide — `unlocker`'s ETW watcher
//! (`src/etw_watcher.rs`, `ferrisetw` on `Microsoft-Windows-Kernel-File`
//! + `Microsoft-Windows-Kernel-Process`) already solves this: exec
//! detection via kernel process-start correlated to the image path, and
//! copy-out detection via `EtwFileCopyFrom`/`EtwFileCopyTo` — same-PID +
//! same-basename create/write elsewhere within a few seconds of a read
//! here. TODO: if copy-out/exec visibility is ever needed, port that
//! ETW subscription over wholesale rather than re-deriving it — it's
//! already built and its correlation windows are already tuned. It
//! would run *alongside* CBFS, not replace it: CBFS keeps
//! create/write/delete/rename (and now open, below), ETW would only add
//! the process-correlation piece those callbacks can't see.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long a file's writes must go idle before they're coalesced into
/// one `Modified` event. Matches `unlocker`'s `DEBOUNCE_SECS`.
const DEBOUNCE: Duration = Duration::from_secs(2);
/// How long after reporting a path we ignore further events for it —
/// collapses the "delete + recreate" and "many rapid saves" patterns
/// into a single reported event. Matches `unlocker`'s `DEDUP_SECS`.
const DEDUP: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEventKind {
    Created,
    Modified,
    Deleted,
    Renamed { from: String },
    /// A file was opened — the "stuff CBFS supports right now" half of
    /// open/read/execute visibility (see this module's doc comment).
    /// Weak signal on its own (indistinguishable from an editor open,
    /// an AV scan, or a copy-out's source read) — captured locally, not
    /// currently uploaded to SafeConsole (its event vocabulary has no
    /// `file_open`/`file_access` type, see `log_upload::event_type_for`).
    Opened,
}

#[derive(Debug, Clone)]
pub struct FileEvent {
    pub kind: FileEventKind,
    pub path: String,
    pub at: Instant,
}

struct MonitorState {
    /// Paths with an in-flight write, and when it last happened —
    /// `poll()` promotes an entry to a `Modified` event once it's been
    /// idle for `DEBOUNCE`.
    pending_writes: HashMap<String, Instant>,
    /// Paths reported recently, for `DEDUP`.
    last_reported: HashMap<String, Instant>,
    queue: Vec<FileEvent>,
}

static STATE: OnceLock<Mutex<MonitorState>> = OnceLock::new();

fn state() -> std::sync::MutexGuard<'static, MonitorState> {
    STATE
        .get_or_init(|| {
            Mutex::new(MonitorState {
                pending_writes: HashMap::new(),
                last_reported: HashMap::new(),
                queue: Vec::new(),
            })
        })
        .lock()
        .unwrap()
}

fn record(kind: FileEventKind, path: &str) {
    let mut s = state();
    if let Some(last) = s.last_reported.get(path) {
        if last.elapsed() < DEDUP {
            return;
        }
    }
    s.last_reported.insert(path.to_string(), Instant::now());
    s.queue.push(FileEvent { kind, path: path.to_string(), at: Instant::now() });
}

/// Call from `on_create_file` after a successful create (file or
/// directory).
pub fn on_created(path: &str) {
    record(FileEventKind::Created, path);
}

/// Call from `on_open_file` after a successful open of an existing
/// *file* (not a directory — directory opens happen constantly just
/// from Explorer navigating/enumerating and would be pure noise).
pub fn on_opened(path: &str) {
    record(FileEventKind::Opened, path);
}

/// Call from `on_write_file` after a successful write — does not report
/// immediately, just marks `path` as touched; `poll()` turns this into
/// a `Modified` event once writes to it go idle.
pub fn on_written(path: &str) {
    state().pending_writes.insert(path.to_string(), Instant::now());
}

/// Call from `on_close_file` (the `pending_deletion` branch) or
/// `on_delete_file` after a successful delete.
pub fn on_deleted(path: &str) {
    // A real delete always reports, even if this exact path was
    // recently reported as e.g. `Created` — dedup exists to collapse
    // *duplicate* delivery of the same event, not to swallow a
    // create-then-delete in quick succession.
    state().last_reported.remove(path);
    record(FileEventKind::Deleted, path);
}

/// Call from `on_rename_or_move_file` after a successful rename/move.
pub fn on_renamed(from: &str, to: &str) {
    state().last_reported.remove(to);
    record(FileEventKind::Renamed { from: from.to_string() }, to);
}

/// Promotes any writes idle for at least `DEBOUNCE` into `Modified`
/// events, then drains and returns everything queued so far. Meant to
/// be called periodically (e.g. every ~500ms) from a background thread;
/// see `vault_mount_cbfs.rs`'s activity-log thread.
pub fn poll() -> Vec<FileEvent> {
    let ready: Vec<String> = {
        let s = state();
        let now = Instant::now();
        s.pending_writes
            .iter()
            .filter(|(_, t)| now.duration_since(**t) >= DEBOUNCE)
            .map(|(path, _)| path.clone())
            .collect()
    };
    for path in &ready {
        state().pending_writes.remove(path);
        record(FileEventKind::Modified, path);
    }
    std::mem::take(&mut state().queue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    // `state()` is a single process-wide singleton, and `poll()` drains
    // its *entire* shared queue — with cargo test's default parallel
    // threads, one test's poll() can steal events another test just
    // queued, regardless of path uniqueness. Serialize this file's own
    // tests against each other with a dedicated lock (still parallel
    // with every other module's tests, which don't touch this state).
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    static COUNTER: AtomicU32 = AtomicU32::new(0);
    fn unique_path(name: &str) -> String {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        format!("\\test-{n}-{name}")
    }

    #[test]
    fn created_is_reported_once() {
        let _guard = TEST_LOCK.lock().unwrap();
        let path = unique_path("a.txt");
        on_created(&path);
        let events = poll();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, FileEventKind::Created);
        assert_eq!(events[0].path, path);
    }

    #[test]
    fn duplicate_create_within_dedup_window_is_suppressed() {
        let _guard = TEST_LOCK.lock().unwrap();
        let path = unique_path("b.txt");
        on_created(&path);
        on_created(&path); // immediate repeat — still within DEDUP
        let events = poll();
        assert_eq!(events.len(), 1, "second create should have been deduped");
    }

    #[test]
    fn write_is_not_reported_until_debounce_elapses() {
        let _guard = TEST_LOCK.lock().unwrap();
        let path = unique_path("c.txt");
        on_written(&path);
        // DEBOUNCE is 2s; right after a write, nothing should be ready yet.
        let events = poll();
        assert!(events.is_empty(), "write should still be pending, not yet promoted");
    }

    #[test]
    fn delete_is_not_suppressed_by_a_recent_create() {
        let _guard = TEST_LOCK.lock().unwrap();
        let path = unique_path("d.txt");
        on_created(&path);
        poll(); // drain the Created event
        on_deleted(&path); // same path, immediately after — must still report
        let events = poll();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, FileEventKind::Deleted);
    }

    #[test]
    fn rename_reports_the_new_path_with_the_old_path_attached() {
        let _guard = TEST_LOCK.lock().unwrap();
        let from = unique_path("old.txt");
        let to = unique_path("new.txt");
        on_renamed(&from, &to);
        let events = poll();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].path, to);
        assert_eq!(events[0].kind, FileEventKind::Renamed { from: from.clone() });
    }
}
