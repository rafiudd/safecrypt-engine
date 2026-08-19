#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Tauri desktop-shell POC for `sync-cli` — same idea as `sync-web`, but
//! native window (WKWebView on macOS) instead of a browser, and Tauri's
//! event system instead of HTTP polling for progress.
//!
//! Never links `sync-core`/FFI directly — only ever spawns the `sync-cli`
//! binary, same as any other UI would (plan §1/§6). Vault creation is the
//! one exception: `ncryptor-sample` is linked in-process directly (see
//! `create_vault` below) because it's cheap, synchronous, pure-Rust
//! crypto with no FFI/kernel driver involved — unlike mounting (see
//! `mount` module, Windows-only), which stays out-of-process for exactly
//! that reason (see `docs/VAULT_CREATE_MOUNT_SYNC_POC_PLAN.md` §5 in
//! `ncryptor-lite`).

use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ncryptor_sample::masterkey::hash_password;
use ncryptor_sample::vault::Vault;
use serde_json::{Value, json};
use tauri::{Emitter, Manager};

#[cfg(windows)]
mod mount;

#[cfg(windows)]
struct MountState(std::sync::Mutex<Option<mount::MountHandle>>);

/// Assigns each `start_transfer` call a `job_key` unique for this app's
/// lifetime. Needed because `sync-cli`'s own `job_id` (see
/// `sync-core::progress::ProgressEvent`) comes from librclone's internal
/// counter, which restarts from 1 in every freshly-spawned `sync-cli`
/// process — two concurrent transfers can both report `job_id: 1`, so it
/// can't identify a row in the UI's job table on its own.
struct JobCounter(std::sync::atomic::AtomicU64);

/// Running `sync-cli` child processes, keyed by `job_key`, so
/// `cancel_transfer` can kill one without disturbing the others. Entries
/// are removed by the same thread that's reading the job's stdout, right
/// after the process exits on its own.
struct RunningJobs(std::sync::Mutex<std::collections::HashMap<u64, std::process::Child>>);

/// Resolves the `sync-cli` binary path: `SYNC_CLI_PATH` env var override, or
/// the sibling crate's debug build by default.
fn sync_cli_path() -> PathBuf {
    if let Ok(p) = std::env::var("SYNC_CLI_PATH") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("sync-cli")
        .join("target")
        .join("debug")
        .join("sync-cli")
}

fn run_sync_cli(args: &[&str]) -> Result<Vec<Value>, String> {
    let bin = sync_cli_path();
    let output = Command::new(&bin)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run sync-cli at {}: {e}", bin.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(stdout
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect())
}

#[tauri::command]
fn list_remotes() -> Result<Vec<String>, String> {
    let events = run_sync_cli(&["remotes", "list"])?;
    Ok(events
        .iter()
        .filter_map(|e| e.get("remote").and_then(Value::as_str).map(str::to_string))
        .collect())
}

/// Lists the immediate contents of `fs_path` (e.g. `"mydropbox:some/dir"`)
/// — backs the cloud file explorer, no local mount/drive involved.
#[tauri::command]
fn browse_remote(fs_path: String) -> Result<Vec<Value>, String> {
    run_sync_cli(&["remotes", "browse", &fs_path])
}

/// Runs `sync-cli` and, if the first JSONL line it printed back is a
/// structured `{"event":"error", "message": ...}` (see
/// `sync-cli::output::print_error`), surfaces that message as the
/// `Result::Err` instead of a silent `Ok(())` — `run_sync_cli` itself
/// only reports spawn failures, not the command's own reported outcome.
fn run_sync_cli_expect_ok(args: &[&str]) -> Result<(), String> {
    let events = run_sync_cli(args)?;
    if let Some(message) = events
        .iter()
        .find(|e| e.get("event").and_then(Value::as_str) == Some("error"))
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
    {
        return Err(message.to_string());
    }
    Ok(())
}

/// Adds a new remote to `safesync.conf` (`config/create`, via
/// `sync-cli remotes create`). `params` are the backend-specific config
/// fields (e.g. `host`/`user`/`pass` for `sftp`) — see
/// `sync_core::remotes::create` for the OAuth-token caveat on backends
/// like `dropbox`.
#[tauri::command]
fn create_remote(
    name: String,
    remote_type: String,
    params: std::collections::HashMap<String, String>,
) -> Result<(), String> {
    let name = name.trim();
    let remote_type = remote_type.trim();
    if name.is_empty() {
        return Err("remote name cannot be empty".into());
    }
    if remote_type.is_empty() {
        return Err("remote type cannot be empty".into());
    }

    let mut owned_args = vec!["remotes".to_string(), "create".to_string(), name.to_string(), remote_type.to_string()];
    for (key, value) in &params {
        if key.trim().is_empty() {
            continue;
        }
        owned_args.push("--param".to_string());
        owned_args.push(format!("{key}={value}"));
    }
    let args: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    run_sync_cli_expect_ok(&args)
}

/// Removes a configured remote (`config/delete`, via `sync-cli remotes delete`).
#[tauri::command]
fn delete_remote(name: String) -> Result<(), String> {
    run_sync_cli_expect_ok(&["remotes", "delete", &name])
}

/// Creates a brand-new local vault at `path` (plain `Vault::create`, not
/// the broker-backed v3 sharing flow — see plan §3). `passphrase` is the
/// raw string straight from the UI form; this is the one and only place
/// it gets hashed (`hash_password`) before touching any crypto code, per
/// `masterkey::hash_password`'s doc contract.
///
/// Resulting folder contains `mk.ncryptor` + `vault.ncryptor` + `d/`, and
/// can be used as-is as the local path for `start_transfer` (Phase C).
#[tauri::command]
fn create_vault(path: String, passphrase: String) -> Result<(), String> {
    if passphrase.is_empty() {
        return Err("passphrase cannot be empty".into());
    }
    let root = Path::new(&path);
    if root.join("mk.ncryptor").exists() {
        return Err("a vault already exists at this location".into());
    }
    let hashed = hash_password(&passphrase);
    Vault::create(root, &hashed)?;
    Ok(())
}

/// Whether this build can mount vaults at all — CBFS/Dokan are
/// Windows-only. The UI hides the "Mount" section entirely when this is
/// `false` rather than showing a button that can never work.
#[tauri::command]
fn mount_supported() -> bool {
    cfg!(windows)
}

/// Mounts `vault_path` as a drive letter, decrypting with `passphrase`.
/// Picks the next free drive letter itself and returns it. Refuses to
/// mount a second vault while one is already active — this POC tracks
/// exactly one `MountHandle` at a time (see `MountState`).
#[cfg(windows)]
#[tauri::command]
fn mount_vault(
    vault_path: String,
    passphrase: String,
    state: tauri::State<MountState>,
) -> Result<String, String> {
    let mut guard = state.0.lock().unwrap();
    if guard.is_some() {
        return Err("a vault is already mounted — unmount it first".into());
    }

    let drive_letter =
        mount::next_available_drive_letter(&[]).ok_or("no free drive letters available")?;
    let hashed = hash_password(&passphrase);
    let mut handle = mount::mount_vault(&vault_path, &drive_letter, &hashed)?;

    // Give the engine a moment to fail fast (wrong password, drive
    // letter in use, Dokan driver missing) rather than reporting
    // "mounted" for a process that already exited.
    std::thread::sleep(std::time::Duration::from_millis(700));
    if !handle.is_running() {
        let mut message = String::new();
        if let Some(mut stderr) = handle.take_stderr() {
            use std::io::Read;
            let _ = stderr.read_to_string(&mut message);
        }
        return Err(if message.trim().is_empty() {
            "vault-mount.exe exited immediately — check the drive letter and passphrase".into()
        } else {
            message.trim().to_string()
        });
    }

    let letter = handle.drive_letter.clone();
    *guard = Some(handle);
    Ok(letter)
}

#[cfg(not(windows))]
#[tauri::command]
fn mount_vault(_vault_path: String, _passphrase: String) -> Result<String, String> {
    Err("mounting is only supported on Windows".into())
}

/// Releases whatever vault is currently mounted, if any.
#[cfg(windows)]
#[tauri::command]
fn unmount_vault(state: tauri::State<MountState>) -> Result<(), String> {
    let mut guard = state.0.lock().unwrap();
    match guard.take() {
        Some(handle) => mount::unmount_drive(handle),
        None => Err("no vault is currently mounted".into()),
    }
}

#[cfg(not(windows))]
#[tauri::command]
fn unmount_vault() -> Result<(), String> {
    Err("mounting is only supported on Windows".into())
}

/// Spawns `sync-cli backup <local> <remote_fs> [--restore]` and emits each
/// parsed JSONL line as a `sync-event` to the frontend as it arrives — push,
/// not poll. `local`/`remote_fs` are always the real local path and real
/// rclone remote spec, regardless of direction — `restore` alone decides
/// which way bytes flow (see `sync-cli`'s own `--restore` doc).
/// `encrypt_password` is passed to the child only via the `SYNC_ENCRYPT_PASS`
/// env var, never a CLI arg, so it doesn't show up in a process listing.
///
/// Returns a `job_key` synchronously (spawning happens on a background
/// thread) so the UI can create the job's table row immediately, before
/// the first `sync-event` arrives — every event emitted for this job
/// carries the same `job_key` so the frontend can route it to that row.
#[tauri::command]
fn start_transfer(
    app: tauri::AppHandle,
    local: String,
    remote_fs: String,
    restore: bool,
    encrypt_password: String,
    counter: tauri::State<JobCounter>,
) -> u64 {
    let job_key = counter.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

    std::thread::spawn(move || {
        // Fetched fresh here (rather than taking `State<RunningJobs>` as a
        // param) because `State` borrows from the invocation and can't be
        // moved into a detached thread — `AppHandle` can.
        let jobs = app.state::<RunningJobs>();
        let bin = sync_cli_path();
        let mut cmd = Command::new(&bin);
        cmd.arg("backup").arg(&local).arg(&remote_fs);
        if restore {
            cmd.arg("--restore");
        }
        let child = cmd
            .env("SYNC_ENCRYPT_PASS", &encrypt_password)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();

        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                let _ = app.emit(
                    "sync-event",
                    json!({
                        "event": "error",
                        "job_key": job_key,
                        "job_id": null,
                        "message": format!("failed to start sync-cli: {e}"),
                    }),
                );
                return;
            }
        };

        let stdout = child.stdout.take();
        jobs.0.lock().unwrap().insert(job_key, child);

        if let Some(stdout) = stdout {
            for line in std::io::BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(mut event) = serde_json::from_str::<Value>(&line) {
                    if let Some(obj) = event.as_object_mut() {
                        obj.insert("job_key".into(), json!(job_key));
                    }
                    let _ = app.emit("sync-event", event);
                }
            }
        }

        // `cancel_transfer` may already have removed (and killed) this
        // entry — only wait on it if it's still ours to clean up.
        if let Some(mut child) = jobs.0.lock().unwrap().remove(&job_key) {
            let _ = child.wait();
        }
    });

    job_key
}

/// Kills a running transfer's `sync-cli` process. Emits a synthetic
/// `completed` event (`success: false`) since a killed process never
/// gets to print its own `Completed`/`Error` line — the UI otherwise has
/// no way to know the row should stop showing "running".
#[tauri::command]
fn cancel_transfer(app: tauri::AppHandle, job_key: u64, jobs: tauri::State<RunningJobs>) -> Result<(), String> {
    let mut child = jobs
        .0
        .lock()
        .unwrap()
        .remove(&job_key)
        .ok_or("job not found or already finished")?;
    child.kill().map_err(|e| format!("failed to cancel: {e}"))?;
    let _ = app.emit(
        "sync-event",
        json!({
            "event": "completed",
            "job_key": job_key,
            "job_id": null,
            "success": false,
            "cancelled": true,
            "duration_secs": 0,
        }),
    );
    Ok(())
}

fn main() {
    let bin = sync_cli_path();
    if !bin.exists() {
        eprintln!(
            "warning: sync-cli binary not found at {} — build it first \
             (cd ../sync-cli && cargo build), or set SYNC_CLI_PATH",
            bin.display()
        );
    }

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(JobCounter(std::sync::atomic::AtomicU64::new(1)))
        .manage(RunningJobs(std::sync::Mutex::new(std::collections::HashMap::new())));

    #[cfg(windows)]
    let builder = builder.manage(MountState(std::sync::Mutex::new(None)));

    builder
        .invoke_handler(tauri::generate_handler![
            list_remotes,
            create_remote,
            delete_remote,
            start_transfer,
            cancel_transfer,
            browse_remote,
            create_vault,
            mount_supported,
            mount_vault,
            unmount_vault
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod smoke_test {
    use super::create_vault;

    #[test]
    fn create_vault_produces_expected_layout() {
        let dir = std::env::temp_dir().join(format!("sync-tauri-vault-smoke-{}", std::process::id()));
        let path = dir.to_string_lossy().to_string();

        create_vault(path.clone(), "correct horse battery staple".into()).unwrap();

        assert!(dir.join("mk.ncryptor").exists());
        assert!(dir.join("vault.ncryptor").exists());
        assert!(dir.join("d").is_dir());

        // Re-creating at the same path must fail, not silently overwrite.
        assert!(create_vault(path, "different".into()).is_err());

        std::fs::remove_dir_all(&dir).ok();
    }
}

/// Exercises the real `vault-mount.exe` (Dokan) engine end to end — only
/// runs where it's actually spawnable (see
/// `mount::vault_mount_exe_path`'s fallback chain) and where the Dokan
/// driver is installed. Mounts a real drive letter on this machine for
/// the duration of the test; `MountHandle::drop` kills the child (and
/// releases the volume) even if an assertion panics partway through.
///
/// `#[ignore]`d by default — not every dev machine has the Dokan driver
/// installed, and this mounts a real drive letter as a side effect, so
/// it shouldn't run unattended in CI. Run explicitly with
/// `cargo test -- --ignored` on a machine with Dokan set up (this one:
/// `Dokan2` service was already installed and running, no setup needed).
#[cfg(all(test, windows))]
mod mount_smoke_test {
    use super::{create_vault, hash_password, mount};

    #[test]
    #[ignore]
    fn mount_and_unmount_real_drive() {
        let dir = std::env::temp_dir()
            .join(format!("sync-tauri-vault-mount-smoke-{}", std::process::id()));
        let vault_path = dir.to_string_lossy().to_string();
        let passphrase = "correct horse battery staple";

        create_vault(vault_path.clone(), passphrase.into()).unwrap();

        let drive_letter =
            mount::next_available_drive_letter(&[]).expect("no free drive letter");
        let hashed = hash_password(passphrase);
        let mut handle = mount::mount_vault(&vault_path, &drive_letter, &hashed)
            .expect("failed to spawn vault-mount.exe");

        // Drain stdout/stderr in the background so the child never blocks
        // on a full pipe buffer, and so a failure has a reason attached.
        use std::io::BufRead;
        let stdout_lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let stderr_lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        if let Some(out) = handle.take_stdout() {
            let buf = stdout_lines.clone();
            std::thread::spawn(move || {
                for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                    buf.lock().unwrap().push(line);
                }
            });
        }
        if let Some(err) = handle.take_stderr() {
            let buf = stderr_lines.clone();
            std::thread::spawn(move || {
                for line in std::io::BufReader::new(err).lines().map_while(Result::ok) {
                    buf.lock().unwrap().push(line);
                }
            });
        }

        let mount_root = std::path::PathBuf::from(format!("{drive_letter}\\"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let mut appeared = false;
        while std::time::Instant::now() < deadline {
            if !handle.is_running() {
                break;
            }
            if mount_root.exists() {
                appeared = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }

        if !appeared {
            let out = stdout_lines.lock().unwrap().join("\n");
            let err = stderr_lines.lock().unwrap().join("\n");
            panic!(
                "drive {drive_letter} never appeared (still running: {}); stdout:\n{out}\nstderr:\n{err}",
                handle.is_running()
            );
        }

        assert!(
            std::fs::read_dir(&mount_root).is_ok(),
            "mounted drive contents not readable"
        );

        mount::unmount_drive(handle).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }
}
