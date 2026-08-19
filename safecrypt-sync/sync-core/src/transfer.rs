//! Backup/sync transfers, blocking and async-with-progress (requirements
//! §FR2, §FR4).
//!
//! Vault folders are copied as opaque byte trees — no Cryptomator/vault-
//! format-aware logic (requirements §FR2.3 / plan §8).

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::client::RcloneClient;
use crate::crypto::EncryptionKeys;
use crate::error::RcloneError;
use crate::progress::{JobId, ProgressEvent};

/// Default interval between `job/status` + `core/stats` polls while a
/// transfer is running. Bounded per requirements §FR4.4: frequent enough to
/// feel live, not so frequent it busy-loops on RPC calls.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Shallow-merges `other`'s top-level keys into `target` (both must be
/// JSON objects) — used to layer `checksum_config()`'s `_config` key onto
/// an RPC params object without hand-writing the merge at each call site.
fn merge_json(target: &mut serde_json::Value, other: serde_json::Value) {
    if let (Some(target), serde_json::Value::Object(other)) =
        (target.as_object_mut(), other)
    {
        target.extend(other);
    }
}

/// `sync/copy`'s per-call config override: compares files by hash instead
/// of rclone's default size+modtime, using whichever hash the destination
/// already exposes as metadata (S3 ETag, Dropbox content hash, Drive's
/// md5Checksum, etc.) — no download needed to compare. Costs a local hash
/// computation per file on every run — that trade-off is exactly why this
/// is a per-call toggle rather than always-on, so callers can A/B it (see
/// `sync-cli backup --checksum`/`benchmark.sh`) instead of taking the cost
/// unconditionally.
fn checksum_config() -> serde_json::Value {
    json!({ "_config": { "CheckSum": true } })
}

/// Runs `sync/copy` from `src_fs` to `dst_fs` and blocks until it completes.
/// Used by Phase 3 (`backup`/`sync` before progress streaming exists).
pub fn copy_blocking(
    client: &RcloneClient,
    src_fs: &str,
    dst_fs: &str,
    use_checksum: bool,
) -> Result<(), RcloneError> {
    let mut params = json!({ "srcFs": src_fs, "dstFs": dst_fs });
    if use_checksum {
        merge_json(&mut params, checksum_config());
    }
    client.rpc("sync/copy", &params)?;
    Ok(())
}

/// Starts `sync/copy` as an async job (`_async: true`) and returns its job
/// ID immediately, without waiting for completion.
fn start_copy_async(
    client: &RcloneClient,
    src_fs: &str,
    dst_fs: &str,
    use_checksum: bool,
) -> Result<JobId, RcloneError> {
    let mut params = json!({ "srcFs": src_fs, "dstFs": dst_fs, "_async": true });
    if use_checksum {
        merge_json(&mut params, checksum_config());
    }
    let result = client.rpc("sync/copy", &params)?;
    result
        .get("jobid")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| RcloneError::InvalidResponse {
            method: "sync/copy".to_string(),
            source: serde::de::Error::custom("response missing integer \"jobid\""),
        })
}

struct JobStatus {
    finished: bool,
    success: bool,
    error: String,
}

fn poll_job_status(client: &RcloneClient, job_id: JobId) -> Result<JobStatus, RcloneError> {
    let result = client.rpc("job/status", &json!({ "jobid": job_id }))?;
    Ok(JobStatus {
        finished: result
            .get("finished")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        success: result
            .get("success")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        error: result
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
    })
}

struct CoreStats {
    bytes: i64,
    total_bytes: i64,
    speed: f64,
    eta: Option<i64>,
    current_file: Option<String>,
}

/// Pulls live transfer numbers scoped to a single job's stats group, so
/// concurrent jobs don't bleed into each other's progress numbers.
fn poll_core_stats(client: &RcloneClient, job_id: JobId) -> Result<CoreStats, RcloneError> {
    let group = format!("job/{job_id}");
    let result = client.rpc("core/stats", &json!({ "group": group }))?;

    let current_file = result
        .get("transferring")
        .and_then(serde_json::Value::as_array)
        .and_then(|xs| xs.first())
        .and_then(|x| x.get("name"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);

    Ok(CoreStats {
        bytes: result
            .get("bytes")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0),
        total_bytes: result
            .get("totalBytes")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0),
        speed: result
            .get("speed")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0),
        eta: result.get("eta").and_then(serde_json::Value::as_i64),
        current_file,
    })
}

/// Runs `sync/copy` from `src_fs` to `dst_fs` as an async job, polling for
/// progress and invoking `on_event` for each [`ProgressEvent`] as it happens
/// (`started` once, `progress` repeatedly, then exactly one of
/// `completed`/`error`).
///
/// Returns `Ok(true)` on success, `Ok(false)` on a clean job failure (already
/// reported via an `error` event) — `Err` is reserved for RPC-layer failures
/// that prevented the job from running at all.
pub fn copy_with_progress(
    client: &RcloneClient,
    src_fs: &str,
    dst_fs: &str,
    poll_interval: Duration,
    use_checksum: bool,
    mut on_event: impl FnMut(ProgressEvent),
) -> Result<bool, RcloneError> {
    let job_id = start_copy_async(client, src_fs, dst_fs, use_checksum)?;
    on_event(ProgressEvent::Started {
        job_id,
        src: src_fs.to_string(),
        dst: dst_fs.to_string(),
    });

    let start = Instant::now();
    let status = poll_until_finished(client, job_id, poll_interval, |ev| on_event(ev))?;
    let duration_secs = start.elapsed().as_secs_f64();
    if status.success {
        on_event(ProgressEvent::Completed {
            job_id,
            success: true,
            duration_secs,
        });
        Ok(true)
    } else {
        on_event(ProgressEvent::Error {
            job_id: Some(job_id),
            message: status.error,
        });
        Ok(false)
    }
}

/// Sleeps/polls `job_id` until `job/status` reports it finished, emitting a
/// `Progress` event each tick. Returns the terminal status without emitting
/// `Completed`/`Error` itself — callers with extra post-copy work (e.g.
/// [`backup_with_progress`]'s decrypt step) decide what to emit once that
/// work has also succeeded or failed.
fn poll_until_finished(
    client: &RcloneClient,
    job_id: JobId,
    poll_interval: Duration,
    mut on_progress: impl FnMut(ProgressEvent),
) -> Result<JobStatus, RcloneError> {
    loop {
        thread::sleep(poll_interval);

        let stats = poll_core_stats(client, job_id)?;
        on_progress(ProgressEvent::Progress {
            job_id,
            bytes_done: stats.bytes,
            bytes_total: stats.total_bytes,
            speed_bps: stats.speed,
            eta_secs: stats.eta,
            current_file: stats.current_file,
        });

        let status = poll_job_status(client, job_id)?;
        if status.finished {
            return Ok(status);
        }
    }
}

/// A staging directory under the OS temp dir, deleted on drop regardless
/// of how the transfer ends — [`backup_with_progress`] always stages the
/// encrypted (backup) or still-encrypted (restore) side of the copy here,
/// never the real local path directly, so a mid-transfer failure can't
/// leave partially-encrypted files mixed into the caller's own folder.
struct TempStagingDir(std::path::PathBuf);

impl TempStagingDir {
    fn new(label: &str) -> Result<Self, RcloneError> {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "safecrypt-sync-{label}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)
            .map_err(|e| RcloneError::Local(format!("create staging dir {}: {e}", dir.display())))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempStagingDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Like [`copy_with_progress`], but every file is encrypted (backup) or
/// decrypted (restore) with `keys` on the local side of the transfer —
/// see the `crypto` module doc. `local_path` is always the real local
/// filesystem path and `remote_fs` the real rclone remote spec
/// (`remote:path`), regardless of direction; `restore` picks which way
/// bytes actually flow.
///
/// Note this defeats rclone's unchanged-file skip (`--checksum` or its
/// size+modtime default): every file is re-encrypted with a fresh random
/// GCM nonce on every run (see `header_gcm.rs`), so the staged ciphertext
/// never matches a previous run's even when the plaintext didn't change —
/// every backup re-uploads everything, not just what changed.
#[allow(clippy::too_many_arguments)]
pub fn backup_with_progress(
    client: &RcloneClient,
    local_path: &Path,
    remote_fs: &str,
    restore: bool,
    poll_interval: Duration,
    use_checksum: bool,
    keys: &EncryptionKeys,
    mut on_event: impl FnMut(ProgressEvent),
) -> Result<bool, RcloneError> {
    let start = Instant::now();
    let local_str = local_path.to_string_lossy().to_string();

    if restore {
        let staging = TempStagingDir::new("restore")?;
        let staging_str = staging.path().to_string_lossy().to_string();

        let job_id = start_copy_async(client, remote_fs, &staging_str, use_checksum)?;
        on_event(ProgressEvent::Started {
            job_id,
            src: remote_fs.to_string(),
            dst: local_str,
        });

        let status = poll_until_finished(client, job_id, poll_interval, |ev| on_event(ev))?;
        if !status.success {
            on_event(ProgressEvent::Error {
                job_id: Some(job_id),
                message: status.error,
            });
            return Ok(false);
        }

        if let Err(message) = crate::crypto::decrypt_tree(staging.path(), local_path, keys) {
            on_event(ProgressEvent::Error {
                job_id: Some(job_id),
                message,
            });
            return Ok(false);
        }

        on_event(ProgressEvent::Completed {
            job_id,
            success: true,
            duration_secs: start.elapsed().as_secs_f64(),
        });
        Ok(true)
    } else {
        let staging = TempStagingDir::new("backup")?;

        if let Err(message) = crate::crypto::encrypt_tree(local_path, staging.path(), keys) {
            on_event(ProgressEvent::Error {
                job_id: None,
                message,
            });
            return Ok(false);
        }
        let staging_str = staging.path().to_string_lossy().to_string();

        let job_id = start_copy_async(client, &staging_str, remote_fs, use_checksum)?;
        on_event(ProgressEvent::Started {
            job_id,
            src: local_str,
            dst: remote_fs.to_string(),
        });

        let status = poll_until_finished(client, job_id, poll_interval, |ev| on_event(ev))?;
        if status.success {
            on_event(ProgressEvent::Completed {
                job_id,
                success: true,
                duration_secs: start.elapsed().as_secs_f64(),
            });
            Ok(true)
        } else {
            on_event(ProgressEvent::Error {
                job_id: Some(job_id),
                message: status.error,
            });
            Ok(false)
        }
    }
}

/// One-shot poll of an existing job's status — for `sync-cli status
/// <job-id>` (requirements §FR4.3), not for driving a transfer loop.
pub fn status_once(client: &RcloneClient, job_id: JobId) -> Result<serde_json::Value, RcloneError> {
    client.rpc("job/status", &json!({ "jobid": job_id }))
}