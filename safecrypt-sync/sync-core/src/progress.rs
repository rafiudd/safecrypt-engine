//! JSON Lines progress/status event model (requirements §FR3).
//!
//! `sync-cli` serializes one [`ProgressEvent`] per line to stdout. The
//! schema is illustrative until Phase 4 locks it against real `core/stats`
//! output (see `docs/SYNC_ENGINE_CLI_PLAN.md` §5) — treat it as a versioned
//! interface once a UI depends on it.

use serde::Serialize;

pub type JobId = i64;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProgressEvent {
    Started {
        job_id: JobId,
        src: String,
        dst: String,
    },
    Progress {
        job_id: JobId,
        bytes_done: i64,
        bytes_total: i64,
        speed_bps: f64,
        eta_secs: Option<i64>,
        current_file: Option<String>,
    },
    Completed {
        job_id: JobId,
        success: bool,
        duration_secs: f64,
    },
    Error {
        job_id: Option<JobId>,
        message: String,
    },
}

impl ProgressEvent {
    /// Serializes as a single JSON Lines record (no trailing newline).
    pub fn to_jsonl(&self) -> String {
        serde_json::to_string(self).expect("ProgressEvent is always serializable")
    }
}