//! JSON Lines stdout helpers — every `sync-cli` subcommand prints one JSON
//! object per line so a future UI (§6/§FR3 of the CLI plan) can just parse
//! stdout, no custom text scraping.

use serde::Serialize;
use serde_json::json;

/// Serializes `value` as a single JSON object and prints it as one line.
pub fn print_jsonl<T: Serialize>(value: &T) {
    println!(
        "{}",
        serde_json::to_string(value).expect("value is always serializable")
    );
}

/// Prints a structured error event, matching the shape of
/// [`sync_core::ProgressEvent::Error`] so error handling looks the same
/// whether it came from a job or a top-level RPC failure.
pub fn print_error(message: impl std::fmt::Display) {
    print_jsonl(&json!({ "event": "error", "job_id": null, "message": message.to_string() }));
}
