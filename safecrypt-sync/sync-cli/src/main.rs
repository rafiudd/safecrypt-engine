//! Thin CLI over `sync-core` — no logic beyond argument parsing and
//! JSONL formatting lives here (requirements §NFR1, plan §6).

mod output;

use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::json;
use sync_core::{RcloneClient, RcloneError};

#[derive(Parser)]
#[command(name = "sync-cli")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inspect configured remotes.
    Remotes {
        #[command(subcommand)]
        action: RemotesAction,
    },
    /// Copy `local_path` to `remote_path` (e.g. `mydropbox:backup`), streaming
    /// JSONL progress until the transfer completes. Every file is
    /// AES-256-GCM encrypted on the way out (decrypted on the way back
    /// with `--restore`) using a key derived from `SYNC_ENCRYPT_PASS` —
    /// see `sync_core::crypto`. That env var must be set regardless of
    /// direction.
    Backup {
        local_path: String,
        remote_path: String,
        /// Copy `remote_path` → `local_path` instead of the default
        /// `local_path` → `remote_path`. `local_path`/`remote_path` always
        /// mean the same paths either way — this only flips which way
        /// bytes flow.
        #[arg(long)]
        restore: bool,
        /// Compare files by hash (against the destination's stored
        /// metadata hash) instead of rclone's default size+modtime. More
        /// accurate (catches content changes a modtime touch would hide,
        /// and vice versa), but recomputes the local hash every run — set
        /// `--checksum false` to A/B against the default. Moot in
        /// practice here: every file is re-encrypted with a fresh random
        /// nonce each run, so ciphertext never matches a prior run's
        /// regardless of this flag — see `backup_with_progress`'s doc.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        checksum: bool,
    },
    /// One-shot poll of an existing job's status.
    Status { job_id: i64 },
}

#[derive(Subcommand)]
enum RemotesAction {
    /// Wraps `config/listremotes`.
    List,
    /// Wraps `operations/about`; `name` is the bare remote name, no trailing `:`.
    About { name: String },
    /// Lists the immediate contents of a remote path (one level, not
    /// recursive) — wraps `operations/list`. `fs_path` is e.g.
    /// `mydropbox:` for the root or `mydropbox:some/folder`.
    Browse { fs_path: String },
    /// Wraps `config/create`. Repeat `--param key=value` for each
    /// backend-specific field (e.g. `--param host=... --param user=...`).
    Create {
        name: String,
        /// Backend type, e.g. `local`, `sftp`, `s3`, `dropbox`.
        remote_type: String,
        #[arg(long = "param", value_parser = parse_key_val)]
        params: Vec<(String, String)>,
    },
    /// Wraps `config/delete`.
    Delete { name: String },
}

fn parse_key_val(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .ok_or_else(|| format!("expected key=value, got `{s}`"))
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            output::print_error(err);
            ExitCode::FAILURE
        }
    }
}

/// Returns `Ok(true)` on success, `Ok(false)` on a clean failure already
/// reported via a JSONL error event — `Err` for anything that prevented the
/// command from running at all (also reported, by `main`, as a JSONL error).
fn run(cli: Cli) -> Result<bool, RcloneError> {
    let client = RcloneClient::new()?;

    match cli.command {
        Command::Remotes { action: RemotesAction::List } => {
            for remote in sync_core::remotes::list(&client)? {
                output::print_jsonl(&json!({ "remote": remote }));
            }
            Ok(true)
        }
        Command::Remotes { action: RemotesAction::About { name } } => {
            let about = sync_core::remotes::about(&client, &name)?;
            output::print_jsonl(&json!({ "remote": name, "about": about }));
            Ok(true)
        }
        Command::Remotes { action: RemotesAction::Browse { fs_path } } => {
            for entry in sync_core::remotes::browse(&client, &fs_path)? {
                output::print_jsonl(&entry);
            }
            Ok(true)
        }
        Command::Remotes { action: RemotesAction::Create { name, remote_type, params } } => {
            let params = params.into_iter().collect();
            sync_core::remotes::create(&client, &name, &remote_type, &params)?;
            output::print_jsonl(&json!({ "created": name }));
            Ok(true)
        }
        Command::Remotes { action: RemotesAction::Delete { name } } => {
            sync_core::remotes::delete(&client, &name)?;
            output::print_jsonl(&json!({ "deleted": name }));
            Ok(true)
        }
        Command::Backup { local_path, remote_path, restore, checksum } => {
            let keys = sync_core::crypto::keys_from_env().map_err(RcloneError::Local)?;
            sync_core::transfer::backup_with_progress(
                &client,
                Path::new(&local_path),
                &remote_path,
                restore,
                sync_core::transfer::DEFAULT_POLL_INTERVAL,
                checksum,
                &keys,
                |event| output::print_jsonl(&event),
            )
        }
        Command::Status { job_id } => {
            let status = sync_core::transfer::status_once(&client, job_id)?;
            output::print_jsonl(&status);
            Ok(true)
        }
    }
}
