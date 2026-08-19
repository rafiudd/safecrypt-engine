//! Remote inspection and configuration (requirements §FR1).

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Value, json};

use crate::client::RcloneClient;
use crate::error::RcloneError;

/// One entry from a `browse()` listing — a file or subfolder.
#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub name: String,
    pub path: String,
    pub size: i64,
    pub is_dir: bool,
    pub mod_time: Option<String>,
}

/// Creates a new remote in `safesync.conf` (`config/create`). `params` are
/// the backend-specific config fields (e.g. `host`/`user`/`pass` for
/// `sftp`, `token` for OAuth backends like `dropbox` — obtained
/// out-of-band via `rclone authorize <type>`, since this client has no
/// in-app OAuth browser flow). `nonInteractive: true` makes rclone fail
/// fast instead of trying to prompt on a stdin nothing reads from;
/// `obscure: true` lets rclone obscure whichever fields the backend marks
/// as a password (e.g. `pass`), same as `rclone config` would.
pub fn create(
    client: &RcloneClient,
    name: &str,
    remote_type: &str,
    params: &BTreeMap<String, String>,
) -> Result<(), RcloneError> {
    client.rpc(
        "config/create",
        &json!({
            "name": name,
            "type": remote_type,
            "parameters": params,
            "opt": { "obscure": true, "nonInteractive": true },
        }),
    )?;
    Ok(())
}

/// Removes a configured remote (`config/delete`).
pub fn delete(client: &RcloneClient, name: &str) -> Result<(), RcloneError> {
    client.rpc("config/delete", &json!({ "name": name }))?;
    Ok(())
}

/// Lists configured remote names from `safesync.conf` (`config/listremotes`).
pub fn list(client: &RcloneClient) -> Result<Vec<String>, RcloneError> {
    let result = client.rpc("config/listremotes", &json!({}))?;
    let remotes = result
        .get("remotes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    Ok(remotes)
}

/// Fetches quota/usage info for a named remote (`operations/about`).
///
/// `name` is the bare remote name from `config/listremotes` (no trailing
/// `:`) — this function appends it.
pub fn about(client: &RcloneClient, name: &str) -> Result<Value, RcloneError> {
    client.rpc("operations/about", &json!({ "fs": format!("{name}:") }))
}

/// Lists the immediate contents of `fs_path` (e.g. `"mydropbox:some/folder"`,
/// or `"mydropbox:"` for the remote's root) — one level deep, not recursive,
/// matching a typical file-explorer view (requirements: browsing cloud
/// storage without needing a local drive/mount).
pub fn browse(client: &RcloneClient, fs_path: &str) -> Result<Vec<Entry>, RcloneError> {
    let result = client.rpc("operations/list", &json!({ "fs": fs_path, "remote": "" }))?;
    let items = result
        .get("list")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    Ok(items
        .iter()
        .filter_map(|item| {
            Some(Entry {
                name: item.get("Name")?.as_str()?.to_string(),
                path: item.get("Path")?.as_str()?.to_string(),
                size: item.get("Size").and_then(Value::as_i64).unwrap_or(0),
                is_dir: item.get("IsDir").and_then(Value::as_bool).unwrap_or(false),
                mod_time: item
                    .get("ModTime")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            })
        })
        .collect())
}