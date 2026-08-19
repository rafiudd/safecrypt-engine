//! Records which SafeConsole server a vault was registered under, plus
//! (once uploaded) its password-recovery blobs — inside the vault
//! directory itself, one JSON sidecar. `connect_url`/`device_id` aren't
//! secret; `mpwd_blob`/`mpwd_blob_passwd` are (`mpwd_blob_passwd` is the
//! AES-encrypted vault password itself — see `recovery.rs`'s
//! `redeem_response_code`), which is why those two specifically get
//! DPAPI-wrapped when this file is mirrored into the registry (see
//! `vault_registry.rs`'s `backup_files`) — the file on disk still carries
//! them as plain base64 like everything else here, since (like
//! `mk.scm`/`vault.scm`) it has to stay readable by any user/machine on a
//! network-shared vault; DPAPI only ever protects the *registry* copy.
//!
//! This vault format already carries its own wrapped master key on disk
//! (`mk.scm`, see `vault.rs`), unlike some other DataLocker products
//! where the key lives in a separate app-local database — so restoring
//! a vault on a new machine (or after a reinstall) is just "point the
//! app at this folder + enter the password," no separate key-export
//! file needed. The one thing that folder alone doesn't carry is which
//! server to reconnect to for policy/recovery/forgot-password — this
//! file fills that one gap, so a restored vault doesn't have to ask the
//! user to re-paste the connection link.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::Path;

const FILENAME: &str = "server.scm";
// Same rename story as mk.scm/vault.scm — vaults created before this
// still have `safeconsole_server.json` on disk; `load` reads that name
// back for vaults that already exist. New/re-written vaults never write
// the legacy name again.
const FILENAME_LEGACY: &str = "safeconsole_server.json";

// Recovery blobs used to live in their own files — `recovery.blob`/
// `recovery_password.blob` — before they were folded into server.scm.
// `load_recovery_blobs` in recovery.rs falls back to these for vaults
// that still have them.
pub const RECOVERY_BLOB_FILENAME_LEGACY: &str = "recovery.blob";
pub const PASSWORD_BLOB_FILENAME_LEGACY: &str = "recovery_password.blob";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerInfo {
    pub connect_url: String,
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpwd_blob: Option<String>, // base64
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpwd_blob_passwd: Option<String>, // base64
    /// Unix epoch seconds of the last `save_recovery_blobs` call — not
    /// sensitive (just a timestamp), stored plain even in the registry
    /// mirror.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpwd_modified: Option<u64>,
}

fn write(vault_root: &Path, info: &ServerInfo) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(info).map_err(|e| format!("serialize server info: {e}"))?;
    std::fs::write(vault_root.join(FILENAME), json).map_err(|e| format!("write {FILENAME}: {e}"))
}

pub fn save(vault_root: &Path, connect_url: &str, device_id: &str) -> Result<(), String> {
    // Preserve any recovery blobs a prior save already recorded — this is
    // called again on every re-registration, and shouldn't blank out an
    // existing recovery code.
    let mut info = load(vault_root).unwrap_or_default();
    info.connect_url = connect_url.to_string();
    info.device_id = device_id.to_string();
    write(vault_root, &info)
}

/// Merges in the recovery blobs (base64-encoding the raw bytes) alongside
/// whatever `connect_url`/`device_id` this vault already has on file.
pub fn save_recovery_blobs(vault_root: &Path, mpwd_blob: &[u8], mpwd_blob_passwd: &[u8]) -> Result<(), String> {
    let mut info = load(vault_root).unwrap_or_default();
    info.mpwd_blob = Some(STANDARD.encode(mpwd_blob));
    info.mpwd_blob_passwd = Some(STANDARD.encode(mpwd_blob_passwd));
    info.mpwd_modified = Some(chrono::Utc::now().timestamp() as u64);
    write(vault_root, &info)
}

pub fn load(vault_root: &Path) -> Option<ServerInfo> {
    let current = vault_root.join(FILENAME);
    let path = if current.exists() { current } else { vault_root.join(FILENAME_LEGACY) };
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}
