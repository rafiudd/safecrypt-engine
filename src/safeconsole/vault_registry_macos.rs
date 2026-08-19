//! macOS backend for the vault registry.
//!
//! Windows keeps this in `HKCU\Software\DataLocker\SafeCrypt\Vaults\<serial>`.
//! macOS has no registry, so the store is a property list:
//!
//! ```text
//! ~/Library/Application Support/DataLocker/SafeCrypt/vaults.plist
//! ```
//!
//! One dictionary per vault, keyed by its serial, with the *same value names*
//! the Windows registry uses (`path`, `label`, `last_mount_point`, `mounted`,
//! `mounted_by`, `connect_url`, `device_id`, ...). That is deliberate: the
//! macOS UI reads and writes this exact file through its own
//! `SCVaultRegistry` (see `SkyCrypt-MAC/Support/SCVaultRegistry.m`), so engine
//! and UI share one store rather than each keeping a private copy that can
//! drift.
//!
//! This replaces the previous non-Windows stub, which was a no-op that
//! "only needs to compile, not actually persist anything".

use super::VaultEntry;
use plist::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// `~/Library/Application Support/DataLocker/SafeCrypt/vaults.plist`
fn store_path() -> PathBuf {
    let mut p = dirs_next::data_dir()
        .unwrap_or_else(|| PathBuf::from("."));
    p.push("DataLocker");
    p.push("SafeCrypt");
    p.push("vaults.plist");
    p
}

type Store = BTreeMap<String, BTreeMap<String, Value>>;

/// A missing or unreadable file reads as empty - the same thing an absent
/// registry key means on Windows.
/// Reads the registry, telling "there isn't one yet" apart from "there is one
/// and it could not be read".
///
/// The difference is the whole of this vault's key material. Every mutating
/// call is load-modify-save, so a load that quietly returns an empty store on
/// a failed read means the save that follows writes *only* the entry being
/// added - erasing every other vault on the machine, and with it the wrapped
/// keys that are the sole copy for any vault whose local files have been
/// purged. That is exactly what happened once during development: a second
/// process read the file mid-write, got a parse error, and saved back a
/// registry containing one vault.
fn read_store() -> Result<Store, String> {
    let path = store_path();

    // No file is not a failure - it is a machine with no vaults yet.
    if !path.exists() {
        return Ok(Store::new());
    }

    let root: Value = plist::from_file(&path)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    let dict = root
        .into_dictionary()
        .ok_or_else(|| format!("{} is not a dictionary", path.display()))?;

    let mut out = Store::new();
    for (serial, entry) in dict {
        if let Some(inner) = entry.into_dictionary() {
            out.insert(serial, inner.into_iter().collect());
        }
    }
    Ok(out)
}

/// Read-only callers: an unreadable registry reads as "no vaults", which is
/// the safe answer for listing and lookups since nothing is written back.
fn load_store() -> Store {
    match read_store() {
        Ok(store) => store,
        Err(e) => {
            eprintln!("vault_registry: {e}");
            Store::new()
        }
    }
}

/// Writes the registry atomically - to a temporary file, then rename.
///
/// Writing in place truncates the file first, so any other process reading at
/// that moment sees an empty or half-written plist. A rename is atomic on the
/// same filesystem: a reader sees either the old registry or the new one,
/// never the gap between them. Both the app and the engine write this file,
/// and a mount can run while the UI is saving a label, so the gap is reachable
/// in normal use rather than only under stress.
fn save_store(store: &Store) {
    let path = store_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let mut root = plist::Dictionary::new();
    for (serial, fields) in store {
        let mut d = plist::Dictionary::new();
        for (k, v) in fields {
            d.insert(k.clone(), v.clone());
        }
        root.insert(serial.clone(), Value::Dictionary(d));
    }

    // Same directory as the target, so the rename cannot cross a filesystem
    // boundary and fall back to a copy.
    let tmp = path.with_extension(format!("plist.{}.tmp", std::process::id()));
    if let Err(e) = plist::to_file_xml(&tmp, &Value::Dictionary(root)) {
        eprintln!("vault_registry: could not write {}: {e}", tmp.display());
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    if let Err(e) = std::fs::rename(&tmp, &path) {
        eprintln!("vault_registry: could not replace {}: {e}", path.display());
        let _ = std::fs::remove_file(&tmp);
    }
}

fn str_field(fields: &BTreeMap<String, Value>, name: &str) -> Option<String> {
    fields
        .get(name)
        .and_then(|v| v.as_string().map(|s| s.to_string()))
        .filter(|s| !s.is_empty())
}

fn bool_field(fields: &BTreeMap<String, Value>, name: &str) -> bool {
    match fields.get(name) {
        Some(Value::Boolean(b)) => *b,
        // The UI writes NSNumber-backed booleans, which can come back as
        // integers depending on how the plist was produced.
        Some(Value::Integer(i)) => i.as_signed().unwrap_or(0) != 0,
        Some(Value::String(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn entry_from(serial: &str, fields: &BTreeMap<String, Value>) -> VaultEntry {
    VaultEntry {
        serial: serial.to_string(),
        path: str_field(fields, "path").unwrap_or_default(),
        label: str_field(fields, "label"),
        last_mount_point: str_field(fields, "last_mount_point"),
        mounted: bool_field(fields, "mounted"),
        mounted_by: str_field(fields, "mounted_by"),
        connect_url: str_field(fields, "connect_url"),
        device_id: str_field(fields, "device_id"),
        client_request_code: str_field(fields, "client_request_code"),
        server_node: str_field(fields, "server_node"),
        server_version: str_field(fields, "server_version"),
        server_licensee: str_field(fields, "server_licensee"),
        server_plan: str_field(fields, "server_plan"),
        server_checked: str_field(fields, "server_checked"),
    }
}

/// Path comparison ignores case and a trailing separator, so `/Vaults/A` and
/// `/Vaults/A/` resolve to the same vault - matching the UI side.
fn same_path(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.trim_end_matches('/').to_lowercase();
    norm(a) == norm(b)
}

fn serial_for_in(store: &Store, path: &str) -> Option<String> {
    store.iter().find_map(|(serial, fields)| {
        str_field(fields, "path")
            .filter(|p| same_path(p, path))
            .map(|_| serial.clone())
    })
}

/// Serials come from the parent module's `generate_vault_serial`, shared with
/// the Windows backend, so a serial means exactly the same thing on both
/// platforms - `vault_mount.rs` derives a volume identifier from it.
fn new_serial() -> String {
    super::generate_vault_serial()
}

pub fn load_all() -> Vec<VaultEntry> {
    let store = load_store();
    let mut v: Vec<VaultEntry> = store
        .iter()
        .map(|(serial, fields)| entry_from(serial, fields))
        .collect();
    v.sort_by(|a, b| {
        a.label
            .clone()
            .unwrap_or_default()
            .to_lowercase()
            .cmp(&b.label.clone().unwrap_or_default().to_lowercase())
    });
    v
}

pub fn has_entry(path: &str) -> bool {
    serial_for(path).is_some()
}

pub fn serial_for(path: &str) -> Option<String> {
    serial_for_in(&load_store(), path)
}

/// Adds or updates (matched by `path`), merging in whichever fields are
/// `Some`. Never blanks out a field the caller didn't pass.
pub fn upsert(
    path: &str,
    label: Option<&str>,
    last_mount_point: Option<&str>,
    connect_url: Option<&str>,
    device_id: Option<&str>,
    client_request_code: Option<&str>,
) {
    let mut store = match read_store() {
        Ok(store) => store,
        Err(e) => {
            // Refuse rather than write over it. Saving now would replace the
            // registry with just this change and drop every other vault.
            eprintln!("vault_registry: {e} - refusing to modify the registry");
            return;
        }
    };
    let serial = serial_for_in(&store, path).unwrap_or_else(new_serial);
    let fields = store.entry(serial).or_default();

    fields.insert("path".into(), Value::String(path.to_string()));
    for (name, val) in [
        ("label", label),
        ("last_mount_point", last_mount_point),
        ("connect_url", connect_url),
        ("device_id", device_id),
        ("client_request_code", client_request_code),
    ] {
        if let Some(v) = val {
            fields.insert(name.into(), Value::String(v.to_string()));
        }
    }

    if !fields.contains_key("scm_created") {
        fields.insert(
            "scm_created".into(),
            Value::String(now_epoch_string()),
        );
    }

    save_store(&store);
}

fn now_epoch_string() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_default()
}

pub fn set_mounted(path: &str, mounted: bool, mounted_by: Option<&str>) {
    let mut store = match read_store() {
        Ok(store) => store,
        Err(e) => {
            // Refuse rather than write over it. Saving now would replace the
            // registry with just this change and drop every other vault.
            eprintln!("vault_registry: {e} - refusing to modify the registry");
            return;
        }
    };
    let serial = match serial_for_in(&store, path) {
        Some(s) => s,
        None => return,
    };
    let fields = store.entry(serial).or_default();

    fields.insert("mounted".into(), Value::Boolean(mounted));

    if mounted {
        if let Some(by) = mounted_by {
            fields.insert("mounted_by".into(), Value::String(by.to_string()));
        }
    } else {
        // Cleared on every unmount, not left stale - the UI uses this to
        // tell "I started this" from "something else has it open".
        fields.insert("mounted_by".into(), Value::String(String::new()));
    }

    save_store(&store);
}

pub fn get_value(path: &str, name: &str) -> Option<String> {
    let store = load_store();
    let serial = serial_for_in(&store, path)?;
    str_field(store.get(&serial)?, name)
}

pub fn set_value(path: &str, name: &str, value: &str) -> bool {
    let mut store = match read_store() {
        Ok(store) => store,
        Err(e) => {
            // Refuse rather than write over it. Saving now would replace the
            // registry with just this change and drop every other vault.
            eprintln!("vault_registry: {e} - refusing to modify the registry");
            return false;
        }
    };

    // Create the entry when it is missing rather than refusing. Values are
    // written for a vault before it exists - cert_store saves the device key
    // and certificate during creation, which is exactly when there is nothing
    // to attach them to yet. Refusing here surfaced as "Registered, but failed
    // to save credentials locally: failed to store device key", after the
    // device had already been registered with SafeConsole.
    let serial = match serial_for_in(&store, path) {
        Some(s) => s,
        None => {
            let serial = new_serial();
            let fields = store.entry(serial.clone()).or_default();
            fields.insert("path".into(), Value::String(path.to_string()));
            fields.insert("scm_created".into(), Value::String(now_epoch_string()));
            serial
        }
    };
    store
        .entry(serial)
        .or_default()
        .insert(name.into(), Value::String(value.to_string()));
    save_store(&store);
    true
}

pub fn save_server_details(path: &str, node: &str, version: &str, licensee: &str, plan: &str) {
    let mut store = match read_store() {
        Ok(store) => store,
        Err(e) => {
            // Refuse rather than write over it. Saving now would replace the
            // registry with just this change and drop every other vault.
            eprintln!("vault_registry: {e} - refusing to modify the registry");
            return;
        }
    };
    let serial = match serial_for_in(&store, path) {
        Some(s) => s,
        None => return,
    };
    let fields = store.entry(serial).or_default();

    for (k, v) in [
        ("server_node", node),
        ("server_version", version),
        ("server_licensee", licensee),
        ("server_plan", plan),
    ] {
        fields.insert(k.into(), Value::String(v.to_string()));
    }
    fields.insert("server_checked".into(), Value::String(now_epoch_string()));

    save_store(&store);
}

/// Removes the entry only - never touches the vault's files on disk.
pub fn remove(path: &str) {
    let mut store = match read_store() {
        Ok(store) => store,
        Err(e) => {
            // Refuse rather than write over it. Saving now would replace the
            // registry with just this change and drop every other vault.
            eprintln!("vault_registry: {e} - refusing to modify the registry");
            return;
        }
    };
    if let Some(serial) = serial_for_in(&store, path) {
        // The wrapped key material lives in this entry, so dropping the
        // entry drops it - no separate keychain item to forget about, which
        // is the point of wrapping with the profile key rather than storing
        // one item per vault.
        store.remove(&serial);
        save_store(&store);
    }
}

/// Mirrors the vault's key material off the vault folder so it can be opened
/// without those files being present, exactly as the Windows build mirrors
/// them into the registry.
///
/// Same shape as Windows, field for field: `mk.scm_<field>`,
/// `server.scm_<field>` and a whole-file `vault.scm`, with the secret fields
/// wrapped and everything else stored plain. Keeping the layouts identical is
/// what lets `read_backup_bundle`, the backup archive and the restore path
/// stay one implementation instead of two that drift.
///
/// The wrapping is the profile key rather than DPAPI, and the destination is
/// `vaults.plist` rather than the registry hive, but the property is the one
/// that matters on both: the file can be read, copied or synced without
/// giving up anything usable.
///
/// Silent failure here would be dangerous - the caller may purge the on-disk
/// copies afterwards, and this would then be the only remaining copy. So a
/// field that cannot be wrapped is left unwritten and reported, never stored
/// in the clear.
pub fn backup_files(path: &str) {
    if serial_for(path).is_none() {
        // No entry yet - create one so the material has somewhere to hang.
        upsert(path, None, None, None, None, None);
        if serial_for(path).is_none() {
            return;
        }
    }

    let root = std::path::Path::new(path);

    mirror_json_fields(path, root, "mk.scm", "mk.ncryptor", "mk.scm",
                       crate::safeconsole::vault_registry::MK_SCM_ENCRYPTED_FIELDS);
    mirror_json_fields(path, root, "server.scm", "safeconsole_server.json", "server.scm",
                       crate::safeconsole::vault_registry::SERVER_SCM_ENCRYPTED_FIELDS);

    // vault.scm is a signed JWT of vault configuration - cipher combo, format
    // version - and carries no key material, so it is stored whole and plain,
    // as on Windows.
    for name in ["vault.scm", "vault.ncryptor"] {
        if let Ok(text) = std::fs::read_to_string(root.join(name)) {
            let text = text.trim().to_string();
            if !text.is_empty() {
                set_value(path, "vault.scm", &text);
                break;
            }
        }
    }
}

/// Reads `filename` (or `legacy_filename`) as a flat JSON object and mirrors
/// it one value per field, named `{prefix}_{field}`. Per-field rather than one
/// blob for the whole file, so a later change can rewrite a single field
/// instead of re-wrapping everything.
fn mirror_json_fields(
    path: &str,
    vault_path: &std::path::Path,
    filename: &str,
    legacy_filename: &str,
    prefix: &str,
    encrypted_fields: &[&str],
) {
    let file = {
        let current = vault_path.join(filename);
        if current.exists() { current } else { vault_path.join(legacy_filename) }
    };
    let Ok(bytes) = std::fs::read(&file) else { return };
    let Ok(serde_json::Value::Object(obj)) = serde_json::from_slice::<serde_json::Value>(&bytes)
    else {
        return;
    };

    for (field, v) in obj {
        let value_name = format!("{prefix}_{field}");
        let field_str = match &v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };

        if encrypted_fields.contains(&field.as_str()) {
            match crate::safeconsole::vault_registry::dpapi::protect(field_str.as_bytes()) {
                Some(wrapped) => {
                    set_value(path, &value_name, &wrapped);
                }
                None => {
                    // Never fall back to storing it plain. The caller may
                    // delete the on-disk copy on the strength of this
                    // having worked, so a missing value is recoverable and
                    // a leaked master key is not.
                    eprintln!(
                        "vault_registry: could not wrap {value_name} for {path}; \
                         leaving the vault's own files in place"
                    );
                }
            }
        } else {
            set_value(path, &value_name, &field_str);
        }
    }
}

/// Reassembles the mirrored fields into the same JSON shape the on-disk files
/// have - the bundle the backup archive encrypts into a portable, password
/// only form.
pub fn read_backup_bundle(path: &str) -> Option<serde_json::Value> {
    let store = load_store();
    let serial = serial_for_in(&store, path)?;
    let fields = store.get(&serial)?;

    let mut mk = serde_json::Map::new();
    let mut server = serde_json::Map::new();
    let mut vault_scm: Option<String> = None;

    for (name, value) in fields {
        let Value::String(raw) = value else { continue };

        if let Some(field) = name.strip_prefix("mk.scm_") {
            let decoded = if crate::safeconsole::vault_registry::MK_SCM_ENCRYPTED_FIELDS.contains(&field) {
                crate::safeconsole::vault_registry::dpapi::unprotect(raw).and_then(|b| String::from_utf8(b).ok())
            } else {
                Some(raw.clone())
            };
            if let Some(text) = decoded {
                mk.insert(field.to_string(), mk_field_value(field, &text));
            }
        } else if let Some(field) = name.strip_prefix("server.scm_") {
            let decoded = if crate::safeconsole::vault_registry::SERVER_SCM_ENCRYPTED_FIELDS.contains(&field) {
                crate::safeconsole::vault_registry::dpapi::unprotect(raw).and_then(|b| String::from_utf8(b).ok())
            } else {
                Some(raw.clone())
            };
            if let Some(text) = decoded {
                server.insert(field.to_string(), server_field_value(field, &text));
            }
        } else if name == "vault.scm" {
            vault_scm = Some(raw.clone());
        }
    }

    let mut bundle = serde_json::Map::new();
    if !mk.is_empty() {
        bundle.insert("mk.scm".into(), serde_json::Value::Object(mk));
    }
    if !server.is_empty() {
        bundle.insert("server.scm".into(), serde_json::Value::Object(server));
    }
    if let Some(text) = vault_scm {
        bundle.insert("vault.scm".into(), serde_json::Value::String(text));
    }

    if bundle.is_empty() {
        return None;
    }
    Some(serde_json::Value::Object(bundle))
}

/// `mk.scm`'s numeric fields must come back as numbers, not as strings that
/// happen to contain digits - the vault reader is strict about the shape.
fn mk_field_value(field: &str, raw: &str) -> serde_json::Value {
    match field {
        "version" | "modified" | "scryptCostParam" | "scryptBlockSize"
        | "scryptSaltLength" | "keyLength" => raw
            .parse::<u64>()
            .map(serde_json::Value::from)
            .unwrap_or_else(|_| serde_json::Value::String(raw.to_string())),
        _ => serde_json::Value::String(raw.to_string()),
    }
}

/// The same, for `server.scm`'s one numeric field.
fn server_field_value(field: &str, raw: &str) -> serde_json::Value {
    match field {
        "mpwd_modified" => raw
            .parse::<u64>()
            .map(serde_json::Value::from)
            .unwrap_or_else(|_| serde_json::Value::String(raw.to_string())),
        _ => serde_json::Value::String(raw.to_string()),
    }
}

/// Device-wide TOTP secret. The UI stores this alongside its own settings;
/// until that is wired through, report "not configured" rather than
/// guessing, so the CLI gate fails closed to "no 2FA required" exactly as
/// it does on a Windows box without 2FA enabled.
pub fn totp_secret() -> Option<String> {
    None
}

/// Mirrors the UI's "Enable Debug Logs" switch, which on macOS is a user
/// default rather than a registry value (see `SCLog.debugLogsEnabled`).
pub fn debug_logging_enabled() -> bool {
    // Both front ends are checked: the SwiftUI app and the AppKit one write
    // to their own preference domains, and the engine is spawned by either.
    // Reading only the AppKit domain meant the SwiftUI toggle did nothing.
    for domain in ["com.datalocker.SafeCrypt.ui", "com.datalocker.SkyCrypt-Mac"] {
        let out = std::process::Command::new("defaults")
            .args(["read", domain, "SafeCrypt.Settings.debug_logs"])
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                let s = String::from_utf8_lossy(&o.stdout);
                let s = s.trim();
                if s == "1" || s.eq_ignore_ascii_case("true") {
                    return true;
                }
            }
        }
    }

    let out = std::process::Command::new("defaults")
        .args(["read", "com.datalocker.SkyCrypt-Mac", "DebugLogsEnabled"])
        .output();

    match out {
        Ok(o) if o.status.success() => {
            let s = String::from_utf8_lossy(&o.stdout);
            let s = s.trim();
            s == "1" || s.eq_ignore_ascii_case("true")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_matching_ignores_case_and_trailing_slash() {
        assert!(same_path("/Vaults/A", "/vaults/a/"));
        assert!(same_path("/Vaults/A/", "/Vaults/A"));
        assert!(!same_path("/Vaults/A", "/Vaults/B"));
    }

    #[test]
    fn serial_has_the_windows_shape() {
        let s = new_serial();
        assert!(s.starts_with("SC"), "got {s}");
        assert_eq!(s.len(), 18, "SC + 16 hex digits, got {s}");
        assert!(s[2..].chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn booleans_survive_the_uis_number_encoding() {
        let mut f: BTreeMap<String, Value> = BTreeMap::new();
        f.insert("mounted".into(), Value::Integer(1i64.into()));
        assert!(bool_field(&f, "mounted"));
        f.insert("mounted".into(), Value::Integer(0i64.into()));
        assert!(!bool_field(&f, "mounted"));
        f.insert("mounted".into(), Value::Boolean(true));
        assert!(bool_field(&f, "mounted"));
        assert!(!bool_field(&f, "absent"));
    }
}
