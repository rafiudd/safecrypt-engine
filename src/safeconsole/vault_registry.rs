//! Global, cross-vault registry of every vault this machine's
//! `SafeCrypt.exe` has created or mounted — lives in the registry, under
//! `HKCU\Software\DataLocker\SafeCrypt\Vaults\<SC-serial>` (alongside the
//! MFC UI's own existing `HKCU\Software\DataLocker\...` keys), one flat
//! subkey per vault (e.g. `Vaults\SC4F1A9C3D2E7B6081`), values `path` (the real
//! vault folder — the lookup key every caller actually has, so `upsert`/
//! `set_mounted`/`remove` below still take a path and resolve it to the
//! right serial subkey internally) plus `label`/`last_mount_point`/
//! `mounted`/`connect_url`/`device_id`/`client_request_code`.
//!
//! The registry (not a JSON file) is the live source of truth — matches
//! the MFC UI's own existing convention of keeping live settings in the
//! registry (`WriteProfileString`) rather than a file that can be caught
//! mid-write. Nothing is mirrored to disk: this module reads and writes
//! the registry and keeps everything else in memory. There used to be a
//! plain-JSON export at `%LOCALAPPDATA%\SafeCrypt\vault-backup.json`,
//! rewritten after every mutation for inspection — nothing ever read it
//! back, and it wrote each vault's path/label/connect_url/device_id to
//! disk in the clear, so it is gone.
//!
//! This is what lets the CLI operate fully standalone: a `list`
//! subcommand can enumerate every known vault with no separate UI-side
//! bookkeeping involved. A UI wrapper (e.g. the SafeCryptUI MFC app) can
//! read this same registry key to discover vaults created purely from
//! the command line, instead of duplicating this state in its own format.

use serde::{Deserialize, Serialize};
use std::path::Path;

const VAULTS_KEY: &str = r"Software\DataLocker\SafeCrypt\Vaults";
// Sibling of VAULTS_KEY — device-wide settings that aren't per-vault, e.g.
// the mirrored Google Authenticator secret (see totp_secret() below).
const SETTINGS_KEY: &str = r"Software\DataLocker\SafeCrypt\Settings";

/// DPAPI (`CryptProtectData`/`CryptUnprotectData`, tied to this Windows
/// user's login credentials — same primitive SkyCryptUI's own
/// `ProtectRawPassword` uses) wraps each backed-up field before it lands
/// in the registry. The registry is not itself an encrypted store — its
/// backing hive file (`NTUSER.DAT`) can be read directly by anything with
/// offline/physical access, bypassing the registry API's ACL checks
/// entirely — so without this, a hive dump would hand over the vault's
/// master key just as readily as reading mk.scm off disk would.
#[cfg(target_os = "windows")]
pub(crate) mod dpapi {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use std::ptr;
    use winapi::um::dpapi::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN};
    use winapi::um::wincrypt::DATA_BLOB;
    use winapi::um::winbase::LocalFree;

    pub fn protect(data: &[u8]) -> Option<String> {
        let mut input = data.to_vec();
        let mut blob_in = DATA_BLOB { cbData: input.len() as u32, pbData: input.as_mut_ptr() };
        let mut blob_out = DATA_BLOB { cbData: 0, pbData: ptr::null_mut() };
        let ok = unsafe {
            CryptProtectData(
                &mut blob_in,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut blob_out,
            )
        };
        if ok == 0 {
            return None;
        }
        let out = unsafe { std::slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize) }.to_vec();
        unsafe { LocalFree(blob_out.pbData as _) };
        Some(STANDARD.encode(out))
    }

    pub fn unprotect(encoded: &str) -> Option<Vec<u8>> {
        unprotect_bytes(STANDARD.decode(encoded).ok()?)
    }

    /// Same as `unprotect`, but decodes the input as URL-safe base64
    /// (`-`/`_`, not `+`/`/`) — needed for `totp_secret`, whose value was
    /// written by the MFC UI's `DLSession::ProtectRawPassword`, which
    /// encodes with base64.cpp's own alphabet (URL-safe, not standard).
    /// Every other DPAPI field here is written by this Rust binary itself
    /// via `protect` above (standard alphabet) and never crosses that
    /// C++ encoder, so this is deliberately not the default.
    pub fn unprotect_url_safe(encoded: &str) -> Option<Vec<u8>> {
        use base64::engine::general_purpose::URL_SAFE;
        unprotect_bytes(URL_SAFE.decode(encoded).ok()?)
    }

    fn unprotect_bytes(mut input: Vec<u8>) -> Option<Vec<u8>> {
        let mut blob_in = DATA_BLOB { cbData: input.len() as u32, pbData: input.as_mut_ptr() };
        let mut blob_out = DATA_BLOB { cbData: 0, pbData: ptr::null_mut() };
        let ok = unsafe {
            CryptUnprotectData(
                &mut blob_in,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut blob_out,
            )
        };
        if ok == 0 {
            return None;
        }
        let out = unsafe { std::slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize) }.to_vec();
        unsafe { LocalFree(blob_out.pbData as _) };
        Some(out)
    }
}

/// macOS counterpart of the DPAPI wrapping above.
///
/// DPAPI encrypts in place and hands back a blob to store in the registry.
/// The Keychain works the other way round - it holds the secret itself - so
/// `protect` puts the bytes in the Keychain and returns a *reference* to
/// them, which is what ends up in vaults.plist. The plist therefore holds a
/// lookup key, never the secret.
///
/// The reference is derived from the content, so protecting the same bytes
/// twice reuses one Keychain item instead of accumulating orphans.
///
/// This was previously a stub returning None, which silently failed every
/// secret write: device registration got as far as "Registered, but failed
/// to save credentials locally: failed to store device key".
/// Which `mk.scm` fields are secret and must be wrapped before they are
/// stored. Shared by both backends deliberately: if the two ever disagreed,
/// one platform would write a master key in the clear.
pub(crate) const MK_SCM_ENCRYPTED_FIELDS: &[&str] = &["primaryMasterKey", "hmacMasterKey"];

/// The `server.scm` counterpart. `mpwd_blob_passwd` is the encrypted vault
/// password, `mpwd_blob` the blob uploaded to SafeConsole to obtain it;
/// connect_url/device_id/mpwd_modified are not sensitive.
pub(crate) const SERVER_SCM_ENCRYPTED_FIELDS: &[&str] = &["mpwd_blob", "mpwd_blob_passwd"];

#[cfg(not(target_os = "windows"))]
pub(crate) mod dpapi {
    /// Wraps with the profile key and returns a self-contained blob, so the
    /// value written to `vaults.plist` carries its own ciphertext exactly as
    /// the value Windows writes to the registry does.
    pub fn protect(data: &[u8]) -> Option<String> {
        #[cfg(target_os = "macos")]
        {
            crate::safeconsole::profile_crypt::protect(data)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = data;
            None
        }
    }

    pub fn unprotect(encoded: &str) -> Option<Vec<u8>> {
        #[cfg(target_os = "macos")]
        {
            // Values written before the profile key existed are a keychain
            // reference rather than a blob. Read those too - a vault created
            // by an earlier build has to keep opening.
            if let Some(account) = encoded.strip_prefix("kc:") {
                return crate::safeconsole::keychain::legacy_blob(account);
            }
            crate::safeconsole::profile_crypt::unprotect(encoded)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = encoded;
            None
        }
    }

    /// Same lookup: the wrapped form is base64, which is already URL-safe
    /// enough for the one caller that asks.
    #[allow(dead_code)]
    pub fn unprotect_url_safe(encoded: &str) -> Option<Vec<u8>> {
        unprotect(encoded)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultEntry {
    /// The "SCxxxxxxxxxxxxxxxx" local serial this vault was assigned at
    /// creation — also the vault's registry subkey name.
    pub serial: String,
    pub path: String,
    #[serde(default)]
    pub label: Option<String>,
    /// Drive letter/mount point from the most recent mount, whether or
    /// not it's still mounted right now — check `mounted` for that.
    #[serde(default)]
    pub last_mount_point: Option<String>,
    /// Whether this vault is mounted right now, as of the last time a
    /// `vault-mount` process updated this entry (set on successful mount,
    /// cleared on clean unmount/exit). Lets a caller like the MFC UI just
    /// read the registry instead of re-confirming with the CLI/checking
    /// the drive letter every time. Caveat: a hard crash/kill of the
    /// mounting process leaves this stuck at `true` — a UI that needs a
    /// live guarantee (not just "as of last known state") should still
    /// verify the drive letter actually exists before treating this as
    /// gospel.
    #[serde(default)]
    pub mounted: bool,
    /// "ui" if the currently-live mount (see `mounted`) was launched by
    /// the MFC UI (SafeCryptUI.exe), "cli" if launched directly/by hand
    /// or any other script — see vault_mount.rs's `--mounted-by=` flag.
    /// `None` when not currently mounted (cleared on every unmount, not
    /// just left stale). Lets a UI tell "I started this, safe to manage
    /// it" apart from "something else has this vault open, leave it
    /// alone" — a stale `mounted=true` from a crash looks identical to a
    /// real CLI mount from the registry's point of view otherwise.
    #[serde(default)]
    pub mounted_by: Option<String>,
    #[serde(default)]
    pub connect_url: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    /// The "Client Request Code" SafeConsole returns when a recovery code
    /// is uploaded — needed later to redeem a password reset for this
    /// specific vault (see `cmd_password_reset`'s `--recovery-code`).
    #[serde(default)]
    pub client_request_code: Option<String>,
    /// Last-known SafeConsole server self-description, cached from the
    /// `/connect` discovery response at enrollment (see
    /// `save_server_details`). `server_checked` is the epoch-seconds
    /// stamp of that lookup. All `None` for a vault that was never
    /// registered with a server.
    #[serde(default)]
    pub server_node: Option<String>,
    #[serde(default)]
    pub server_version: Option<String>,
    #[serde(default)]
    pub server_licensee: Option<String>,
    #[serde(default)]
    pub server_plan: Option<String>,
    #[serde(default)]
    pub server_checked: Option<String>,
}

/// `SC` + a 16-char uppercase-hex random suffix — a local, per-vault
/// identifier (distinct from the SafeConsole `device_id`, which is
/// per-*device* and already has its own `230A1179.SC<hex>` scheme — see
/// `cert_store::generate_device_id`). This is purely local bookkeeping:
/// the registry subkey name, and the vault's "serial number" as shown in
/// a UI — never sent over the wire to SafeConsole.
fn generate_vault_serial() -> String {
    let mut out = String::from("SC");
    for _ in 0..16 {
        let nibble = rand::random::<u8>() % 16;
        out.push(std::char::from_digit(nibble as u32, 16).unwrap().to_ascii_uppercase());
    }
    out
}

#[cfg(target_os = "windows")]
mod backend {
    use super::{generate_vault_serial, VaultEntry, SETTINGS_KEY, VAULTS_KEY};
    use winreg::enums::*;
    use winreg::RegKey;

    fn vaults_root() -> RegKey {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        hkcu.create_subkey(VAULTS_KEY)
            .map(|(key, _)| key)
            .unwrap_or_else(|_| hkcu.open_subkey(VAULTS_KEY).expect("vaults registry key"))
    }

    fn read_entry(key: &RegKey, serial: &str) -> VaultEntry {
        VaultEntry {
            serial: serial.to_string(),
            path: key.get_value::<String, _>("path").unwrap_or_default(),
            label: key.get_value::<String, _>("label").ok(),
            last_mount_point: key.get_value::<String, _>("last_mount_point").ok(),
            mounted: key.get_value::<u32, _>("mounted").unwrap_or(0) != 0,
            mounted_by: key.get_value::<String, _>("mounted_by").ok(),
            connect_url: key.get_value::<String, _>("connect_url").ok(),
            device_id: key.get_value::<String, _>("device_id").ok(),
            // DPAPI-encrypted at rest (see upsert below) — only this
            // Windows login can decrypt it back, so a hive dump can't be
            // used to redeem a password reset for someone else's vault.
            client_request_code: key
                .get_value::<String, _>("client_request_code")
                .ok()
                .and_then(|encoded| super::dpapi::unprotect(&encoded))
                .and_then(|bytes| String::from_utf8(bytes).ok()),
            server_node: key.get_value::<String, _>("server_node").ok(),
            server_version: key.get_value::<String, _>("server_version").ok(),
            server_licensee: key.get_value::<String, _>("server_licensee").ok(),
            server_plan: key.get_value::<String, _>("server_plan").ok(),
            server_checked: key.get_value::<String, _>("server_checked").ok(),
        }
    }

    pub fn load_all() -> Vec<VaultEntry> {
        let root = vaults_root();
        root.enum_keys()
            .filter_map(|name| name.ok())
            .filter_map(|name| {
                let key = root.open_subkey(&name).ok()?;
                Some(read_entry(&key, &name))
            })
            .collect()
    }

    /// Read-only: the serial subkey name for `path`, if a registry entry
    /// exists for it. Used to attach a vault's identity to things Dokan
    /// itself exposes, e.g. the mounted volume's serial number (see
    /// `vault_mount.rs`'s `get_volume_information`) — a live-mounted
    /// drive's Windows-reported serial number can then be correlated back
    /// to a specific vault without needing to read the registry at all.
    pub fn serial_for(path: &str) -> Option<String> {
        let root = vaults_root();
        root.enum_keys().filter_map(|n| n.ok()).find(|name| {
            root.open_subkey(name)
                .ok()
                .and_then(|key| key.get_value::<String, _>("path").ok())
                .as_deref()
                == Some(path)
        })
    }

    /// Read-only: is there already a registry entry for `path`? Doesn't
    /// touch the filesystem at all — unlike `materialize_local_files`,
    /// which writes the directory/files into existence. A "does this
    /// vault already exist" guard needs to check this *before* anything
    /// materializes anything, or it ends up checking a path it just
    /// created itself.
    pub fn has_entry(path: &str) -> bool {
        let root = vaults_root();
        root.enum_keys().filter_map(|n| n.ok()).any(|name| {
            root.open_subkey(&name)
                .ok()
                .and_then(|key| key.get_value::<String, _>("path").ok())
                .as_deref()
                == Some(path)
        })
    }

    /// Every mutation below is keyed by `path` (what every caller actually
    /// has — a mount/create/remove call knows the vault's folder, not its
    /// serial) — this resolves that to the matching serial subkey,
    /// generating a fresh one on first-ever sight of that path.
    fn find_or_create_serial(root: &RegKey, path: &str) -> String {
        for name in root.enum_keys().filter_map(|n| n.ok()) {
            if let Ok(key) = root.open_subkey(&name) {
                if key.get_value::<String, _>("path").ok().as_deref() == Some(path) {
                    return name;
                }
            }
        }
        generate_vault_serial()
    }

    pub fn upsert(
        path: &str,
        label: Option<&str>,
        last_mount_point: Option<&str>,
        connect_url: Option<&str>,
        device_id: Option<&str>,
        client_request_code: Option<&str>,
    ) {
        let root = vaults_root();
        let serial = find_or_create_serial(&root, path);
        let Ok((key, _)) = root.create_subkey(&serial) else { return };
        let _ = key.set_value("path", &path.to_string());
        // Written once, on first creation only — "when was this vault
        // first registered" (a claim, an admin pre-registering it for
        // someone else, or a real create), distinct from
        // server.scm_mpwd_modified's "when was the password last set".
        if key.get_value::<String, _>("server.scm_created").is_err() {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = key.set_value("server.scm_created", &now.to_string());
        }
        if let Some(v) = label {
            let _ = key.set_value("label", &v.to_string());
        }
        if let Some(v) = last_mount_point {
            let _ = key.set_value("last_mount_point", &v.to_string());
        }
        if let Some(v) = connect_url {
            let _ = key.set_value("connect_url", &v.to_string());
        }
        if let Some(v) = device_id {
            let _ = key.set_value("device_id", &v.to_string());
        }
        if let Some(v) = client_request_code {
            // DPAPI-encrypted — it's what redeems a password reset for
            // this vault, so it should only ever be usable by the same
            // Windows login that has it, not by anything that read the
            // hive offline.
            if let Some(protected) = super::dpapi::protect(v.as_bytes()) {
                let _ = key.set_value("client_request_code", &protected);
            }
        }
    }

    pub fn save_server_details(path: &str, node: &str, version: &str, licensee: &str, plan: &str) {
        let root = vaults_root();
        let serial = find_or_create_serial(&root, path);
        let Ok((key, _)) = root.create_subkey(&serial) else { return };
        let _ = key.set_value("path", &path.to_string());
        let _ = key.set_value("server_node", &node.to_string());
        let _ = key.set_value("server_version", &version.to_string());
        let _ = key.set_value("server_licensee", &licensee.to_string());
        let _ = key.set_value("server_plan", &plan.to_string());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = key.set_value("server_checked", &now.to_string());
    }

    /// Reads one arbitrary value from a vault's own subkey. Used by
    /// `cert_store` for the per-vault SafeConsole device identity, which
    /// lives alongside the `connect_url`/`device_id` this module already
    /// writes there.
    pub fn get_value(path: &str, name: &str) -> Option<String> {
        let root = vaults_root();
        // serial_for, not find_or_create_serial: a miss must not create
        // an entry as a side effect of a read.
        let serial = serial_for(path)?;
        let key = root.open_subkey(&serial).ok()?;
        let value: String = key.get_value(name).ok()?;
        let value = value.trim().to_string();
        if value.is_empty() {
            None
        } else {
            Some(value)
        }
    }

    /// Writes one arbitrary value into a vault's own subkey, creating the
    /// entry if this is the first thing written for that path.
    pub fn set_value(path: &str, name: &str, value: &str) -> bool {
        let root = vaults_root();
        let serial = find_or_create_serial(&root, path);
        let Ok((key, _)) = root.create_subkey(&serial) else { return false };
        let _ = key.set_value("path", &path.to_string());
        key.set_value(name, &value.to_string()).is_ok()
    }

    pub fn set_mounted(path: &str, mounted: bool, mounted_by: Option<&str>) {
        let root = vaults_root();
        let serial = find_or_create_serial(&root, path);
        let Ok((key, _)) = root.create_subkey(&serial) else { return };
        let _ = key.set_value("path", &path.to_string());
        let _ = key.set_value("mounted", &(mounted as u32));
        if mounted {
            if let Some(by) = mounted_by {
                let _ = key.set_value("mounted_by", &by.to_string());
            }
        } else {
            let _ = key.delete_value("mounted_by");
        }
    }

    pub fn remove(path: &str) {
        let root = vaults_root();
        for name in root.enum_keys().filter_map(|n| n.ok()).collect::<Vec<_>>() {
            if let Ok(key) = root.open_subkey(&name) {
                if key.get_value::<String, _>("path").ok().as_deref() == Some(path) {
                    let _ = root.delete_subkey_all(&name);
                    return;
                }
            }
        }
    }

    /// Only these `mk.scm` fields actually carry key material (the
    /// AES-key-wrapped encrypt/mac keys) — the rest (`version`,
    /// `scryptSalt`, `scryptCostParam`, `scryptBlockSize`, `versionMac`)
    /// are public KDF parameters or a one-way MAC, no more sensitive than
    /// the field name itself, so DPAPI-wrapping them buys nothing. Keeping
    /// this an explicit whitelist (rather than guessing by type/name)
    /// means a field only gets encrypted because someone deliberately
    /// decided it needs to be, not by accident.
    const MK_SCM_ENCRYPTED_FIELDS: &[&str] = super::MK_SCM_ENCRYPTED_FIELDS;

    /// Only these `server.scm` fields are secret — `mpwd_blob_passwd` is
    /// the AES-encrypted vault password itself, `mpwd_blob` is the
    /// RSA-encrypted blob uploaded to SafeConsole to get it. `connect_url`/
    /// `device_id`/`mpwd_modified` are not sensitive.
    const SERVER_SCM_ENCRYPTED_FIELDS: &[&str] = super::SERVER_SCM_ENCRYPTED_FIELDS;

    /// Reads `filename` (or `legacy_filename` if the renamed file isn't
    /// there yet) at `vault_path` as a flat JSON object and mirrors it
    /// into the registry one value per field, named `{prefix}_{field}` —
    /// fields in `encrypted_fields` are DPAPI-wrapped, everything else is
    /// stored plain. Splitting per-field (rather than one blob for the
    /// whole file) means a future update can overwrite a single field's
    /// registry value instead of re-encrypting everything.
    /// Returns `true` if a file was found and at least one field was
    /// mirrored — lets `backup_files` tell "mk.scm genuinely has key
    /// material" apart from "no mk.scm yet" (a claimed-but-passwordless
    /// registry entry, see `mk.scm_modified` below).
    fn mirror_json_fields(
        key: &RegKey,
        vault_path: &super::Path,
        filename: &str,
        legacy_filename: &str,
        prefix: &str,
        encrypted_fields: &[&str],
    ) -> bool {
        let path = {
            let current = vault_path.join(filename);
            if current.exists() {
                Some(current)
            } else {
                let legacy = vault_path.join(legacy_filename);
                if legacy.exists() { Some(legacy) } else { None }
            }
        };
        let Some(path) = path else { return false };
        let Ok(bytes) = std::fs::read(&path) else { return false };
        let Ok(serde_json::Value::Object(obj)) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return false };

        let mut wrote_any = false;
        for (field, v) in obj {
            let value_name = format!("{prefix}_{field}");
            let field_str = match &v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            if encrypted_fields.contains(&field.as_str()) {
                if let Some(protected) = super::dpapi::protect(field_str.as_bytes()) {
                    let _ = key.set_value(&value_name, &protected);
                    wrote_any = true;
                }
            } else {
                let _ = key.set_value(&value_name, &field_str);
                wrote_any = true;
            }
        }
        wrote_any
    }

    /// Mirrors `mk.scm`/`server.scm`/`vault.scm` into this vault's
    /// registry subkey, as a local disaster-recovery copy alongside the
    /// on-disk files (which remain authoritative — a network-shared vault
    /// still needs those files readable by any user/machine on the share;
    /// this registry copy only ever helps *this* Windows login on *this*
    /// machine). `vault.scm` (a signed JWT of vault config — cipher
    /// combo, format version, etc.) contains no key material itself, so
    /// it's stored plain as one whole-file `vault.scm` value.
    pub fn backup_files(path: &str) {
        let root = vaults_root();
        let serial = find_or_create_serial(&root, path);
        let Ok((key, _)) = root.create_subkey(&serial) else { return };

        let vault_path = super::Path::new(path);

        mirror_json_fields(&key, vault_path, "mk.scm", "mk.ncryptor", "mk.scm", MK_SCM_ENCRYPTED_FIELDS);
        mirror_json_fields(&key, vault_path, "server.scm", "safeconsole_server.json", "server.scm", SERVER_SCM_ENCRYPTED_FIELDS);

        let vault_config_path = {
            let current = vault_path.join("vault.scm");
            if current.exists() {
                current
            } else {
                vault_path.join("vault.ncryptor")
            }
        };
        if let Ok(bytes) = std::fs::read(&vault_config_path) {
            if let Ok(text) = String::from_utf8(bytes) {
                let _ = key.set_value("vault.scm", &text);
            }
        }
    }

    /// `mk.scm`'s numeric fields need to come back as JSON numbers, not
    /// strings, to reconstruct a file `MasterKey::from_encrypted` (which
    /// expects the real `EncryptedMasterKey` shape) can actually parse.
    fn mk_field_value(field: &str, raw: &str) -> serde_json::Value {
        match field {
            "version" | "scryptCostParam" | "scryptBlockSize" => raw
                .parse::<u64>()
                .map(serde_json::Value::from)
                .unwrap_or_else(|_| serde_json::Value::String(raw.to_string())),
            _ => serde_json::Value::String(raw.to_string()),
        }
    }

    /// Same story as `mk_field_value`, for `server.scm`'s one numeric
    /// field.
    fn server_field_value(field: &str, raw: &str) -> serde_json::Value {
        match field {
            "mpwd_modified" => raw
                .parse::<u64>()
                .map(serde_json::Value::from)
                .unwrap_or_else(|_| serde_json::Value::String(raw.to_string())),
            _ => serde_json::Value::String(raw.to_string()),
        }
    }

    /// Reads every `mk.scm_*`/`server.scm_*`/`vault.scm` registry value
    /// for this vault, DPAPI-decrypting whichever ones `backup_files`
    /// wrapped, and reassembles them into the same JSON shape the
    /// on-disk files have — the bundle `create_backup_archive` encrypts
    /// into a portable (password-only, no DPAPI) archive.
    pub fn read_backup_bundle(path: &str) -> Option<serde_json::Value> {
        let root = vaults_root();
        let serial = find_or_create_serial(&root, path);
        let key = root.open_subkey(&serial).ok()?;

        let mut mk = serde_json::Map::new();
        let mut server = serde_json::Map::new();
        let mut vault_scm: Option<String> = None;

        let value_names: Vec<String> = key.enum_values().filter_map(|v| v.ok()).map(|(name, _)| name).collect();

        for name in value_names {
            if let Some(field) = name.strip_prefix("mk.scm_") {
                let Ok(raw) = key.get_value::<String, _>(&name) else { continue };
                let decoded = if MK_SCM_ENCRYPTED_FIELDS.contains(&field) {
                    super::dpapi::unprotect(&raw).and_then(|b| String::from_utf8(b).ok())
                } else {
                    Some(raw)
                };
                if let Some(val) = decoded {
                    mk.insert(field.to_string(), mk_field_value(field, &val));
                }
            } else if let Some(field) = name.strip_prefix("server.scm_") {
                let Ok(raw) = key.get_value::<String, _>(&name) else { continue };
                let decoded = if SERVER_SCM_ENCRYPTED_FIELDS.contains(&field) {
                    super::dpapi::unprotect(&raw).and_then(|b| String::from_utf8(b).ok())
                } else {
                    Some(raw)
                };
                if let Some(val) = decoded {
                    server.insert(field.to_string(), server_field_value(field, &val));
                }
            } else if name == "vault.scm" {
                vault_scm = key.get_value::<String, _>(&name).ok();
            }
        }

        if mk.is_empty() && server.is_empty() && vault_scm.is_none() {
            return None;
        }

        Some(serde_json::json!({
            "mk.scm": mk,
            "server.scm": server,
            "vault.scm": vault_scm,
        }))
    }

    /// Reads the device-wide Google Authenticator secret the MFC UI
    /// mirrors into `Settings\totp_secret`/`Settings\totp_enabled`
    /// (DPAPI-protected, see GoogleAuth::SaveGoogleAuthParam on the MFC
    /// side) — `None` unless GA is enabled and a secret is actually on
    /// file, matching `ga.GetEnableGoogleAuth()`'s own semantics.
    /// Whether the UI's "Enable Debug Logs" toggle is on. Written by
    /// SkyCryptUI as a REG_DWORD under the same Settings key this module
    /// already uses (MFC's WriteProfileInt, with SetRegistryKey
    /// "DataLocker" plus profile name "SafeCrypt", lands exactly here),
    /// so the engine and the UI share one switch instead of each having
    /// their own.
    pub fn debug_logging_enabled() -> bool {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(key) = hkcu.open_subkey(SETTINGS_KEY) else {
            return false;
        };
        key.get_value::<u32, _>("DebugLogsEnabled").unwrap_or(0) != 0
    }

    pub fn totp_secret() -> Option<String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu.open_subkey(SETTINGS_KEY).ok()?;

        let enabled: u32 = key.get_value("totp_enabled").unwrap_or(0);
        if enabled == 0 {
            return None;
        }

        let encrypted: String = key.get_value("totp_secret").ok()?;
        let bytes = super::dpapi::unprotect_url_safe(&encrypted)?;
        let secret = String::from_utf8(bytes).ok()?;
        if secret.trim().is_empty() {
            None
        } else {
            Some(secret)
        }
    }
}

#[cfg(not(target_os = "windows"))]
#[path = "vault_registry_macos.rs"]
mod backend;

/// Whether verbose (DEBUG) engine logging is switched on, per the UI's
/// Settings menu toggle - see `backend::debug_logging_enabled`.
pub fn debug_logging_enabled() -> bool {
    backend::debug_logging_enabled()
}

/// Reads the device-wide Google Authenticator secret, if 2FA is enabled
/// on this device — see `backend::totp_secret` for the real (Windows)
/// implementation. Used to gate CLI access to vault key material (see
/// `require_totp_or_exit` in vault_mount_cli.rs) the same way the MFC
/// UI's own login screen already gates GUI access.
pub fn totp_secret() -> Option<String> {
    backend::totp_secret()
}

/// Adds or updates (matched by `path`) an entry, merging in whichever
/// fields are `Some` — a mount-time call that only knows the mount point
/// shouldn't blank out the label/connect_url a create-time call already
/// recorded, and vice versa.
pub fn upsert(
    path: &str,
    label: Option<&str>,
    last_mount_point: Option<&str>,
    connect_url: Option<&str>,
    device_id: Option<&str>,
    client_request_code: Option<&str>,
) {
    backend::upsert(path, label, last_mount_point, connect_url, device_id, client_request_code);
    backend::backup_files(path);
}

/// Re-reads `mk.scm`/`vault.ncryptor` off disk and refreshes their
/// DPAPI-encrypted registry mirror (see `backend::backup_files`) — call
/// this after anything that rewrites those files outside of `upsert`
/// itself, e.g. a password change.
pub fn backup_files(path: &str) {
    backend::backup_files(path);
}

/// Marks a vault as currently mounted (or not) — called on successful
/// mount and again on clean unmount/exit. `mounted_by` ("ui" or "cli",
/// see `VaultEntry::mounted_by`) is stored alongside `mounted=true` and
/// cleared whenever `mounted=false` — pass `None` when marking unmounted.
pub fn set_mounted(path: &str, mounted: bool, mounted_by: Option<&str>) {
    backend::set_mounted(path, mounted, mounted_by);
}

/// Mirrors the SafeConsole server's own self-description (from the
/// `/connect` discovery response) into this vault's registry entry, and
/// stamps `server_checked` with "now". Called at the one point we're
/// certain we just reached the server — the end of a successful
/// enrollment — so the MFC UI's Edit Vault dialog can render
/// "Server: Online vX.Y.Z ... Last Updated: N days ago" without doing a
/// blocking network call of its own when the dialog opens.
pub fn save_server_details(path: &str, node: &str, version: &str, licensee: &str, plan: &str) {
    backend::save_server_details(path, node, version, licensee, plan);
}

/// Per-vault registry values, for data that belongs to one vault's
/// SafeConsole registration rather than the machine. `cert_store` keeps
/// the device key/cert here so that a machine with several vaults —
/// possibly registered against different tenants, definitely registered
/// at different times — keeps one identity per vault instead of each
/// registration clobbering the last device-wide copy.
pub fn get_vault_value(path: &str, name: &str) -> Option<String> {
    backend::get_value(path, name)
}

pub fn set_vault_value(path: &str, name: &str, value: &str) -> bool {
    backend::set_value(path, name, value)
}

/// Same, DPAPI-wrapped on the way in and out — for values that must not
/// be readable from a copied hive (the device private key, above all).
pub fn get_vault_secret(path: &str, name: &str) -> Option<Vec<u8>> {
    backend::get_value(path, name).and_then(|encoded| dpapi::unprotect(&encoded))
}

pub fn set_vault_secret(path: &str, name: &str, data: &[u8]) -> bool {
    match dpapi::protect(data) {
        Some(wrapped) => backend::set_value(path, name, &wrapped),
        None => false,
    }
}

pub fn remove(path: &str) {
    backend::remove(path);
}

pub fn list() -> Vec<VaultEntry> {
    backend::load_all()
}

/// Read-only existence check — see `backend::has_entry`'s doc comment.
pub fn has_entry(path: &str) -> bool {
    backend::has_entry(path)
}

/// Read-only serial lookup — see `backend::serial_for`'s doc comment.
pub fn serial_for(path: &str) -> Option<String> {
    backend::serial_for(path)
}

/// Writes `mk.scm`/`server.scm`/`vault.scm` at `output_root` from a
/// bundle in the shape `backend::read_backup_bundle` produces — the
/// reverse operation `restore_backup_archive` performs after decrypting
/// the archive.
fn write_restored_files(output_root: &Path, bundle: &serde_json::Value) -> Result<(), String> {
    std::fs::create_dir_all(output_root).map_err(|e| format!("mkdir {}: {e}", output_root.display()))?;

    if let Some(mk) = bundle.get("mk.scm") {
        let json = serde_json::to_vec_pretty(mk).map_err(|e| format!("serialize mk.scm: {e}"))?;
        std::fs::write(output_root.join("mk.scm"), json).map_err(|e| format!("write mk.scm: {e}"))?;
    }
    if let Some(server) = bundle.get("server.scm") {
        let json = serde_json::to_vec_pretty(server).map_err(|e| format!("serialize server.scm: {e}"))?;
        std::fs::write(output_root.join("server.scm"), json).map_err(|e| format!("write server.scm: {e}"))?;
    }
    if let Some(serde_json::Value::String(vault_scm)) = bundle.get("vault.scm") {
        std::fs::write(output_root.join("vault.scm"), vault_scm.as_bytes()).map_err(|e| format!("write vault.scm: {e}"))?;
    }

    Ok(())
}

/// Writes `mk.scm`/`server.scm`/`vault.scm` at `path` from the registry
/// mirror (DPAPI-decrypting whatever needs it) — the just-in-time
/// counterpart to `purge_local_files` below. `Vault::open`/`Vault::create`
/// still need real files on disk to read/write; this materializes them
/// right before that, so the registry (not the vault folder) is the
/// actual source of truth. Returns `false` if there's no registry entry
/// for this vault yet (nothing to materialize from — a genuinely new
/// vault, not a missing-files situation).
pub fn materialize_local_files(path: &str) -> bool {
    let Some(bundle) = backend::read_backup_bundle(path) else { return false };
    // Strict: a bundle with mk.scm fields but no vault.scm used to
    // "restore" successfully while writing no vault.scm at all — and
    // since Vault::exists_at keys off vault.scm alone, the vault then
    // looked absent and the caller created a new one straight over it.
    // A partial restore is a failure, and says so.
    if !bundle_is_complete(&bundle) {
        return false;
    }
    write_restored_files(Path::new(path), &bundle).is_ok()
}

/// A restore bundle is only usable if it carries both halves: the master
/// key and the vault config. Either alone cannot open a vault.
fn bundle_is_complete(bundle: &serde_json::Value) -> bool {
    let has_mk = bundle
        .get("mk.scm")
        .and_then(|v| v.as_object())
        .is_some_and(|o| o.contains_key("primaryMasterKey") && o.contains_key("hmacMasterKey"));
    let has_config = matches!(bundle.get("vault.scm"), Some(serde_json::Value::String(s)) if !s.is_empty());
    has_mk && has_config
}

/// This vault's key material straight from the registry, decrypted in
/// memory — no files written to the vault folder at any point. `None`
/// when the registry has no entry for `path`, or has only part of one.
///
/// Preferred over `materialize_local_files` everywhere a vault just
/// needs to be opened: it can't half-succeed, and it never leaves a
/// plaintext master key on disk (see `Vault::open_with`).
pub fn key_material(path: &str) -> Option<crate::vault::VaultKeyMaterial> {
    let bundle = backend::read_backup_bundle(path)?;
    if !bundle_is_complete(&bundle) {
        return None;
    }
    let mk_bytes = serde_json::to_vec_pretty(bundle.get("mk.scm")?).ok()?;
    let config_text = bundle.get("vault.scm")?.as_str()?.to_string();
    Some(crate::vault::VaultKeyMaterial { mk_bytes, config_text })
}

/// Whether the registry holds enough to open this vault. The safe
/// existence test — unlike a filesystem check, it stays true for a vault
/// whose local files have been purged (which is every registry-backed
/// vault, most of the time).
pub fn has_key_material(path: &str) -> bool {
    backend::read_backup_bundle(path).is_some_and(|b| bundle_is_complete(&b))
}

/// Deletes `mk.scm`/`server.scm`/`vault.scm` (and their pre-rename
/// legacy names) from `path` — call this only after `backup_files`/
/// `upsert` has confirmed the registry mirror is current, since that
/// registry copy becomes the only remaining copy once this runs. The
/// `d\` data folder and `.dlsession.xml` (the MFC UI's own metadata) are
/// untouched.
/// Environment override that leaves the files where they are.
///
/// The purge is right for a vault this machine owns: the registry copy is
/// wrapped, the loose files are not, and two copies means the weaker one
/// decides how well the keys are protected.
///
/// It is wrong when the files *are* the deliverable. Handing a vault to
/// another client - a mobile app, a test harness, a second machine - means
/// putting mk.scm and vault.scm back beside the data, and any engine run
/// against that folder then deletes them again, silently, because from here
/// it looks exactly like a vault that has just been imported. Set this to
/// keep them.
const KEEP_KEY_FILES_ENV: &str = "SAFECRYPT_KEEP_KEY_FILES";

pub fn purge_local_files(path: &str) {
    if std::env::var_os(KEEP_KEY_FILES_ENV).is_some() {
        crate::vault_mount_cli::log_line(&format!(
            "vault_registry: {KEEP_KEY_FILES_ENV} is set - leaving the key files in {path}"
        ));
        return;
    }

    let root = Path::new(path);
    for name in ["mk.scm", "mk.ncryptor", "vault.scm", "vault.ncryptor", "server.scm", "safeconsole_server.json"] {
        let _ = std::fs::remove_file(root.join(name));
    }
}

/// Builds the portable, password-protected backup archive for a vault —
/// decrypts whatever's DPAPI-wrapped in the registry mirror, reassembles
/// `mk.scm`/`server.scm`/`vault.scm`'s JSON shape, and encrypts the
/// bundle under `password` via `backup_archive` (PBKDF2 + AES-256-GCM —
/// no DPAPI, no machine binding, so any SafeCrypt.exe install can
/// decrypt it back with just the password).
pub fn create_backup_archive(path: &str, output_path: &Path, password: &str) -> Result<(), String> {
    let bundle = backend::read_backup_bundle(path).ok_or_else(|| "no registry entry for this vault".to_string())?;
    let plaintext = serde_json::to_vec(&bundle).map_err(|e| format!("serialize backup bundle: {e}"))?;
    let encrypted = super::backup_archive::encrypt(&plaintext, password)?;
    std::fs::write(output_path, encrypted).map_err(|e| format!("write {}: {e}", output_path.display()))
}

/// Reverses `create_backup_archive` — decrypts the archive under
/// `password` (works on any machine; nothing here is DPAPI-bound) and
/// writes `mk.scm`/`server.scm`/`vault.scm` at `output_root`. Doesn't
/// touch the registry — opening/mounting the restored vault afterward
/// repopulates it normally.
pub fn restore_backup_archive(input_path: &Path, password: &str, output_root: &Path) -> Result<(), String> {
    let encrypted = std::fs::read(input_path).map_err(|e| format!("read {}: {e}", input_path.display()))?;
    let plaintext = super::backup_archive::decrypt(&encrypted, password)?;
    let bundle: serde_json::Value = serde_json::from_slice(&plaintext).map_err(|e| format!("corrupt backup bundle: {e}"))?;
    write_restored_files(output_root, &bundle)
}

#[cfg(all(test, target_os = "windows"))]
mod backup_restore_tests {
    use super::*;
    use crate::vault::Vault;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("safecrypt_backup_test_{name}_{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn end_to_end_backup_and_restore() {
        let vault_dir = temp_dir("vault");
        let restore_dir = temp_dir("restore");
        let archive_path = std::env::temp_dir().join(format!("safecrypt_backup_test_{}.scb", rand::random::<u32>()));

        let passphrase = crate::masterkey::hash_password("test-vault-password");
        Vault::create(&vault_dir, &passphrase).expect("vault create");
        crate::safeconsole::server_info::save(&vault_dir, "https://sc.example.com", "230A1179.SCTESTDEVICE").unwrap();
        crate::safeconsole::server_info::save_recovery_blobs(&vault_dir, b"fake-mpwd-blob", b"fake-mpwd-blob-passwd").unwrap();

        let path_str = vault_dir.display().to_string();
        upsert(&path_str, None, None, None, None, None);

        create_backup_archive(&path_str, &archive_path, "archive-password").expect("create backup");
        restore_backup_archive(&archive_path, "archive-password", &restore_dir).expect("restore backup");

        // The restored mk.scm/vault.scm must unlock with the original
        // vault password, proving the whole registry-mirror round trip
        // (DPAPI-decrypt on read, PBKDF2+AES-GCM archive, reconstruct
        // JSON) preserved the real key material byte-for-byte.
        Vault::open(&restore_dir, &passphrase).expect("restored vault should open with the original password");

        // Wrong archive password must fail closed.
        assert!(restore_backup_archive(&archive_path, "wrong-password", &temp_dir("restore_wrong")).is_err());

        remove(&path_str);
        let _ = std::fs::remove_dir_all(&vault_dir);
        let _ = std::fs::remove_dir_all(&restore_dir);
        let _ = std::fs::remove_file(&archive_path);
    }
}

/// Ported from skycrypt-win 629f3b7. These four are platform-neutral -
/// bundle_is_complete is the same code on both - so unlike the rest of that
/// commit's suite they are not gated to Windows. They cover the guard that
/// decides whether registry-held key material can open a vault, which is what
/// stands between a half-written entry and a vault created on top of one that
/// already exists.
#[cfg(test)]
mod bundle_tests {
    use super::*;

    fn mk_only_bundle() -> serde_json::Value {
        serde_json::json!({
            "mk.scm": { "primaryMasterKey": "AAAA", "hmacMasterKey": "BBBB", "version": 999 },
            "server.scm": {},
            "vault.scm": serde_json::Value::Null,
        })
    }

    #[test]
    fn bundle_without_vault_config_is_incomplete() {
        assert!(
            !bundle_is_complete(&mk_only_bundle()),
            "a bundle with master-key fields but no vault.scm must not count as complete"
        );
    }

    #[test]
    fn bundle_without_master_key_is_incomplete() {
        let bundle = serde_json::json!({
            "mk.scm": { "version": 999 },
            "server.scm": {},
            "vault.scm": "some.jwt.token",
        });
        assert!(!bundle_is_complete(&bundle), "vault.scm alone cannot open a vault");
    }

    #[test]
    fn empty_vault_config_is_incomplete() {
        let bundle = serde_json::json!({
            "mk.scm": { "primaryMasterKey": "AAAA", "hmacMasterKey": "BBBB" },
            "server.scm": {},
            "vault.scm": "",
        });
        assert!(!bundle_is_complete(&bundle), "an empty vault.scm is not a vault config");
    }

    #[test]
    fn complete_bundle_is_accepted() {
        let bundle = serde_json::json!({
            "mk.scm": { "primaryMasterKey": "AAAA", "hmacMasterKey": "BBBB" },
            "server.scm": {},
            "vault.scm": "some.jwt.token",
        });
        assert!(bundle_is_complete(&bundle));
    }
}
