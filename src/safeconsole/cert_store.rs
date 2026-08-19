//! A vault's SafeConsole identity: the private key and registered
//! certificate it authenticates with, plus its device ID and the server
//! it registered against.
//!
//! All four live in that vault's own registry entry —
//! `HKCU\Software\DataLocker\SafeCrypt\Vaults\<SC-serial>` — next to the
//! `connect_url`/`device_id` [`super::vault_registry`] already writes
//! there. The key and certificate are DPAPI-wrapped; the ID and URL are
//! not (neither is secret, and readable values help support).
//!
//! ## Why per-vault, not per-device
//!
//! A single device-wide store cannot represent a machine with more than
//! one vault. Vaults can be registered at different times, or against
//! different tenants entirely, and each registration would produce a
//! fresh key/cert overwriting whatever the previous one left — silently
//! destroying the earlier vault's identity and orphaning its
//! server-side device record. Keying on the vault removes that: one
//! identity per vault, each independent, none able to clobber another.
//!
//! ## Why DPAPI
//!
//! The key is the entire mTLS client identity — whoever holds it can authenticate to
//! the tenant *as this device*: read its policy, pull its recovery
//! blobs, upload log events under its name. Copying one file was enough
//! to spoof a device. DPAPI ties the wrapped value to this Windows
//! login, so a copied hive is no more useful than a copied file was.

/// Registry value names inside a vault's own subkey. `connect_url` and
/// `device_id` are the names `vault_registry::upsert` already uses, so
/// this module reads exactly what enrollment wrote.
const VALUE_KEY: &str = "device_key";
const VALUE_CERT: &str = "device_cert";
const VALUE_ID: &str = "device_id";
const VALUE_CONNECT_URL: &str = "connect_url";

use super::vault_registry;

/// SafeConsole keys registered devices off this exact prefix — it is not
/// an arbitrary serial. DataLocker's own product-ID table
/// (`safepoint/src/core/models/ProductIDFormat.ts`,
/// `safepoint/src/safeconsole/sdk/Utils.ts`) lists `230A1179.SC{id}` as
/// SafeCrypt's registered code, alongside `230A1200.PB{id}` for
/// PortBlocker — same 13-random-uppercase-hex-char `{id}` scheme, ported
/// from the Rust `safeconsole-sdk` crate's `generate_device_id()`
/// (`safepoint/crates/safeconsole-sdk/src/models/register.rs`). Sending
/// a plain UUID here (this module's original behavior) is very likely
/// why live registration was 500ing with a server-side
/// `IllegalArgumentException` — the server almost certainly parses this
/// field's fixed structure rather than treating it as an opaque string.
const PRODUCT_ID_PREFIX: &str = "230A1179.SC";
const ID_RANDOM_HEX_LEN: usize = 13;

fn generate_device_id() -> String {
    let mut out = String::with_capacity(PRODUCT_ID_PREFIX.len() + ID_RANDOM_HEX_LEN);
    out.push_str(PRODUCT_ID_PREFIX);
    for _ in 0..ID_RANDOM_HEX_LEN {
        let nibble = rand::random::<u8>() % 16;
        out.push(std::char::from_digit(nibble as u32, 16).unwrap().to_ascii_uppercase());
    }
    out
}

/// The device ID this vault registers under, generating and storing one
/// on first call. Must stay stable across re-registration attempts for
/// the same vault — it is the `id` field the registration form sends.
pub fn get_or_create_device_id(vault_path: &str) -> String {
    if let Some(existing) = vault_registry::get_vault_value(vault_path, VALUE_ID) {
        return existing;
    }
    let id = generate_device_id();
    vault_registry::set_vault_value(vault_path, VALUE_ID, &id);
    id
}

/// A device ID for a registration that has no vault to belong to yet —
/// `register` called purely to fetch the password policy, before the
/// vault exists. Nothing is persisted: the vault's own creation
/// registers it properly and stores that identity against it.
pub fn get_or_create_device_id_ephemeral() -> String {
    generate_device_id()
}

/// Stores this vault's private key (PEM) and registered certificate
/// (DER), both DPAPI-wrapped.
pub fn save(vault_path: &str, private_key_pem: &str, certificate_der: &[u8]) -> Result<(), String> {
    if !vault_registry::set_vault_secret(vault_path, VALUE_KEY, private_key_pem.as_bytes()) {
        return Err("failed to store device key".to_string());
    }
    if !vault_registry::set_vault_secret(vault_path, VALUE_CERT, certificate_der) {
        return Err("failed to store device certificate".to_string());
    }
    Ok(())
}

pub fn load(vault_path: &str) -> Option<(String, Vec<u8>)> {
    let key = String::from_utf8(vault_registry::get_vault_secret(vault_path, VALUE_KEY)?).ok()?;
    let cert = vault_registry::get_vault_secret(vault_path, VALUE_CERT)?;
    Some((key, cert))
}

/// Remembers which SafeConsole server this vault registered with, so
/// later commands (`policy`, `change-password`, `password-reset`) don't
/// have to ask the user to re-paste the connection link every time.
pub fn save_connect_url(vault_path: &str, connect_url: &str) -> Result<(), String> {
    if vault_registry::set_vault_value(vault_path, VALUE_CONNECT_URL, connect_url) {
        Ok(())
    } else {
        Err("failed to store connection link".to_string())
    }
}

pub fn load_connect_url(vault_path: &str) -> Option<String> {
    vault_registry::get_vault_value(vault_path, VALUE_CONNECT_URL)
}

/// `%LOCALAPPDATA%\DataLocker\SafeCrypt\device\` — no longer holds any
/// credential, but is still where `machine_id::fallback` keeps
/// `machine_id.txt`, a stable per-machine identifier rather than a secret.
pub fn device_dir() -> std::path::PathBuf {
    let dir = crate::logging::data_root().join("device");
    std::fs::create_dir_all(&dir).ok();
    dir
}
