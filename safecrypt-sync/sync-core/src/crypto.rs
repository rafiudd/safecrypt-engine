//! Per-file AES-256-GCM encryption applied by `sync-cli` itself, on top of
//! whatever's already on disk — independent of whether the source is an
//! ncryptor vault (already ciphertext) or plain files. Every file that
//! goes through `backup`/`restore` is wrapped/unwrapped here, so the bytes
//! that ever leave this machine are never plaintext, regardless of what's
//! being backed up. Reuses `ncryptor_sample::stream_gcm` (the same
//! AES-256-GCM chunk cipher vault content already uses) rather than
//! inventing a second implementation.
//!
//! Key comes from the `SYNC_ENCRYPT_PASS` env var — a CLI running headless
//! has no vault-unlock UI to prompt through, so an env var is the only
//! practical secret-input channel here (`sync-tauri` sets it via
//! `Command::env` when it spawns this process).
//!
//! Keys are derived once per process (not per file) via scrypt with a
//! fixed, built-in salt: the key only needs to be stable across a
//! backup/restore pair run with the same password, and a per-user secret
//! doesn't need per-install salt-distribution machinery the way a
//! multi-tenant password store would. Cost matches `masterkey.rs`'s vault
//! KDF for consistency.

use std::fs;
use std::path::Path;

use ncryptor_sample::stream_gcm;
use scrypt::{scrypt, Params};

const SCRYPT_COST: u8 = 15;
const SCRYPT_BLOCK_SIZE: u32 = 8;
const KDF_SALT: &[u8] = b"safecrypt-sync/sync-cli-gcm-v1";

/// File extension appended to every file encrypted by [`encrypt_tree`] —
/// [`decrypt_tree`] refuses to touch anything without it, so pointing
/// restore at a folder that was never encrypted by this module fails
/// loudly instead of silently passing plaintext-shaped bytes into GCM.
const ENCRYPTED_EXT: &str = "syncgcm";

pub struct EncryptionKeys {
    encrypt_key: [u8; 32],
    mac_key: [u8; 32],
}

/// Reads `SYNC_ENCRYPT_PASS` and derives this process's key pair from it.
pub fn keys_from_env() -> Result<EncryptionKeys, String> {
    let password = std::env::var("SYNC_ENCRYPT_PASS")
        .map_err(|_| "SYNC_ENCRYPT_PASS is not set — encryption is required for every transfer".to_string())?;
    derive_keys(password.as_bytes())
}

fn derive_keys(password: &[u8]) -> Result<EncryptionKeys, String> {
    let params = Params::new(SCRYPT_COST, SCRYPT_BLOCK_SIZE, 1, 64)
        .map_err(|e| format!("scrypt params: {e}"))?;
    let mut out = [0u8; 64];
    scrypt(password, KDF_SALT, &params, &mut out).map_err(|e| format!("scrypt: {e}"))?;

    let mut encrypt_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    encrypt_key.copy_from_slice(&out[..32]);
    mac_key.copy_from_slice(&out[32..]);
    Ok(EncryptionKeys { encrypt_key, mac_key })
}

/// Recursively encrypts every file under `src_dir` into `dst_dir`,
/// preserving relative paths and appending `.syncgcm` to each filename.
pub fn encrypt_tree(src_dir: &Path, dst_dir: &Path, keys: &EncryptionKeys) -> Result<(), String> {
    walk(src_dir, src_dir, dst_dir, keys, true)
}

/// Recursively decrypts every `.syncgcm` file under `src_dir` into
/// `dst_dir`, stripping the extension and restoring relative paths.
pub fn decrypt_tree(src_dir: &Path, dst_dir: &Path, keys: &EncryptionKeys) -> Result<(), String> {
    walk(src_dir, src_dir, dst_dir, keys, false)
}

fn walk(
    root: &Path,
    dir: &Path,
    dst_root: &Path,
    keys: &EncryptionKeys,
    encrypting: bool,
) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("file_type {}: {e}", path.display()))?;

        if file_type.is_dir() {
            walk(root, &path, dst_root, keys, encrypting)?;
            continue;
        }

        let rel = path
            .strip_prefix(root)
            .map_err(|e| format!("strip_prefix {}: {e}", path.display()))?;

        let dst_path = if encrypting {
            let mut name = dst_root.join(rel).into_os_string();
            name.push(".");
            name.push(ENCRYPTED_EXT);
            std::path::PathBuf::from(name)
        } else {
            let rel_str = rel.to_string_lossy();
            let stripped = rel_str
                .strip_suffix(&format!(".{ENCRYPTED_EXT}"))
                .ok_or_else(|| {
                    format!(
                        "{} is not a .{ENCRYPTED_EXT} file — refusing to decrypt (was this backed up before encryption was enabled?)",
                        rel.display()
                    )
                })?;
            dst_root.join(stripped)
        };

        if let Some(parent) = dst_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
        }

        let data = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if encrypting {
            let mut out = fs::File::create(&dst_path)
                .map_err(|e| format!("create {}: {e}", dst_path.display()))?;
            stream_gcm::encrypt_file_simple(&data, &mut out, &keys.encrypt_key, &keys.mac_key)?;
        } else {
            let plain = stream_gcm::decrypt_file(&data, &keys.encrypt_key, &keys.mac_key)
                .map_err(|e| format!("decrypt {}: {e}", path.display()))?;
            fs::write(&dst_path, plain).map_err(|e| format!("write {}: {e}", dst_path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_then_decrypt_tree_round_trips() {
        let keys = derive_keys(b"test-password").unwrap();

        let src = std::env::temp_dir().join(format!("sync-crypto-test-src-{}", std::process::id()));
        let staged = std::env::temp_dir().join(format!("sync-crypto-test-staged-{}", std::process::id()));
        let restored = std::env::temp_dir().join(format!("sync-crypto-test-restored-{}", std::process::id()));
        for d in [&src, &staged, &restored] {
            let _ = fs::remove_dir_all(d);
        }
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"hello world").unwrap();
        fs::write(src.join("sub").join("b.txt"), b"nested file contents").unwrap();

        encrypt_tree(&src, &staged, &keys).unwrap();
        assert!(staged.join("a.txt.syncgcm").exists());
        assert!(staged.join("sub").join("b.txt.syncgcm").exists());

        decrypt_tree(&staged, &restored, &keys).unwrap();
        assert_eq!(fs::read(restored.join("a.txt")).unwrap(), b"hello world");
        assert_eq!(
            fs::read(restored.join("sub").join("b.txt")).unwrap(),
            b"nested file contents"
        );

        for d in [&src, &staged, &restored] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn wrong_password_fails_decrypt() {
        let keys_a = derive_keys(b"password-a").unwrap();
        let keys_b = derive_keys(b"password-b").unwrap();

        let mut encrypted = Vec::new();
        stream_gcm::encrypt_file_simple(b"secret", &mut encrypted, &keys_a.encrypt_key, &keys_a.mac_key).unwrap();
        assert!(stream_gcm::decrypt_file(&encrypted, &keys_b.encrypt_key, &keys_b.mac_key).is_err());
    }
}
