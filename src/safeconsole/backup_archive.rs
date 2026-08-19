//! Password-based, portable (no DPAPI — opens on any machine, unlike the
//! registry mirror in `vault_registry.rs`) container for the
//! vault-restore bundle. Not a real archive format — no third-party tool
//! needs to open this, only SafeCrypt.exe's own `backup`/`restore`
//! subcommands do, so a small custom format is simpler than wiring up a
//! real zip/7z library. AES-256-GCM (via aws-lc-rs, same primitive the
//! vault's own file-content cipher uses — FIPS-covered when built with
//! the `fips` feature), key PBKDF2-derived from the backup password.

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::pbkdf2;
use rand::RngCore;
use std::num::NonZeroU32;

const MAGIC: &[u8; 4] = b"SCB1"; // SafeCrypt Backup, format version 1
const SALT_LEN: usize = 16;
// OWASP's 2023 minimum recommendation for PBKDF2-HMAC-SHA256 — this key
// only ever needs deriving at backup/restore time (not per-file, not
// per-mount), so the extra cost is a non-issue.
const PBKDF2_ITERATIONS: u32 = 600_000;

fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERATIONS).unwrap(),
        salt,
        password.as_bytes(),
        &mut key,
    );
    key
}

/// Encrypts `plaintext` under `password`. Output layout:
/// `MAGIC (4) || salt (16) || nonce (12) || ciphertext+tag`. A fresh
/// random salt and nonce every call, so encrypting the same bundle twice
/// with the same password never produces the same bytes.
pub fn encrypt(plaintext: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let key_bytes = derive_key(password, &salt);

    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| "backup key init failed".to_string())?;
    let key = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| "backup encryption failed".to_string())?;

    let mut out = Vec::with_capacity(4 + SALT_LEN + NONCE_LEN + in_out.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Reverses `encrypt` — fails closed (wrong password, truncated/corrupt
/// file, or not a SafeCrypt backup at all) rather than ever returning
/// garbage, since GCM's tag check rejects any tampering or key mismatch.
pub fn decrypt(data: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if data.len() < 4 + SALT_LEN + NONCE_LEN || &data[..4] != MAGIC {
        return Err("not a SafeCrypt backup file".to_string());
    }
    let salt = &data[4..4 + SALT_LEN];
    let nonce_bytes: [u8; NONCE_LEN] = data[4 + SALT_LEN..4 + SALT_LEN + NONCE_LEN]
        .try_into()
        .map_err(|_| "truncated backup file".to_string())?;
    let ciphertext = &data[4 + SALT_LEN + NONCE_LEN..];

    let key_bytes = derive_key(password, salt);
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| "backup key init failed".to_string())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| "wrong password, or backup file is corrupt".to_string())?;
    Ok(plaintext.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let plaintext = b"{\"mk.scm\":{},\"vault.scm\":\"x\",\"server.scm\":{}}";
        let encrypted = encrypt(plaintext, "correct horse battery staple").unwrap();
        let decrypted = decrypt(&encrypted, "correct horse battery staple").unwrap();
        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn wrong_password_fails() {
        let encrypted = encrypt(b"secret", "right").unwrap();
        assert!(decrypt(&encrypted, "wrong").is_err());
    }
}
