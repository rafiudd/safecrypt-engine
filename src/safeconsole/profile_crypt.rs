//! Profile-key wrapping — the macOS stand-in for DPAPI.
//!
//! Windows hands a secret to `CryptProtectData`, gets an opaque blob back,
//! and writes that blob into the registry. The key belongs to the logged-in
//! user's profile: no prompt while they are logged in, useless to anyone
//! else, and nothing extra to store. Everything the vault registry keeps
//! secret is handled that way.
//!
//! macOS has no CryptProtectData, so this rebuilds the same shape: one key
//! for the user's profile, AES-256-GCM over it, and the ciphertext stored
//! inline in `vaults.plist` exactly where Windows puts its blob in the
//! registry hive.
//!
//! # Why one key rather than one keychain item per vault
//!
//! The earlier version stored each vault's key material as its own keychain
//! item, which is not what the Windows side does and is worse in practice:
//! the number of items grows with the number of vaults, every one of them is
//! a separate thing to authorise, migrate and clean up, and an orphan left
//! behind by a deleted vault is live key material nobody is tracking.
//!
//! One profile key means one item, created once. Vault secrets live in the
//! plist as opaque blobs - so the plist can be copied, backed up or synced
//! without carrying anything usable, which is the property DPAPI provides on
//! the Windows side.

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use base64::Engine;

/// Marks a blob written by this scheme. Version prefix rather than bare
/// base64, so a later change of cipher can be told apart from this one
/// instead of failing as corruption.
const PREFIX: &str = "dp1:";

fn engine() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn aead(key: &[u8; 32]) -> Option<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, key).ok().map(LessSafeKey::new)
}

/// Wraps `data` with the profile key. Returns None if the key is
/// unavailable, which the caller must treat as "do not delete the plaintext"
/// rather than as an empty result.
pub fn protect(data: &[u8]) -> Option<String> {
    let key = super::keychain::profile_key()?;
    let sealing = aead(&key)?;

    // A fresh nonce per blob. Reusing one under a fixed key is the way to
    // lose GCM's guarantees entirely, and these blobs are rewritten whenever
    // a password changes.
    let mut nonce_bytes = [0u8; NONCE_LEN];
    if aws_lc_rs::rand::fill(&mut nonce_bytes).is_err() {
        return None;
    }
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut buffer = data.to_vec();
    sealing
        .seal_in_place_append_tag(nonce, Aad::empty(), &mut buffer)
        .ok()?;

    let mut out = Vec::with_capacity(NONCE_LEN + buffer.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&buffer);
    Some(format!("{PREFIX}{}", engine().encode(&out)))
}

/// Unwraps a blob written by `protect`. Anything that is not one of ours is
/// rejected rather than guessed at.
pub fn unprotect(encoded: &str) -> Option<Vec<u8>> {
    let body = encoded.strip_prefix(PREFIX)?;
    let raw = engine().decode(body).ok()?;
    if raw.len() <= NONCE_LEN {
        return None;
    }

    let key = super::keychain::profile_key()?;
    let opening = aead(&key)?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&raw[..NONCE_LEN]);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut buffer = raw[NONCE_LEN..].to_vec();
    let plain = opening.open_in_place(nonce, Aad::empty(), &mut buffer).ok()?;
    Some(plain.to_vec())
}

/// Whether a stored value was written by this scheme, so callers can tell a
/// wrapped blob from a plain value or from the older keychain reference.
pub fn is_protected(value: &str) -> bool {
    value.starts_with(PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_tampering() {
        let secret = b"primaryMasterKey material";
        let Some(blob) = protect(secret) else {
            // No profile key available (an unsigned test binary cannot reach
            // the keychain); nothing to assert.
            return;
        };

        assert!(is_protected(&blob));
        assert!(!blob.contains("primaryMasterKey"), "must not be readable");
        assert_eq!(unprotect(&blob).as_deref(), Some(&secret[..]));

        // Every blob gets its own nonce, so the same input must not produce
        // the same ciphertext twice.
        let again = protect(secret).expect("second wrap");
        assert_ne!(blob, again, "nonce must not repeat");

        // GCM must reject a flipped bit rather than return altered plaintext.
        let mut bad = blob.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == 'A' { 'B' } else { 'A' });
        assert_eq!(unprotect(&bad), None, "tampering must not decrypt");

        assert_eq!(unprotect("not-ours"), None);
    }
}
