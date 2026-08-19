use aws_lc_rs::key_wrap::{AesKek, KeyWrap, AES_256};
use hmac::{Hmac, Mac};
use rand::RngCore;
use scrypt::{scrypt, Params};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const MASTER_KEY_SIZE: usize = 32;
const SCRYPT_COST: u8 = 15; // log2(32768) = 15
const SCRYPT_BLOCK_SIZE: u32 = 8;
const SCRYPT_SALT_SIZE: usize = 8;
const VERSION: u32 = 999;

#[derive(Clone)]
pub struct MasterKey {
    pub encrypt_key: [u8; MASTER_KEY_SIZE],
    pub mac_key: [u8; MASTER_KEY_SIZE],
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedMasterKey {
    pub version: u32,
    #[serde(with = "base64_bytes")]
    pub scrypt_salt: Vec<u8>,
    pub scrypt_cost_param: u32,
    pub scrypt_block_size: u32,
    #[serde(with = "base64_bytes")]
    pub primary_master_key: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub hmac_master_key: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub version_mac: Vec<u8>,
}

// Custom serde for base64-encoded byte arrays (matching Go's JSON encoding of []byte)
mod base64_bytes {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        STANDARD.decode(&s).map_err(serde::de::Error::custom)
    }
}

/// SHA256-hashes a user-entered password. Call this exactly once, at the
/// point of capture — the CLI arg/prompt/stdin read, or the GUI form
/// submit handler — and pass the *result* everywhere downstream
/// (`MasterKey::from_encrypted`/`to_encrypted` below, the mount engine's
/// stdin pipe, etc.). Nothing past that one call site should ever see
/// what the user actually typed: if a password gets reused on another
/// service, this way nothing downstream of input capture can leak it in
/// a directly-usable form, even if some other layer's logging/IPC/memory
/// state is ever exposed.
///
/// Note: this changes the scrypt key-derivation input, so it is
/// intentionally NOT compatible with vaults created before this existed,
/// nor with genuine Cryptomator-format vaults (which hash the raw
/// password directly) — see the `dokan-mount`-style opt-in flag planned
/// for legacy/Cryptomator support.
pub fn hash_password(raw: &str) -> String {
    use sha2::Digest;
    hex::encode(Sha256::digest(raw.as_bytes()))
}

impl MasterKey {
    /// Generate a new random master key pair.
    pub fn new() -> Self {
        let mut rng = rand::thread_rng();
        let mut encrypt_key = [0u8; MASTER_KEY_SIZE];
        let mut mac_key = [0u8; MASTER_KEY_SIZE];
        rng.fill_bytes(&mut encrypt_key);
        rng.fill_bytes(&mut mac_key);
        MasterKey {
            encrypt_key,
            mac_key,
        }
    }

    /// Unlock master key from mk.ncryptor JSON using a passphrase.
    /// `passphrase` must already be `hash_password()`'d by the caller —
    /// this never sees the user's raw input.
    pub fn from_encrypted(json_bytes: &[u8], passphrase: &str) -> Result<Self, String> {
        let enc: EncryptedMasterKey =
            serde_json::from_slice(json_bytes).map_err(|e| format!("parse mk.ncryptor: {e}"))?;

        // Derive KEK via scrypt
        let params = Params::new(SCRYPT_COST, SCRYPT_BLOCK_SIZE, 1, MASTER_KEY_SIZE)
            .map_err(|e| format!("scrypt params: {e}"))?;
        let mut kek_bytes = [0u8; MASTER_KEY_SIZE];
        scrypt(
            passphrase.as_bytes(),
            &enc.scrypt_salt,
            &params,
            &mut kek_bytes,
        )
        .map_err(|e| format!("scrypt: {e}"))?;

        // AES Key Unwrap (RFC 3394 / NIST SP 800-38F, via aws-lc-rs so this
        // is FIPS-covered when the `fips` feature is built — the KEK bytes
        // above are still scrypt-derived, so this stays fully compatible
        // with every vault's existing mk.ncryptor)
        let mut encrypt_key = [0u8; MASTER_KEY_SIZE];
        AesKek::new(&AES_256, &kek_bytes)
            .and_then(|kek| kek.unwrap(&enc.primary_master_key, &mut encrypt_key))
            .map_err(|_| "unwrap primary key failed".to_string())?;

        let mut mac_key = [0u8; MASTER_KEY_SIZE];
        AesKek::new(&AES_256, &kek_bytes)
            .and_then(|kek| kek.unwrap(&enc.hmac_master_key, &mut mac_key))
            .map_err(|_| "unwrap hmac key failed".to_string())?;

        Ok(MasterKey {
            encrypt_key,
            mac_key,
        })
    }

    /// Lock master key with a passphrase and serialize to mk.ncryptor JSON.
    /// `passphrase` must already be `hash_password()`'d by the caller —
    /// this never sees the user's raw input.
    pub fn to_encrypted(&self, passphrase: &str) -> Result<Vec<u8>, String> {
        let mut rng = rand::thread_rng();

        // Generate random salt
        let mut salt = vec![0u8; SCRYPT_SALT_SIZE];
        rng.fill_bytes(&mut salt);

        // Derive KEK
        let params = Params::new(SCRYPT_COST, SCRYPT_BLOCK_SIZE, 1, MASTER_KEY_SIZE)
            .map_err(|e| format!("scrypt params: {e}"))?;
        let mut kek_bytes = [0u8; MASTER_KEY_SIZE];
        scrypt(passphrase.as_bytes(), &salt, &params, &mut kek_bytes)
            .map_err(|e| format!("scrypt: {e}"))?;

        // AES Key Wrap (RFC 3394 / NIST SP 800-38F, via aws-lc-rs)
        let mut wrapped_encrypt = vec![0u8; MASTER_KEY_SIZE + 8];
        AesKek::new(&AES_256, &kek_bytes)
            .and_then(|kek| kek.wrap(&self.encrypt_key, &mut wrapped_encrypt))
            .map_err(|_| "wrap primary key failed".to_string())?;

        let mut wrapped_mac = vec![0u8; MASTER_KEY_SIZE + 8];
        AesKek::new(&AES_256, &kek_bytes)
            .and_then(|kek| kek.wrap(&self.mac_key, &mut wrapped_mac))
            .map_err(|_| "wrap hmac key failed".to_string())?;

        // Version MAC: HMAC-SHA256(mac_key, version_as_big_endian_u32)
        let mut hmac = HmacSha256::new_from_slice(&self.mac_key)
            .map_err(|e| format!("hmac init: {e}"))?;
        hmac.update(&VERSION.to_be_bytes());
        let version_mac = hmac.finalize().into_bytes().to_vec();

        let enc = EncryptedMasterKey {
            version: VERSION,
            scrypt_salt: salt,
            scrypt_cost_param: 1 << SCRYPT_COST,
            scrypt_block_size: SCRYPT_BLOCK_SIZE,
            primary_master_key: wrapped_encrypt,
            hmac_master_key: wrapped_mac,
            version_mac,
        };

        serde_json::to_vec(&enc).map_err(|e| format!("serialize: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip() {
        let mk = MasterKey::new();
        let encrypted = mk.to_encrypted("test-password").unwrap();
        let recovered = MasterKey::from_encrypted(&encrypted, "test-password").unwrap();
        assert_eq!(mk.encrypt_key, recovered.encrypt_key);
        assert_eq!(mk.mac_key, recovered.mac_key);
    }

    #[test]
    fn test_wrong_password() {
        let mk = MasterKey::new();
        let encrypted = mk.to_encrypted("correct").unwrap();
        assert!(MasterKey::from_encrypted(&encrypted, "wrong").is_err());
    }
}

#[cfg(test)]
mod fips_compat_tests {
    use super::*;
    use aes::Aes256;
    use aes_kw::Kek as OldKek;
    use aws_lc_rs::key_wrap::{AesKek, KeyWrap, AES_256};

    #[test]
    fn old_wrap_new_unwrap_cross_compat() {
        let kek_bytes = [0x42u8; MASTER_KEY_SIZE];
        let plaintext = [0x99u8; MASTER_KEY_SIZE];

        let old_kek = OldKek::<Aes256>::from(kek_bytes);
        let mut old_wrapped = vec![0u8; MASTER_KEY_SIZE + 8];
        old_kek.wrap(&plaintext, &mut old_wrapped).unwrap();

        let mut new_unwrapped = [0u8; MASTER_KEY_SIZE];
        AesKek::new(&AES_256, &kek_bytes)
            .and_then(|kek| kek.unwrap(&old_wrapped, &mut new_unwrapped))
            .unwrap();
        assert_eq!(plaintext, new_unwrapped);
    }

    #[test]
    fn new_wrap_old_unwrap_cross_compat() {
        let kek_bytes = [0x77u8; MASTER_KEY_SIZE];
        let plaintext = [0x11u8; MASTER_KEY_SIZE];

        let mut new_wrapped = vec![0u8; MASTER_KEY_SIZE + 8];
        AesKek::new(&AES_256, &kek_bytes)
            .and_then(|kek| kek.wrap(&plaintext, &mut new_wrapped))
            .unwrap();

        let old_kek = OldKek::<Aes256>::from(kek_bytes);
        let mut old_unwrapped = [0u8; MASTER_KEY_SIZE];
        old_kek.unwrap(&new_wrapped, &mut old_unwrapped).unwrap();
        assert_eq!(plaintext, old_unwrapped);
    }
}
