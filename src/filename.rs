use aes_siv::aead::generic_array::GenericArray;
use aes_siv::siv::{Aes256Siv, CmacSiv};
use aes_siv::aead::KeyInit;
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use sha1::{Sha1, Digest};

const C9R_SUFFIX: &str = ".c9r";

/// Encrypt a filename with the directory ID as associated data.
/// Uses AES-SIV (deterministic authenticated encryption).
/// Returns: base64url(ciphertext) + ".c9r"
pub fn encrypt_filename(
    name: &str,
    dir_id: &str,
    encrypt_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<String, String> {
    // AES-SIV uses a 64-byte combined key: mac_key || encrypt_key
    // (note the order — SIV puts MAC key first)
    let combined_key: Vec<u8> = [mac_key.as_slice(), encrypt_key.as_slice()].concat();
    let key = GenericArray::from_slice(&combined_key);

    let mut cipher = Aes256Siv::new(key);
    let aad = [dir_id.as_bytes()];
    let ciphertext = CmacSiv::encrypt(&mut cipher, &aad, name.as_bytes())
        .map_err(|e| format!("siv encrypt: {e}"))?;

    let encoded = URL_SAFE.encode(&ciphertext);
    Ok(format!("{}{}", encoded, C9R_SUFFIX))
}

/// Decrypt a filename (strip .c9r suffix first).
pub fn decrypt_filename(
    encrypted_name: &str,
    dir_id: &str,
    encrypt_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<String, String> {
    let b64_part = encrypted_name
        .strip_suffix(C9R_SUFFIX)
        .ok_or_else(|| format!("missing {C9R_SUFFIX} suffix"))?;

    let ciphertext = URL_SAFE
        .decode(b64_part)
        .map_err(|e| format!("base64 decode: {e}"))?;

    let combined_key: Vec<u8> = [mac_key.as_slice(), encrypt_key.as_slice()].concat();
    let key = GenericArray::from_slice(&combined_key);

    let mut cipher = Aes256Siv::new(key);
    let aad = [dir_id.as_bytes()];
    let plaintext = CmacSiv::decrypt(&mut cipher, &aad, &ciphertext)
        .map_err(|e| format!("siv decrypt: {e}"))?;

    String::from_utf8(plaintext).map_err(|e| format!("utf8: {e}"))
}

/// Check if an encrypted filename exceeds the shortening threshold.
pub fn should_shorten(encrypted_name: &str, threshold: usize) -> bool {
    encrypted_name.len() > threshold
}

/// Create a shortened filename: SHA1(encrypted_name) + ".c9s"
pub fn shorten_filename(encrypted_name: &str) -> String {
    let hash = Sha1::digest(encrypted_name.as_bytes());
    let encoded = data_encoding::BASE64URL_NOPAD.encode(&hash);
    format!("{}.c9s", encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let ek = [0x11_u8; 32];
        let mk = [0x22_u8; 32];
        let dir_id = "test-dir-id";

        let encrypted = encrypt_filename("hello.txt", dir_id, &ek, &mk).unwrap();
        assert!(encrypted.ends_with(".c9r"));

        let decrypted = decrypt_filename(&encrypted, dir_id, &ek, &mk).unwrap();
        assert_eq!(decrypted, "hello.txt");
    }

    #[test]
    fn test_different_dir_id_fails() {
        let ek = [0x11_u8; 32];
        let mk = [0x22_u8; 32];

        let encrypted = encrypt_filename("hello.txt", "dir-a", &ek, &mk).unwrap();
        assert!(decrypt_filename(&encrypted, "dir-b", &ek, &mk).is_err());
    }
}
