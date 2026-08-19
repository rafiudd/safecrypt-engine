use aes_siv::aead::generic_array::GenericArray;
use aes_siv::siv::{Aes256Siv, CmacSiv};
use aes_siv::aead::KeyInit;
use sha1::{Sha1, Digest};

/// Convert a directory ID to an encrypted two-level path: "XX/YYYYYYYYYY..."
///
/// Algorithm:
/// 1. SIV-encrypt the dirID (empty string for root)
/// 2. SHA1-hash the ciphertext
/// 3. Base32-encode the hash
/// 4. Split into first 2 chars / remaining
pub fn dir_id_to_path(
    dir_id: &str,
    encrypt_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<String, String> {
    // SIV-encrypt the directory ID
    let combined_key: Vec<u8> = [mac_key.as_slice(), encrypt_key.as_slice()].concat();
    let key = GenericArray::from_slice(&combined_key);

    let mut cipher = Aes256Siv::new(key);
    let empty_aad: [&[u8]; 0] = [];
    let ciphertext = CmacSiv::encrypt(&mut cipher, &empty_aad, dir_id.as_bytes())
        .map_err(|e| format!("siv encrypt dir_id: {e}"))?;

    // SHA1 hash
    let hash = Sha1::digest(&ciphertext);

    // Base32 encode (standard alphabet, no padding)
    let encoded = data_encoding::BASE32_NOPAD.encode(&hash);

    // Split: first 2 chars / rest
    if encoded.len() < 2 {
        return Err("base32 too short".to_string());
    }

    Ok(format!("{}/{}", &encoded[..2], &encoded[2..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_root_dir() {
        let ek = [0x11_u8; 32];
        let mk = [0x22_u8; 32];
        let path = dir_id_to_path("", &ek, &mk).unwrap();
        assert_eq!(path.len(), 33); // 2 + "/" + 30 = 33 (SHA1=20 bytes → 32 base32 chars)
        assert_eq!(&path[2..3], "/");
    }

    #[test]
    fn test_deterministic() {
        let ek = [0x11_u8; 32];
        let mk = [0x22_u8; 32];
        let a = dir_id_to_path("some-uuid", &ek, &mk).unwrap();
        let b = dir_id_to_path("some-uuid", &ek, &mk).unwrap();
        assert_eq!(a, b); // SIV is deterministic
    }
}
