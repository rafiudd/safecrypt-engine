//! `header.rs` forked onto AES-256-GCM — see `stream_gcm.rs`'s module
//! doc for why this exists and its compatibility caveats. Same role: an
//! 88-... well, actually smaller now (72 bytes, GCM's overhead is less
//! than CTR+HMAC's) header wrapping a random per-file content key.

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use rand::RngCore;

const NONCE_SIZE: usize = NONCE_LEN; // 12
const CONTENT_KEY_SIZE: usize = 32;
const RESERVED_SIZE: usize = 8;
const PAYLOAD_SIZE: usize = RESERVED_SIZE + CONTENT_KEY_SIZE; // 40
const TAG_SIZE: usize = 16;
pub const HEADER_SIZE: usize = NONCE_SIZE + PAYLOAD_SIZE + TAG_SIZE; // 68

const RESERVED_VALUE: u64 = 0xFFFFFFFFFFFFFFFF;

/// Decrypted file header containing the per-file content key.
pub struct FileHeaderGcm {
    pub nonce: [u8; NONCE_SIZE],
    pub content_key: [u8; CONTENT_KEY_SIZE],
}

impl FileHeaderGcm {
    pub fn new() -> Self {
        let mut rng = rand::thread_rng();
        let mut nonce = [0u8; NONCE_SIZE];
        let mut content_key = [0u8; CONTENT_KEY_SIZE];
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut content_key);
        FileHeaderGcm { nonce, content_key }
    }

    /// Encrypt header to `HEADER_SIZE` bytes: [nonce][encrypted_payload][tag].
    /// `mac_key` is accepted for call-site symmetry with `header.rs` but
    /// unused — GCM needs only one key.
    pub fn marshal(&self, encrypt_key: &[u8; 32], _mac_key: &[u8; 32]) -> Result<[u8; HEADER_SIZE], String> {
        let mut payload = [0u8; PAYLOAD_SIZE];
        payload[..RESERVED_SIZE].copy_from_slice(&RESERVED_VALUE.to_be_bytes());
        payload[RESERVED_SIZE..].copy_from_slice(&self.content_key);

        let unbound = UnboundKey::new(&AES_256_GCM, encrypt_key)
            .map_err(|_| "gcm key init failed".to_string())?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(self.nonce);

        let mut in_out = payload.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
            .map_err(|_| "gcm header seal failed".to_string())?;

        let mut output = [0u8; HEADER_SIZE];
        output[..NONCE_SIZE].copy_from_slice(&self.nonce);
        output[NONCE_SIZE..].copy_from_slice(&in_out);
        Ok(output)
    }

    /// Decrypt a `HEADER_SIZE`-byte header.
    pub fn unmarshal(data: &[u8; HEADER_SIZE], encrypt_key: &[u8; 32], _mac_key: &[u8; 32]) -> Result<Self, String> {
        let nonce: [u8; NONCE_SIZE] = data[..NONCE_SIZE].try_into().unwrap();
        let mut in_out = data[NONCE_SIZE..].to_vec();

        let unbound = UnboundKey::new(&AES_256_GCM, encrypt_key)
            .map_err(|_| "gcm key init failed".to_string())?;
        let key = LessSafeKey::new(unbound);
        let gcm_nonce = Nonce::assume_unique_for_key(nonce);

        let plaintext = key
            .open_in_place(gcm_nonce, Aad::empty(), &mut in_out)
            .map_err(|_| "header GCM verification failed".to_string())?;

        let mut content_key = [0u8; CONTENT_KEY_SIZE];
        content_key.copy_from_slice(&plaintext[RESERVED_SIZE..]);

        Ok(FileHeaderGcm { nonce, content_key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip() {
        let ek = [0xAA_u8; 32];
        let mk = [0xBB_u8; 32];

        let header = FileHeaderGcm::new();
        let original_key = header.content_key;

        let bytes = header.marshal(&ek, &mk).unwrap();
        assert_eq!(bytes.len(), HEADER_SIZE);

        let recovered = FileHeaderGcm::unmarshal(&bytes, &ek, &mk).unwrap();
        assert_eq!(recovered.content_key, original_key);
    }

    #[test]
    fn test_tampered_header_fails() {
        let ek = [0xAA_u8; 32];
        let mk = [0xBB_u8; 32];

        let header = FileHeaderGcm::new();
        let mut bytes = header.marshal(&ek, &mk).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF; // tamper with the tag

        assert!(FileHeaderGcm::unmarshal(&bytes, &ek, &mk).is_err());
    }

    #[test]
    fn smaller_than_ctr_hmac_header() {
        assert_eq!(HEADER_SIZE, 68); // crate::header::HEADER_SIZE is 88
    }
}
