use aes::Aes256;
use cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const NONCE_SIZE: usize = 16;
const CONTENT_KEY_SIZE: usize = 32;
const RESERVED_SIZE: usize = 8;
const PAYLOAD_SIZE: usize = RESERVED_SIZE + CONTENT_KEY_SIZE; // 40
const MAC_SIZE: usize = 32;
pub const HEADER_SIZE: usize = NONCE_SIZE + PAYLOAD_SIZE + MAC_SIZE; // 88

const RESERVED_VALUE: u64 = 0xFFFFFFFFFFFFFFFF;

/// Decrypted file header containing the per-file content key.
pub struct FileHeader {
    pub nonce: [u8; NONCE_SIZE],
    pub content_key: [u8; CONTENT_KEY_SIZE],
}

impl FileHeader {
    /// Generate a new random header with a fresh content key.
    pub fn new() -> Self {
        let mut rng = rand::thread_rng();
        let mut nonce = [0u8; NONCE_SIZE];
        let mut content_key = [0u8; CONTENT_KEY_SIZE];
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut content_key);
        FileHeader { nonce, content_key }
    }

    /// Encrypt header to 88 bytes: [nonce][encrypted_payload][hmac]
    pub fn marshal(&self, encrypt_key: &[u8; 32], mac_key: &[u8; 32]) -> Result<[u8; HEADER_SIZE], String> {
        // Build plaintext payload: 8 bytes reserved + 32 bytes content key
        let mut payload = [0u8; PAYLOAD_SIZE];
        payload[..RESERVED_SIZE].copy_from_slice(&RESERVED_VALUE.to_be_bytes());
        payload[RESERVED_SIZE..].copy_from_slice(&self.content_key);

        // Encrypt payload with AES-256-CTR
        let mut encrypted_payload = payload;
        let mut cipher = Aes256Ctr::new(encrypt_key.into(), self.nonce.as_ref().into());
        cipher.apply_keystream(&mut encrypted_payload);

        // HMAC-SHA256(mac_key, nonce || encrypted_payload)
        let mut hmac = HmacSha256::new_from_slice(mac_key)
            .map_err(|e| format!("hmac init: {e}"))?;
        hmac.update(&self.nonce);
        hmac.update(&encrypted_payload);
        let mac = hmac.finalize().into_bytes();

        // Assemble: nonce || encrypted_payload || mac
        let mut output = [0u8; HEADER_SIZE];
        output[..NONCE_SIZE].copy_from_slice(&self.nonce);
        output[NONCE_SIZE..NONCE_SIZE + PAYLOAD_SIZE].copy_from_slice(&encrypted_payload);
        output[NONCE_SIZE + PAYLOAD_SIZE..].copy_from_slice(&mac);

        Ok(output)
    }

    /// Decrypt an 88-byte header.
    pub fn unmarshal(data: &[u8; HEADER_SIZE], encrypt_key: &[u8; 32], mac_key: &[u8; 32]) -> Result<Self, String> {
        let nonce: [u8; NONCE_SIZE] = data[..NONCE_SIZE].try_into().unwrap();
        let encrypted_payload = &data[NONCE_SIZE..NONCE_SIZE + PAYLOAD_SIZE];
        let expected_mac = &data[NONCE_SIZE + PAYLOAD_SIZE..];

        // Verify HMAC
        let mut hmac = HmacSha256::new_from_slice(mac_key)
            .map_err(|e| format!("hmac init: {e}"))?;
        hmac.update(&nonce);
        hmac.update(encrypted_payload);
        hmac.verify_slice(expected_mac)
            .map_err(|_| "header HMAC verification failed".to_string())?;

        // Decrypt payload
        let mut payload = [0u8; PAYLOAD_SIZE];
        payload.copy_from_slice(encrypted_payload);
        let mut cipher = Aes256Ctr::new(encrypt_key.into(), nonce.as_ref().into());
        cipher.apply_keystream(&mut payload);

        // Extract content key (skip 8-byte reserved)
        let mut content_key = [0u8; CONTENT_KEY_SIZE];
        content_key.copy_from_slice(&payload[RESERVED_SIZE..]);

        Ok(FileHeader { nonce, content_key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip() {
        let ek = [0xAA_u8; 32];
        let mk = [0xBB_u8; 32];

        let header = FileHeader::new();
        let original_key = header.content_key;

        let bytes = header.marshal(&ek, &mk).unwrap();
        assert_eq!(bytes.len(), HEADER_SIZE);

        let recovered = FileHeader::unmarshal(&bytes, &ek, &mk).unwrap();
        assert_eq!(recovered.content_key, original_key);
    }

    #[test]
    fn test_tampered_header_fails() {
        let ek = [0xAA_u8; 32];
        let mk = [0xBB_u8; 32];

        let header = FileHeader::new();
        let mut bytes = header.marshal(&ek, &mk).unwrap();
        bytes[20] ^= 0xFF; // tamper with encrypted payload

        assert!(FileHeader::unmarshal(&bytes, &ek, &mk).is_err());
    }
}
