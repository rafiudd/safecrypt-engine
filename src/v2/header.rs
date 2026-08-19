//! nCryptor v2 file header with multi-recipient hybrid PQC key wrapping.

use aws_lc_rs::hmac;

use crate::v2::keypair::{UserKeyBundle, RecipientPublicKey};
use crate::v2::recipient::{self, RecipientBlock};

const MAGIC: &[u8; 4] = b"NC02";
const VERSION: u16 = 0x0002;
const NONCE_SIZE: usize = 12;
const HMAC_SIZE: usize = 32;

pub struct V2Header {
    pub version: u16,
    pub flags: u8,
    pub content_nonce: [u8; NONCE_SIZE],
    pub recipients: Vec<RecipientBlock>,
    pub cek: Option<[u8; 32]>,
}

impl V2Header {
    /// Create a new header wrapping a random CEK for each recipient.
    pub fn create(
        recipients: &[RecipientPublicKey],
        flags: u8,
    ) -> Result<(Self, [u8; 32]), String> {
        let mut cek = [0u8; 32];
        aws_lc_rs::rand::fill(&mut cek)
            .map_err(|e| format!("generate CEK: {e}"))?;

        let mut content_nonce = [0u8; NONCE_SIZE];
        aws_lc_rs::rand::fill(&mut content_nonce)
            .map_err(|e| format!("generate nonce: {e}"))?;

        let mut blocks = Vec::with_capacity(recipients.len());
        for r in recipients {
            blocks.push(recipient::wrap_cek_hybrid(&cek, r)?);
        }

        Ok((
            V2Header {
                version: VERSION,
                flags,
                content_nonce,
                recipients: blocks,
                cek: Some(cek),
            },
            cek,
        ))
    }

    /// Serialize header to bytes (with trailing HMAC).
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let cek = self.cek.ok_or("CEK not set")?;
        let mut buf = Vec::new();

        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&VERSION.to_be_bytes());
        buf.extend_from_slice(&(self.recipients.len() as u16).to_be_bytes());
        buf.push(self.flags);
        buf.push(0x00);
        buf.extend_from_slice(&self.content_nonce);

        for block in &self.recipients {
            buf.extend_from_slice(&block.to_bytes());
        }

        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &cek);
        let tag = hmac::sign(&hmac_key, &buf);
        buf.extend_from_slice(tag.as_ref());

        Ok(buf)
    }

    /// Parse header and unwrap CEK using a password.
    pub fn from_bytes_password(data: &[u8], password: &str) -> Result<(Self, usize), String> {
        let (mut header, size, raw) = Self::parse_raw(data)?;

        // Try each password block
        for block in &header.recipients {
            if block.block_type == recipient::BLOCK_TYPE_PASSWORD {
                if let Ok(cek) = recipient::unwrap_cek_password(block, password) {
                    // Verify HMAC
                    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &cek);
                    hmac::verify(&hmac_key, &raw, &data[raw.len()..raw.len() + HMAC_SIZE])
                        .map_err(|_| "header HMAC failed (wrong password?)".to_string())?;
                    header.cek = Some(cek);
                    return Ok((header, size));
                }
            }
        }
        Err("no password recipient block found or wrong password".to_string())
    }

    /// Parse header and unwrap CEK for the given user (public key).
    pub fn from_bytes(data: &[u8], user: &UserKeyBundle) -> Result<(Self, usize), String> {
        let (mut header, size, raw) = Self::parse_raw(data)?;

        let my_key_id = user.public_bundle().key_id;
        for block in &header.recipients {
            if block.key_id == my_key_id {
                let cek = recipient::unwrap_cek_hybrid(block, user)?;
                let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &cek);
                hmac::verify(&hmac_key, &raw, &data[raw.len()..raw.len() + HMAC_SIZE])
                    .map_err(|_| "header HMAC verification failed".to_string())?;
                header.cek = Some(cek);
                return Ok((header, size));
            }
        }
        Err("no matching recipient block".to_string())
    }

    /// Internal: parse header structure without CEK unwrapping.
    fn parse_raw(data: &[u8]) -> Result<(Self, usize, Vec<u8>), String> {
        if data.len() < 22 {
            return Err("header too short".to_string());
        }
        if &data[0..4] != MAGIC {
            return Err("bad magic".to_string());
        }

        let version = u16::from_be_bytes([data[4], data[5]]);
        if version != VERSION {
            return Err(format!("unsupported version: {version}"));
        }

        let count = u16::from_be_bytes([data[6], data[7]]) as usize;
        let flags = data[8];
        let mut content_nonce = [0u8; NONCE_SIZE];
        content_nonce.copy_from_slice(&data[10..22]);

        let mut pos = 22;
        let mut blocks = Vec::with_capacity(count);
        for _ in 0..count {
            let (block, consumed) = RecipientBlock::from_bytes(&data[pos..])?;
            blocks.push(block);
            pos += consumed;
        }

        if data.len() < pos + HMAC_SIZE {
            return Err("header truncated".to_string());
        }

        let raw = data[..pos].to_vec();
        let total = pos + HMAC_SIZE;

        Ok((
            V2Header {
                version,
                flags,
                content_nonce,
                recipients: blocks,
                cek: None,
            },
            total,
            raw,
        ))
    }
}
