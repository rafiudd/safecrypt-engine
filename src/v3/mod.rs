//! NC03 — constant-header vault-backed format.
//!
//! Wire format:
//!   [magic     "NC03"        4 B]
//!   [version   0x0003        2 B]
//!   [fileId    KSUID        20 B]  ← lets broker resolve which vault
//!   [nonce                  12 B]  ← content nonce (same use as v2)
//!   [header MAC             32 B]  ← HMAC-SHA-256 over the 38 bytes above,
//!                                    key = CEK. Detects header tampering.
//!   [encrypted content chunks…  ]  ← same as v2 stream layer
//!
//! Total header: 70 bytes regardless of recipient count or device count.
//!
//! Recipient wrappings do NOT live in the file. They live on the broker
//! keyed by vaultId → { keyIdB64 → wrapped_bundle }, and a file's fileId
//! maps to its vaultId. See VAULTS.md.

use crate::stream;

pub mod sharing;

pub const MAGIC: &[u8; 4] = b"NC03";
pub const VERSION: u16 = 0x0003;
pub const FILEID_LEN: usize = 20;   // KSUID bytes
pub const NONCE_LEN: usize = 12;
pub const HEADER_MAC_LEN: usize = 32;
pub const HEADER_LEN: usize = 4 + 2 + FILEID_LEN + NONCE_LEN + HEADER_MAC_LEN;

/// A parsed NC03 header (without the trailing encrypted content).
pub struct Header {
    pub file_id: [u8; FILEID_LEN],
    pub nonce:   [u8; NONCE_LEN],
    pub mac:     [u8; HEADER_MAC_LEN],
}

impl Header {
    /// Serialize header bytes for MAC computation (everything except the MAC itself).
    pub fn mac_input(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER_LEN - HEADER_MAC_LEN);
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&VERSION.to_be_bytes());
        buf.extend_from_slice(&self.file_id);
        buf.extend_from_slice(&self.nonce);
        buf
    }
}

/// Encrypt `plaintext` into an NC03 file. Caller has already obtained a CEK
/// from wherever CEKs come from (e.g. by unwrapping the vault key).
/// `file_id` is the KSUID that lets the broker resolve which vault to look
/// up wrappings from at read time.
pub fn encrypt(
    plaintext: &[u8],
    cek: &[u8; 32],
    file_id: &[u8; FILEID_LEN],
) -> Result<Vec<u8>, String> {
    // Fresh content nonce per file. In v2 this was called `content_nonce`
    // and was used in the same role.
    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|e| format!("rand: {e}"))?;

    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + 4096);
    // Header without MAC yet.
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(file_id);
    out.extend_from_slice(&nonce);

    // Header MAC over the bytes we just wrote, key = CEK.
    let mac_input = &out[..HEADER_LEN - HEADER_MAC_LEN];
    let hmac_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, cek);
    let tag = aws_lc_rs::hmac::sign(&hmac_key, mac_input);
    out.extend_from_slice(&tag.as_ref()[..HEADER_MAC_LEN]);

    // Content layer — same as v2.
    let mac_key = derive_mac_key(cek);
    stream::encrypt_file_simple(plaintext, &mut out, cek, &mac_key)?;
    Ok(out)
}

/// Parse an NC03 header without verifying the MAC.
pub fn parse_header(bytes: &[u8]) -> Result<Header, String> {
    if bytes.len() < HEADER_LEN {
        return Err(format!("truncated (got {}, need {} for header)", bytes.len(), HEADER_LEN));
    }
    if &bytes[..4] != MAGIC {
        return Err("not an NC03 file".into());
    }
    let ver = u16::from_be_bytes([bytes[4], bytes[5]]);
    if ver != VERSION {
        return Err(format!("unsupported NC03 version 0x{:04x}", ver));
    }
    let mut file_id = [0u8; FILEID_LEN];
    file_id.copy_from_slice(&bytes[6..6 + FILEID_LEN]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[6 + FILEID_LEN..6 + FILEID_LEN + NONCE_LEN]);
    let mut mac = [0u8; HEADER_MAC_LEN];
    mac.copy_from_slice(&bytes[HEADER_LEN - HEADER_MAC_LEN..HEADER_LEN]);
    Ok(Header { file_id, nonce, mac })
}

/// Verify header MAC + decrypt content.
pub fn decrypt(bytes: &[u8], cek: &[u8; 32]) -> Result<Vec<u8>, String> {
    let header = parse_header(bytes)?;
    // Verify header MAC before touching content — cheap tamper check.
    let hmac_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, cek);
    aws_lc_rs::hmac::verify(&hmac_key, &header.mac_input(), &header.mac)
        .map_err(|_| "header MAC failed — wrong CEK or tampered file".to_string())?;

    let mac_key = derive_mac_key(cek);
    stream::decrypt_file(&bytes[HEADER_LEN..], cek, &mac_key)
}

fn derive_mac_key(cek: &[u8; 32]) -> [u8; 32] {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, cek);
    let tag = aws_lc_rs::hmac::sign(&key, b"SafeSync-v2-MAC-Key");
    let mut mk = [0u8; 32];
    mk.copy_from_slice(&tag.as_ref()[..32]);
    mk
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut cek = [0u8; 32];
        aws_lc_rs::rand::fill(&mut cek).unwrap();
        let mut fid = [0u8; FILEID_LEN];
        aws_lc_rs::rand::fill(&mut fid).unwrap();

        let plaintext = b"hello NC03 constant-header world";
        let nc = encrypt(plaintext, &cek, &fid).unwrap();

        // Header is exactly 70 bytes regardless of recipients (there are none in the file)
        assert!(nc.len() >= HEADER_LEN);
        assert_eq!(&nc[..4], MAGIC);

        let hdr = parse_header(&nc).unwrap();
        assert_eq!(hdr.file_id, fid);

        let pt = decrypt(&nc, &cek).unwrap();
        assert_eq!(pt, plaintext);
    }

    #[test]
    fn wrong_cek_fails_at_header_mac() {
        let mut cek = [0u8; 32];
        aws_lc_rs::rand::fill(&mut cek).unwrap();
        let mut bad = [0u8; 32];
        aws_lc_rs::rand::fill(&mut bad).unwrap();
        let mut fid = [0u8; FILEID_LEN];
        aws_lc_rs::rand::fill(&mut fid).unwrap();

        let nc = encrypt(b"secret", &cek, &fid).unwrap();
        let err = decrypt(&nc, &bad).unwrap_err();
        assert!(err.contains("header MAC failed"), "got {err}");
    }

    #[test]
    fn tampered_header_detected() {
        let mut cek = [0u8; 32];
        aws_lc_rs::rand::fill(&mut cek).unwrap();
        let mut fid = [0u8; FILEID_LEN];
        aws_lc_rs::rand::fill(&mut fid).unwrap();

        let mut nc = encrypt(b"hello", &cek, &fid).unwrap();
        // Flip a byte inside the fileId region
        nc[10] ^= 0x01;
        let err = decrypt(&nc, &cek).unwrap_err();
        assert!(err.contains("header MAC failed"), "got {err}");
    }
}
