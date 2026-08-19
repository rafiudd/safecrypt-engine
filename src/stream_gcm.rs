//! Alternative chunk cipher: AES-256-GCM (via aws-lc-rs) instead of
//! `stream.rs`'s AES-256-CTR + separate HMAC-SHA256.
//!
//! This is a **fork**, not a replacement — `stream.rs` stays exactly as
//! it is, this file exists purely so the two schemes can be benchmarked
//! head-to-head (see `streamfile.rs`'s `bench_crypto_breakdown`, and
//! `streamfile_gcm.rs`'s equivalent). See docs/CBFS_MOUNT_PERFORMANCE.md
//! for why: HMAC-SHA256 (software, no SHA-NI on the test machine) turned
//! out to be the actual throughput ceiling for real mounts, not disk I/O
//! or the mount layer itself. GCM replaces the separate encrypt+HMAC
//! passes with a single hardware-accelerated (AES-NI + PCLMULQDQ) AEAD
//! pass, while keeping the same per-chunk-independent authentication
//! property (each chunk's tag covers only its own index + nonce +
//! ciphertext — nothing chains between chunks, same as `stream.rs`).
//!
//! Wire format differs from `stream.rs`'s: GCM's standard nonce is 12
//! bytes (not 16) and its tag is 16 bytes (not 32), so this is NOT
//! byte-compatible with existing vaults — promoting this out of "fork for
//! testing" status would need an explicit vault format version, the same
//! way `v2`/`v3` already version the recipient-sharing header format.
//!
//! `mac_key` is accepted in these signatures (matching `stream.rs`'s
//! shape, so vault key material doesn't need to change to compare the
//! two) but unused — GCM only needs one key, unlike encrypt-then-MAC.

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use rand::RngCore;

pub(crate) const CHUNK_PAYLOAD_SIZE: usize = 32 * 1024; // same as stream.rs, for apples-to-apples comparison
pub(crate) const CHUNK_NONCE_SIZE: usize = NONCE_LEN; // 12
pub(crate) const CHUNK_TAG_SIZE: usize = 16;
pub(crate) const CHUNK_ENCRYPTED_SIZE: usize = CHUNK_NONCE_SIZE + CHUNK_PAYLOAD_SIZE + CHUNK_TAG_SIZE;

fn gcm_key(content_key: &[u8; 32]) -> Result<LessSafeKey, String> {
    let unbound = UnboundKey::new(&AES_256_GCM, content_key)
        .map_err(|_| "gcm key init failed".to_string())?;
    Ok(LessSafeKey::new(unbound))
}

/// Encrypt a single chunk. Returns nonce || ciphertext || tag.
pub(crate) fn encrypt_chunk(
    plaintext: &[u8],
    chunk_num: u64,
    content_key: &[u8; 32],
    _mac_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    assert!(plaintext.len() <= CHUNK_PAYLOAD_SIZE);

    let mut nonce_bytes = [0u8; CHUNK_NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let key = gcm_key(content_key)?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    // AAD binds the chunk index into the tag, same role `stream.rs`'s
    // HMAC input (header_nonce || chunk_num || chunk_nonce) plays: a
    // chunk can't be silently reordered or spliced from another file.
    let aad = Aad::from(chunk_num.to_be_bytes());

    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, aad, &mut in_out)
        .map_err(|_| format!("gcm seal failed for chunk {chunk_num}"))?;

    let mut output = Vec::with_capacity(CHUNK_NONCE_SIZE + in_out.len());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&in_out);
    Ok(output)
}

/// Decrypt a single chunk. Input: nonce || ciphertext || tag.
pub(crate) fn decrypt_chunk(
    data: &[u8],
    chunk_num: u64,
    content_key: &[u8; 32],
    _mac_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    if data.len() < CHUNK_NONCE_SIZE + CHUNK_TAG_SIZE {
        return Err("chunk too small".to_string());
    }

    let nonce_bytes: [u8; CHUNK_NONCE_SIZE] = data[..CHUNK_NONCE_SIZE].try_into().unwrap();
    let mut in_out = data[CHUNK_NONCE_SIZE..].to_vec();

    let key = gcm_key(content_key)?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let aad = Aad::from(chunk_num.to_be_bytes());

    let plaintext_len = key
        .open_in_place(nonce, aad, &mut in_out)
        .map_err(|_| format!("chunk {chunk_num} GCM verification failed"))?
        .len();
    in_out.truncate(plaintext_len);
    Ok(in_out)
}

/// Calculate encrypted file size from plaintext size — mirrors
/// `stream::encrypted_size`, using this format's smaller per-chunk
/// overhead (28 bytes vs. 48).
pub fn encrypted_size(plaintext_size: u64) -> u64 {
    use crate::header_gcm::HEADER_SIZE;

    let full_chunks = plaintext_size / CHUNK_PAYLOAD_SIZE as u64;
    let full_chunk_bytes = full_chunks * CHUNK_ENCRYPTED_SIZE as u64;
    let remainder = plaintext_size % CHUNK_PAYLOAD_SIZE as u64;
    let remainder_bytes = if remainder > 0 || plaintext_size == 0 {
        remainder + (CHUNK_NONCE_SIZE + CHUNK_TAG_SIZE) as u64
    } else {
        0
    };

    HEADER_SIZE as u64 + full_chunk_bytes + remainder_bytes
}

/// Inverse of `encrypted_size` — mirrors `stream::plaintext_size`.
pub fn plaintext_size(encrypted_size: u64) -> Result<u64, String> {
    use crate::header_gcm::HEADER_SIZE;
    const OVERHEAD: u64 = (CHUNK_NONCE_SIZE + CHUNK_TAG_SIZE) as u64;

    let content_size = encrypted_size
        .checked_sub(HEADER_SIZE as u64)
        .ok_or("encrypted file smaller than header")?;

    let full_chunks = content_size / CHUNK_ENCRYPTED_SIZE as u64;
    let remainder_enc = content_size % CHUNK_ENCRYPTED_SIZE as u64;

    if remainder_enc == 0 {
        Ok(full_chunks * CHUNK_PAYLOAD_SIZE as u64)
    } else {
        let remainder_plain = remainder_enc
            .checked_sub(OVERHEAD)
            .ok_or("encrypted file has invalid trailing chunk")?;
        Ok(full_chunks * CHUNK_PAYLOAD_SIZE as u64 + remainder_plain)
    }
}

/// Whole-file encrypt: header + chunks, all in memory. Mirrors
/// `stream::encrypt_file_simple` — used for small files (`browse.rs`'s
/// non-streaming `create_file`) and by the sharing layer (`v3/mod.rs`),
/// where GCM support is a mechanical swap of this function, not an
/// architecture change (the sharing envelope only wraps the CEK; it
/// doesn't care which cipher consumes it).
pub fn encrypt_file_simple(
    plaintext: &[u8],
    dst: &mut dyn std::io::Write,
    encrypt_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<u64, String> {
    use crate::header_gcm::FileHeaderGcm;

    let header = FileHeaderGcm::new();
    let header_bytes = header.marshal(encrypt_key, mac_key)?;
    dst.write_all(&header_bytes)
        .map_err(|e| format!("write header: {e}"))?;

    let mut total = header_bytes.len() as u64;
    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(CHUNK_PAYLOAD_SIZE).collect()
    };

    for (i, chunk) in chunks.iter().enumerate() {
        let encrypted = encrypt_chunk(chunk, i as u64, &header.content_key, mac_key)?;
        dst.write_all(&encrypted)
            .map_err(|e| format!("write chunk: {e}"))?;
        total += encrypted.len() as u64;
    }

    Ok(total)
}

/// Decrypt an entire file from encrypted bytes. Mirrors `stream::decrypt_file`.
pub fn decrypt_file(
    encrypted: &[u8],
    encrypt_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    use crate::header_gcm::{FileHeaderGcm, HEADER_SIZE};

    if encrypted.len() < HEADER_SIZE {
        return Err("file too small for header".to_string());
    }

    let header_data: [u8; HEADER_SIZE] = encrypted[..HEADER_SIZE].try_into().unwrap();
    let header = FileHeaderGcm::unmarshal(&header_data, encrypt_key, mac_key)?;

    let content = &encrypted[HEADER_SIZE..];
    let mut plaintext = Vec::new();
    let mut offset = 0;
    let mut chunk_num = 0u64;

    while offset < content.len() {
        let remaining = content.len() - offset;
        let chunk_size = remaining.min(CHUNK_ENCRYPTED_SIZE);
        let chunk_data = &content[offset..offset + chunk_size];
        let decrypted = decrypt_chunk(chunk_data, chunk_num, &header.content_key, mac_key)?;
        plaintext.extend_from_slice(&decrypted);
        offset += chunk_size;
        chunk_num += 1;
    }

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CK: [u8; 32] = [0x11; 32];
    const MK: [u8; 32] = [0x22; 32];

    #[test]
    fn round_trips() {
        let plain = b"the quick brown fox jumps over the lazy dog".to_vec();
        let enc = encrypt_chunk(&plain, 7, &CK, &MK).unwrap();
        let dec = decrypt_chunk(&enc, 7, &CK, &MK).unwrap();
        assert_eq!(dec, plain);
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let plain = vec![0xABu8; 1000];
        let mut enc = encrypt_chunk(&plain, 3, &CK, &MK).unwrap();
        let last = enc.len() - 1;
        enc[last] ^= 0xFF; // flip a tag byte
        assert!(decrypt_chunk(&enc, 3, &CK, &MK).is_err());
    }

    #[test]
    fn wrong_chunk_num_rejected() {
        // AAD binds chunk_num into the tag — decrypting with the wrong
        // index must fail, same as stream.rs's chunk-reordering defense.
        let plain = vec![0x42u8; 500];
        let enc = encrypt_chunk(&plain, 5, &CK, &MK).unwrap();
        assert!(decrypt_chunk(&enc, 6, &CK, &MK).is_err());
    }

    #[test]
    fn size_math_round_trips() {
        for size in [0u64, 1, 100, CHUNK_PAYLOAD_SIZE as u64, CHUNK_PAYLOAD_SIZE as u64 + 1, 5_000_000] {
            let enc = encrypted_size(size);
            let back = plaintext_size(enc).unwrap();
            assert_eq!(back, size, "size {size} round-trip failed");
        }
    }

    #[test]
    fn overhead_smaller_than_ctr_hmac() {
        // 28 bytes/chunk (12 nonce + 16 tag) vs. stream.rs's 48 (16 + 32).
        assert_eq!(CHUNK_NONCE_SIZE + CHUNK_TAG_SIZE, 28);
    }

    #[test]
    fn whole_file_round_trips_empty_and_multi_chunk() {
        for plain in [Vec::new(), b"short".to_vec(), vec![0x77u8; CHUNK_PAYLOAD_SIZE * 3 + 12]] {
            let mut out = Vec::new();
            encrypt_file_simple(&plain, &mut out, &CK, &MK).unwrap();
            let back = decrypt_file(&out, &CK, &MK).unwrap();
            assert_eq!(back, plain);
        }
    }
}
