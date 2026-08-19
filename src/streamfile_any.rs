//! Cipher-agnostic wrapper over `StreamCipherFile` (CTR+HMAC) and
//! `StreamCipherFileGcm` (GCM) — lets callers (the Dokan and CBFS mounts,
//! `browse.rs`) hold one open-file handle type regardless of which
//! cipher the underlying file actually uses. Every method just forwards
//! to whichever variant is inside.

use std::path::Path;

use crate::ciphersuite::CipherSuite;
use crate::streamfile::StreamCipherFile;
use crate::streamfile_gcm::StreamCipherFileGcm;

pub enum AnyStreamCipherFile {
    CtrHmac(StreamCipherFile),
    Gcm(StreamCipherFileGcm),
}

impl AnyStreamCipherFile {
    pub fn create(
        path: &Path,
        suite: CipherSuite,
        encrypt_key: &[u8; 32],
        mac_key: &[u8; 32],
        base_offset: u64,
    ) -> Result<Self, String> {
        match suite {
            CipherSuite::CtrHmacSha256 => {
                StreamCipherFile::create(path, encrypt_key, mac_key, base_offset).map(Self::CtrHmac)
            }
            CipherSuite::Aes256Gcm => {
                StreamCipherFileGcm::create(path, encrypt_key, mac_key, base_offset).map(Self::Gcm)
            }
        }
    }

    pub fn open(
        path: &Path,
        suite: CipherSuite,
        encrypt_key: &[u8; 32],
        mac_key: &[u8; 32],
        base_offset: u64,
    ) -> Result<Self, String> {
        match suite {
            CipherSuite::CtrHmacSha256 => {
                StreamCipherFile::open(path, encrypt_key, mac_key, base_offset).map(Self::CtrHmac)
            }
            CipherSuite::Aes256Gcm => {
                StreamCipherFileGcm::open(path, encrypt_key, mac_key, base_offset).map(Self::Gcm)
            }
        }
    }

    pub fn len(&self) -> u64 {
        match self {
            Self::CtrHmac(f) => f.len(),
            Self::Gcm(f) => f.len(),
        }
    }

    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        match self {
            Self::CtrHmac(f) => f.read_at(offset, buf),
            Self::Gcm(f) => f.read_at(offset, buf),
        }
    }

    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        match self {
            Self::CtrHmac(f) => f.write_at(offset, data),
            Self::Gcm(f) => f.write_at(offset, data),
        }
    }

    pub fn set_len(&mut self, new_len: u64) -> Result<(), String> {
        match self {
            Self::CtrHmac(f) => f.set_len(new_len),
            Self::Gcm(f) => f.set_len(new_len),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const EK: [u8; 32] = [0x11; 32];
    const MK: [u8; 32] = [0x22; 32];

    #[test]
    fn both_suites_round_trip_through_the_same_api() {
        for suite in [CipherSuite::CtrHmacSha256, CipherSuite::Aes256Gcm] {
            let tmp = tempdir().unwrap();
            let path = tmp.path().join("f.bin");
            let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();

            {
                let mut f = AnyStreamCipherFile::create(&path, suite, &EK, &MK, 0).unwrap();
                f.write_at(0, &data).unwrap();
            }

            let mut f = AnyStreamCipherFile::open(&path, suite, &EK, &MK, 0).unwrap();
            assert_eq!(f.len(), data.len() as u64);
            let mut back = vec![0u8; data.len()];
            f.read_at(0, &mut back).unwrap();
            assert_eq!(back, data, "suite {suite:?} round-trip mismatch");
        }
    }
}
