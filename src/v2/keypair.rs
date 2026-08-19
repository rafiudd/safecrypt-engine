//! User key pair management for nCryptor v2.

use aws_lc_rs::agreement::{self, ECDH_P384};
use aws_lc_rs::kem::{self, DecapsulationKey};
use aws_lc_rs::digest;

/// Algorithm identifier for ML-KEM-1024
pub const ML_KEM_ALG: &kem::Algorithm<kem::AlgorithmId> = &kem::ML_KEM_1024;

/// A user's full key bundle (classical + post-quantum).
pub struct UserKeyBundle {
    pub classical_private: agreement::PrivateKey,
    pub classical_public: Vec<u8>,
    pub pqc_private: DecapsulationKey,
    pub pqc_public_bytes: Vec<u8>,
}

/// A recipient's public key bundle (for encryption/wrapping).
pub struct RecipientPublicKey {
    pub classical_public: Vec<u8>,
    pub pqc_public_bytes: Vec<u8>,
    pub key_id: [u8; 32],
}

impl UserKeyBundle {
    pub fn generate() -> Result<Self, String> {
        // P-384 key pair
        let classical_private = agreement::PrivateKey::generate(&ECDH_P384)
            .map_err(|e| format!("generate P-384: {e}"))?;
        let classical_public = classical_private
            .compute_public_key()
            .map_err(|e| format!("compute P-384 pub: {e}"))?
            .as_ref()
            .to_vec();

        // ML-KEM-1024 key pair
        let pqc_private = DecapsulationKey::generate(ML_KEM_ALG)
            .map_err(|e| format!("generate ML-KEM: {e}"))?;
        let pqc_public_bytes = pqc_private
            .encapsulation_key()
            .map_err(|e| format!("get ML-KEM encaps key: {e}"))?
            .key_bytes()
            .map_err(|e| format!("serialize ML-KEM pub: {e}"))?
            .as_ref()
            .to_vec();

        Ok(UserKeyBundle {
            classical_private,
            classical_public,
            pqc_private,
            pqc_public_bytes,
        })
    }

    pub fn public_bundle(&self) -> RecipientPublicKey {
        let key_id = compute_key_id(&self.classical_public, &self.pqc_public_bytes);
        RecipientPublicKey {
            classical_public: self.classical_public.clone(),
            pqc_public_bytes: self.pqc_public_bytes.clone(),
            key_id,
        }
    }
}

pub fn compute_key_id(classical_pub: &[u8], pqc_pub: &[u8]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(classical_pub);
    ctx.update(pqc_pub);
    let d = ctx.finish();
    let mut id = [0u8; 32];
    id.copy_from_slice(d.as_ref());
    id
}
