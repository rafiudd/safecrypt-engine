//! Recipient block: wraps a CEK using hybrid ECDH P-384 + ML-KEM-1024.

use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P384};
use aws_lc_rs::hkdf::{Salt, HKDF_SHA256};
use aws_lc_rs::kem::{EncapsulationKey, Ciphertext};

use crate::v2::keypair::{RecipientPublicKey, UserKeyBundle, ML_KEM_ALG};

pub const BLOCK_TYPE_HYBRID: u8 = 0x01;
pub const BLOCK_TYPE_CLASSICAL: u8 = 0x02;
pub const BLOCK_TYPE_PASSWORD: u8 = 0x03;

const HKDF_INFO_HYBRID: &[u8] = b"SafeSync-v2-Hybrid-KEK";
const PBKDF2_ITERATIONS: u32 = 600_000;
const PBKDF2_SALT_LEN: usize = 32;

/// KSUID length in bytes (20 bytes = 27 chars base62)
pub const KSUID_LEN: usize = 20;

#[derive(Clone)]
pub struct RecipientBlock {
    pub block_type: u8,
    /// SHA-256 of recipient's public keys (or password-derived)
    pub key_id: [u8; 32],
    /// Unique share ID (KSUID, 20 bytes). Time-sortable, identifies this share.
    pub share_id: [u8; KSUID_LEN],
    pub ephemeral_classical_pub: Vec<u8>,
    pub pqc_ciphertext: Vec<u8>,
    pub wrapped_cek: Vec<u8>,
}

fn new_ksuid() -> [u8; KSUID_LEN] {
    use svix_ksuid::KsuidLike;
    let id = svix_ksuid::KsuidMs::new(None, None);
    let mut out = [0u8; KSUID_LEN];
    out.copy_from_slice(id.bytes());
    out
}

pub fn ksuid_to_string(bytes: &[u8; KSUID_LEN]) -> String {
    use svix_ksuid::KsuidLike;
    let id = svix_ksuid::KsuidMs::from_bytes(bytes.clone());
    id.to_string()
}

/// Wrap a CEK for a recipient using hybrid ECDH P-384 + ML-KEM-1024.
pub fn wrap_cek_hybrid(
    cek: &[u8; 32],
    recipient: &RecipientPublicKey,
) -> Result<RecipientBlock, String> {
    // 1. Classical ECDH
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let ephemeral_priv = EphemeralPrivateKey::generate(&ECDH_P384, &rng)
        .map_err(|e| format!("gen ephemeral P-384: {e}"))?;
    let ephemeral_pub_bytes = ephemeral_priv
        .compute_public_key()
        .map_err(|e| format!("compute ephemeral pub: {e}"))?
        .as_ref()
        .to_vec();

    let peer_key = UnparsedPublicKey::new(&ECDH_P384, &recipient.classical_public);
    let z_classical = agreement::agree_ephemeral(
        ephemeral_priv,
        &peer_key,
        "ECDH ephemeral failed".to_string(),
        |ss: &[u8]| Ok::<Vec<u8>, String>(ss.to_vec()),
    )?;

    // 2. Post-quantum ML-KEM-1024
    let pqc_encaps_key = EncapsulationKey::new(ML_KEM_ALG, &recipient.pqc_public_bytes)
        .map_err(|e| format!("parse ML-KEM pub: {e}"))?;
    let (pqc_ct, z_pqc) = pqc_encaps_key
        .encapsulate()
        .map_err(|e| format!("ML-KEM encapsulate: {e}"))?;

    // 3. Hybrid KDF
    let mut ikm = Vec::with_capacity(z_classical.len() + z_pqc.as_ref().len());
    ikm.extend_from_slice(&z_classical);
    ikm.extend_from_slice(z_pqc.as_ref());

    let mut info_buf = Vec::new();
    info_buf.extend_from_slice(HKDF_INFO_HYBRID);
    info_buf.extend_from_slice(&recipient.classical_public);
    info_buf.extend_from_slice(&recipient.pqc_public_bytes);
    info_buf.extend_from_slice(&ephemeral_pub_bytes);

    let kek = hkdf_derive_key(&ikm, &info_buf)?;

    // 4. AES-256-KW
    let wrapped = aes_kw_wrap(&kek, cek)?;

    Ok(RecipientBlock {
        block_type: BLOCK_TYPE_HYBRID,
        key_id: recipient.key_id,
        share_id: new_ksuid(),
        ephemeral_classical_pub: ephemeral_pub_bytes,
        pqc_ciphertext: pqc_ct.as_ref().to_vec(),
        wrapped_cek: wrapped,
    })
}

/// Unwrap a CEK from a hybrid recipient block.
pub fn unwrap_cek_hybrid(
    block: &RecipientBlock,
    user: &UserKeyBundle,
) -> Result<[u8; 32], String> {
    if block.block_type != BLOCK_TYPE_HYBRID {
        return Err("not a hybrid block".to_string());
    }

    // 1. Classical ECDH with static private key
    let peer_key = UnparsedPublicKey::new(&ECDH_P384, &block.ephemeral_classical_pub);
    let z_classical = agreement::agree(
        &user.classical_private,
        &peer_key,
        "ECDH failed".to_string(),
        |ss| Ok::<Vec<u8>, String>(ss.to_vec()),
    )?;

    // 2. ML-KEM decapsulate
    let ct = Ciphertext::from(block.pqc_ciphertext.as_slice());
    let z_pqc = user
        .pqc_private
        .decapsulate(ct)
        .map_err(|e| format!("ML-KEM decapsulate: {e}"))?;

    // 3. Hybrid KDF (must match wrap)
    let mut ikm = Vec::with_capacity(z_classical.len() + z_pqc.as_ref().len());
    ikm.extend_from_slice(&z_classical);
    ikm.extend_from_slice(z_pqc.as_ref());

    let pub_bundle = user.public_bundle();
    let mut info_buf = Vec::new();
    info_buf.extend_from_slice(HKDF_INFO_HYBRID);
    info_buf.extend_from_slice(&pub_bundle.classical_public);
    info_buf.extend_from_slice(&pub_bundle.pqc_public_bytes);
    info_buf.extend_from_slice(&block.ephemeral_classical_pub);

    let kek = hkdf_derive_key(&ikm, &info_buf)?;

    // 4. AES-256-KW unwrap
    aes_kw_unwrap(&kek, &block.wrapped_cek)
}

// --- Helpers ---

struct HkdfLen32;
impl aws_lc_rs::hkdf::KeyType for HkdfLen32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf_derive_key(ikm: &[u8], info: &[u8]) -> Result<[u8; 32], String> {
    let salt = Salt::new(HKDF_SHA256, &[]);
    let prk = salt.extract(ikm);
    let info_refs: &[&[u8]] = &[info];
    let okm = prk
        .expand(info_refs, HkdfLen32)
        .map_err(|e| format!("HKDF expand: {e}"))?;
    let mut key = [0u8; 32];
    okm.fill(&mut key)
        .map_err(|e| format!("HKDF fill: {e}"))?;
    Ok(key)
}

fn aes_kw_wrap(kek: &[u8; 32], plaintext: &[u8; 32]) -> Result<Vec<u8>, String> {
    use aws_lc_rs::key_wrap::{AES_256, KeyEncryptionKey, KeyWrap};
    let key = KeyEncryptionKey::new(&AES_256, kek)
        .map_err(|e| format!("AES-KW init: {e}"))?;
    let mut output = vec![0u8; plaintext.len() + 8];
    let wrapped = key
        .wrap(plaintext, &mut output)
        .map_err(|e| format!("AES-KW wrap: {e}"))?;
    Ok(wrapped.to_vec())
}

fn aes_kw_unwrap(kek: &[u8; 32], wrapped: &[u8]) -> Result<[u8; 32], String> {
    use aws_lc_rs::key_wrap::{AES_256, KeyEncryptionKey, KeyWrap};
    let key = KeyEncryptionKey::new(&AES_256, kek)
        .map_err(|e| format!("AES-KW init: {e}"))?;
    let mut output = vec![0u8; wrapped.len()];
    let unwrapped = key
        .unwrap(wrapped, &mut output)
        .map_err(|e| format!("AES-KW unwrap: {e}"))?;
    if unwrapped.len() != 32 {
        return Err(format!("unexpected unwrap len: {}", unwrapped.len()));
    }
    let mut cek = [0u8; 32];
    cek.copy_from_slice(unwrapped);
    Ok(cek)
}

/// Wrap a CEK with a password using PBKDF2-SHA256 → AES-256-KW.
/// The recipient only needs the password + our app to decrypt.
pub fn wrap_cek_password(
    cek: &[u8; 32],
    password: &str,
) -> Result<RecipientBlock, String> {
    // Generate random salt
    let mut salt = vec![0u8; PBKDF2_SALT_LEN];
    aws_lc_rs::rand::fill(&mut salt)
        .map_err(|e| format!("generate salt: {e}"))?;

    // Derive KEK via PBKDF2-SHA256
    let kek = pbkdf2_derive_key(password, &salt)?;

    // Wrap CEK
    let wrapped = aes_kw_wrap(&kek, cek)?;

    // Key ID for password blocks: SHA-256("password:" || salt)
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(b"password:");
    ctx.update(&salt);
    let d = ctx.finish();
    let mut key_id = [0u8; 32];
    key_id.copy_from_slice(d.as_ref());

    // Store salt + iteration count in ephemeral_classical_pub field
    // Format: [4 bytes iterations BE] [32 bytes salt]
    let mut salt_data = Vec::with_capacity(4 + PBKDF2_SALT_LEN);
    salt_data.extend_from_slice(&PBKDF2_ITERATIONS.to_be_bytes());
    salt_data.extend_from_slice(&salt);

    Ok(RecipientBlock {
        block_type: BLOCK_TYPE_PASSWORD,
        key_id,
        share_id: new_ksuid(),
        ephemeral_classical_pub: salt_data,  // repurposed: holds PBKDF2 params
        pqc_ciphertext: Vec::new(),          // empty for password blocks
        wrapped_cek: wrapped,
    })
}

/// Unwrap a CEK from a password recipient block.
pub fn unwrap_cek_password(
    block: &RecipientBlock,
    password: &str,
) -> Result<[u8; 32], String> {
    if block.block_type != BLOCK_TYPE_PASSWORD {
        return Err("not a password block".to_string());
    }

    // Extract PBKDF2 params from ephemeral_classical_pub field
    if block.ephemeral_classical_pub.len() < 4 + PBKDF2_SALT_LEN {
        return Err("invalid password block params".to_string());
    }
    let iterations = u32::from_be_bytes(
        block.ephemeral_classical_pub[..4].try_into().unwrap(),
    );
    let salt = &block.ephemeral_classical_pub[4..4 + PBKDF2_SALT_LEN];

    // Derive KEK
    let kek = pbkdf2_derive_key_with_params(password, salt, iterations)?;

    // Unwrap CEK
    aes_kw_unwrap(&kek, &block.wrapped_cek)
}

/// Derive a 32-byte key from a password using PBKDF2-HMAC-SHA256.
fn pbkdf2_derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    pbkdf2_derive_key_with_params(password, salt, PBKDF2_ITERATIONS)
}

fn pbkdf2_derive_key_with_params(password: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], String> {
    use aws_lc_rs::pbkdf2;
    let mut kek = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(iterations).ok_or("zero iterations")?,
        salt,
        password.as_bytes(),
        &mut kek,
    );
    Ok(kek)
}

impl RecipientBlock {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(self.block_type);
        buf.extend_from_slice(&self.key_id);
        buf.extend_from_slice(&self.share_id);
        buf.extend_from_slice(&(self.ephemeral_classical_pub.len() as u16).to_be_bytes());
        buf.extend_from_slice(&self.ephemeral_classical_pub);
        buf.extend_from_slice(&(self.pqc_ciphertext.len() as u16).to_be_bytes());
        buf.extend_from_slice(&self.pqc_ciphertext);
        buf.extend_from_slice(&(self.wrapped_cek.len() as u16).to_be_bytes());
        buf.extend_from_slice(&self.wrapped_cek);
        buf
    }

    pub fn share_id_string(&self) -> String {
        ksuid_to_string(&self.share_id)
    }

    pub fn from_bytes(data: &[u8]) -> Result<(Self, usize), String> {
        if data.len() < 33 + KSUID_LEN {
            return Err("block too short".to_string());
        }
        let mut pos = 0;

        let block_type = data[pos];
        pos += 1;

        let mut key_id = [0u8; 32];
        key_id.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;

        let mut share_id = [0u8; KSUID_LEN];
        share_id.copy_from_slice(&data[pos..pos + KSUID_LEN]);
        pos += KSUID_LEN;

        let eph_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        let ephemeral_classical_pub = data[pos..pos + eph_len].to_vec();
        pos += eph_len;

        let pqc_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        let pqc_ciphertext = data[pos..pos + pqc_len].to_vec();
        pos += pqc_len;

        let wrap_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        let wrapped_cek = data[pos..pos + wrap_len].to_vec();
        pos += wrap_len;

        Ok((
            RecipientBlock {
                block_type,
                key_id,
                share_id,
                ephemeral_classical_pub,
                pqc_ciphertext,
                wrapped_cek,
            },
            pos,
        ))
    }
}
