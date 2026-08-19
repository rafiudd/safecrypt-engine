//! NC03 vault sharing — broker-side CEK wraps, per docs/VAULTS.md.
//!
//! Pure crypto/data-shaping only: no HTTP client, no filesystem access.
//! Callers (the CLI via `ureq`, the GUI via `reqwest`) own transport and I/O
//! and pass the resulting JSON/bytes through these functions. This lets both
//! a sync and an async caller share one implementation of the wrap/unwrap
//! logic instead of each re-deriving it.

use crate::v2::keypair::{RecipientPublicKey, UserKeyBundle};
use crate::v2::recipient::{self, RecipientBlock, BLOCK_TYPE_HYBRID};
use super::FILEID_LEN;

/// Wire-compatible with the broker's WrappedBundle JSON shape.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct WrappedBundle {
    #[serde(rename = "keyId")] pub key_id: String, // hex
    pub sub: String,
    #[serde(rename = "ephPub")] pub eph_pub: String, // base64 std
    #[serde(rename = "pqcCt")] pub pqc_ct: String,   // base64 std
    #[serde(rename = "wrappedCek")] pub wrapped_cek: String, // base64 std
    #[serde(default, rename = "createdAt")] pub created_at: Option<String>,
}

/// Generate a fresh 32-byte Content Encryption Key for a new vault.
pub fn generate_cek() -> Result<[u8; 32], String> {
    let mut cek = [0u8; 32];
    aws_lc_rs::rand::fill(&mut cek).map_err(|e| format!("rand: {e}"))?;
    Ok(cek)
}

/// Generate a fresh fileId for a file being shared into a vault.
///
/// NOTE: despite the "KSUID" framing in NC03's wire-format docs, this is
/// plain CSPRNG output (`aws_lc_rs::rand::fill`), not a real time-sortable
/// KSUID (`v2::recipient::new_ksuid` is a different, private function used
/// only for NC02 `share_id`). Preserved as-is to match existing on-wire
/// behavior — do not switch this to a real KSUID.
pub fn generate_file_id() -> Result<[u8; FILEID_LEN], String> {
    let mut file_id = [0u8; FILEID_LEN];
    aws_lc_rs::rand::fill(&mut file_id).map_err(|e| format!("rand: {e}"))?;
    Ok(file_id)
}

/// Build a hybrid recipient block for `pub_bundle` wrapping `cek`, and
/// convert it to the broker's WrappedBundle wire format.
pub fn wrap_for_device(
    cek: &[u8; 32],
    pub_bundle: &RecipientPublicKey,
    sub: &str,
) -> Result<WrappedBundle, String> {
    let block = recipient::wrap_cek_hybrid(cek, pub_bundle)?;
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(WrappedBundle {
        key_id: hex::encode(block.key_id),
        sub: sub.to_string(),
        eph_pub: b64.encode(&block.ephemeral_classical_pub),
        pqc_ct: b64.encode(&block.pqc_ciphertext),
        wrapped_cek: b64.encode(&block.wrapped_cek),
        created_at: None,
    })
}

/// `wrap_for_device` over a batch of (public key, sub) pairs — one per
/// enrolled device of a user, e.g. as returned by a `/pubkey/{sub}` lookup.
pub fn wrap_for_devices(
    cek: &[u8; 32],
    devices: &[(RecipientPublicKey, String)],
) -> Result<Vec<WrappedBundle>, String> {
    devices
        .iter()
        .map(|(pk, sub)| wrap_for_device(cek, pk, sub))
        .collect()
}

/// Turn a WrappedBundle back into a v2 RecipientBlock (for unwrap).
pub fn bundle_to_block(w: &WrappedBundle) -> Result<RecipientBlock, String> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let key_id_bytes = hex::decode(&w.key_id).map_err(|e| format!("bad key_id hex: {e}"))?;
    if key_id_bytes.len() != 32 {
        return Err("key_id must be 32 bytes".into());
    }
    let mut kid = [0u8; 32];
    kid.copy_from_slice(&key_id_bytes);
    Ok(RecipientBlock {
        block_type: BLOCK_TYPE_HYBRID,
        key_id: kid,
        share_id: [0u8; 20], // not meaningful in this codepath
        ephemeral_classical_pub: b64.decode(&w.eph_pub).map_err(|e| format!("bad eph_pub: {e}"))?,
        pqc_ciphertext: b64.decode(&w.pqc_ct).map_err(|e| format!("bad pqc_ct: {e}"))?,
        wrapped_cek: b64.decode(&w.wrapped_cek).map_err(|e| format!("bad wrapped_cek: {e}"))?,
    })
}

/// Find the wrap belonging to `my_key_id` in a broker-returned wrap list.
pub fn find_my_wrap<'a>(wraps: &'a [WrappedBundle], my_key_id: &[u8; 32]) -> Option<&'a WrappedBundle> {
    let my_kid_hex = hex::encode(my_key_id);
    wraps.iter().find(|w| w.key_id == my_kid_hex)
}

/// Combines find_my_wrap + bundle_to_block + unwrap_cek_hybrid. Used both by
/// the vault-CEK-fetch path (`GET /vaults/{id}/wrap`) and the file-read path
/// (`GET /files/{fid}/wrap`) — same logic, different fetch call.
pub fn unwrap_cek_from_wraps(wraps: &[WrappedBundle], user: &UserKeyBundle) -> Result<[u8; 32], String> {
    let my_kid = user.public_bundle().key_id;
    let mine = find_my_wrap(wraps, &my_kid)
        .ok_or("your current device's key_id isn't in this vault's wraps — enroll first?")?;
    let block = bundle_to_block(mine)?;
    recipient::unwrap_cek_hybrid(&block, user)
}
