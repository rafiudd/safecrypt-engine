//! Encrypts a vault password for SafeConsole's password-recovery module
//! and uploads it — `PUT {rest_root}/devices/{id}/recoverycode`.
//!
//! The `key || serial` → RSA-PKCS1v1.5 encrypt → reverse-bytes shape
//! matches the live `@dlsecure/safeconsole-sdk` (`lib/device/recovery-code.js`)
//! and the C hardware SDK (`mpwd-util.c`'s `createRecoveryBlob`). But the
//! JS SDK's `Utils.rsaEncrypt` also masks every ciphertext byte to 7 bits
//! (`Buffer.from(str, 'ascii')` truncation) before reversing — a real
//! working test tool built directly against a live SafeConsole cert
//! (`RecoveryAESGenerator.java`, `RecoveryAESGenerator.generateRecoveryCodeRSA`)
//! does the RSA-encrypt-then-reverse step with **no masking at all**, and
//! that's confirmed correct: the mask was corrupting ~7/8 of the
//! ciphertext bytes, which is why every earlier upload attempt was
//! rejected. Not reproduced here.

use aes::Aes128;
use cipher::block_padding::Pkcs7;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit};
use rand::RngCore;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};

use crate::safeconsole::{certificate, mtls};

type Aes128EcbEnc = ecb::Encryptor<Aes128>;
type Aes128EcbDec = ecb::Decryptor<Aes128>;

/// What a successful upload produces — everything needed to later
/// display the Client Request Code again (`recovery_blob`, from which
/// `password_id` is derived) and to redeem a response code from
/// SafeConsole (`password_blob`, the AES-encrypted password — the seed
/// SafeConsole hands back after a successful lookup is exactly the AES
/// key needed to decrypt this). Matches the C hardware SDK's on-device
/// `RECOVERY_BLOB_COOKIE`/`PASSWORD_COOKIE` split (`mpwd-util.c`) — here
/// both live in the vault directory instead of on a hardware device,
/// see `cert_store::save_recovery_blobs`/`load_recovery_blobs`.
pub struct UploadedRecoveryCode {
    pub password_id: String,
    pub recovery_blob: Vec<u8>,
    pub password_blob: Vec<u8>,
}

/// 16 random bytes, each remapped into the printable-ASCII range
/// 33..=126 — matches `Utils.bytesToPrintableAscii(random.getBytesSync(16))`,
/// which is a `while` loop that re-checks a byte after adjusting it (a
/// single +33 or -126 doesn't always land in range — e.g. a raw byte of
/// 130 becomes 4 after -126, which is still <33, so it needs a second
/// +33 pass to reach 37). This is *not* a full-entropy AES key (only
/// ~94 distinct values per byte instead of 256), but it's what the live
/// server's recovery flow was built against.
fn printable_ascii_key() -> [u8; 16] {
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    for b in raw.iter_mut() {
        while *b < 33 || *b > 126 {
            if *b < 33 {
                *b += 33;
            } else {
                *b -= 126;
            }
        }
    }
    raw
}

/// AES-128-ECB + PKCS7, using a printable-ASCII key — matches
/// `Utils.encrypt128(password)` on its default `'AES-ECB'`, no-IV path.
/// Returns `(key, ciphertext)` — `key` goes into the RSA-wrapped upload;
/// `ciphertext` is what a later `--recovery-code=` redemption decrypts
/// (the JS original discards this, showing it to the user instead as a
/// manually-saved backup — this port persists it locally so redemption
/// doesn't depend on the user having written anything down).
fn encrypt128(password: &str) -> ([u8; 16], Vec<u8>) {
    let key = printable_ascii_key();
    let enc = Aes128EcbEnc::new(&key.into());
    let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(password.as_bytes());
    (key, ct)
}

/// RSA-PKCS1v1.5-encrypts `key || serial` with the recovery module's
/// public key and reverses the result — this is the exact PUT body the
/// live server expects (confirmed against `RecoveryAESGenerator.java`).
fn wrap_key(public_key: &RsaPublicKey, key: &[u8; 16], serial: &str) -> Result<Vec<u8>, String> {
    let mut data = Vec::with_capacity(16 + serial.len());
    data.extend_from_slice(key);
    data.extend_from_slice(serial.as_bytes());

    let mut rng = rand::thread_rng();
    let mut ct = public_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, &data)
        .map_err(|e| format!("RSA encrypt failed: {e}"))?;

    ct.reverse();
    Ok(ct)
}

/// `RecoveryCode.passwordId` — derived client-side from the first 8
/// bytes of the wrapped key (post-reverse), each mapped through
/// `translations[b & 0x1F]`, with a `-` inserted after the 4th
/// character. Never sent to the server; this is the "Client Request
/// Code" a SafeConsole admin looks up the uploaded record by. Public so
/// `password-reset --get-client-code` can recompute it from a locally
/// persisted `recovery_blob` without needing to re-upload or even be
/// online.
pub fn password_id(wrapped_key: &[u8]) -> String {
    const TRANSLATIONS: &[u8] = b"ABCDEFGH9JKLMNOPQRSTUVWXYZ345678";
    let mut out = String::with_capacity(9);
    for (i, b) in wrapped_key.iter().take(8).enumerate() {
        if i == 4 {
            out.push('-');
        }
        out.push(TRANSLATIONS[(b & 0x1F) as usize] as char);
    }
    out
}

/// Fetches the recovery module's public cert (`cert_id` is
/// `config.mpwd.certificate` from `config::get_configuration`), encrypts
/// `password`, and PUTs the result.
pub fn upload_recovery_code(
    session_url: &str,
    device_id: &str,
    device_serial: &str,
    device_cert_der: &[u8],
    device_key_pem: &str,
    cert_id: &str,
    password: &str,
) -> Result<UploadedRecoveryCode, String> {
    let mpwd_cert_der =
        certificate::get_certificate(session_url, device_cert_der, device_key_pem, cert_id)?;
    let public_key = certificate::rsa_public_key(&mpwd_cert_der)?;

    let (key, password_blob) = encrypt128(password);
    let recovery_blob = wrap_key(&public_key, &key, device_serial)?;
    let id = password_id(&recovery_blob);

    let agent = mtls::agent(device_cert_der, device_key_pem)?;
    let url = format!(
        "{}/devices/{}/recoverycode",
        session_url.trim_end_matches('/'),
        device_id
    );

    agent
        .put(&url)
        .set("Content-Type", "application/x-recoverycode-full")
        .send_bytes(&recovery_blob)
        .map_err(|e| format!("recovery code upload failed: {e}"))?;

    Ok(UploadedRecoveryCode {
        password_id: id,
        recovery_blob,
        password_blob,
    })
}

/// Redeems a response code from SafeConsole — the 16-byte seed the
/// admin console hands back after a successful Client Request Code
/// lookup (base64-encoded; SafeConsole strips the serial suffix before
/// returning it, so this is exactly the AES key `encrypt128` used, no
/// further parsing needed) — by using it to decrypt `password_blob`
/// (persisted locally at upload time) and recover the plaintext
/// password.
pub fn redeem_response_code(response_code: &str, password_blob: &[u8]) -> Result<String, String> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let trimmed: String = response_code.chars().filter(|c| !c.is_whitespace()).collect();
    let key_bytes = STANDARD
        .decode(&trimmed)
        .map_err(|e| format!("response code is not valid base64: {e}"))?;
    let key: [u8; 16] = key_bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("response code decoded to {} bytes, expected 16", v.len()))?;

    let dec = Aes128EcbDec::new(&key.into());
    let plain = dec
        .decrypt_padded_vec_mut::<Pkcs7>(password_blob)
        .map_err(|e| format!("failed to decrypt password blob with this response code: {e}"))?;

    String::from_utf8(plain).map_err(|e| format!("decrypted password was not valid UTF-8: {e}"))
}

/// Persists the two blobs `upload_recovery_code` produced — folded into
/// `server.scm` as `mpwd_blob`/`mpwd_blob_passwd` (see `server_info.rs`)
/// rather than their own files, mirrors the C hardware SDK's on-device
/// `RECOVERY_BLOB_COOKIE`/`PASSWORD_COOKIE` cookies (`mpwd-util.c`)
/// conceptually, just consolidated instead of split across files.
/// Overwrites any previous pair (a fresh upload always supersedes an
/// older one — the old recovery record only ever decrypts to the
/// password it was created for).
pub fn save_recovery_blobs(vault_root: &std::path::Path, uploaded: &UploadedRecoveryCode) -> Result<(), String> {
    crate::safeconsole::server_info::save_recovery_blobs(vault_root, &uploaded.recovery_blob, &uploaded.password_blob)
}

/// Loads the recovery blob (for `info value=client-request-code`) and
/// the AES-encrypted password blob (for `password-reset --recovery-code=`
/// redemption), if this vault has ever had a recovery code uploaded.
/// Falls back to the pre-consolidation `recovery.blob`/
/// `recovery_password.blob` files for a vault that hasn't been touched
/// since.
pub fn load_recovery_blobs(vault_root: &std::path::Path) -> Option<(Vec<u8>, Vec<u8>)> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use crate::safeconsole::server_info;

    if let Some(info) = server_info::load(vault_root) {
        if let (Some(mpwd_blob), Some(mpwd_blob_passwd)) = (&info.mpwd_blob, &info.mpwd_blob_passwd) {
            let recovery_blob = STANDARD.decode(mpwd_blob).ok()?;
            let password_blob = STANDARD.decode(mpwd_blob_passwd).ok()?;
            return Some((recovery_blob, password_blob));
        }
    }

    let recovery_blob = std::fs::read(vault_root.join(server_info::RECOVERY_BLOB_FILENAME_LEGACY)).ok()?;
    let password_blob = std::fs::read(vault_root.join(server_info::PASSWORD_BLOB_FILENAME_LEGACY)).ok()?;
    Some((recovery_blob, password_blob))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    /// The local half of the round trip: `encrypt128` produces a key and
    /// a ciphertext; base64-encoding that key is exactly the shape of
    /// the "response code" SafeConsole hands back (confirmed live — see
    /// `redeem_response_code`'s doc comment), so redeeming it should
    /// recover the original password without ever touching the network.
    #[test]
    fn encrypt128_then_redeem_recovers_the_password() {
        let password = "Correct Horse Battery Staple 42!";
        let (key, password_blob) = encrypt128(password);
        let response_code = STANDARD.encode(key);

        let recovered = redeem_response_code(&response_code, &password_blob).unwrap();
        assert_eq!(recovered, password);
    }

    #[test]
    fn printable_ascii_key_stays_in_range() {
        for _ in 0..1000 {
            let key = printable_ascii_key();
            for b in key {
                assert!((33..=126).contains(&b), "byte {b} out of printable range");
            }
        }
    }

    #[test]
    fn redeem_rejects_wrong_length_response_code() {
        let bad_code = STANDARD.encode([1u8, 2, 3]); // not 16 bytes
        let err = redeem_response_code(&bad_code, &[0u8; 16]).unwrap_err();
        assert!(err.contains("expected 16"), "unexpected error: {err}");
    }
}
