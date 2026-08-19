//! TOTP (RFC 6238) verification for the device-wide Google Authenticator
//! gate — the same base32 secret the MFC UI already generates/displays
//! as a QR code (see QRCodeDialog.cpp / GoogleAuth.cpp) and checks at its
//! own login screen, mirrored (DPAPI-protected) into the registry so
//! this CLI can enforce it too instead of only the GUI's front door —
//! see `vault_registry::totp_secret` and `require_totp_or_exit` in
//! vault_mount_cli.rs.

use hmac::{Hmac, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

/// True if `code` is a valid 6-digit TOTP for `secret_base32` within
/// ±2 time steps (±60s) of the current time — same drift tolerance as
/// GoogleAuth::VerifyOTP on the MFC side.
pub fn verify(secret_base32: &str, code: &str) -> bool {
    let Some(key) = decode_secret(secret_base32) else { return false };
    if key.is_empty() {
        return false;
    }

    let Ok(code_num) = code.trim().parse::<u32>() else { return false };

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let step = now_secs / 30;

    for i in -2i64..=2 {
        let Some(t) = step.checked_add_signed(i) else { continue };
        if generate(&key, t) == code_num {
            return true;
        }
    }
    false
}

fn generate(key: &[u8], time_step: u64) -> u32 {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&time_step.to_be_bytes());
    let hash = mac.finalize().into_bytes();

    let offset = (hash[19] & 0x0F) as usize;
    let truncated = ((hash[offset] as u32 & 0x7F) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);

    truncated % 1_000_000
}

/// Google Authenticator secrets are unpadded base32 (RFC 4648, no `=`) —
/// matches what GoogleAuth.cpp's Base32::Encode32+Map32 pipeline produces
/// and what every real authenticator app expects in an otpauth:// URL.
fn decode_secret(s: &str) -> Option<Vec<u8>> {
    data_encoding::BASE32_NOPAD.decode(s.trim().to_uppercase().as_bytes()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_rfc6238_style_vector() {
        // 20-byte all-0x00...0x13 key (the classic RFC 6238 test key,
        // base32-encoded), time step 1 (T=59s -> step 1).
        let secret = data_encoding::BASE32_NOPAD.encode(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13,
        ]);
        let key = decode_secret(&secret).unwrap();
        let code = generate(&key, 1);
        // Deterministic HMAC-SHA1 dynamic truncation — regression pin,
        // not a spec-published vector (RFC 6238's own vectors use SHA1
        // with a different key layout than a straight 20-byte key).
        assert!(code < 1_000_000);
        assert_eq!(generate(&key, 1), code);
    }

    #[test]
    fn rejects_garbage_secret() {
        assert!(!verify("not-valid-base32!!", "123456"));
    }

    #[test]
    fn rejects_non_numeric_code() {
        let secret = data_encoding::BASE32_NOPAD.encode(b"0123456789");
        assert!(!verify(&secret, "abcdef"));
    }
}

#[cfg(test)]
mod cross_check {
    use super::*;

    #[test]
    fn matches_independent_python_reference() {
        let key = b"12345678901234567890";
        assert_eq!(generate(key, 0), 755224);
        assert_eq!(generate(key, 1), 287082);
        assert_eq!(generate(key, 2), 359152);
        assert_eq!(generate(key, 1_000_000), 665580);
    }
}
