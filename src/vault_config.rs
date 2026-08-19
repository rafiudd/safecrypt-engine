use jsonwebtoken::{encode, decode, Header, Algorithm, Validation, EncodingKey, DecodingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const FORMAT: u32 = 8;
const CIPHER_COMBO: &str = "SIV_CTRMAC";
const SHORTENING_THRESHOLD: u32 = 220;
const KEY_ID: &str = "embedded:mk.ncryptor";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultConfig {
    pub cipher_combo: String,
    pub format: u32,
    pub shortening_threshold: u32,
    pub jti: String,
}

impl VaultConfig {
    /// Create a new vault config and sign it as a JWT.
    pub fn new(encrypt_key: &[u8; 32], mac_key: &[u8; 32]) -> Result<(Self, String), String> {
        let config = VaultConfig {
            cipher_combo: CIPHER_COMBO.to_string(),
            format: FORMAT,
            shortening_threshold: SHORTENING_THRESHOLD,
            jti: Uuid::new_v4().to_string().to_uppercase(),
        };

        let signing_key = [encrypt_key.as_slice(), mac_key.as_slice()].concat();

        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(KEY_ID.to_string());
        header.typ = Some("JWT".to_string());

        let token = encode(
            &header,
            &config,
            &EncodingKey::from_secret(&signing_key),
        )
        .map_err(|e| format!("jwt encode: {e}"))?;

        Ok((config, token))
    }

    /// Parse and verify a vault.ncryptor JWT.
    pub fn from_token(token: &str, encrypt_key: &[u8; 32], mac_key: &[u8; 32]) -> Result<Self, String> {
        let signing_key = [encrypt_key.as_slice(), mac_key.as_slice()].concat();

        let mut validation = Validation::new(Algorithm::HS256);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;

        let data = decode::<VaultConfig>(
            token,
            &DecodingKey::from_secret(&signing_key),
            &validation,
        )
        .map_err(|e| format!("jwt verify: {e}"))?;

        let config = data.claims;

        if config.format != FORMAT {
            return Err(format!("unsupported format: {}", config.format));
        }
        if config.cipher_combo != CIPHER_COMBO {
            return Err(format!("unsupported cipher: {}", config.cipher_combo));
        }

        Ok(config)
    }

    /// Parse without verification (for reading before we have keys).
    pub fn from_token_unverified(token: &str) -> Result<Self, String> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.insecure_disable_signature_validation();

        let data = decode::<VaultConfig>(
            token,
            &DecodingKey::from_secret(b"unused"),
            &validation,
        )
        .map_err(|e| format!("jwt parse: {e}"))?;

        Ok(data.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip() {
        let ek = [0xAA_u8; 32];
        let mk = [0xBB_u8; 32];
        let (config, token) = VaultConfig::new(&ek, &mk).unwrap();
        let recovered = VaultConfig::from_token(&token, &ek, &mk).unwrap();
        assert_eq!(config.jti, recovered.jti);
        assert_eq!(recovered.format, 8);
        assert_eq!(recovered.cipher_combo, "SIV_CTRMAC");
    }
}
