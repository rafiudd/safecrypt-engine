//! `GET {rest_root}/certificates/{cert_id}` — mTLS, returns a raw
//! DER-encoded X.509 certificate. `cert_id` is an opaque identifier
//! handed back by `config::get_configuration` (e.g. `config.mpwd.certificate`)
//! — this is how a module's own public certificate (used to encrypt
//! data for it, e.g. the recovery-password module) is fetched. Matches
//! `CertApi.getCertificateResponse` in the real, live
//! `@dlsecure/safeconsole-sdk` (`lib/certificate/api.js`): mTLS GET, no
//! body, response is raw DER (not JSON, not base64-wrapped).

use std::io::Read;

use rsa::RsaPublicKey;

use crate::safeconsole::mtls;

/// Extracts the RSA public key from a fetched module certificate's DER
/// bytes — shared by every module that encrypts data for a SafeConsole
/// module's own keypair (`recovery.rs`, `log_upload.rs`).
pub fn rsa_public_key(der: &[u8]) -> Result<RsaPublicKey, String> {
    use rsa::pkcs8::DecodePublicKey;
    use x509_cert::der::{Decode, Encode};

    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| format!("failed to parse module certificate: {e}"))?;
    let spki_der = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| format!("failed to re-encode certificate public key: {e}"))?;

    RsaPublicKey::from_public_key_der(&spki_der)
        .map_err(|e| format!("module certificate does not contain an RSA public key: {e}"))
}

pub fn get_certificate(
    session_url: &str,
    device_cert_der: &[u8],
    device_key_pem: &str,
    cert_id: &str,
) -> Result<Vec<u8>, String> {
    let agent = mtls::agent(device_cert_der, device_key_pem)?;

    let url = format!(
        "{}/certificates/{}",
        session_url.trim_end_matches('/'),
        cert_id
    );

    let resp = agent
        .get(&url)
        .call()
        .map_err(|e| format!("certificate fetch failed: {e}"))?;

    let mut der = Vec::new();
    resp.into_reader()
        .read_to_end(&mut der)
        .map_err(|e| format!("failed to read certificate response: {e}"))?;

    Ok(der)
}
