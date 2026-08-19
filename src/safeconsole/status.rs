//! `GET {rest_root}/devices/{id}` — the authenticated "status" call, using
//! the device's own registered certificate + private key as an mTLS
//! client identity. Matches `DeviceApi.getCurrentInformationResponse` /
//! `authenticateResponse` in the real, live `@dlsecure/safeconsole-sdk`
//! (`safecrypt-electron/node_modules/@dlsecure/safeconsole-sdk/lib/device/api.js`) —
//! both are a plain `GET` with the client cert presented at the TLS
//! layer, no bearer token, no request body.

use std::io::Read;

use crate::safeconsole::mtls;

/// Performs the authenticated status GET, presenting `cert_der`/`key_pem`
/// (the pair `registration::register` produced and `cert_store::save`
/// persisted) as the TLS client identity. Returns the raw JSON response
/// body — confirmed live shape includes `serial`, `status`, `device_owner`,
/// `owner`, `policy_id`.
pub fn get_status(
    session_url: &str,
    device_id: &str,
    cert_der: &[u8],
    key_pem: &str,
) -> Result<serde_json::Value, String> {
    let agent = mtls::agent(cert_der, key_pem)?;

    let url = format!("{}/devices/{}", session_url.trim_end_matches('/'), device_id);

    let resp = agent
        .get(&url)
        .call()
        .map_err(|e| format!("status request failed: {e}"))?;

    let mut text = String::new();
    resp.into_reader()
        .read_to_string(&mut text)
        .map_err(|e| format!("failed to read status response: {e}"))?;

    serde_json::from_str(&text).map_err(|e| format!("status response was not JSON: {e} (body: {text})"))
}
