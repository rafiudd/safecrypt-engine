//! Shared mTLS client builder for authenticated SafeConsole calls — the
//! status GET, the config/policy GET, the certificate-fetch GET, and the
//! recovery-code PUT all present the device's own registered cert+key as
//! the TLS client identity, no bearer token, matching `generateRequestOptions`
//! in the real, live `@dlsecure/safeconsole-sdk`
//! (`lib/http/index.js`: `Object.assign(options, {cert: csr.certPEM, key: csr.privPEM})`).

use std::sync::Arc;

/// Wraps a DER-encoded certificate in PEM armour — needed because
/// `cert_store` persists the leaf cert SafeConsole returns as raw DER
/// (that's the wire format `/devices` responds with), but `native_tls`'s
/// `Identity::from_pkcs8` wants PEM.
pub fn der_to_pem(der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let b64 = STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + 64);
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Builds a ureq agent whose TLS connections present `cert_der`/`key_pem`
/// as the client identity — every authenticated SafeConsole call
/// (post-registration) uses this same identity, there's no separate
/// bearer/session token.
pub fn agent(cert_der: &[u8], key_pem: &str) -> Result<ureq::Agent, String> {
    let cert_pem = der_to_pem(cert_der);

    let identity = native_tls::Identity::from_pkcs8(cert_pem.as_bytes(), key_pem.as_bytes())
        .map_err(|e| format!("failed to build mTLS identity from device cert/key: {e}"))?;

    let connector = native_tls::TlsConnector::builder()
        .identity(identity)
        .build()
        .map_err(|e| format!("failed to build TLS connector: {e}"))?;

    // ureq's defaults leave the overall call unbounded, which matters
    // most on the `logout` event: that runs after the volume is already
    // gone, while the MFC UI is waiting for this process to exit before
    // falling back to killing it (see FsRemove in CallbackFS.cpp). An
    // unreachable-but-not-refusing server would otherwise hang the exit
    // indefinitely. Sized generously — every authenticated SafeConsole
    // call here is a small JSON/certificate round-trip, so 30s is orders
    // of magnitude more than a healthy server needs.
    Ok(ureq::AgentBuilder::new()
        .tls_connector(Arc::new(connector))
        .timeout_connect(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(30))
        .build())
}
