//! Generates a fresh keypair + CSR for device registration.
//!
//! Confirmed against the real, production `safeconsole-sdk` Rust crate's
//! `csr.rs` (`safepoint/crates/safeconsole-sdk/src/csr.rs`), whose doc
//! comment is explicit: "The SafeConsole enrollment flow expects a
//! minimal CSR: an RSA-2048 public key signed by its matching private
//! key, with **no** subject DN, no SANs, no extensions. All of that is
//! filled in by the server when it mints the returned certificate — the
//! CSR is essentially just a proof-of-possession for the public key."
//! An earlier version of this function pushed a CommonName into the
//! subject DN, which is very likely why live registration was 500ing
//! with a server-side `IllegalArgumentException` — the server expects
//! an empty subject and does not tolerate one being present.

pub struct GeneratedCsr {
    /// PEM-encoded private key — caller persists this (see
    /// `cert_store`); it's the only copy, the server never sees it.
    pub private_key_pem: String,
    /// DER-encoded CSR — this is what goes in the registration POST's
    /// `request` field, `Content-Type: application/x-x509-cert-request`.
    pub csr_der: Vec<u8>,
}

pub fn generate() -> Result<GeneratedCsr, String> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)
        .map_err(|e| format!("key generation failed: {e}"))?;

    // Empty subject, no SANs, no extensions — the server fills all of
    // that in from the multipart form fields instead.
    let params = rcgen::CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("CSR params: {e}"))?;

    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| format!("CSR serialization: {e}"))?;

    Ok(GeneratedCsr {
        private_key_pem: key_pair.serialize_pem(),
        csr_der: csr.der().to_vec(),
    })
}
