//! `POST {rest_root}/devices` — multipart/form-data, field set and shape
//! confirmed against `requests.js` in the real, currently-live
//! `@dlsecure/safeconsole-sdk` (`safecrypt-electron/node_modules/@dlsecure/safeconsole-sdk/lib/device/requests.js`),
//! the authoritative reference for SafeCrypt specifically. It
//! unconditionally sends `id`, `user`, `version`, `product`,
//! `computerName`, `computerOS`, `machineID`, plus optional
//! `email`/`password`/`activation_code`/`volumeName`/`volumeDescription`,
//! each as an explicit `text/plain; charset=utf-8` part — matched here.
//! `bypassOwnership` isn't a field that SDK sends either, but THIS
//! server's `/connect` response explicitly lists it in
//! `additionalRegistrationParameters`, so it's sent as `"true"` when the
//! server asks for it. `ureq` has no built-in multipart support, so this
//! hand-builds the body; the format itself (RFC 7578) is simple enough
//! that it's not worth a dependency for.

use std::io::Read;

use crate::safeconsole::device_info::DeviceInfo;
use crate::safeconsole::discovery::ConnectInfo;

pub struct RegistrationResult {
    /// DER-encoded signed certificate — no CA chain is returned by
    /// either reference client's server interaction, just this one leaf
    /// cert alongside the private key already held locally from CSR
    /// generation.
    pub certificate_der: Vec<u8>,
}

pub fn register(
    connect_info: &ConnectInfo,
    device: &DeviceInfo,
    csr_der: &[u8],
) -> Result<RegistrationResult, String> {
    let url = format!("{}/devices", connect_info.session_url().trim_end_matches('/'));

    let boundary = format!("----SafeCryptBoundary{}", uuid::Uuid::new_v4().simple());
    let mut body: Vec<u8> = Vec::new();

    let push_field = |body: &mut Vec<u8>, name: &str, value: &str| {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"{name}\"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(value.as_bytes());
        body.extend_from_slice(b"\r\n");
    };

    push_field(&mut body, "id", &device.id);
    push_field(&mut body, "user", &device.user);
    push_field(&mut body, "version", &device.version);
    push_field(&mut body, "product", &device.product);
    push_field(&mut body, "computerName", &device.computer_name);
    push_field(&mut body, "computerOS", &device.computer_os);
    push_field(&mut body, "machineID", &device.machine_id);
    if let Some(v) = &device.email {
        push_field(&mut body, "email", v);
    }
    if let Some(v) = &device.password {
        push_field(&mut body, "password", v);
    }
    if let Some(v) = &device.activation_code {
        push_field(&mut body, "activation_code", v);
    }
    if let Some(v) = &device.volume_name {
        push_field(&mut body, "volumeName", v);
    }
    if let Some(v) = &device.volume_description {
        push_field(&mut body, "volumeDescription", v);
    }
    if connect_info
        .additional_registration_parameters
        .iter()
        .any(|p| p == "bypassOwnership")
    {
        push_field(&mut body, "bypassOwnership", "true");
    }

    // The CSR part — raw DER bytes, its own content type (not text/plain
    // like the fields above).
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        b"Content-Disposition: form-data; name=\"request\"; filename=\"request.der\"\r\n",
    );
    body.extend_from_slice(b"Content-Type: application/x-x509-cert-request\r\n\r\n");
    body.extend_from_slice(csr_der);
    body.extend_from_slice(b"\r\n");

    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

    let started = std::time::Instant::now();
    tracing::debug!(url = %url, body_bytes = body.len(), "POST device registration");

    let resp = ureq::post(&url)
        .set("Content-Type", &format!("multipart/form-data; boundary={boundary}"))
        .send_bytes(&body);

    match resp {
        Ok(resp) => {
            tracing::debug!(
                url = %url,
                status = resp.status(),
                elapsed_ms = started.elapsed().as_millis(),
                "POST device registration ok"
            );
            let mut cert_der = Vec::new();
            resp.into_reader()
                .read_to_end(&mut cert_der)
                .map_err(|e| format!("failed to read certificate response: {e}"))?;
            Ok(RegistrationResult { certificate_der: cert_der })
        }
        Err(ureq::Error::Status(status, resp)) => {
            tracing::debug!(
                url = %url,
                status = status,
                elapsed_ms = started.elapsed().as_millis(),
                "POST device registration returned an error status"
            );
            let text = resp.into_string().unwrap_or_default();
            // Confirmed live error shape: {"reason": "...", "parameters": [...]}
            // — "parameters" lists which field(s) are missing when
            // reason == "missing parameter", e.g. `email`, `password`,
            // `activation_code`, which the server can require even when
            // they're absent from `additionalRegistrationParameters`.
            let detail = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .map(|v| {
                    let reason = v["reason"].as_str().unwrap_or(&text).to_string();
                    match v["parameters"].as_array() {
                        Some(params) if !params.is_empty() => {
                            let names: Vec<&str> = params.iter().filter_map(|p| p.as_str()).collect();
                            format!("{reason}: {}", names.join(", "))
                        }
                        _ => reason,
                    }
                })
                .unwrap_or(text);
            Err(format!("registration failed ({status}): {detail}"))
        }
        Err(e) => Err(format!("registration request failed: {e}")),
    }
}
