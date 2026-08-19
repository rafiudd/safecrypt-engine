//! `GET {rest_root}/devices/{id}/configuration` — mTLS, returns the
//! device's policy config. Field names and the "disabled module" fallback
//! confirmed against the real, live `@dlsecure/safeconsole-sdk`'s
//! `IConfig`/`IPolicy`/`IMpwd` types (`lib/device/config.d.ts`) and its
//! `IConfigProxy` (`lib/device/config.js`), which treats any
//! absent/falsy top-level module as `{enabled: false}` — modeled here as
//! `Option<T>` fields that are `None` when the key is missing or explicit
//! `null`, both of which `serde`'s `Option` deserialization already
//! handles without a custom deserializer.

use std::io::Read;

use serde::Deserialize;

use crate::safeconsole::mtls;

/// Password-complexity policy — `config.policy` (`IPolicy`). Client-side
/// enforcement regexes confirmed against the real app's
/// `CustomValidators.password(policy)`:
/// digit `/^(.*\d)/`, uppercase `/^(.*[A-Z])/`, lowercase `/^(.*[a-z])/`,
/// special `` /^(.*[`~!@#$%^&*()\-_=+\[{\]}\|;:'",<.>\/? ])/ ``.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub min_length: u32,
    #[serde(default)]
    pub use_digit: bool,
    #[serde(default)]
    pub use_uppercase: bool,
    #[serde(default)]
    pub use_lowercase: bool,
    #[serde(default)]
    pub use_special: bool,
}

impl PasswordPolicy {
    /// The real app's exact fallback when the policy module is disabled
    /// or absent: `{minLength: 8}` and nothing else enforced.
    pub fn disabled_default() -> Self {
        PasswordPolicy {
            enabled: false,
            min_length: 8,
            use_digit: false,
            use_uppercase: false,
            use_lowercase: false,
            use_special: false,
        }
    }

    /// Mirrors `CustomValidators.password(policy)` exactly — returns the
    /// first violated rule's description, or `None` if `password` passes.
    pub fn validate(&self, password: &str) -> Option<String> {
        if self.min_length != 0 && (password.len() as u32) < self.min_length {
            return Some(format!("must be at least {} characters", self.min_length));
        }
        if self.use_digit && !password.chars().any(|c| c.is_ascii_digit()) {
            return Some("must contain a digit".to_string());
        }
        if self.use_uppercase && !password.chars().any(|c| c.is_ascii_uppercase()) {
            return Some("must contain an uppercase letter".to_string());
        }
        if self.use_lowercase && !password.chars().any(|c| c.is_ascii_lowercase()) {
            return Some("must contain a lowercase letter".to_string());
        }
        if self.use_special
            && !password
                .chars()
                .any(|c| "`~!@#$%^&*()-_=+[{]}|;:'\",<.>/? ".contains(c))
        {
            return Some("must contain a special character".to_string());
        }
        None
    }
}

/// The recovery-password module — `config.mpwd` (`IMpwd`). `certificate`
/// is an opaque identifier (a cert hash), not cert bytes — pass it to
/// `certificate::get_certificate` to fetch the actual PEM.
#[derive(Debug, Clone, Deserialize)]
pub struct MpwdModule {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub certificate: Option<String>,
}

/// The audit-log module — `config.logger`. `certificate` is an opaque
/// identifier, same as `MpwdModule::certificate` — fetch the actual
/// cert via `certificate::get_certificate`. Confirmed live shape:
/// `{"enabled":true,"certificate":"<hex>","certificateName":"log encryption certificate","eventSendMode":0,...}`.
#[derive(Debug, Clone, Deserialize)]
pub struct LoggerModule {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub certificate: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeviceConfig {
    #[serde(default)]
    pub policy: Option<PasswordPolicy>,
    #[serde(default)]
    pub mpwd: Option<MpwdModule>,
    #[serde(default)]
    pub logger: Option<LoggerModule>,
}

impl DeviceConfig {
    /// The password policy to actually enforce — the real app's own
    /// fallback logic (`policy.enabled ? policy : {minLength: 8}`).
    pub fn effective_password_policy(&self) -> PasswordPolicy {
        match &self.policy {
            Some(p) if p.enabled => p.clone(),
            _ => PasswordPolicy::disabled_default(),
        }
    }
}

pub fn get_configuration(
    session_url: &str,
    device_id: &str,
    cert_der: &[u8],
    key_pem: &str,
) -> Result<DeviceConfig, String> {
    let agent = mtls::agent(cert_der, key_pem)?;

    let url = format!(
        "{}/devices/{}/configuration",
        session_url.trim_end_matches('/'),
        device_id
    );

    let resp = agent
        .get(&url)
        .call()
        .map_err(|e| format!("configuration request failed: {e}"))?;

    let mut text = String::new();
    resp.into_reader()
        .read_to_string(&mut text)
        .map_err(|e| format!("failed to read configuration response: {e}"))?;

    serde_json::from_str(&text)
        .map_err(|e| format!("configuration response was not valid JSON: {e} (body: {text})"))
}
