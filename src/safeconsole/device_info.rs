//! Registration form fields — names and shape confirmed against
//! `requests.js` in the real, currently-live `@dlsecure/safeconsole-sdk`
//! (`safecrypt-electron/node_modules/@dlsecure/safeconsole-sdk/lib/device/requests.js`),
//! which is the authoritative reference for this specific product
//! (SafeCrypt) — as opposed to the separate, PortBlocker-specific Rust
//! `safeconsole-sdk` crate found in `safepoint`, which sends a smaller
//! field set that doesn't apply here. The live SDK unconditionally sends
//! `id`/`user`/`version`/`product`/`computerName`/`computerOS`/
//! `machineID`, plus optional `email`/`password`/`activation_code`/
//! `volumeName`/`volumeDescription`.

pub struct DeviceInfo {
    pub id: String,
    pub user: String,
    pub version: String,
    pub product: String,
    pub computer_name: String,
    pub computer_os: String,
    /// A stable per-machine identifier. The real SDK gets this from
    /// `node-machine-id`'s `machineIdSync({ original: true })`, which on
    /// Windows reads `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`
    /// verbatim (no hashing) — see `machine_id::get()`.
    pub machine_id: String,
    pub email: Option<String>,
    pub password: Option<String>,
    pub activation_code: Option<String>,
    pub volume_name: Option<String>,
    pub volume_description: Option<String>,
}

impl DeviceInfo {
    /// Fills in everything determinable locally without any
    /// server-provided context — `id` is the caller's responsibility
    /// (should be persisted once, not regenerated per call).
    pub fn new(id: String) -> Self {
        let computer_os = if cfg!(target_os = "windows") {
            "Windows"
        } else if cfg!(target_os = "macos") {
            "macOS"
        } else {
            "Linux"
        }
        .to_string();

        let computer_name = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "unknown-host".to_string());

        DeviceInfo {
            id,
            user: canonical_user(&computer_name),
            version: env!("CARGO_PKG_VERSION").to_string(),
            product: "SafeCrypt".to_string(),
            computer_name,
            computer_os,
            machine_id: crate::safeconsole::machine_id::get(),
            email: None,
            password: None,
            activation_code: None,
            volume_name: None,
            volume_description: None,
        }
    }
}

/// `DOMAIN\USERNAME` (or `HOSTNAME\USERNAME` for a local, non-domain
/// account) — confirmed live against the real server: a bare username
/// with no backslash-delimited prefix throws a server-side
/// `IllegalArgumentException` on `POST /devices` (500, generic message),
/// while this format is accepted. Matches the real SDK's own documented
/// convention (`RegisterDeviceRequest.user`: "Deno format: DOMAIN\USERNAME
/// on Windows, HOSTNAME\USERNAME as fallback").
fn canonical_user(computer_name: &str) -> String {
    let username = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown-user".to_string());
    let domain = std::env::var("USERDOMAIN").unwrap_or_else(|_| computer_name.to_string());
    format!("{domain}\\{username}")
}
