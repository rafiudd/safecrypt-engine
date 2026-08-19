//! DataLocker SafeConsole device registration + logging client.
//!
//! The authoritative reference is `@dlsecure/safeconsole-sdk`
//! (`safecrypt-electron/node_modules/@dlsecure/safeconsole-sdk`) — the
//! current TypeScript SDK, still used live by `safecrypt-electron` today
//! for this exact product (SafeCrypt). A separate, real production Rust
//! `safeconsole-sdk` crate also exists (`safepoint/crates/safeconsole-sdk`)
//! but is PortBlocker-specific — useful for confirming wire-format
//! basics (multipart shape, empty-subject CSR, `rest_root.internal` as
//! the session URL) but NOT for SafeCrypt's exact field set, which is
//! wider (`computerOS`/`machineID` are mandatory here, not omitted).
//! One thing neither reference client does: read/sign/echo the `nonce`
//! HTTP header the `/connect` discovery response carries. Treat "no
//! nonce needed in the registration POST" as the working assumption
//! until a real server rejects a request without one — see
//! `discovery::ConnectInfo::nonce`.
//!
//! Flow: `discovery::discover(connect_url)` -> generate a CSR
//! (`csr::generate`) -> `registration::register(...)` -> persist the
//! returned cert + private key (`cert_store`) -> use them for mTLS
//! (`mtls::agent`) on every subsequent authenticated call: `status`,
//! `config` (password policy), `certificate` (fetch a module's public
//! cert), `recovery` (upload an encrypted vault password).

pub mod backup_archive;
pub mod cert_store;
pub mod certificate;
pub mod config;
pub mod csr;
pub mod device_info;
pub mod discovery;
pub mod log_upload;
pub mod machine_id;
pub mod mtls;
pub mod recovery;
pub mod registration;
pub mod server_info;
pub mod status;
pub mod totp;
pub mod vault_registry;

// macOS secret storage - the DPAPI counterpart. `keychain` holds exactly one
// item, the profile key; `profile_crypt` wraps everything else with it.
#[cfg(target_os = "macos")]
pub mod keychain;
#[cfg(target_os = "macos")]
pub mod profile_crypt;
