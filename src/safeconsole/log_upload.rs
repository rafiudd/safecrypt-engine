//! Encrypts file-activity events (from `file_monitor`) and uploads them
//! — `PUT {rest_root}/devices/{id}/log`.
//!
//! The live JS SDK (`lib/device/log-entry.js`) has this too, but reuses
//! the same `Utils.rsaEncrypt` helper already proven to corrupt
//! ciphertext for the recovery-code upload (see `recovery.rs`'s doc
//! comment) — not a trustworthy reference for the exact bytes here. The
//! actual reference used is a working Rust implementation in a sibling
//! DataLocker project, `unlocker` (`C:\Users\admin\Desktop\_PROJECTS\unlocker\src\sc5.rs`,
//! `encrypt_event_log`/`upload_event_log`), which was built and tested
//! against a live SafeConsole-family server (comments there note it
//! matches "SafePoint" behavior) and does NOT have the JS SDK's masking
//! bug. Ported from there:
//!
//! - AES-128 key + IV: 16 random bytes each, clamped to 0..=127 (NOT the
//!   33..=126 "printable ASCII" range `recovery.rs`'s AES key uses —
//!   different module, independently confirmed different scheme).
//! - `key || iv` (32 bytes) RSA-PKCS1v1.5-encrypted with the logging
//!   module's public cert, no masking, no byte reversal.
//! - Message layout: `[total_size: u32 little-endian][sha256(cert_der): 32
//!   bytes][rsa_encrypted_key_iv][aes128_cbc_encrypted_events_json]`,
//!   where `total_size` is the length of the whole message (including
//!   itself).
//! - `Content-Type: application/x-encypted-log` (typo preserved — the
//!   server apparently expects it verbatim) and an `X-Device-Location`
//!   header carrying the computer name.
//! - Events are serialized as concatenated JSON objects with no
//!   separator between them (`{...}{...}`, not an array, not
//!   newline-joined) — also per the `unlocker` reference.

use aes::cipher::{BlockEncryptMut, KeyIvInit};
use cbc::cipher::block_padding::Pkcs7;
use rand::RngCore;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};
use sha2::{Digest, Sha256};

use crate::file_monitor::{FileEvent, FileEventKind};
use crate::safeconsole::{certificate, mtls};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;

/// SafeConsole's fixed vocabulary for file events — matches
/// `LogEntryType` in the live JS SDK (`lib/device/log-entry.js`)
/// exactly: `file_create`/`file_delete`/`file_move`. There's no
/// `file_modify` or `file_open`/`file_access` in that vocabulary, so
/// `FileEventKind::Modified`/`Opened` aren't uploaded — captured locally
/// only (see `file_monitor.rs`'s doc comment on why `Opened` exists at
/// all: it's the "stuff CBFS supports right now" half of open/read/
/// execute visibility, kept for whenever copy-out/exec correlation via
/// ETW gets added).
fn event_type_for(kind: &FileEventKind) -> Option<&'static str> {
    match kind {
        FileEventKind::Created => Some("file_create"),
        FileEventKind::Deleted => Some("file_delete"),
        FileEventKind::Renamed { .. } => Some("file_move"),
        FileEventKind::Modified | FileEventKind::Opened => None,
    }
}

/// One `{...}` JSON object matching the shape `loggerAppendLine` builds
/// in the C SDK (`type`, `time`, `user`, `computer`, optional `data`).
fn build_event_json(ev: &FileEvent, user: &str, computer: &str) -> Option<String> {
    let event_type = event_type_for(&ev.kind)?;
    let mut obj = serde_json::json!({
        "type": event_type,
        "time": chrono::Utc::now().to_rfc3339(),
        "user": user,
        "computer": computer,
        "data": { "path": ev.path },
    });
    if let FileEventKind::Renamed { from } = &ev.kind {
        obj["data"]["from"] = serde_json::Value::String(from.clone());
    }
    Some(obj.to_string())
}

/// 16 random bytes clamped to 0..=127 — matches `unlocker`'s
/// `crypto_random` + `*b %= 128` for the event-log AES key/IV.
fn random_key_byte_range() -> [u8; 16] {
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    for b in raw.iter_mut() {
        *b %= 128;
    }
    raw
}

fn aes128_cbc_encrypt(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let enc = Aes128CbcEnc::new(key.into(), iv.into());
    enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext)
}

fn rsa_encrypt(public_key: &RsaPublicKey, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut rng = rand::thread_rng();
    public_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, data)
        .map_err(|e| format!("RSA encrypt failed: {e}"))
}

fn encrypt_event_log(log_cert_der: &[u8], events_json: &str) -> Result<Vec<u8>, String> {
    let key = random_key_byte_range();
    let iv = random_key_byte_range();

    let encrypted_data = aes128_cbc_encrypt(&key, &iv, events_json.as_bytes());

    let mut key_iv = Vec::with_capacity(32);
    key_iv.extend_from_slice(&key);
    key_iv.extend_from_slice(&iv);
    let public_key = certificate::rsa_public_key(log_cert_der)?;
    let encrypted_key_spec = rsa_encrypt(&public_key, &key_iv)?;

    let cert_hash = Sha256::digest(log_cert_der);

    let total_size = 4 + 32 + encrypted_key_spec.len() + encrypted_data.len();
    let mut message = Vec::with_capacity(total_size);
    message.extend_from_slice(&(total_size as u32).to_le_bytes());
    message.extend_from_slice(&cert_hash);
    message.extend_from_slice(&encrypted_key_spec);
    message.extend_from_slice(&encrypted_data);

    Ok(message)
}

/// One `{...}` JSON line for a device-level event (not tied to any
/// file) — matches the real SDK's `SystemLogEntry` shape exactly
/// (`log-entry.js`'s `LogEntry.createSystemLogEntry`: `Object.assign({},
/// entry, { time, login, computer, computerOS, fingerPrint })`), which is
/// how `login`/`logout` (`LogEntryType.DeviceLogin`/`DeviceLogout` —
/// `"login"`/`"logout"`) get reported. Same wire format/endpoint as file
/// events (`build_event_json`/`upload_events` below) — SafeConsole's
/// `/devices/{id}/log` doesn't distinguish "system" vs "file" entries,
/// just their `type` field.
pub fn build_system_event_json(event_type: &str, user: &str, computer: &str, computer_os: &str, fingerprint: &str) -> String {
    serde_json::json!({
        "type": event_type,
        "time": chrono::Utc::now().to_rfc3339(),
        "user": user,
        "login": user,
        "computer": computer,
        "computerOS": computer_os,
        "fingerPrint": fingerprint,
        "data": "",
    })
    .to_string()
}

/// Fetches the logger module's public cert (`cert_id` is
/// `config.logger.certificate`), encrypts a single system event
/// (`build_system_event_json`), and PUTs it — the `login`/`logout`
/// counterpart to `upload_events` below (which only handles file
/// events). Best-effort by design: the caller (see
/// `vault_mount_cli::report_device_event`) never lets a failure here
/// block an actual mount/unmount.
pub fn upload_system_event(
    session_url: &str,
    device_id: &str,
    device_cert_der: &[u8],
    device_key_pem: &str,
    cert_id: &str,
    event_type: &str,
    user: &str,
    computer: &str,
    computer_os: &str,
    fingerprint: &str,
) -> Result<(), String> {
    let event_json = build_system_event_json(event_type, user, computer, computer_os, fingerprint);

    let log_cert_der =
        certificate::get_certificate(session_url, device_cert_der, device_key_pem, cert_id)?;
    let encrypted = encrypt_event_log(&log_cert_der, &event_json)?;

    let agent = mtls::agent(device_cert_der, device_key_pem)?;
    let url = format!("{}/devices/{}/log", session_url.trim_end_matches('/'), device_id);

    agent
        .put(&url)
        .set("Content-Type", "application/x-encypted-log")
        .set("X-Device-Location", computer)
        .send_bytes(&encrypted)
        .map_err(|e| format!("system event upload failed: {e}"))?;

    Ok(())
}

/// Fetches the logger module's public cert (`cert_id` is
/// `config.logger.certificate`), encrypts `events`, and PUTs the
/// result. Silently returns `Ok(0)` if none of `events` map to a
/// SafeConsole event type (e.g. all `Modified`) — nothing worth
/// uploading, not an error. Returns the number of events actually sent.
pub fn upload_events(
    session_url: &str,
    device_id: &str,
    device_cert_der: &[u8],
    device_key_pem: &str,
    cert_id: &str,
    user: &str,
    computer: &str,
    events: &[FileEvent],
) -> Result<usize, String> {
    let bodies: Vec<String> = events
        .iter()
        .filter_map(|ev| build_event_json(ev, user, computer))
        .collect();
    if bodies.is_empty() {
        return Ok(0);
    }
    let events_json = bodies.concat();

    let log_cert_der =
        certificate::get_certificate(session_url, device_cert_der, device_key_pem, cert_id)?;
    let encrypted = encrypt_event_log(&log_cert_der, &events_json)?;

    let agent = mtls::agent(device_cert_der, device_key_pem)?;
    let url = format!("{}/devices/{}/log", session_url.trim_end_matches('/'), device_id);

    agent
        .put(&url)
        .set("Content-Type", "application/x-encypted-log")
        .set("X-Device-Location", computer)
        .send_bytes(&encrypted)
        .map_err(|e| format!("event log upload failed: {e}"))?;

    Ok(bodies.len())
}
