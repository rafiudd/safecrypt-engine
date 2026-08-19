//! A stable per-machine identifier for the registration form's
//! `machineID` field — matches `node-machine-id`'s
//! `machineIdSync({ original: true })`, which on Windows reads
//! `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` verbatim (no
//! hashing). Falls back to a persisted random ID on read failure or on
//! non-Windows targets, since this field is free text on the wire (no
//! server-side format validation known), not a hardware attestation.

#[cfg(target_os = "windows")]
pub fn get() -> String {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    hklm.open_subkey(r"SOFTWARE\Microsoft\Cryptography")
        .and_then(|key| key.get_value::<String, _>("MachineGuid"))
        .unwrap_or_else(|_| fallback())
}

#[cfg(not(target_os = "windows"))]
pub fn get() -> String {
    fallback()
}

fn fallback() -> String {
    let dir = crate::safeconsole::cert_store::device_dir();
    let path = dir.join("machine_id.txt");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let existing = existing.trim().to_string();
        if !existing.is_empty() {
            return existing;
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    let _ = std::fs::write(&path, &id);
    id
}
