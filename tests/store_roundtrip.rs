//! Round-trips the vault registry through the real store file, and checks the
//! result is a plist the macOS UI's SCVaultRegistry can read.

use ncryptor_sample::safeconsole::vault_registry as reg;

fn store_path() -> std::path::PathBuf {
    let mut p = dirs_next::data_dir().unwrap();
    p.push("DataLocker");
    p.push("SafeCrypt");
    p.push("vaults.plist");
    p
}

#[test]
fn engine_writes_a_store_the_ui_can_read() {
    let path = "/tmp/SafeCryptEngineTestVault";
    let _ = std::fs::create_dir_all(path);
    reg::remove(path);

    assert!(!reg::has_entry(path), "should start absent");

    reg::upsert(path, Some("Engine Vault"), None, Some("https://kitten.safeconsolecloud.io/connect/x"), Some("dev-9"), None);
    assert!(reg::has_entry(path), "entry should exist after upsert");

    let serial = reg::serial_for(path).expect("serial assigned");
    assert!(serial.starts_with("SC") && serial.len() == 18, "serial shape: {serial}");

    // Merge semantics: a later call that only knows the mount point must not
    // blank the label/connect_url an earlier call recorded.
    reg::upsert(path, None, Some("/Volumes/EngineVault"), None, None, None);
    let e = reg::list().into_iter().find(|e| e.path == path).expect("listed");
    assert_eq!(e.label.as_deref(), Some("Engine Vault"), "label preserved");
    assert_eq!(e.device_id.as_deref(), Some("dev-9"), "device_id preserved");
    assert_eq!(e.last_mount_point.as_deref(), Some("/Volumes/EngineVault"));

    // Mount state, both edges.
    reg::set_mounted(path, true, Some("cli"));
    let e = reg::list().into_iter().find(|e| e.path == path).unwrap();
    assert!(e.mounted && e.mounted_by.as_deref() == Some("cli"));

    reg::set_mounted(path, false, None);
    let e = reg::list().into_iter().find(|e| e.path == path).unwrap();
    assert!(!e.mounted, "unmount clears mounted");
    assert_eq!(e.last_mount_point.as_deref(), Some("/Volumes/EngineVault"), "mount point retained");

    reg::save_server_details(path, "node-1", "6.7.0", "Acme", "Enterprise");
    let e = reg::list().into_iter().find(|e| e.path == path).unwrap();
    assert_eq!(e.server_version.as_deref(), Some("6.7.0"));
    assert!(e.server_checked.is_some(), "server_checked stamped");

    // The file must be a real plist, readable by the UI side.
    let out = std::process::Command::new("plutil")
        .arg("-lint").arg(store_path())
        .output().expect("plutil");
    assert!(out.status.success(), "plutil lint failed: {}", String::from_utf8_lossy(&out.stdout));

    // And the UI's field names must be the ones actually on disk.
    let dump = std::process::Command::new("plutil")
        .args(["-p"]).arg(store_path())
        .output().expect("plutil -p");
    let text = String::from_utf8_lossy(&dump.stdout);
    for field in ["path", "label", "connect_url", "device_id", "last_mount_point", "mounted", "server_version"] {
        assert!(text.contains(field), "UI-visible field {field} missing from store");
    }

    reg::remove(path);
    assert!(!reg::has_entry(path), "remove drops the entry");
}
