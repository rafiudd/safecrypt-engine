//! Exercises every vault operation the macFUSE layer calls, without a kernel
//! mount. This is the same `browse` API the Dokan handler uses on Windows, so
//! it proves the engine's vault machinery works on macOS even where macFUSE's
//! kext can't be loaded.

use ncryptor_sample::browse;
use ncryptor_sample::vault::Vault;

fn temp_vault(tag: &str) -> (std::path::PathBuf, Vault) {
    let root = std::env::temp_dir().join(format!("sc-ops-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let vault = Vault::create(&root, "TestPassw0rd!").expect("create vault");
    (root, vault)
}

#[test]
fn files_round_trip_through_encryption() {
    let (root, vault) = temp_vault("rt");

    let payload = b"the quick brown fox jumps over the lazy dog";
    browse::create_file(&vault, "", "notes.txt", payload).expect("create");

    // Listing shows the plaintext name...
    let entries = browse::list_entries(&vault, "").expect("list");
    assert!(entries.iter().any(|e| e.name == "notes.txt" && !e.is_dir));

    // ...and reading gives back exactly what went in.
    let back = browse::read_file(&vault, "", "notes.txt").expect("read");
    assert_eq!(back, payload, "round-trip must be byte-exact");

    assert_eq!(browse::file_size(&vault, "", "notes.txt").unwrap(), payload.len() as u64,
               "size must be the plaintext size, not the ciphertext length");

    // The plaintext must not be sitting on disk anywhere in the vault.
    let mut found_plaintext = false;
    for e in walkdir(&root) {
        if let Ok(bytes) = std::fs::read(&e) {
            if bytes.windows(payload.len()).any(|w| w == payload) {
                found_plaintext = true;
            }
        }
    }
    assert!(!found_plaintext, "plaintext leaked to disk");

    // And the filename must be encrypted on disk too.
    assert!(!walkdir(&root).iter().any(|p| p.to_string_lossy().contains("notes.txt")),
            "filename leaked to disk");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn streaming_read_write_at_offsets() {
    let (root, vault) = temp_vault("stream");

    browse::create_file(&vault, "", "data.bin", &vec![0u8; 8192]).expect("create");

    {
        let mut s = browse::open_stream(&vault, "", "data.bin").expect("open");
        s.write_at(4096, b"MARKER").expect("write at offset");
    }

    let mut buf = vec![0u8; 6];
    let mut s = browse::open_stream(&vault, "", "data.bin").expect("reopen");
    let n = s.read_at(4096, &mut buf).expect("read at offset");
    assert_eq!(&buf[..n], b"MARKER", "offset write/read must land in the same place");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn directories_create_list_rename_and_delete() {
    let (root, vault) = temp_vault("dirs");

    let sub = browse::create_folder(&vault, "", "Documents").expect("mkdir");
    assert!(browse::dir_is_empty(&vault, &sub).unwrap(), "new dir is empty");

    browse::create_file(&vault, &sub, "a.txt", b"alpha").expect("create in subdir");
    assert!(!browse::dir_is_empty(&vault, &sub).unwrap());

    // rmdir on a non-empty directory is the caller's job to refuse; the FUSE
    // layer checks dir_is_empty and returns ENOTEMPTY.
    browse::rename_entry(&vault, &sub, "a.txt", &sub, "b.txt").expect("rename within dir");
    let names: Vec<_> = browse::list_entries(&vault, &sub).unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, vec!["b.txt"], "rename replaces the old name");

    // Move to the root.
    browse::rename_entry(&vault, &sub, "b.txt", "", "moved.txt").expect("move across dirs");
    assert!(browse::file_exists(&vault, "", "moved.txt"));
    assert!(browse::dir_is_empty(&vault, &sub).unwrap(), "source dir empty after move");
    assert_eq!(browse::read_file(&vault, "", "moved.txt").unwrap(), b"alpha",
               "contents survive a move");

    browse::delete_entry(&vault, "", "moved.txt", None).expect("unlink");
    assert!(!browse::file_exists(&vault, "", "moved.txt"));

    browse::delete_entry(&vault, "", "Documents", Some(&sub)).expect("rmdir");
    assert!(!browse::list_entries(&vault, "").unwrap().iter().any(|e| e.name == "Documents"));

    let _ = std::fs::remove_dir_all(&root);
}

fn walkdir(p: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let path = e.path();
                if path.is_dir() { stack.push(path); } else { out.push(path); }
            }
        }
    }
    out
}
