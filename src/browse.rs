//! Directory-aware vault operations, keyed by `dir_id` rather than
//! hardcoded to the vault root. Ported from (and functionally supersedes)
//! `ncryptor-lite/src/services/vault_browser.rs`'s free functions — same
//! on-disk layout, same behavior, so vaults built with either are
//! interchangeable. This is the shared implementation both the GUI file
//! explorer and the Dokan mount (`src/bin/vault_mount.rs`) build on, so
//! nested-directory handling doesn't drift between the two.
//!
//! Difference from the original: sizes reported by `list_entries` are
//! plaintext sizes (via `stream::plaintext_size`), not raw ciphertext
//! length, and filenames that would exceed NTFS's ~255-char component
//! limit after encryption are transparently shortened (see
//! `encode_name`/`decode_short_name`). Directory *name* shortening isn't
//! implemented yet — only file names — so a folder with a very long name
//! can still hit the limit.

use std::fs;
use std::path::PathBuf;

use crate::ciphersuite::CipherSuite;
use crate::filename;
use crate::stream;
use crate::stream_gcm;
use crate::vault::Vault;

const DIR_MARKER: &str = "dir.c9r";
/// Encrypted-name length (including the `.c9r` suffix) above which we
/// switch to a shortened on-disk name. Comfortably under NTFS's 255-char
/// per-component limit even after the shortened form's own suffix.
const SHORTEN_THRESHOLD: usize = 220;

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// For directories: the child directory's ID (needed to recurse into it).
    pub dir_id: Option<String>,
}

pub fn dir_path(vault: &Vault, dir_id: &str) -> Result<PathBuf, String> {
    let rel = crate::dirpath::dir_id_to_path(
        dir_id,
        &vault.master_key.encrypt_key,
        &vault.master_key.mac_key,
    )?;
    Ok(vault.root.join("d").join(rel))
}

/// On-disk filename for a plaintext name in `dir_id`, using `suite`'s
/// extension (`.c9r`/`.c9g`) — or its shortened form (`.c9s`/`.c9gs`) if
/// the real encrypted name would exceed `SHORTEN_THRESHOLD`. Deterministic
/// given a suite, so this is also how you look up an existing entry of
/// that suite: no directory scan needed.
///
/// `filename::encrypt_filename` always appends a fixed `.c9r` — the
/// suffix swap here is string surgery on metadata *we* attach after the
/// fact (which cipher encrypted the content), not a change to the AES-SIV
/// name encoding itself. The shortened hash is computed from the
/// canonical `.c9r` name either way, so both suites' shortened names for
/// the same plaintext name/dir_id agree on everything but the extension.
fn encode_name_for(vault: &Vault, name: &str, dir_id: &str, suite: CipherSuite) -> Result<String, String> {
    let c9r_name = filename::encrypt_filename(
        name,
        dir_id,
        &vault.master_key.encrypt_key,
        &vault.master_key.mac_key,
    )?;
    if filename::should_shorten(&c9r_name, SHORTEN_THRESHOLD) {
        let short = filename::shorten_filename(&c9r_name); // "<hash>.c9s"
        let base = short.strip_suffix(".c9s").expect("shorten_filename always appends .c9s");
        Ok(format!("{base}.{}", suite.shortened_extension()))
    } else {
        let base = c9r_name.strip_suffix(".c9r").expect("encrypt_filename always appends .c9r");
        Ok(format!("{base}.{}", suite.full_name_extension()))
    }
}

/// Finds whichever cipher-suite variant of `name` actually exists on
/// disk under `dir_id` — a plaintext name maps to the same AES-SIV base
/// name regardless of suite, so this only needs to try the (small,
/// fixed) set of possible extensions, not scan the directory.
fn resolve_entry(vault: &Vault, dir_id: &str, name: &str) -> Result<(PathBuf, CipherSuite, bool), String> {
    let dir = dir_path(vault, dir_id)?;
    for suite in [CipherSuite::Aes256Gcm, CipherSuite::CtrHmacSha256] {
        let full = dir.join(encode_name_for(vault, name, dir_id, suite)?);
        if full.exists() {
            let is_shortened = full
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case(suite.shortened_extension()))
                .unwrap_or(false);
            return Ok((full, suite, is_shortened));
        }
    }
    Err(format!("'{name}' not found"))
}

/// Prefix format for shortened (`.c9s`) file storage: a 4-byte
/// little-endian length, then the real encrypted name's UTF-8 bytes,
/// then the normal encrypted content stream. Lets `list_entries` recover
/// the true encrypted name (and so the plaintext name) from a `.c9s`
/// entry without needing a reverse index — the `.c9s` name itself is a
/// one-way SHA1 hash, so it can't be decoded directly.
fn wrap_shortened(real_enc_name: &str, content: &[u8]) -> Vec<u8> {
    let name_bytes = real_enc_name.as_bytes();
    let mut out = Vec::with_capacity(4 + name_bytes.len() + content.len());
    out.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(content);
    out
}

fn unwrap_shortened(data: &[u8]) -> Result<(&str, &[u8]), String> {
    if data.len() < 4 {
        return Err("shortened file too small for header".to_string());
    }
    let name_len = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
    let rest = &data[4..];
    if rest.len() < name_len {
        return Err("shortened file truncated".to_string());
    }
    let name = std::str::from_utf8(&rest[..name_len]).map_err(|e| format!("name utf8: {e}"))?;
    Ok((name, &rest[name_len..]))
}

/// List decrypted entries in a vault directory. `dir_id` is `""` for root.
pub fn list_entries(vault: &Vault, dir_id: &str) -> Result<Vec<DirEntry>, String> {
    let path = dir_path(vault, dir_id)?;
    if !path.exists() {
        return Ok(Vec::new());
    }

    let mut entries = Vec::new();
    for item in fs::read_dir(&path).map_err(|e| format!("read dir: {e}"))? {
        let item = item.map_err(|e| format!("dir entry: {e}"))?;
        let fname = item.file_name().to_string_lossy().to_string();

        if fname == "dirid.c9r" {
            continue;
        }

        let ext = item.path().extension().and_then(|e| e.to_str()).unwrap_or("").to_string();
        let Some((suite, is_shortened)) = CipherSuite::from_extension(&ext) else {
            continue;
        };

        let (plain_name, ciphertext_len) = if is_shortened {
            let raw = match fs::read(item.path()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("  Warning: could not read shortened entry {fname}: {e}");
                    continue;
                }
            };
            let (real_enc_name, content) = match unwrap_shortened(&raw) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("  Warning: malformed shortened entry {fname}: {e}");
                    continue;
                }
            };
            // `real_enc_name` is stored as the canonical `.c9r`-suffixed
            // SIV name regardless of suite (see `wrap_shortened`) —
            // `decrypt_filename` expects exactly that suffix.
            match filename::decrypt_filename(
                real_enc_name,
                dir_id,
                &vault.master_key.encrypt_key,
                &vault.master_key.mac_key,
            ) {
                Ok(plain) => (plain, content.len() as u64),
                Err(e) => {
                    eprintln!("  Warning: could not decrypt shortened entry {fname}: {e}");
                    continue;
                }
            }
        } else {
            // Swap this suite's extension back to `.c9r` so
            // decrypt_filename (which only knows about `.c9r`) accepts it.
            let c9r_name = format!("{}.c9r", fname.strip_suffix(&format!(".{ext}")).unwrap_or(&fname));
            match filename::decrypt_filename(
                &c9r_name,
                dir_id,
                &vault.master_key.encrypt_key,
                &vault.master_key.mac_key,
            ) {
                Ok(plain) => {
                    let len = item.metadata().map(|m| m.len()).unwrap_or(0);
                    (plain, len)
                }
                Err(e) => {
                    eprintln!("  Warning: could not decrypt {fname}: {e}");
                    continue;
                }
            }
        };

        let is_dir_on_disk = item.path().is_dir();
        let child_dir_id = if is_dir_on_disk {
            let marker = item.path().join(DIR_MARKER);
            fs::read_to_string(&marker).ok().map(|s| s.trim().to_string())
        } else {
            None
        };
        let is_dir = child_dir_id.is_some();
        let size = if is_dir {
            0
        } else {
            match suite {
                CipherSuite::CtrHmacSha256 => stream::plaintext_size(ciphertext_len).unwrap_or(0),
                CipherSuite::Aes256Gcm => stream_gcm::plaintext_size(ciphertext_len).unwrap_or(0),
            }
        };

        entries.push(DirEntry {
            name: plain_name,
            is_dir,
            size,
            dir_id: child_dir_id,
        });
    }

    Ok(entries)
}

/// Create a new encrypted folder under `parent_dir_id`. Returns the new
/// directory's ID.
pub fn create_folder(vault: &Vault, parent_dir_id: &str, name: &str) -> Result<String, String> {
    let dir_id = uuid::Uuid::new_v4().to_string();

    let parent_path = dir_path(vault, parent_dir_id)?;
    let enc_name = filename::encrypt_filename(
        name,
        parent_dir_id,
        &vault.master_key.encrypt_key,
        &vault.master_key.mac_key,
    )?;

    let dir_entry = parent_path.join(&enc_name);
    fs::create_dir_all(&dir_entry).map_err(|e| format!("mkdir dir entry: {e}"))?;
    fs::write(dir_entry.join(DIR_MARKER), dir_id.as_bytes())
        .map_err(|e| format!("write dir.c9r: {e}"))?;

    let new_dir_path = dir_path(vault, &dir_id)?;
    fs::create_dir_all(&new_dir_path).map_err(|e| format!("mkdir dir storage: {e}"))?;

    let mut enc_dirid = Vec::new();
    stream::encrypt_file_simple(
        dir_id.as_bytes(),
        &mut enc_dirid,
        &vault.master_key.encrypt_key,
        &vault.master_key.mac_key,
    )?;
    fs::write(new_dir_path.join("dirid.c9r"), &enc_dirid)
        .map_err(|e| format!("write dirid.c9r: {e}"))?;

    Ok(dir_id)
}

/// Encrypt and store a file's content under `dir_id`, using
/// `vault.default_cipher_suite`.
pub fn create_file(vault: &Vault, dir_id: &str, name: &str, content: &[u8]) -> Result<(), String> {
    let path = dir_path(vault, dir_id)?;
    let suite = vault.default_cipher_suite;
    // Canonical .c9r-suffixed name — the basis for both the shortening
    // decision and (if shortened) wrap_shortened's stored real name;
    // `encode_name_for` just swaps its suffix for `suite`'s extension.
    let c9r_name = filename::encrypt_filename(name, dir_id, &vault.master_key.encrypt_key, &vault.master_key.mac_key)?;
    let enc_name = encode_name_for(vault, name, dir_id, suite)?;

    let mut encrypted = Vec::new();
    match suite {
        CipherSuite::CtrHmacSha256 => stream::encrypt_file_simple(
            content,
            &mut encrypted,
            &vault.master_key.encrypt_key,
            &vault.master_key.mac_key,
        )?,
        CipherSuite::Aes256Gcm => stream_gcm::encrypt_file_simple(
            content,
            &mut encrypted,
            &vault.master_key.encrypt_key,
            &vault.master_key.mac_key,
        )?,
    };

    if filename::should_shorten(&c9r_name, SHORTEN_THRESHOLD) {
        let wrapped = wrap_shortened(&c9r_name, &encrypted);
        fs::write(path.join(&enc_name), &wrapped).map_err(|e| format!("write file: {e}"))
    } else {
        fs::write(path.join(&enc_name), &encrypted).map_err(|e| format!("write file: {e}"))
    }
}

/// Open an existing file under `dir_id` for chunk-level streaming
/// read/write — see `streamfile.rs`/`streamfile_gcm.rs`. Unlike
/// `read_file`, this never materializes the whole plaintext or ciphertext
/// in memory.
pub fn open_stream(
    vault: &Vault,
    dir_id: &str,
    name: &str,
) -> Result<crate::streamfile_any::AnyStreamCipherFile, String> {
    let (target, suite, is_shortened) = resolve_entry(vault, dir_id, name)?;

    let base_offset = if is_shortened {
        let mut f = fs::File::open(&target).map_err(|e| format!("open: {e}"))?;
        let mut len_bytes = [0u8; 4];
        std::io::Read::read_exact(&mut f, &mut len_bytes).map_err(|e| format!("read prefix: {e}"))?;
        let name_len = u32::from_le_bytes(len_bytes) as u64;
        4 + name_len
    } else {
        0
    };

    crate::streamfile_any::AnyStreamCipherFile::open(
        &target,
        suite,
        &vault.master_key.encrypt_key,
        &vault.master_key.mac_key,
        base_offset,
    )
}

/// Create a new (empty) file under `dir_id` for chunk-level streaming
/// write, using `vault.default_cipher_suite`. Handles the shortened-name
/// prefix itself if the encrypted name would be too long.
pub fn create_stream(
    vault: &Vault,
    dir_id: &str,
    name: &str,
) -> Result<crate::streamfile_any::AnyStreamCipherFile, String> {
    let path = dir_path(vault, dir_id)?;
    let suite = vault.default_cipher_suite;
    let c9r_name = filename::encrypt_filename(name, dir_id, &vault.master_key.encrypt_key, &vault.master_key.mac_key)?;
    let enc_name = encode_name_for(vault, name, dir_id, suite)?;

    let (target, base_offset) = if filename::should_shorten(&c9r_name, SHORTEN_THRESHOLD) {
        let target = path.join(&enc_name);
        let name_bytes = c9r_name.as_bytes();
        let mut prefix = Vec::with_capacity(4 + name_bytes.len());
        prefix.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
        prefix.extend_from_slice(name_bytes);
        fs::write(&target, &prefix).map_err(|e| format!("write shortened prefix: {e}"))?;
        (target, prefix.len() as u64)
    } else {
        (path.join(&enc_name), 0)
    };

    crate::streamfile_any::AnyStreamCipherFile::create(
        &target,
        suite,
        &vault.master_key.encrypt_key,
        &vault.master_key.mac_key,
        base_offset,
    )
}

/// Read and decrypt a file's content by plaintext name.
pub fn read_file(vault: &Vault, dir_id: &str, name: &str) -> Result<Vec<u8>, String> {
    let (target, suite, is_shortened) = resolve_entry(vault, dir_id, name)?;
    let raw = fs::read(&target).map_err(|e| format!("read file: {e}"))?;

    let encrypted = if is_shortened {
        unwrap_shortened(&raw)?.1.to_vec()
    } else {
        raw
    };

    match suite {
        CipherSuite::CtrHmacSha256 => {
            stream::decrypt_file(&encrypted, &vault.master_key.encrypt_key, &vault.master_key.mac_key)
        }
        CipherSuite::Aes256Gcm => {
            stream_gcm::decrypt_file(&encrypted, &vault.master_key.encrypt_key, &vault.master_key.mac_key)
        }
    }
}

/// Plaintext size of a file by name, without decrypting content.
pub fn file_size(vault: &Vault, dir_id: &str, name: &str) -> Result<u64, String> {
    let (target, suite, is_shortened) = resolve_entry(vault, dir_id, name)?;
    let meta = fs::metadata(&target).map_err(|e| format!("stat file: {e}"))?;
    let ciphertext_len = if is_shortened {
        let raw = fs::read(&target).map_err(|e| format!("read file: {e}"))?;
        let (_, content) = unwrap_shortened(&raw)?;
        content.len() as u64
    } else {
        meta.len()
    };
    match suite {
        CipherSuite::CtrHmacSha256 => stream::plaintext_size(ciphertext_len),
        CipherSuite::Aes256Gcm => stream_gcm::plaintext_size(ciphertext_len),
    }
}

pub fn file_exists(vault: &Vault, dir_id: &str, name: &str) -> bool {
    resolve_entry(vault, dir_id, name)
        .map(|(p, _, _)| p.is_file())
        .unwrap_or(false)
}

/// Delete a file or folder. For folders, `entry_dir_id` is that folder's
/// own directory ID (needed to also remove its physical storage bucket,
/// which lives at a hashed path unrelated to where the folder's entry
/// marker sits).
pub fn delete_entry(
    vault: &Vault,
    dir_id: &str,
    name: &str,
    entry_dir_id: Option<&str>,
) -> Result<(), String> {
    let (target, _suite, _is_shortened) = resolve_entry(vault, dir_id, name)?;

    if let Some(child_id) = entry_dir_id {
        let child_storage = dir_path(vault, child_id)?;
        if child_storage.exists() {
            fs::remove_dir_all(&child_storage).map_err(|e| format!("delete dir storage: {e}"))?;
        }
    }

    if target.is_dir() {
        fs::remove_dir_all(&target).map_err(|e| format!("delete folder: {e}"))
    } else {
        fs::remove_file(&target).map_err(|e| format!("delete file: {e}"))
    }
}

/// Rename or move a file/folder, possibly across directories.
pub fn rename_entry(
    vault: &Vault,
    old_dir_id: &str,
    old_name: &str,
    new_dir_id: &str,
    new_name: &str,
) -> Result<(), String> {
    // Content bytes move unchanged (fs::rename), so the destination must
    // keep the source's cipher suite (and so its extension) — a rename
    // never re-encrypts.
    let (from, suite, _is_shortened) = resolve_entry(vault, old_dir_id, old_name)?;
    let to = dir_path(vault, new_dir_id)?.join(encode_name_for(vault, new_name, new_dir_id, suite)?);
    fs::rename(&from, &to).map_err(|e| format!("rename: {e}"))
}

/// Whether a directory (by dir_id) has any entries at all — used to
/// refuse deleting non-empty folders.
pub fn dir_is_empty(vault: &Vault, dir_id: &str) -> Result<bool, String> {
    Ok(list_entries(vault, dir_id)?.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn mixed_cipher_suites_coexist_in_the_same_directory() {
        let tmp = tempdir().unwrap();
        let vault = Vault::create(tmp.path(), "pw").unwrap();

        // New file: whatever CipherSuite::DEFAULT is (GCM).
        create_file(&vault, "", "new.txt", b"new file payload").unwrap();
        assert_eq!(CipherSuite::DEFAULT, CipherSuite::Aes256Gcm);

        // Simulate a pre-existing legacy (CTR+HMAC, Cryptomator-compatible)
        // entry — written directly via the legacy suite, bypassing
        // create_file's DEFAULT, the way a real vault predating this
        // change (or a real Cryptomator vault) would already have files.
        let legacy_name = encode_name_for(&vault, "legacy.txt", "", CipherSuite::CtrHmacSha256).unwrap();
        let mut legacy_encrypted = Vec::new();
        stream::encrypt_file_simple(
            b"legacy file payload",
            &mut legacy_encrypted,
            &vault.master_key.encrypt_key,
            &vault.master_key.mac_key,
        )
        .unwrap();
        fs::write(dir_path(&vault, "").unwrap().join(&legacy_name), &legacy_encrypted).unwrap();

        // Both are listed, both readable, sizes correct, without the
        // caller needing to know which suite either one uses.
        let entries = list_entries(&vault, "").unwrap();
        assert_eq!(entries.len(), 2);
        let new_entry = entries.iter().find(|e| e.name == "new.txt").unwrap();
        let legacy_entry = entries.iter().find(|e| e.name == "legacy.txt").unwrap();
        assert_eq!(new_entry.size, b"new file payload".len() as u64);
        assert_eq!(legacy_entry.size, b"legacy file payload".len() as u64);

        assert_eq!(read_file(&vault, "", "new.txt").unwrap(), b"new file payload");
        assert_eq!(read_file(&vault, "", "legacy.txt").unwrap(), b"legacy file payload");

        // Streaming open respects each file's own suite too.
        let mut stream = open_stream(&vault, "", "legacy.txt").unwrap();
        let mut buf = vec![0u8; b"legacy file payload".len()];
        stream.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, b"legacy file payload");
        drop(stream);

        // Rename preserves the suite (no re-encryption on rename).
        rename_entry(&vault, "", "legacy.txt", "", "legacy_renamed.txt").unwrap();
        assert!(!file_exists(&vault, "", "legacy.txt"));
        assert_eq!(
            read_file(&vault, "", "legacy_renamed.txt").unwrap(),
            b"legacy file payload"
        );

        delete_entry(&vault, "", "new.txt", None).unwrap();
        delete_entry(&vault, "", "legacy_renamed.txt", None).unwrap();
        assert!(list_entries(&vault, "").unwrap().is_empty());
    }

    #[test]
    fn nested_dirs_create_list_read() {
        let tmp = tempdir().unwrap();
        let vault = Vault::create(tmp.path(), "pw").unwrap();

        create_file(&vault, "", "root.txt", b"root content").unwrap();
        let sub_id = create_folder(&vault, "", "sub").unwrap();
        create_file(&vault, &sub_id, "nested.txt", b"nested content").unwrap();
        let subsub_id = create_folder(&vault, &sub_id, "subsub").unwrap();
        create_file(&vault, &subsub_id, "deep.txt", b"deep content").unwrap();

        let root_entries = list_entries(&vault, "").unwrap();
        assert_eq!(root_entries.len(), 2);
        let sub_entry = root_entries.iter().find(|e| e.name == "sub").unwrap();
        assert!(sub_entry.is_dir);
        assert_eq!(sub_entry.dir_id.as_deref(), Some(sub_id.as_str()));

        let sub_entries = list_entries(&vault, &sub_id).unwrap();
        assert_eq!(sub_entries.len(), 2);

        assert_eq!(read_file(&vault, "", "root.txt").unwrap(), b"root content");
        assert_eq!(
            read_file(&vault, &sub_id, "nested.txt").unwrap(),
            b"nested content"
        );
        assert_eq!(
            read_file(&vault, &subsub_id, "deep.txt").unwrap(),
            b"deep content"
        );
    }

    #[test]
    fn delete_and_rename() {
        let tmp = tempdir().unwrap();
        let vault = Vault::create(tmp.path(), "pw").unwrap();

        create_file(&vault, "", "a.txt", b"aaa").unwrap();
        rename_entry(&vault, "", "a.txt", "", "b.txt").unwrap();
        assert!(!file_exists(&vault, "", "a.txt"));
        assert!(file_exists(&vault, "", "b.txt"));
        assert_eq!(read_file(&vault, "", "b.txt").unwrap(), b"aaa");

        delete_entry(&vault, "", "b.txt", None).unwrap();
        assert!(!file_exists(&vault, "", "b.txt"));

        let sub_id = create_folder(&vault, "", "sub").unwrap();
        assert!(dir_is_empty(&vault, &sub_id).unwrap());
        delete_entry(&vault, "", "sub", Some(&sub_id)).unwrap();
        assert!(list_entries(&vault, "").unwrap().is_empty());
    }

    #[test]
    fn rename_across_directories() {
        let tmp = tempdir().unwrap();
        let vault = Vault::create(tmp.path(), "pw").unwrap();

        create_file(&vault, "", "move-me.txt", b"payload").unwrap();
        let dest_id = create_folder(&vault, "", "dest").unwrap();
        rename_entry(&vault, "", "move-me.txt", &dest_id, "moved.txt").unwrap();

        assert!(!file_exists(&vault, "", "move-me.txt"));
        assert!(file_exists(&vault, &dest_id, "moved.txt"));
        assert_eq!(read_file(&vault, &dest_id, "moved.txt").unwrap(), b"payload");
    }

    #[test]
    fn long_filename_gets_shortened_and_round_trips() {
        let tmp = tempdir().unwrap();
        let vault = Vault::create(tmp.path(), "pw").unwrap();

        // Long enough that the encrypted name would exceed SHORTEN_THRESHOLD.
        let long_name = format!("{}.txt", "x".repeat(200));
        create_file(&vault, "", &long_name, b"long name payload").unwrap();

        let entries = list_entries(&vault, "").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, long_name);
        assert_eq!(entries[0].size, "long name payload".len() as u64);

        assert_eq!(
            read_file(&vault, "", &long_name).unwrap(),
            b"long name payload"
        );

        let dir = dir_path(&vault, "").unwrap();
        let on_disk: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        // Shortened form of whichever suite CipherSuite::DEFAULT is —
        // .c9s (CTR+HMAC) or .c9gs (GCM).
        let ext = CipherSuite::DEFAULT.shortened_extension();
        assert!(on_disk
            .iter()
            .any(|e| e.file_name().to_string_lossy().ends_with(&format!(".{ext}"))));
    }
}
