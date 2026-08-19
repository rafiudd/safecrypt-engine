use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::ciphersuite::CipherSuite;
use crate::dirpath;
use crate::filename;
use crate::masterkey::MasterKey;
use crate::stream;
use crate::vault_config::VaultConfig;

const DATA_DIR: &str = "d";
const DIR_FILE: &str = "dir.c9r";
const MK_FILENAME: &str = "mk.scm";
// Every new vault writes `mk.scm` — `.scm` ("Security Token") matches the
// wrapped-master-key file naming already used elsewhere in the product
// line. Vaults created before this rename still have `mk.ncryptor` on
// disk; `resolve_mk_path` reads that name back for vaults that already
// exist, so nothing already deployed breaks. New/re-written vaults never
// write the legacy name again.
const MK_FILENAME_LEGACY: &str = "mk.ncryptor";
const CONFIG_FILENAME: &str = "vault.scm";
// Same rename story as MK_FILENAME above — vaults created before this
// still have `vault.ncryptor` on disk; `resolve_config_path` reads that
// name back for vaults that already exist. New/re-written vaults never
// write the legacy name again.
const CONFIG_FILENAME_LEGACY: &str = "vault.ncryptor";

/// The master-key file to *read* for an existing vault at `root`: the
/// current `mk.scm` name if present, else the pre-rename `mk.ncryptor`
/// name. Writers always use `MK_FILENAME` (`mk.scm`) — see the constants'
/// doc comment.
fn resolve_mk_path(root: &Path) -> PathBuf {
    let current = root.join(MK_FILENAME);
    if current.exists() {
        current
    } else {
        root.join(MK_FILENAME_LEGACY)
    }
}

/// The vault-config file to *read* for an existing vault at `root`: the
/// current `vault.scm` name if present, else the pre-rename
/// `vault.ncryptor` name. Writers always use `CONFIG_FILENAME`
/// (`vault.scm`).
fn resolve_config_path(root: &Path) -> PathBuf {
    let current = root.join(CONFIG_FILENAME);
    if current.exists() {
        current
    } else {
        root.join(CONFIG_FILENAME_LEGACY)
    }
}

/// The two files that make a vault openable, as bytes rather than paths.
/// Sourced either from the vault folder (`Vault::open`) or straight out
/// of the DPAPI-wrapped registry mirror (`vault_registry::key_material`).
#[derive(Clone)]
pub struct VaultKeyMaterial {
    /// Raw `mk.scm` (or legacy `mk.ncryptor`) JSON.
    pub mk_bytes: Vec<u8>,
    /// Raw `vault.scm` (or legacy `vault.ncryptor`) JWT text.
    pub config_text: String,
}

#[derive(Clone)]
pub struct Vault {
    pub master_key: MasterKey,
    pub config: VaultConfig,
    pub root: PathBuf,
    dir_cache: HashMap<String, String>, // clean_path → dirID
    /// Cipher suite `browse::create_file`/`create_stream` use for files
    /// created through this `Vault` handle. Not persisted in the vault
    /// itself (existing files are always identified by their own on-disk
    /// extension, see `ciphersuite.rs`) — callers that want a non-default
    /// choice (e.g. the mount binaries' `--cipher` flag) set it after
    /// `create`/`open`. Defaults to `CipherSuite::DEFAULT`.
    pub default_cipher_suite: CipherSuite,
}

impl Vault {
    /// Whether a vault already exists at `root` — current `vault.scm` name
    /// or the pre-rename `vault.ncryptor` name, either counts.
    pub fn exists_at(root: &Path) -> bool {
        root.join(CONFIG_FILENAME).exists() || root.join(CONFIG_FILENAME_LEGACY).exists()
    }

    /// Create a brand new vault at the given directory. `passphrase` must
    /// already be `masterkey::hash_password()`'d by the caller — this is a
    /// pass-through to `MasterKey::to_encrypted`, which never sees the
    /// user's raw input.
    pub fn create(root: &Path, passphrase: &str) -> Result<Self, String> {
        fs::create_dir_all(root).map_err(|e| format!("mkdir vault root: {e}"))?;

        // Generate master key
        let master_key = MasterKey::new();

        // Write mk.scm
        let mk_bytes = master_key.to_encrypted(passphrase)?;
        fs::write(root.join(MK_FILENAME), &mk_bytes)
            .map_err(|e| format!("write {MK_FILENAME}: {e}"))?;

        // Create and write vault.scm
        let (config, token) =
            VaultConfig::new(&master_key.encrypt_key, &master_key.mac_key)?;
        fs::write(root.join(CONFIG_FILENAME), token.as_bytes())
            .map_err(|e| format!("write {CONFIG_FILENAME}: {e}"))?;

        let mut vault = Vault {
            master_key,
            config,
            root: root.to_path_buf(),
            dir_cache: HashMap::new(),
            default_cipher_suite: CipherSuite::DEFAULT,
        };

        // Create root directory structure
        vault.create_root_dir()?;

        // stderr, not stdout — Vault::create is called from JSON-output
        // paths too (register --format=json), where any stray stdout text
        // besides the final JSON breaks the caller's parser. eprintln!
        // still shows up for a plain human caller, same terminal either way.
        eprintln!("  Created {}", root.join(MK_FILENAME).display());
        eprintln!("  Created {}", root.join(CONFIG_FILENAME).display());

        Ok(vault)
    }

    /// Open an existing vault. `passphrase` must already be
    /// `masterkey::hash_password()`'d by the caller — this is a
    /// pass-through to `MasterKey::from_encrypted`, which never sees the
    /// user's raw input.
    pub fn open(root: &Path, passphrase: &str) -> Result<Self, String> {
        let mk_bytes = fs::read(resolve_mk_path(root))
            .map_err(|e| format!("read {MK_FILENAME}: {e}"))?;
        let config_bytes = fs::read(resolve_config_path(root))
            .map_err(|e| format!("read {CONFIG_FILENAME}: {e}"))?;
        let config_text =
            String::from_utf8(config_bytes).map_err(|e| format!("config not utf8: {e}"))?;

        Self::open_with(root, &VaultKeyMaterial { mk_bytes, config_text }, passphrase)
    }

    /// Open an existing vault from key material the caller already holds,
    /// without reading `mk.scm`/`vault.scm` off disk at all.
    ///
    /// This is what lets a registry-backed vault (the normal case — see
    /// `safeconsole::vault_registry`) be opened without first writing its
    /// master key back out to the vault folder and deleting it again
    /// afterwards. That round-trip existed only because this function
    /// didn't: `MasterKey::from_encrypted` and `VaultConfig::from_token`
    /// were always happy to take bytes, `open` just insisted on sourcing
    /// them from the filesystem.
    ///
    /// Removing the round-trip removes two problems at once — the window
    /// where a plaintext-on-disk master key exists (exactly what keeping
    /// it in the DPAPI-wrapped registry was meant to avoid), and the
    /// failure mode where a partial restore leaves no `vault.scm`, making
    /// a real vault look absent to `exists_at`.
    pub fn open_with(
        root: &Path,
        key_material: &VaultKeyMaterial,
        passphrase: &str,
    ) -> Result<Self, String> {
        let master_key = MasterKey::from_encrypted(&key_material.mk_bytes, passphrase)?;
        let config = VaultConfig::from_token(
            &key_material.config_text,
            &master_key.encrypt_key,
            &master_key.mac_key,
        )?;

        Ok(Vault {
            master_key,
            config,
            root: root.to_path_buf(),
            dir_cache: HashMap::new(),
            default_cipher_suite: CipherSuite::DEFAULT,
        })
    }

    /// Re-wraps the vault's master key under a new passphrase — the
    /// vault's actual encryption/MAC keys never change (every existing
    /// file stays readable), only what passphrase reproduces them from
    /// `mk.scm` (or the pre-rename `mk.ncryptor`, for a vault created
    /// before it — see `resolve_mk_path`). Both passphrases must already
    /// be `masterkey::hash_password()`'d by the caller. Fails, leaving
    /// the vault untouched, if `old_passphrase` doesn't open it. Always
    /// writes back to the current `mk.scm` name — a password change
    /// quietly migrates a legacy-named vault to the new filename, and
    /// the old `mk.ncryptor` (now stale/unused) is left in place rather
    /// than deleted, since that deletion buys nothing but adds a way for
    /// this to fail after the new file is already written.
    pub fn change_password(
        root: &Path,
        old_passphrase: &str,
        new_passphrase: &str,
    ) -> Result<(), String> {
        let mk_bytes = fs::read(resolve_mk_path(root))
            .map_err(|e| format!("read {MK_FILENAME}: {e}"))?;
        let master_key = MasterKey::from_encrypted(&mk_bytes, old_passphrase)?;

        let new_mk_bytes = master_key.to_encrypted(new_passphrase)?;
        fs::write(root.join(MK_FILENAME), &new_mk_bytes)
            .map_err(|e| format!("write {MK_FILENAME}: {e}"))?;

        Ok(())
    }

    /// Get the encrypted directory path for a directory ID.
    fn dir_path(&self, dir_id: &str) -> Result<PathBuf, String> {
        let rel = dirpath::dir_id_to_path(
            dir_id,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;
        Ok(self.root.join(DATA_DIR).join(rel))
    }

    /// Create the root directory (empty dirID).
    fn create_root_dir(&mut self) -> Result<(), String> {
        let root_path = self.dir_path("")?;
        fs::create_dir_all(&root_path)
            .map_err(|e| format!("mkdir root dir: {e}"))?;
        self.dir_cache.insert(String::new(), String::new());
        Ok(())
    }

    /// Create a directory in the vault.
    pub fn mkdir(&mut self, name: &str) -> Result<(), String> {
        let parent_id = ""; // root for now (simplified — no nested dirs in sample)
        let dir_id = uuid::Uuid::new_v4().to_string();

        // Get parent's encrypted path
        let parent_path = self.dir_path(parent_id)?;

        // Encrypt directory name
        let enc_name = filename::encrypt_filename(
            name,
            parent_id,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;

        // Create dir.c9r file inside parent
        let dir_entry_path = parent_path.join(&enc_name);
        fs::create_dir_all(&dir_entry_path)
            .map_err(|e| format!("mkdir dir entry: {e}"))?;

        // Write dir.c9r containing the directory ID
        fs::write(dir_entry_path.join(DIR_FILE), dir_id.as_bytes())
            .map_err(|e| format!("write dir.c9r: {e}"))?;

        // Create the actual directory storage path
        let new_dir_path = self.dir_path(&dir_id)?;
        fs::create_dir_all(&new_dir_path)
            .map_err(|e| format!("mkdir dir storage: {e}"))?;

        // Write encrypted dirid.c9r (content encrypted)
        let mut encrypted_dirid = Vec::new();
        stream::encrypt_file_simple(
            dir_id.as_bytes(),
            &mut encrypted_dirid,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;
        fs::write(new_dir_path.join("dirid.c9r"), &encrypted_dirid)
            .map_err(|e| format!("write dirid.c9r: {e}"))?;

        self.dir_cache.insert(name.to_string(), dir_id);

        println!("  Created directory: {name} → {enc_name}");
        Ok(())
    }

    /// Encrypt and store a file in the vault root directory.
    pub fn put_file(&self, name: &str, plaintext: &[u8]) -> Result<(), String> {
        let dir_id = ""; // root

        // Encrypt filename
        let enc_name = filename::encrypt_filename(
            name,
            dir_id,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;

        // Encrypt file content
        let mut encrypted = Vec::new();
        stream::encrypt_file_simple(
            plaintext,
            &mut encrypted,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;

        // Write to vault
        let dir_path = self.dir_path(dir_id)?;
        let file_path = dir_path.join(&enc_name);
        fs::write(&file_path, &encrypted)
            .map_err(|e| format!("write file: {e}"))?;

        println!(
            "  Encrypted: {name} ({} bytes) → {enc_name} ({} bytes)",
            plaintext.len(),
            encrypted.len()
        );

        Ok(())
    }

    /// Put a file inside a named subdirectory.
    pub fn put_file_in_dir(&self, dir_name: &str, file_name: &str, plaintext: &[u8]) -> Result<(), String> {
        let dir_id = self.dir_cache.get(dir_name)
            .ok_or_else(|| format!("directory not found: {dir_name}"))?;

        let enc_name = filename::encrypt_filename(
            file_name,
            dir_id,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;

        let mut encrypted = Vec::new();
        stream::encrypt_file_simple(
            plaintext,
            &mut encrypted,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;

        let dir_path = self.dir_path(dir_id)?;
        let file_path = dir_path.join(&enc_name);
        fs::write(&file_path, &encrypted)
            .map_err(|e| format!("write file: {e}"))?;

        println!(
            "  Encrypted: {dir_name}/{file_name} ({} bytes) → {enc_name} ({} bytes)",
            plaintext.len(),
            encrypted.len()
        );

        Ok(())
    }

    /// List and decrypt filenames in the vault root.
    pub fn list_root(&self) -> Result<Vec<String>, String> {
        self.list_dir("")
    }

    /// List and decrypt filenames in a directory.
    pub fn list_dir(&self, dir_id: &str) -> Result<Vec<String>, String> {
        Ok(self
            .list_dir_with_sizes(dir_id)?
            .into_iter()
            .map(|(name, _)| name)
            .collect())
    }

    /// List directory entries as (plaintext name, plaintext size) pairs.
    /// Sizes come from the ciphertext's on-disk length (see
    /// `stream::plaintext_size`), not from decrypting content — one
    /// `read_dir` pass, one filename decrypt and one `stat` per entry,
    /// instead of separately re-deriving each entry's encrypted path.
    pub fn list_dir_with_sizes(&self, dir_id: &str) -> Result<Vec<(String, u64)>, String> {
        let dir_path = self.dir_path(dir_id)?;
        let mut entries_out = Vec::new();

        let entries = fs::read_dir(&dir_path).map_err(|e| format!("read dir: {e}"))?;

        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
            let fname = entry.file_name().to_string_lossy().to_string();

            if fname == "dirid.c9r" {
                continue;
            }
            if !fname.ends_with(".c9r") {
                continue;
            }

            let plain_name = match filename::decrypt_filename(
                &fname,
                dir_id,
                &self.master_key.encrypt_key,
                &self.master_key.mac_key,
            ) {
                Ok(plain) => plain,
                Err(e) => {
                    eprintln!("  Warning: could not decrypt {fname}: {e}");
                    continue;
                }
            };

            let size = match entry.metadata().map_err(|e| format!("stat: {e}")) {
                Ok(meta) => stream::plaintext_size(meta.len()).unwrap_or(0),
                Err(e) => {
                    eprintln!("  Warning: could not stat {fname}: {e}");
                    0
                }
            };

            entries_out.push((plain_name, size));
        }

        Ok(entries_out)
    }

    /// Delete a file from the vault root.
    pub fn delete_file(&self, name: &str) -> Result<(), String> {
        let dir_id = "";
        let enc_name = filename::encrypt_filename(
            name,
            dir_id,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;
        let dir_path = self.dir_path(dir_id)?;
        fs::remove_file(dir_path.join(&enc_name)).map_err(|e| format!("delete file: {e}"))
    }

    /// Rename a file within the vault root.
    pub fn rename_file(&self, old_name: &str, new_name: &str) -> Result<(), String> {
        let dir_id = "";
        let dir_path = self.dir_path(dir_id)?;
        let old_enc = filename::encrypt_filename(
            old_name,
            dir_id,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;
        let new_enc = filename::encrypt_filename(
            new_name,
            dir_id,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;
        fs::rename(dir_path.join(&old_enc), dir_path.join(&new_enc))
            .map_err(|e| format!("rename file: {e}"))
    }

    /// Whether a file exists in the vault root.
    pub fn file_exists(&self, name: &str) -> bool {
        self.list_root()
            .map(|names| names.contains(&name.to_string()))
            .unwrap_or(false)
    }

    /// Read and decrypt a file from the vault root.
    pub fn get_file(&self, name: &str) -> Result<Vec<u8>, String> {
        let dir_id = "";

        let enc_name = filename::encrypt_filename(
            name,
            dir_id,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )?;

        let dir_path = self.dir_path(dir_id)?;
        let encrypted = fs::read(dir_path.join(&enc_name))
            .map_err(|e| format!("read file: {e}"))?;

        stream::decrypt_file(
            &encrypted,
            &self.master_key.encrypt_key,
            &self.master_key.mac_key,
        )
    }
}
