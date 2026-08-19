//! vault-mount — mounts an ncryptor vault as a virtual drive via Dokan.
//!
//! This is the "interceptor" half of the encrypt-external-drives prototype:
//! Dokan handles the kernel-mode<->user-mode plumbing (already signed/
//! maintained by the Dokan project), this binary just answers its
//! filesystem callbacks by decrypting/encrypting through
//! `ncryptor_sample::vault::Vault` / `ncryptor_sample::browse` (the
//! directory-aware layer shared with the GUI app's file explorer) and
//! `ncryptor_sample::streamfile` (chunk-level streaming I/O).
//!
//! Scope: real nested directories, create/read/write/delete/rename
//! (including cross-directory moves and apps that overwrite via a
//! temp-file-then-rename pattern), attributes/timestamps (accepted, not
//! persisted — no metadata store yet), volume info, disk free space
//! (queries the real host volume underneath), advisory byte-range
//! locking, security descriptors (a single shared "everyone full
//! control" descriptor — there's no per-user ACL model, so this just
//! makes Windows' own permission UI/APIs behave normally instead of
//! erroring), and a default-stream-only `find_streams`.
//!
//! File I/O is chunk-level streaming (see `streamfile.rs`), not
//! whole-file buffering — peak memory per open file is O(1) regardless
//! of file size. The earlier whole-file-buffered version hit real
//! resource exhaustion at 2GB on a 16GB-RAM machine; see the performance
//! report for the measurements that motivated this rewrite.
//!
//! Usage:
//!   vault-mount --vault <path> --mount <drive-letter-or-path> [--removable]
//!
//! Prompts for the vault passphrase on stdin (or creates a new vault there
//! if one doesn't exist yet).

// No console, ever — regardless of how this gets launched (the MFC UI
// already passes CREATE_NO_WINDOW on every CreateProcess call, but this
// makes it unconditional/foolproof instead of relying on every call site
// remembering the flag). Doesn't affect the CLI subcommands' JSON output:
// pipe redirection via STARTF_USESTDHANDLES works the same regardless of
// subsystem, only auto-allocating a console when none is inherited and
// none is redirected. The one thing this does cost is ad-hoc interactive
// testing straight from a terminal without --stdin-password/
// --stdin-raw-password/--stdin-new-password — those flags are how the
// real product always drives this exe, so pass them when testing by hand
// too.
#![windows_subsystem = "windows"]

#[cfg(all(windows, feature = "dokan-mount"))]
mod win {
    use std::collections::HashMap;
    use std::env;
    use std::path::PathBuf;
    use std::process::exit;
    use std::sync::{Mutex, RwLock};
    use std::time::SystemTime;

    use dokan::{
        init, shutdown, unmount, CreateFileInfo, DiskSpaceInfo, FileInfo, FileSystemHandler,
        FileSystemMounter, FillDataError, FillDataResult, FindData, FindStreamData, MountFlags,
        MountOptions, OperationInfo, OperationResult, VolumeInfo, IO_SECURITY_CONTEXT,
    };
    use dokan_sys::win32::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_MAXIMUM_DISPOSITION, FILE_NON_DIRECTORY_FILE,
        FILE_OPEN, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE,
    };
    use widestring::{U16CStr, U16CString};
    use winapi::shared::ntstatus::{
        STATUS_ACCESS_DENIED, STATUS_DIRECTORY_NOT_EMPTY, STATUS_INVALID_PARAMETER,
        STATUS_MEDIA_WRITE_PROTECTED, STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION,
        STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    };
    use winapi::shared::sddl::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use winapi::um::fileapi::GetDiskFreeSpaceExW;
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::synchapi::{CreateEventW, WaitForSingleObject};
    use winapi::um::winbase::{INFINITE, WAIT_OBJECT_0};
    use winapi::um::securitybaseapi::GetSecurityDescriptorLength;
    use winapi::um::winbase::LocalFree;
    use winapi::um::winnt::{self, ACCESS_MASK, PSECURITY_DESCRIPTOR};

    use ncryptor_sample::browse::{self, DirEntry};
    use ncryptor_sample::streamfile_any::AnyStreamCipherFile;
    use ncryptor_sample::vault::Vault;

    /// Context handed back to Dokan per open handle.
    ///
    /// `Dir::parent` is `None` only for the mount root (which can't be
    /// renamed or deleted). `File::loc` and `Dir::parent` are `RwLock`s
    /// because `move_file` updates them in place — a handle kept open
    /// across a rename/move still reads/persists at the right location
    /// afterward. `File::stream` holds the open chunk-level cipher file —
    /// writes land on disk as they arrive, there's no separate
    /// persist-on-close step.
    enum Handle {
        Dir {
            dir_id: String,
            parent: Option<RwLock<(String, String)>>, // (parent_dir_id, name)
        },
        File {
            loc: RwLock<(String, String)>, // (dir_id, name)
            stream: Mutex<AnyStreamCipherFile>,
        },
    }

    type LockKey = (String, String); // (dir_id, name)
    type LockRange = (i64, i64); // (offset, length)

    /// Self-relative SECURITY_DESCRIPTOR bytes granting Everyone full
    /// control, built once via the SDDL string API rather than by
    /// hand-assembling the ACL/SD byte layout (easy to get subtly wrong
    /// doing that manually). There's no per-user ACL model here — every
    /// open is already allowed in `create_file` — this just gives
    /// Windows' permission dialogs/APIs a real descriptor to read
    /// instead of erroring on an unimplemented call.
    struct DefaultSecurityDescriptor(Vec<u8>);

    impl DefaultSecurityDescriptor {
        fn build() -> Self {
            // O:/G: — owner/group both BUILTIN\Administrators (BA); most
            // security APIs (Get-Acl included) request owner+group+DACL
            // together and reject a descriptor missing owner/group even
            // if only the DACL was actually asked for.
            // D:PAI(A;;FA;;;WD) — DACL, Protected, Auto-Inherited, Allow
            // Full Access to Everyone (WD).
            let sddl = U16CString::from_str("O:BAG:BAD:PAI(A;;FA;;;WD)").unwrap();
            let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let mut size: u32 = 0;
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1, // SDDL_REVISION_1
                    &mut psd,
                    &mut size,
                )
            };
            assert!(ok != 0 && !psd.is_null(), "failed to build default security descriptor");
            let len = unsafe { GetSecurityDescriptorLength(psd) } as usize;
            let mut bytes = vec![0u8; len];
            unsafe {
                std::ptr::copy_nonoverlapping(psd as *const u8, bytes.as_mut_ptr(), len);
                LocalFree(psd as *mut _);
            }
            Self(bytes)
        }
    }

    // SAFETY: `DefaultSecurityDescriptor` is just an owned byte buffer
    // after `build()` returns (the OS-owned PSECURITY_DESCRIPTOR was
    // copied out and freed) — no live pointers, so it's safe to share
    // across threads.
    unsafe impl Send for DefaultSecurityDescriptor {}
    unsafe impl Sync for DefaultSecurityDescriptor {}

    struct VaultFs {
        vault: Mutex<Vault>,
        mounted_at: SystemTime,
        volume_name: U16CString,
        fs_name: U16CString,
        locks: Mutex<HashMap<LockKey, Vec<LockRange>>>,
        default_sd: DefaultSecurityDescriptor,
        read_only: bool,
        // The Windows-reported volume serial number (GetVolumeInformation,
        // what `vol S:`/Explorer's drive Properties show) — derived from
        // this vault's own SC-serial (see serial_number_for_vault below)
        // instead of a fixed constant, so a live-mounted drive's serial
        // number can be correlated back to a specific vault without
        // touching the registry at all.
        serial_number: u32,
    }

    impl VaultFs {
        fn new(vault: Vault, read_only: bool, volume_name: &str, serial_number: u32) -> Self {
            Self {
                vault: Mutex::new(vault),
                mounted_at: SystemTime::now(),
                volume_name: U16CString::from_str(volume_name).unwrap(),
                fs_name: U16CString::from_str("NTFS").unwrap(),
                locks: Mutex::new(HashMap::new()),
                default_sd: DefaultSecurityDescriptor::build(),
                read_only,
                serial_number,
            }
        }
    }

    /// Derives a Windows volume serial number (u32) from this vault's
    /// SC-serial (`SC` + 16 hex chars — see `vault_registry`'s
    /// `generate_vault_serial`) by parsing its first 8 hex digits. Falls
    /// back to a fixed constant if this vault has no registry entry yet
    /// (shouldn't happen by the time this runs — resolve_vault always
    /// upserts one — but a volume serial number isn't worth failing a
    /// mount over).
    fn serial_number_for_vault(vault_path: &std::path::Path) -> u32 {
        const FALLBACK: u32 = 0x5AFE_C4B7;
        let Some(serial) = ncryptor_sample::safeconsole::vault_registry::serial_for(&vault_path.display().to_string()) else {
            return FALLBACK;
        };
        let hex = serial.strip_prefix("SC").unwrap_or(&serial);
        u32::from_str_radix(hex.get(0..8).unwrap_or(""), 16).unwrap_or(FALLBACK)
    }

    /// Splits a Dokan path into components, e.g. `\a\b\c.txt` -> `["a","b","c.txt"]`.
    /// Root (`\` or empty) yields an empty vec.
    fn split_path(file_name: &U16CStr) -> Vec<String> {
        file_name
            .to_string_lossy()
            .split('\\')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    }

    /// Walks from the vault root, resolving each path component to a
    /// directory ID. `None` if any component is missing or isn't a
    /// directory.
    fn resolve_dir(vault: &Vault, components: &[String]) -> Option<String> {
        let mut dir_id = String::new();
        for component in components {
            let entries = browse::list_entries(vault, &dir_id).ok()?;
            let entry = entries.iter().find(|e| &e.name == component)?;
            dir_id = entry.dir_id.clone()?; // None if it's a file, not a dir
        }
        Some(dir_id)
    }

    fn find_entry(vault: &Vault, dir_id: &str, name: &str) -> Option<DirEntry> {
        browse::list_entries(vault, dir_id)
            .ok()?
            .into_iter()
            .find(|e| e.name == name)
    }

    fn ignore_name_too_long(e: FillDataError) -> Result<(), FillDataError> {
        match e {
            FillDataError::BufferFull => Err(e),
            FillDataError::NameTooLong => Ok(()),
        }
    }

    impl<'c, 'h: 'c> FileSystemHandler<'c, 'h> for VaultFs {
        type Context = Handle;

        fn create_file(
            &'h self,
            file_name: &U16CStr,
            _security_context: &IO_SECURITY_CONTEXT,
            desired_access: ACCESS_MASK,
            _file_attributes: u32,
            _share_access: u32,
            create_disposition: u32,
            create_options: u32,
            _info: &mut OperationInfo<'c, 'h, Self>,
        ) -> OperationResult<CreateFileInfo<Self::Context>> {
            let _ = desired_access; // no ACL model — every open below is allowed
            if create_disposition > FILE_MAXIMUM_DISPOSITION {
                return Err(STATUS_INVALID_PARAMETER);
            }

            let components = split_path(file_name);
            let vault = self.vault.lock().unwrap();

            if components.is_empty() {
                if create_options & FILE_NON_DIRECTORY_FILE > 0 {
                    return Err(STATUS_NOT_A_DIRECTORY);
                }
                return Ok(CreateFileInfo {
                    context: Handle::Dir {
                        dir_id: String::new(),
                        parent: None,
                    },
                    is_dir: true,
                    new_file_created: false,
                });
            }

            let (parent_components, leaf) = components.split_at(components.len() - 1);
            let leaf = leaf[0].clone();
            let parent_dir_id =
                resolve_dir(&vault, parent_components).ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?;
            let existing = find_entry(&vault, &parent_dir_id, &leaf);

            let wants_dir = create_options & FILE_DIRECTORY_FILE > 0;

            if wants_dir {
                match existing {
                    Some(entry) => {
                        if !entry.is_dir {
                            return Err(STATUS_NOT_A_DIRECTORY);
                        }
                        if create_disposition == FILE_CREATE {
                            return Err(STATUS_OBJECT_NAME_COLLISION);
                        }
                        Ok(CreateFileInfo {
                            context: Handle::Dir {
                                dir_id: entry.dir_id.unwrap(),
                                parent: Some(RwLock::new((parent_dir_id, leaf))),
                            },
                            is_dir: true,
                            new_file_created: false,
                        })
                    }
                    None => {
                        if create_disposition == FILE_OPEN {
                            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                        }
                        if self.read_only {
                            return Err(STATUS_MEDIA_WRITE_PROTECTED);
                        }
                        let new_dir_id = browse::create_folder(&vault, &parent_dir_id, &leaf)
                            .map_err(|_| STATUS_ACCESS_DENIED)?;
                        Ok(CreateFileInfo {
                            context: Handle::Dir {
                                dir_id: new_dir_id,
                                parent: Some(RwLock::new((parent_dir_id, leaf))),
                            },
                            is_dir: true,
                            new_file_created: true,
                        })
                    }
                }
            } else {
                match existing {
                    Some(entry) => {
                        if entry.is_dir {
                            if create_options & FILE_NON_DIRECTORY_FILE > 0 {
                                return Err(STATUS_INVALID_PARAMETER);
                            }
                            return Ok(CreateFileInfo {
                                context: Handle::Dir {
                                    dir_id: entry.dir_id.unwrap(),
                                    parent: Some(RwLock::new((parent_dir_id, leaf))),
                                },
                                is_dir: true,
                                new_file_created: false,
                            });
                        }
                        if create_disposition == FILE_CREATE {
                            return Err(STATUS_OBJECT_NAME_COLLISION);
                        }
                        let overwrite = matches!(
                            create_disposition,
                            FILE_OVERWRITE | FILE_OVERWRITE_IF | FILE_SUPERSEDE
                        );
                        if overwrite && self.read_only {
                            return Err(STATUS_MEDIA_WRITE_PROTECTED);
                        }
                        let stream = if overwrite {
                            browse::delete_entry(&vault, &parent_dir_id, &leaf, None)
                                .map_err(|_| STATUS_ACCESS_DENIED)?;
                            browse::create_stream(&vault, &parent_dir_id, &leaf)
                                .map_err(|_| STATUS_ACCESS_DENIED)?
                        } else {
                            browse::open_stream(&vault, &parent_dir_id, &leaf)
                                .map_err(|_| STATUS_ACCESS_DENIED)?
                        };
                        Ok(CreateFileInfo {
                            context: Handle::File {
                                loc: RwLock::new((parent_dir_id, leaf)),
                                stream: Mutex::new(stream),
                            },
                            is_dir: false,
                            new_file_created: false,
                        })
                    }
                    None => {
                        if create_disposition == FILE_OPEN || create_disposition == FILE_OVERWRITE
                        {
                            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                        }
                        if self.read_only {
                            return Err(STATUS_MEDIA_WRITE_PROTECTED);
                        }
                        let stream = browse::create_stream(&vault, &parent_dir_id, &leaf)
                            .map_err(|_| STATUS_ACCESS_DENIED)?;
                        Ok(CreateFileInfo {
                            context: Handle::File {
                                loc: RwLock::new((parent_dir_id, leaf)),
                                stream: Mutex::new(stream),
                            },
                            is_dir: false,
                            new_file_created: true,
                        })
                    }
                }
            }
        }

        fn close_file(
            &'h self,
            _file_name: &U16CStr,
            _info: &OperationInfo<'c, 'h, Self>,
            _context: &'c Self::Context,
        ) {
            // Nothing to persist — streaming writes already landed on
            // disk as they arrived (see `write_file`).
        }

        fn cleanup(
            &'h self,
            _file_name: &U16CStr,
            info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) {
            if !info.delete_on_close() {
                return;
            }
            let vault = self.vault.lock().unwrap();
            match context {
                Handle::File { loc, .. } => {
                    let (dir_id, name) = &*loc.read().unwrap();
                    if let Err(e) = browse::delete_entry(&vault, dir_id, name, None) {
                        eprintln!("vault-mount: failed to delete {name}: {e}");
                    }
                }
                Handle::Dir {
                    dir_id,
                    parent: Some(parent),
                } => {
                    let (parent_dir_id, name) = &*parent.read().unwrap();
                    if let Err(e) =
                        browse::delete_entry(&vault, parent_dir_id, name, Some(dir_id))
                    {
                        eprintln!("vault-mount: failed to delete directory {name}: {e}");
                    }
                }
                Handle::Dir { parent: None, .. } => {} // root — delete_directory already refused this
            }
        }

        fn read_file(
            &'h self,
            _file_name: &U16CStr,
            offset: i64,
            buffer: &mut [u8],
            _info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<u32> {
            match context {
                Handle::Dir { .. } => Err(STATUS_ACCESS_DENIED),
                Handle::File { stream, .. } => {
                    let mut stream = stream.lock().unwrap();
                    let n = stream
                        .read_at(offset.max(0) as u64, buffer)
                        .map_err(|_| STATUS_ACCESS_DENIED)?;
                    Ok(n as u32)
                }
            }
        }

        fn write_file(
            &'h self,
            _file_name: &U16CStr,
            offset: i64,
            buffer: &[u8],
            info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<u32> {
            if self.read_only {
                return Err(STATUS_MEDIA_WRITE_PROTECTED);
            }
            match context {
                Handle::Dir { .. } => Err(STATUS_ACCESS_DENIED),
                Handle::File { stream, .. } => {
                    let mut stream = stream.lock().unwrap();
                    let offset = if info.write_to_eof() {
                        stream.len()
                    } else {
                        offset.max(0) as u64
                    };
                    stream
                        .write_at(offset, buffer)
                        .map_err(|_| STATUS_ACCESS_DENIED)?;
                    Ok(buffer.len() as u32)
                }
            }
        }

        fn flush_file_buffers(
            &'h self,
            _file_name: &U16CStr,
            _info: &OperationInfo<'c, 'h, Self>,
            _context: &'c Self::Context,
        ) -> OperationResult<()> {
            Ok(())
        }

        fn get_file_information(
            &'h self,
            _file_name: &U16CStr,
            _info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<FileInfo> {
            match context {
                Handle::Dir { .. } => Ok(FileInfo {
                    attributes: winnt::FILE_ATTRIBUTE_DIRECTORY,
                    creation_time: self.mounted_at,
                    last_access_time: self.mounted_at,
                    last_write_time: self.mounted_at,
                    file_size: 0,
                    number_of_links: 1,
                    file_index: 0,
                }),
                Handle::File { stream, .. } => Ok(FileInfo {
                    attributes: winnt::FILE_ATTRIBUTE_NORMAL,
                    creation_time: self.mounted_at,
                    last_access_time: self.mounted_at,
                    last_write_time: self.mounted_at,
                    file_size: stream.lock().unwrap().len(),
                    number_of_links: 1,
                    file_index: 0,
                }),
            }
        }

        fn find_files(
            &'h self,
            _file_name: &U16CStr,
            mut fill_find_data: impl FnMut(&FindData) -> FillDataResult,
            _info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<()> {
            let Handle::Dir { dir_id, .. } = context else {
                return Err(STATUS_NOT_A_DIRECTORY);
            };
            let vault = self.vault.lock().unwrap();
            let entries = browse::list_entries(&vault, dir_id).map_err(|_| STATUS_ACCESS_DENIED)?;

            for entry in entries {
                let attributes = if entry.is_dir {
                    winnt::FILE_ATTRIBUTE_DIRECTORY
                } else {
                    winnt::FILE_ATTRIBUTE_NORMAL
                };
                fill_find_data(&FindData {
                    attributes,
                    creation_time: self.mounted_at,
                    last_access_time: self.mounted_at,
                    last_write_time: self.mounted_at,
                    file_size: entry.size,
                    file_name: U16CString::from_str(&entry.name)
                        .map_err(|_| STATUS_INVALID_PARAMETER)?,
                })
                .or_else(ignore_name_too_long)
                .map_err(Into::<i32>::into)?;
            }
            Ok(())
        }

        fn set_file_attributes(
            &'h self,
            _file_name: &U16CStr,
            _file_attributes: u32,
            _info: &OperationInfo<'c, 'h, Self>,
            _context: &'c Self::Context,
        ) -> OperationResult<()> {
            // Accepted, not persisted — no metadata store yet. Erroring
            // here breaks apps that set attributes right after writing
            // (e.g. marking a downloaded file), even though the write
            // itself succeeded.
            Ok(())
        }

        fn set_file_time(
            &'h self,
            _file_name: &U16CStr,
            _creation_time: dokan::FileTimeOperation,
            _last_access_time: dokan::FileTimeOperation,
            _last_write_time: dokan::FileTimeOperation,
            _info: &OperationInfo<'c, 'h, Self>,
            _context: &'c Self::Context,
        ) -> OperationResult<()> {
            Ok(())
        }

        fn delete_file(
            &'h self,
            _file_name: &U16CStr,
            _info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<()> {
            if self.read_only {
                return Err(STATUS_MEDIA_WRITE_PROTECTED);
            }
            match context {
                Handle::Dir { .. } => Err(STATUS_ACCESS_DENIED),
                Handle::File { .. } => Ok(()), // no ACL model — deletion is always allowed
            }
        }

        fn delete_directory(
            &'h self,
            _file_name: &U16CStr,
            info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<()> {
            if self.read_only {
                return Err(STATUS_MEDIA_WRITE_PROTECTED);
            }
            match context {
                Handle::File { .. } => Err(STATUS_NOT_A_DIRECTORY),
                Handle::Dir { parent: None, .. } => Err(STATUS_ACCESS_DENIED), // can't delete root
                Handle::Dir {
                    dir_id,
                    parent: Some(_),
                } => {
                    if info.delete_on_close() {
                        let vault = self.vault.lock().unwrap();
                        let empty = browse::dir_is_empty(&vault, dir_id).unwrap_or(true);
                        if !empty {
                            return Err(STATUS_DIRECTORY_NOT_EMPTY);
                        }
                    }
                    Ok(())
                }
            }
        }

        fn move_file(
            &'h self,
            _file_name: &U16CStr,
            new_file_name: &U16CStr,
            replace_if_existing: bool,
            _info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<()> {
            if self.read_only {
                return Err(STATUS_MEDIA_WRITE_PROTECTED);
            }
            let new_components = split_path(new_file_name);
            if new_components.is_empty() {
                return Err(STATUS_INVALID_PARAMETER); // can't move onto root itself
            }
            let (new_parent_components, new_leaf) =
                new_components.split_at(new_components.len() - 1);
            let new_leaf = new_leaf[0].clone();

            let vault = self.vault.lock().unwrap();
            let new_parent_dir_id =
                resolve_dir(&vault, new_parent_components).ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?;

            let is_dir_move = matches!(context, Handle::Dir { parent: Some(_), .. });
            let existing = find_entry(&vault, &new_parent_dir_id, &new_leaf);
            if let Some(dest) = &existing {
                if !replace_if_existing {
                    return Err(STATUS_OBJECT_NAME_COLLISION);
                }
                if dest.is_dir || is_dir_move {
                    // Replacing/moving directories is unsupported — only
                    // plain file-over-file replacement is handled.
                    return Err(STATUS_ACCESS_DENIED);
                }
                browse::delete_entry(&vault, &new_parent_dir_id, &new_leaf, None)
                    .map_err(|_| STATUS_ACCESS_DENIED)?;
            }

            match context {
                Handle::File { loc, .. } => {
                    let mut loc = loc.write().unwrap();
                    let (old_dir_id, old_name) = loc.clone();
                    browse::rename_entry(
                        &vault,
                        &old_dir_id,
                        &old_name,
                        &new_parent_dir_id,
                        &new_leaf,
                    )
                    .map_err(|_| STATUS_ACCESS_DENIED)?;
                    *loc = (new_parent_dir_id, new_leaf);
                    Ok(())
                }
                Handle::Dir {
                    parent: Some(parent),
                    ..
                } => {
                    let mut parent = parent.write().unwrap();
                    let (old_parent_dir_id, old_name) = parent.clone();
                    browse::rename_entry(
                        &vault,
                        &old_parent_dir_id,
                        &old_name,
                        &new_parent_dir_id,
                        &new_leaf,
                    )
                    .map_err(|_| STATUS_ACCESS_DENIED)?;
                    *parent = (new_parent_dir_id, new_leaf);
                    Ok(())
                }
                Handle::Dir { parent: None, .. } => Err(STATUS_ACCESS_DENIED),
            }
        }

        fn set_end_of_file(
            &'h self,
            _file_name: &U16CStr,
            offset: i64,
            _info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<()> {
            if self.read_only {
                return Err(STATUS_MEDIA_WRITE_PROTECTED);
            }
            match context {
                Handle::Dir { .. } => Err(STATUS_ACCESS_DENIED),
                Handle::File { stream, .. } => stream
                    .lock()
                    .unwrap()
                    .set_len(offset.max(0) as u64)
                    .map_err(|_| STATUS_ACCESS_DENIED),
            }
        }

        fn set_allocation_size(
            &'h self,
            _file_name: &U16CStr,
            alloc_size: i64,
            _info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<()> {
            if self.read_only {
                return Err(STATUS_MEDIA_WRITE_PROTECTED);
            }
            match context {
                Handle::Dir { .. } => Err(STATUS_ACCESS_DENIED),
                Handle::File { stream, .. } => {
                    let mut stream = stream.lock().unwrap();
                    let alloc_size = alloc_size.max(0) as u64;
                    // Allocation size only ever *shrinks* content here —
                    // it's a hint for pre-reserving space, not a promise
                    // to grow the visible file (Windows calls
                    // set_end_of_file separately when it actually wants
                    // the file longer).
                    if alloc_size < stream.len() {
                        stream.set_len(alloc_size).map_err(|_| STATUS_ACCESS_DENIED)?;
                    }
                    Ok(())
                }
            }
        }

        fn lock_file(
            &'h self,
            _file_name: &U16CStr,
            offset: i64,
            length: i64,
            _info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<()> {
            let Handle::File { loc, .. } = context else {
                return Err(STATUS_ACCESS_DENIED);
            };
            let key = loc.read().unwrap().clone();
            let mut locks = self.locks.lock().unwrap();
            let ranges = locks.entry(key).or_default();
            let overlaps = ranges
                .iter()
                .any(|&(o, l)| offset < o + l && o < offset + length);
            if overlaps {
                return Err(STATUS_ACCESS_DENIED);
            }
            ranges.push((offset, length));
            Ok(())
        }

        fn unlock_file(
            &'h self,
            _file_name: &U16CStr,
            offset: i64,
            length: i64,
            _info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<()> {
            let Handle::File { loc, .. } = context else {
                return Err(STATUS_ACCESS_DENIED);
            };
            let key = loc.read().unwrap().clone();
            let mut locks = self.locks.lock().unwrap();
            if let Some(ranges) = locks.get_mut(&key) {
                ranges.retain(|&(o, l)| !(o == offset && l == length));
            }
            Ok(())
        }

        fn get_disk_free_space(
            &'h self,
            _info: &OperationInfo<'c, 'h, Self>,
        ) -> OperationResult<DiskSpaceInfo> {
            // The vault is a real directory on the host filesystem —
            // report *that* volume's actual free space rather than a
            // made-up constant, so low-disk-space warnings etc. in
            // Explorer are meaningful.
            let root = { self.vault.lock().unwrap().root.clone() };
            let wide = U16CString::from_os_str(&root).map_err(|_| STATUS_INVALID_PARAMETER)?;

            let mut free_available = 0u64;
            let mut total = 0u64;
            let mut free_total = 0u64;
            let ok = unsafe {
                GetDiskFreeSpaceExW(
                    wide.as_ptr(),
                    &mut free_available as *mut u64 as *mut _,
                    &mut total as *mut u64 as *mut _,
                    &mut free_total as *mut u64 as *mut _,
                )
            };
            if ok == 0 {
                return Err(STATUS_ACCESS_DENIED);
            }
            Ok(DiskSpaceInfo {
                byte_count: total,
                free_byte_count: free_total,
                available_byte_count: free_available,
            })
        }

        fn get_volume_information(
            &'h self,
            _info: &OperationInfo<'c, 'h, Self>,
        ) -> OperationResult<VolumeInfo> {
            Ok(VolumeInfo {
                name: self.volume_name.clone(),
                serial_number: self.serial_number,
                max_component_length: 255,
                fs_flags: winnt::FILE_CASE_PRESERVED_NAMES | winnt::FILE_UNICODE_ON_DISK,
                fs_name: self.fs_name.clone(),
            })
        }

        fn find_streams(
            &'h self,
            _file_name: &U16CStr,
            mut fill_find_stream_data: impl FnMut(&FindStreamData) -> FillDataResult,
            _info: &OperationInfo<'c, 'h, Self>,
            context: &'c Self::Context,
        ) -> OperationResult<()> {
            // No alternate-data-stream support — report only the default
            // data stream, which is the minimum Windows expects.
            let size = match context {
                Handle::Dir { .. } => 0,
                Handle::File { stream, .. } => stream.lock().unwrap().len() as i64,
            };
            fill_find_stream_data(&FindStreamData {
                size,
                name: U16CString::from_str("::$DATA").unwrap(),
            })
            .map_err(Into::<i32>::into)?;
            Ok(())
        }

        fn get_file_security(
            &'h self,
            _file_name: &U16CStr,
            _security_information: u32,
            security_descriptor: PSECURITY_DESCRIPTOR,
            buffer_length: u32,
            _info: &OperationInfo<'c, 'h, Self>,
            _context: &'c Self::Context,
        ) -> OperationResult<u32> {
            let sd = &self.default_sd.0;
            let needed = sd.len() as u32;
            if buffer_length < needed {
                // Per the trait docs: return the needed size even when
                // the buffer is too small; the crate translates this
                // into STATUS_BUFFER_OVERFLOW for us.
                return Ok(needed);
            }
            unsafe {
                std::ptr::copy_nonoverlapping(sd.as_ptr(), security_descriptor as *mut u8, sd.len());
            }
            Ok(needed)
        }

        fn set_file_security(
            &'h self,
            _file_name: &U16CStr,
            _security_information: u32,
            _security_descriptor: PSECURITY_DESCRIPTOR,
            _buffer_length: u32,
            _info: &OperationInfo<'c, 'h, Self>,
            _context: &'c Self::Context,
        ) -> OperationResult<()> {
            // Accepted, not persisted — there's no per-user ACL model to
            // write it into (see `default_sd`). Erroring here breaks
            // apps/dialogs that try to set permissions after creating a
            // file.
            Ok(())
        }
    }

    fn usage() -> ! {
        eprintln!("vault-mount --vault <path> --mount <drive-letter-or-path> [--removable] [--read-only] [--cipher ctr|gcm] [--stdin-passphrase] [--volume-name=<name>] [--mounted-by=ui|cli]");
        eprintln!("vault-mount --vault <path> --mount <drive-letter-or-path> --connection-token=<safeconsole-connect-url> [--email=<addr>] [--activation-code=<code>] [--stdin-raw-password]");
        eprintln!("    (SafeConsole-enrolled vault creation — see vault_mount_cbfs.rs's usage text for the full explanation, identical flow here)");
        eprintln!("vault-mount discover --connection-token=<safeconsole-connect-url> [--format=json]");
        eprintln!("vault-mount register --connection-token=<safeconsole-connect-url> [--email=<addr>] [--activation-code=<code>] [--format=json]");
        eprintln!("    (2-step flow: registers this device and returns the password policy — no vault created yet)");
        eprintln!("vault-mount register --connection-token=<safeconsole-connect-url> [--email=<addr>] [--activation-code=<code>] --vault=<path> --stdin-password [--format=json]");
        eprintln!("    (1-shot flow: registers, creates the vault at <path> with the password read from stdin, and uploads its recovery code, all in one call)");
        eprintln!("vault-mount status --connection-token=<safeconsole-connect-url>");
        eprintln!("vault-mount policy [--connection-token=<safeconsole-connect-url>] [--format=json]");
        eprintln!("vault-mount change-password --vault=<path> [--connection-token=<safeconsole-connect-url>]");
        eprintln!("vault-mount info --vault=<path> [--format=json] [value=client-request-code|connection-token]");
        eprintln!("vault-mount password-reset --vault=<path> --recovery-code=<code> [--new-password=<pw>|--stdin-new-password] [--connection-token=<safeconsole-connect-url>] [--format=json]");
        eprintln!("vault-mount list [--format=json]   (every vault this machine knows about — path, label, last mount point, SafeConsole server)");
        eprintln!("vault-mount remove --vault=<path> [--format=json]   (forgets a vault from the list; does not touch its files)");
        eprintln!("vault-mount doctor [--fix]   (diagnoses Dokan driver/service issues; --fix repairs them, run as Administrator)");
        exit(1);
    }

    pub fn main() {
        // Before anything that might log. Reads the UI's "Enable Debug
        // Logs" toggle out of the registry to pick the level - see
        // logging.rs.
        ncryptor_sample::logging::init();

        if ncryptor_sample::vault_mount_cli::dispatch_common_subcommand() {
            return;
        }

        let mut vault_path: Option<PathBuf> = None;
        let mut mount_point: Option<String> = None;
        let mut removable = false;
        let mut read_only = false;
        let mut cipher: Option<String> = None;
        let mut stdin_passphrase = false;
        let mut stdin_raw_password = false;
        let mut connection_token: Option<String> = None;
        let mut check_password = false;
        let mut reg_email: Option<String> = None;
        let mut reg_activation_code: Option<String> = None;
        let mut volume_name: Option<String> = None;
        // Who launched this mount — "ui" when SafeCryptUI.exe spawned it,
        // "cli" (the default) for a direct/scripted invocation. Recorded
        // in the vault registry (see vault_registry.rs's `mounted_by`) so
        // a UI can tell "I started this, safe to manage it" apart from "a
        // script/another session has this vault open, leave it alone" —
        // without this, both look identical (just `mounted=true`).
        let mut mounted_by = "cli".to_string();
        let mut totp_code: Option<String> = None;
        let mut stdin_totp_code = false;

        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--vault" => vault_path = args.next().map(PathBuf::from),
                "--mount" => mount_point = args.next(),
                "--removable" => removable = true,
                "--read-only" => read_only = true,
                "--cipher" => cipher = args.next(),
                "--stdin-passphrase" => stdin_passphrase = true,
                "--stdin-raw-password" => stdin_raw_password = true,
                // Verify the password and exit 0/1 without mounting —
                // see the --check-password block further down.
                "--check-password" => check_password = true,
                arg if arg.starts_with("--connection-token=") => {
                    connection_token = arg.strip_prefix("--connection-token=").map(str::to_string);
                }
                arg if arg.starts_with("--email=") => {
                    reg_email = arg.strip_prefix("--email=").map(str::to_string);
                }
                arg if arg.starts_with("--activation-code=") => {
                    reg_activation_code = arg.strip_prefix("--activation-code=").map(str::to_string);
                }
                arg if arg.starts_with("--volume-name=") => {
                    volume_name = arg.strip_prefix("--volume-name=").map(str::to_string);
                }
                arg if arg.starts_with("--mounted-by=") => {
                    mounted_by = arg.strip_prefix("--mounted-by=").unwrap_or("cli").to_string();
                }
                "--stdin-totp-code" => stdin_totp_code = true,
                arg if arg.starts_with("--totp-code=") => {
                    totp_code = arg.strip_prefix("--totp-code=").map(str::to_string);
                }
                _ => usage(),
            }
        }
        let volume_name = ncryptor_sample::vault_mount_cli::sanitize_volume_label(
            volume_name.as_deref().unwrap_or("SafeCrypt Vault"),
        );
        let (Some(vault_path), Some(mount_point)) = (vault_path, mount_point) else {
            usage()
        };

        // `connection_token` here is only whether the flag was passed on
        // THIS invocation — it is not whether the vault is
        // SafeConsole-managed, which is resolved separately (and mostly
        // from the registry) by report_device_event. Logged under its own
        // name so the log stops reading as "safeconsole=false" for a
        // vault that is in fact enrolled.
        ncryptor_sample::vault_mount_cli::log_line(&format!(
            "vault-mount: starting — vault={} mount={mount_point} removable={removable} read_only={read_only} cipher={:?} connection_token={}",
            vault_path.display(),
            cipher,
            connection_token.is_some(),
        ));

        // Gate mounting an existing vault behind Google Authenticator when
        // it's enabled on this device — closes the gap where a CLI mount
        // (this exact call) would otherwise skip the MFC UI's own login
        // screen entirely. No-ops if GA isn't enabled.
        let mut totp_args = Vec::new();
        if stdin_totp_code {
            totp_args.push("--stdin-totp-code".to_string());
        }
        if let Some(code) = &totp_code {
            totp_args.push(format!("--totp-code={code}"));
        }
        // --check-password deliberately skips the Google Authenticator
        // gate. It's called from inside the UI's unlock dialog, before
        // the mount is attempted and before the UI has collected a TOTP
        // code (InstallFileSystem prompts for that later), so requiring
        // one here would make a correct password report as wrong.
        //
        // This does not weaken access control: --check-password only ever
        // answers yes/no and exits, it never mounts the volume or hands
        // back key material, and the real mount right after still runs
        // this same gate. It does mean a local attacker could test
        // password guesses without a TOTP code — which they could already
        // do offline against the vault's own key file.
        if !check_password {
            ncryptor_sample::vault_mount_cli::require_totp_or_exit("vault-mount", &totp_args, false);
        }

        // --check-password answers a question; it must never create
        // anything. resolve_vault below will happily create a vault when
        // it finds none, so a missing vault has to be rejected up front
        // rather than fall through to that — which is exactly how a test
        // run of this flag once overwrote a real vault's master key.
        if check_password {
            let path_key = vault_path.display().to_string();
            let exists = ncryptor_sample::vault::Vault::exists_at(&vault_path)
                || ncryptor_sample::safeconsole::vault_registry::has_key_material(&path_key);
            if !exists {
                ncryptor_sample::vault_mount_cli::log_line(&format!(
                    "vault-mount: --check-password found no vault at {} — reporting failure, not creating one",
                    vault_path.display()
                ));
                exit(1);
            }
        }

        let resolved = ncryptor_sample::vault_mount_cli::resolve_vault(
            "vault-mount",
            &vault_path,
            cipher.as_deref(),
            stdin_passphrase,
            stdin_raw_password,
            connection_token.clone(),
            reg_email,
            reg_activation_code,
        );
        let vault = resolved.vault;

        // --check-password: getting this far means resolve_vault opened
        // the vault, i.e. the password was right (a wrong one exits(1)
        // from inside it). Exit before touching Dokan.
        //
        // This exists so the UI's unlock dialog can tell a bad password
        // from a good one *before* it closes itself — it used to accept
        // whatever was typed, close, and only find out at mount time,
        // leaving the user with an error dialog and no prompt to retype
        // into. Deliberately reuses the real resolve_vault path rather
        // than reimplementing a cheaper check, so "verify says yes" and
        // "mount will work" can't drift apart.
        if check_password {
            ncryptor_sample::vault_mount_cli::log_line(&format!(
                "vault-mount: --check-password OK for {}",
                vault_path.display()
            ));
            // No shutdown() here — init() hasn't run yet at this point,
            // so Dokan was never brought up.
            exit(0);
        }

        let serial_number = serial_number_for_vault(&vault_path);
        let handler = VaultFs::new(vault, read_only, &volume_name, serial_number);

        let mount_point_wide =
            U16CString::from_str(&mount_point).expect("mount point has interior NUL");

        // The name of the Win32 event the MFC UI signals to ask for a
        // graceful unmount. MUST stay byte-identical to the name
        // FsRemove builds in SkyCryptor\SkyCryptor\CallbackFS.cpp — the
        // two processes have no other handshake.
        //
        // "Local\" (session namespace), not "Global\": the UI always
        // runs as the same user in the same session as the engine it
        // launched, and "Global\" would need SeCreateGlobalPrivilege.
        // The drive letter is what makes it per-mount, so two vaults
        // mounted at once get one event each.
        fn unmount_event_name(mount_point: &str) -> Option<U16CString> {
            let letter: String = mount_point
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_uppercase();
            if letter.is_empty() {
                return None;
            }
            U16CString::from_str(format!("Local\\SafeCrypt.Unmount.{letter}")).ok()
        }

        // Waits for that event and turns it into a real Dokan unmount, so
        // the main thread's `drop(file_system)` returns and the clean-exit
        // path below (clear `mounted`, report `logout`, `shutdown`) runs.
        //
        // This exists because the UI used to unmount by calling
        // TerminateProcess on this exe. That killed it mid-flight: no
        // unwinding, so `mounted=true` stayed stale in the registry and
        // SafeConsole never got the matching `logout` for the `login`
        // sent at mount time. Signalling instead lets the process tear
        // itself down properly. The UI still keeps a TerminateProcess as
        // a bounded fallback if this doesn't land.
        //
        // Ctrl-C can't serve this role: this binary is
        // `#![windows_subsystem = "windows"]`, so it usually has no
        // console for a control event to be delivered to.
        fn spawn_unmount_request_listener(mount_point: &str, unmount_point: U16CString) {
            let Some(event_name) = unmount_event_name(mount_point) else { return };
            std::thread::spawn(move || unsafe {
                // CreateEventW rather than OpenEventW: the UI may signal
                // before or after this thread gets here, and CreateEventW
                // returns a handle to the existing event if one is already
                // there — so neither order loses the request. Manual-reset
                // so a signal raised before this wait started is still
                // pending when we arrive.
                let handle = CreateEventW(std::ptr::null_mut(), 1, 0, event_name.as_ptr());
                if handle.is_null() {
                    return;
                }
                if WaitForSingleObject(handle, INFINITE) == WAIT_OBJECT_0 {
                    ncryptor_sample::vault_mount_cli::log_line(
                        "vault-mount: graceful unmount requested by SafeCryptUI",
                    );
                    // False just means Dokan had already let go of the
                    // letter (a race with Ctrl-C or an external unmount);
                    // either way the main thread's drop() is unblocked.
                    let _ = unmount(&unmount_point);
                }
                CloseHandle(handle);
            });
        }

        // MOUNT_MANAGER registers the volume with Windows' actual Mount
        // Manager (the same mechanism real disks/volumes use) instead of
        // the more limited default per-session drive-letter symlink —
        // without it, UAC-elevated processes (e.g. installers) can't see
        // the drive at all ("cannot find the file", even though it's
        // right there in the normal session).
        let mut flags = MountFlags::ALT_STREAM | MountFlags::FILELOCK_USER_MODE | MountFlags::MOUNT_MANAGER;
        if removable {
            flags |= MountFlags::REMOVABLE;
        }
        // Marks the volume itself read-only at the driver level (adds
        // FILE_READ_ONLY_VOLUME to what get_volume_information reports),
        // so Explorer/apps grey out write actions up front — belt-and-
        // suspenders alongside the STATUS_MEDIA_WRITE_PROTECTED checks in
        // create_file/write_file/delete_file/delete_directory/move_file/
        // set_end_of_file/set_allocation_size above, which are what
        // actually enforce it if something bypasses the UI-level hint.
        if read_only {
            flags |= MountFlags::WRITE_PROTECT;
        }
        let options = MountOptions {
            flags,
            ..Default::default()
        };

        init();

        let mut mounter = FileSystemMounter::new(&handler, &mount_point_wide, &options);
        ncryptor_sample::vault_mount_cli::log_line(&format!(
            "vault-mount: mounting {} -> {} ...",
            vault_path.display(),
            mount_point
        ));
        let file_system = mounter.mount().unwrap_or_else(|e| {
            ncryptor_sample::vault_mount_cli::log_line(&format!(
                "vault-mount: FAILED to mount {} -> {}: {e:?}",
                vault_path.display(),
                mount_point
            ));
            shutdown();
            exit(1);
        });

        let unmount_point = mount_point_wide.clone();
        ctrlc::set_handler(move || {
            if unmount(&unmount_point) {
                println!("Unmounting...");
            }
        })
        .expect("failed to set Ctrl-C handler");

        spawn_unmount_request_listener(&mount_point, mount_point_wide.clone());

        ncryptor_sample::vault_mount_cli::log_line(&format!(
            "vault-mount: mounted {} -> {} successfully",
            vault_path.display(),
            mount_point
        ));
        println!("Mounted. Press Ctrl-C to unmount.");

        let vault_path_key = vault_path.display().to_string();
        ncryptor_sample::safeconsole::vault_registry::upsert(
            &vault_path_key,
            None,
            Some(&mount_point),
            None,
            None,
            None,
        );
        ncryptor_sample::safeconsole::vault_registry::set_mounted(&vault_path_key, true, Some(&mounted_by));
        ncryptor_sample::vault_mount_cli::report_device_event(&vault_path, connection_token.as_deref(), "login");

        // NOTE: unlike vault_mount_cbfs.rs, this file's `FileSystemHandler`
        // callbacks (create/write/delete/rename in `impl FileSystemHandler
        // for VaultFs`) don't yet call `file_monitor::on_*` — so this
        // thread runs but has nothing to drain/upload for a Dokan-mounted
        // vault. Spawned anyway for parity with the CBFS engine and so the
        // plumbing is ready once those callbacks are wired up (a separate,
        // larger change touching every callback in this file).
        ncryptor_sample::vault_mount_cli::spawn_activity_log_thread(vault_path.clone(), connection_token.clone());

        // `drop(file_system)` blocks until the volume actually unmounts
        // (Ctrl-C's handler above just requests it) — so this is the
        // right place to clear `mounted`, whether the unmount was
        // Ctrl-C-triggered or the process is exiting some other clean way.
        drop(file_system);
        ncryptor_sample::safeconsole::vault_registry::set_mounted(&vault_path_key, false, None);
        ncryptor_sample::vault_mount_cli::report_device_event(&vault_path, connection_token.as_deref(), "logout");
        shutdown();
    }
}

#[cfg(all(windows, feature = "dokan-mount"))]
fn main() {
    win::main();
}

/// macOS mount entry point — the NFS counterpart of `win::main`.
///
/// Same CLI contract as the Windows build (`--vault`, `--mount`,
/// `--read-only`, `--stdin-raw-password`, `--check-password`,
/// `--mounted-by=`), so the UI spawns the engine identically on both
/// platforms and only the interceptor underneath differs.
///
/// NFS rather than FUSE: macOS ships an NFS client in the base system, so
/// this mounts with no kernel extension, no Reduced Security and no reboot.
#[cfg(all(target_os = "macos", feature = "nfs-mount"))]
fn main() {
    use ncryptor_sample::nfs_fs;
    use ncryptor_sample::safeconsole::vault_registry;
    use std::path::PathBuf;

    let mut vault_path: Option<PathBuf> = None;
    let mut mount_point: Option<String> = None;
    let mut read_only = false;
    let mut cipher: Option<String> = None;
    let mut stdin_passphrase = false;
    let mut stdin_raw_password = false;
    let mut check_password = false;
    let mut mounted_by: Option<String> = None;
    let mut connection_token: Option<String> = None;
    let mut reg_email: Option<String> = None;
    let mut reg_activation_code: Option<String> = None;

    // Subcommands, dispatched before flag parsing.
    //
    // Through the same shared dispatcher the Windows binary uses, rather than
    // a hand-written list. This main used to name six commands itself, which
    // meant list, status, info, policy, discover, doctor, remove and
    // password-reset were implemented in the library, reachable on Windows,
    // and answered "unknown argument" here - a divergence nothing would catch,
    // because both platforms compiled the code that implements them.
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if ncryptor_sample::vault_mount_cli::dispatch_common_subcommand() {
        return;
    }
    if let Some(first) = argv.first() {
        match first.as_str() {
            // macOS only, and not in the shared dispatcher: the Swift UI
            // verifies enrolment codes through the engine so there is one TOTP
            // implementation rather than two free to disagree about a valid
            // code.
            "totp-verify" => {
                let secret = argv[1..].iter().find_map(|a| a.strip_prefix("--secret="));
                let code = argv[1..].iter().find_map(|a| a.strip_prefix("--code="));
                match (secret, code) {
                    (Some(secret), Some(code)) => {
                        if ncryptor_sample::safeconsole::totp::verify(secret, code) {
                            println!("ok");
                            std::process::exit(0);
                        }
                        eprintln!("totp-verify: code rejected");
                        std::process::exit(1);
                    }
                    _ => {
                        eprintln!("totp-verify: --secret=<base32> and --code=<digits> are required");
                        std::process::exit(2);
                    }
                }
            }
            _ => {}
        }
    }

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vault" => vault_path = args.next().map(PathBuf::from),
            "--mount" => mount_point = args.next(),
            "--read-only" => read_only = true,
            "--cipher" => cipher = args.next(),
            "--stdin-passphrase" => stdin_passphrase = true,
            "--stdin-raw-password" => stdin_raw_password = true,
            "--check-password" => check_password = true,
            // Accepted and ignored: Windows uses it for drive-letter
            // presentation, which has no macOS equivalent.
            "--removable" => {}
            a if a.starts_with("--connection-token=") => {
                connection_token = a.strip_prefix("--connection-token=").map(str::to_string);
            }
            a if a.starts_with("--email=") => {
                reg_email = a.strip_prefix("--email=").map(str::to_string);
            }
            a if a.starts_with("--activation-code=") => {
                reg_activation_code = a.strip_prefix("--activation-code=").map(str::to_string);
            }
            a if a.starts_with("--mounted-by=") => {
                mounted_by = a.strip_prefix("--mounted-by=").map(str::to_string);
            }
            other => {
                eprintln!("SafeCrypt: unknown argument {other}");
                std::process::exit(2);
            }
        }
    }

    // Logging is set up before anything else happens, so a failure during
    // vault resolution or mounting is recorded rather than lost. This was
    // only ever called from the Windows module, which is why no log file
    // existed on macOS.
    ncryptor_sample::logging::init();

    let Some(vault_path) = vault_path else {
        eprintln!("SafeCrypt: --vault <path> is required");
        std::process::exit(2);
    };

    let resolved = ncryptor_sample::vault_mount_cli::resolve_vault(
        "SafeCrypt",
        &vault_path,
        cipher.as_deref(),
        stdin_passphrase,
        stdin_raw_password,
        connection_token,
        reg_email,
        reg_activation_code,
    );
    let vault = resolved.vault;

    // --check-password: reaching here means resolve_vault opened the vault,
    // i.e. the password was right (a wrong one exits(1) inside it). Answer
    // and get out without mounting. Same contract as Windows, so the unlock
    // dialog can verify before it closes itself.
    if check_password {
        ncryptor_sample::vault_mount_cli::log_line(&format!(
            "SafeCrypt: --check-password OK for {}",
            vault_path.display()
        ));
        std::process::exit(0);
    }

    let volname = vault_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "SafeCrypt".to_string());

    // Default under the user's home, not /Volumes.
    //
    // The NFS mount itself needs no elevation - macOS lets an unprivileged
    // user mount a loopback NFS share, and the mount shows as "mounted by
    // <user>". But /Volumes is root:wheel, so *creating the mount point*
    // there fails with EACCES for a normal user. Defaulting there would make
    // the whole engine appear to require sudo when only that one mkdir did.
    let mount_point = mount_point.unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        format!("{home}/SafeCrypt/{volname}")
    });

    if let Err(e) = std::fs::create_dir_all(&mount_point) {
        eprintln!("SafeCrypt: cannot create mount point {mount_point}: {e}");
        std::process::exit(1);
    }

    let path_key = vault_path.display().to_string();
    vault_registry::upsert(&path_key, None, Some(&mount_point), None, None, None);
    vault_registry::set_mounted(&path_key, true, Some(mounted_by.as_deref().unwrap_or("cli")));

    // However this process exits, the mount must come down and the registry's
    // mounted flag must be cleared — a stale mounted=true is the failure
    // Windows commit 870f276 was written to fix.
    let unmount_key = path_key.clone();
    let unmount_point = mount_point.clone();
    let _ = ctrlc::set_handler(move || {
        let _ = std::process::Command::new("/sbin/umount").arg(&unmount_point).status();
        ncryptor_sample::safeconsole::vault_registry::set_mounted(&unmount_key, false, None);
        std::process::exit(0);
    });

    // 0 means "whatever is free". A fixed port allowed exactly one vault to
    // be mounted at a time on the machine, and any engine that outlived its
    // app kept the port and blocked every later mount with "Address already
    // in use" - which looks to the user like the vault is broken.
    // SAFECRYPT_NFS_PORT still pins it for debugging.
    let nfs_port = std::env::var("SAFECRYPT_NFS_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(0);

    ncryptor_sample::vault_mount_cli::log_line(&format!(
        "SafeCrypt: serving {} over NFS",
        vault_path.display()
    ));

    // The NFS server is async; the rest of the engine is not, so it gets its
    // own runtime rather than making main() async.
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            vault_registry::set_mounted(&path_key, false, None);
            eprintln!("SafeCrypt: could not start the async runtime: {e}");
            std::process::exit(1);
        }
    };

    let volname_for_export = volname.clone();
    let mount_for_thread = mount_point.clone();
    let volname_for_thread = volname.clone();
    let path_key_for_thread = path_key.clone();

    // Started once the listener exists and its port is known - see below.
    // Taking the port from the bound socket rather than assuming it is what
    // lets the port be chosen at random.
    let spawn_mount = move |nfs_port: u16| {
        std::thread::spawn(move || {
        // nosuid/noexec/noowners keep a decrypted vault from becoming a
        // privilege-escalation surface.
        //
        // Deliberately *not* nobrowse: that flag hides the mount from the
        // Finder entirely - no sidebar entry, no eject control, nothing on
        // the desktop - which leaves an open vault with no visible sign that
        // it is open and no obvious way to close it. A mounted vault should
        // look and behave like any other removable volume.
        // No noappledouble here, though it is the obvious thing to reach for:
        // that is a FUSE option, and mount_nfs answers "option not known" and
        // carries on. macOS writes "._name" sidecars because NFSv3 has no
        // extended attributes, so it falls back to AppleDouble to store things
        // like com.apple.provenance - which means the fix has to be in the NFS
        // server, refusing those names, not in the mount options.
        let mut opts = format!(
            "port={nfs_port},mountport={nfs_port},nfsvers=3,tcp,rsize=65536,wsize=65536,nosuid,noexec,noowners,locallocks"
        );
        if read_only {
            opts.push_str(",rdonly");
        }

        let status = std::process::Command::new("/sbin/mount")
            .args(["-t", "nfs", "-o", &opts,
                   &format!("127.0.0.1:/{volname_for_thread}"), &mount_for_thread])
            .status();

        match status {
            Ok(st) if st.success() => {
                ncryptor_sample::vault_mount_cli::log_line(&format!(
                    "SafeCrypt: mounted at {mount_for_thread} (NFS)"
                ));
            }
            Ok(st) => {
                eprintln!("SafeCrypt: mount(8) failed: {st}");
                ncryptor_sample::safeconsole::vault_registry::set_mounted(
                    &path_key_for_thread, false, None);
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("SafeCrypt: could not run mount(8): {e}");
                ncryptor_sample::safeconsole::vault_registry::set_mounted(
                    &path_key_for_thread, false, None);
                std::process::exit(1);
            }
        }
        });
    };

    let serve_result = runtime.block_on(async move {
        use nfsserve::tcp::NFSTcp;
        let mut listener = nfsserve::tcp::NFSTcpListener::bind(
            &format!("127.0.0.1:{nfs_port}"),
            nfs_fs::VaultNfs::new(vault),
        )
        .await?;
        // Export under the vault's own name, so the mount source reads
        // 127.0.0.1:/<vault> rather than a bare "/" - unambiguous when more
        // than one vault is mounted.
        listener.with_export_name(&volname_for_export);

        // Ask the socket which port it actually got, rather than assuming the
        // one that was requested - with 0 that is the whole point, and it is
        // the number mount(8) has to be told.
        let bound = listener.get_listen_port();
        ncryptor_sample::vault_mount_cli::log_line(&format!(
            "SafeCrypt: NFS listening on 127.0.0.1:{bound}"
        ));

        // Safe to mount now: the socket is listening, so mount(8) connecting
        // before handle_forever runs is accepted from the backlog.
        spawn_mount(bound);

        listener.handle_forever().await
    });

    // However the server ends, bring the mount down and clear the flag - a
    // stale mounted=true is the failure Windows commit 870f276 fixed.
    let _ = std::process::Command::new("/sbin/umount").arg(&mount_point).status();
    vault_registry::set_mounted(&path_key, false, None);

    if let Err(e) = serve_result {
        eprintln!("SafeCrypt: NFS server stopped: {e}");
        std::process::exit(1);
    }
}

/// No mount interceptor compiled in.
#[cfg(not(any(
    all(windows, feature = "dokan-mount"),
    all(target_os = "macos", feature = "nfs-mount")
)))]
fn main() {
    eprintln!(
        "SafeCrypt: this build has no mount interceptor. Rebuild with \
         --features nfs-mount on macOS, or --features dokan-mount on Windows."
    );
    std::process::exit(1);
}
