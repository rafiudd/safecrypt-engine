//! Windows-only: mounts a vault as a real drive letter by spawning the
//! prebuilt `vault-mount.exe` mount engine (Dokan backend, from the
//! sibling `rust-ncryptor-sample` crate's `vault-mount` `[[bin]]` target,
//! `src/bin/vault_mount.rs`) as a child process, one per mounted vault.
//!
//! Dokan over CBFS for this POC: CBFS Connect needs a paid SDK + its own
//! kernel driver install (`SafeCrypt.exe -install <sdk>\drivers\cbfs.cab`,
//! admin-only) that isn't available on this build machine (see
//! `docs/VAULT_CREATE_MOUNT_SYNC_POC_PLAN.md` §6). Dokan is free/open-
//! source and its driver (`Dokan2`) was already installed and running
//! here — nothing further to set up. `MountBackend::DEFAULT` in
//! `ncryptor-lite`'s `drive_mount.rs` still favors CBFS for production
//! (faster — see `docs/CBFS_MOUNT_PERFORMANCE.md`); switching back is a
//! matter of pointing `vault_mount_exe_path` at `SafeCrypt.exe` again and
//! dropping `--removable`, nothing else in this file's shape changes.
//!
//! Out-of-process for the same reason `ncryptor-lite`'s
//! `services/drive_mount.rs` (`feature-dokan-mount` branch) is: driving
//! Dokan blocks the calling thread for the mount's whole lifetime, which
//! doesn't fit a UI event loop, and it isolates a crash in the Dokan
//! FFI/kernel-driver path to just this child process. Killing the child
//! is sufficient to release the volume (Dokan tears the volume down when
//! its owning process exits).
//!
//! This does NOT `include_bytes!` the engine exe at compile time the way
//! `drive_mount.rs` does for `SafeCrypt.exe` — Dokan needs no SDK-side
//! DLL bundled with it (the driver + `dokan2.dll` are installed system-
//! wide by the Dokan installer, not per-app), so a plain env-var-with-
//! fallback resolver (mirror of `sync_cli_path()`'s pattern in `main.rs`)
//! is enough.

use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, ChildStderr, ChildStdout, Command, Stdio};

use ncryptor_sample::ciphersuite::CipherSuite;

/// Resolves the `vault-mount.exe` mount engine path: `VAULT_MOUNT_EXE_PATH`
/// env var override, or the sibling crate's release build by default.
fn vault_mount_exe_path() -> PathBuf {
    if let Ok(p) = std::env::var("VAULT_MOUNT_EXE_PATH") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("release")
        .join("vault-mount.exe")
}

pub struct MountHandle {
    pub drive_letter: String,
    child: Child,
}

impl MountHandle {
    /// Whether the mount process is still alive. Doesn't confirm the
    /// drive letter is actually attached — good enough to detect the
    /// common failure case where the engine exited immediately (wrong
    /// password, drive letter in use, Dokan driver missing).
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Takes the child's stderr pipe, if not already taken — for reading
    /// a failure reason after `is_running()` reports the process died.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    /// Takes the child's stdout pipe, if not already taken.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }
}

impl Drop for MountHandle {
    fn drop(&mut self) {
        // Best-effort: release the volume even if the handle is dropped
        // without going through `unmount_drive` (e.g. app exit).
        let _ = self.child.kill();
    }
}

fn letters_in_use(active_mounts: &[&str]) -> HashSet<char> {
    let mut used: HashSet<char> = ('A'..='Z')
        .filter(|&c| PathBuf::from(format!("{c}:\\")).exists())
        .collect();
    for letter in active_mounts {
        if let Some(c) = letter.chars().next() {
            used.insert(c.to_ascii_uppercase());
        }
    }
    used
}

/// Picks the highest free drive letter (Z down to D — avoids the A/B/C
/// range reserved for floppies/the system drive).
pub fn next_available_drive_letter(active_mounts: &[&str]) -> Option<String> {
    let used = letters_in_use(active_mounts);
    ('D'..='Z')
        .rev()
        .find(|c| !used.contains(c))
        .map(|c| format!("{c}:"))
}

/// Mounts `vault_path` at `drive_letter` (e.g. `"T:"`). `hashed_passphrase`
/// must already be `masterkey::hash_password()`'d by the caller —
/// `vault_mount.rs`'s `--stdin-passphrase` reads one line from stdin and
/// passes it straight to `Vault::open`, no hashing of its own (see that
/// file's doc comment on the flag). The vault must already exist — this
/// doesn't create one (see `create_vault` in `main.rs` for that).
pub fn mount_vault(
    vault_path: &str,
    drive_letter: &str,
    hashed_passphrase: &str,
) -> Result<MountHandle, String> {
    let exe = vault_mount_exe_path();
    if !exe.exists() {
        return Err(format!(
            "vault-mount.exe not found at {} — build it first (cd ../.. && cargo build --release --bin vault-mount --features dokan-mount), or set VAULT_MOUNT_EXE_PATH",
            exe.display()
        ));
    }

    let mut child = Command::new(&exe)
        .arg("--vault")
        .arg(vault_path)
        .arg("--mount")
        .arg(drive_letter)
        .arg("--removable")
        .arg("--cipher")
        .arg(CipherSuite::DEFAULT.cli_value())
        .arg("--stdin-passphrase")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch {}: {e}", exe.display()))?;

    {
        // Piped, not an env var — a value written to stdin and then the
        // pipe closed only ever exists in the child's own process memory,
        // unlike an env var, which sits in its environment block for the
        // mount's whole lifetime.
        let mut stdin = child.stdin.take().expect("child stdin was piped");
        stdin
            .write_all(hashed_passphrase.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .map_err(|e| format!("failed to send passphrase to {}: {e}", exe.display()))?;
    }

    Ok(MountHandle {
        drive_letter: drive_letter.to_string(),
        child,
    })
}

/// Releases a mount by killing its `vault-mount.exe` process — Dokan
/// tears down the volume when the owning process exits, no separate
/// unmount call needed.
pub fn unmount_drive(mut handle: MountHandle) -> Result<(), String> {
    handle
        .child
        .kill()
        .map_err(|e| format!("failed to stop vault-mount.exe: {e}"))?;
    let _ = handle.child.wait();
    Ok(())
}
