# Vault Create → Mount → Sync — POC Plan

Status: **Phases A, B, and C all implemented and verified** (2026-08-14) —
create → mount (Dokan backend) → backup/restore all work end to end in
`sync-tauri`. See §7 for details and the CBFS-vs-Dokan note in §6.
Builds on `sync-tauri` (see
[`safecrypt-sync/README.md`](../../safecrypt-sync/README.md)), which already
proves cloud backup/restore/explorer against an existing local folder.

## 1. Why this shape

Context:
- `sync-tauri` already proves the cloud half end-to-end (backup, restore,
  browse a remote) by spawning `sync-cli` — but every demo so far has
  pointed it at an arbitrary pre-existing folder, not a real vault.
- Tauri is confirmed as the desktop UI direction going forward (not
  `iced`) — separate decision, already settled.
- The mount engine (`SafeCrypt.exe`, spawned by the existing `iced` UI's
  `services/drive_mount.rs` on the `feature-dokan-mount` branch) already
  follows the exact same shape `sync-cli` does: a headless binary spawned
  as a subprocess, driven over stdin/stdout, not linked in-process. That
  means mounting can plug into `sync-tauri` the same way `sync-cli`
  already does, without inventing a new integration pattern.
- The one hard constraint: Dokan/CBFS mounting is **Windows-only**. This
  plan is written and reviewable on macOS, but Phase B can only be built
  and verified on a Windows machine.

## 2. Goal

One demoable flow in `sync-tauri`: **create a vault → mount it → back it
up to / restore it from cloud**, using pieces we've already built wherever
possible.

## 3. Non-goals (for now)

- Not migrating vault creation onto the broker-backed "v3 sharing"
  multi-device system (`safecrypt-cli vault create`) — that needs a
  running broker server, login/JWT, device enrollment; far too heavy for
  a POC. This plan uses the plain local `Vault::create(root, passphrase)`
  API instead (`src/vault.rs`, root `ncryptor-sample` crate).
- Not deciding whether Tauri eventually replaces the `iced` mount UI too
  — that's a bigger, separate call for the client to make, not implied by
  this POC.
- Not building any device-attach/USB auto-detection (separate, already
  tracked as its own open item pending the `unlocker` project).

## 4. Architecture

```
sync-tauri/
  src/main.rs
    create_vault(path, passphrase)      -- Phase A, macOS + Windows
    mount_vault(vault_path, passphrase) -- Phase B, Windows-only (#[cfg(windows)])
    list_remotes / browse_remote        -- already done
    start_transfer                      -- already done, points at vault_path
```

Three phases, split by what's actually testable where:

- **Phase A — vault creation.** Pure local crypto (`ncryptor-sample`
  crate), no Windows dependency. Fully buildable and testable on macOS.
- **Phase B — mount.** Windows-only (Dokan/CBFS). Code can be written and
  reviewed anywhere, but only compiles and runs on Windows — needs a
  Windows machine to verify, not available in this session.
- **Phase C — backup/restore/explorer.** Already built and verified
  (local-to-local and against real Dropbox). No changes needed — it just
  needs a real vault path to point at instead of an arbitrary folder,
  which Phase A provides.

## 5. Technical notes

**Vault creation** — `ncryptor_sample::vault::Vault::create(root: &Path,
passphrase: &str) -> Result<Self, String>` (`src/vault.rs`). `sync-tauri`
would depend on the `ncryptor-sample` crate directly for this — a new
kind of dependency for it (everything so far has been spawning `sync-cli`
as a subprocess, never linking a crate in-process). That's fine here:
vault creation is cheap, synchronous, pure-Rust crypto with no FFI/kernel
driver involved, unlike mounting — see `drive_mount.rs`'s own doc comment
on *why* mounting specifically has to be out-of-process (a CBFS/Dokan
crash or the mount's blocking lifetime doesn't fit a UI's event loop).
Vault creation doesn't have either problem.

**Mounting** — `drive_mount::mount_vault(vault_path, drive_letter,
passphrase, backend, cipher) -> Result<MountHandle, String>`
(`feature-dokan-mount` branch, `ncryptor-lite/src/services/drive_mount.rs`).
Spawns `SafeCrypt.exe` (CBFS backend — embedded via `include_bytes!` at
compile time from the sibling crate's release build, self-sufficient,
`MountBackend::DEFAULT`) or `vault-mount.exe` (Dokan backend — not
embedded, needs a separate `--features dokan-mount` build first). CBFS is
the simpler starting point for this POC since it needs no extra build
step beyond what's already wired.

Porting this into `sync-tauri` means: `#[cfg(windows)]`-gating the
command and its UI affordance (so the macOS build still compiles and the
button simply doesn't appear there), and deciding where the embedded
engine binary comes from for *this* crate specifically — `drive_mount.rs`
currently embeds a path relative to the root crate's `target/release/`,
which assumes a specific sibling-build layout that may or may not hold
once this lives inside `safecrypt-sync/sync-tauri/`.

## 6. Open questions

- **Engine binary path for `sync-tauri`.** Same-machine dev builds vs. a
  packaged app both need to resolve `SafeCrypt.exe`'s location — mirror
  `sync_cli_path()`'s `SYNC_CLI_PATH`-env-var-with-fallback pattern, or
  reuse `drive_mount.rs`'s embed-and-extract-to-`%LOCALAPPDATA%` approach
  as-is? Leaning toward the latter since it's already built and proven.
  **Update (2026-08-14, first Windows session for this plan):** the
  embed approach is blocked right now — `drive_mount.rs`'s
  `include_bytes!("C:/Users/admin/Desktop/CBFS Connect 2026 Rust
  Edition/lib64/windows/rustcbfsconnect26.dll")` is a compile-time path
  into another dev's machine, and that SDK folder isn't present on this
  machine (searched; not found). What *is* present here: a prebuilt
  `target/release/SafeCrypt.exe` (dated 2026-08-10) and its DLL already
  extracted to `%LOCALAPPDATA%\SafeCrypt\bin\rustcbfsconnect26.dll` —
  leftovers from a prior local build of `feature-dokan-mount`, not
  reproducible from source here. Porting `drive_mount.rs` as-is would
  fail to compile on this machine. The `sync_cli_path()`-style
  env-var-with-fallback option doesn't have this problem (it spawns
  whatever `SafeCrypt.exe` already exists on disk, no embed needed) and
  is now the pragmatic default unless the CBFS SDK gets reinstalled
  here.
- **CBFS vs Dokan for this POC.** Recommend CBFS first (embedded,
  zero extra build step) per `MountBackend::DEFAULT`; Dokan needs its own
  feature-flagged build of `vault-mount.exe` before it's even available
  to spawn.
- **Cipher suite default.** `mount_vault` takes a `CipherSuite` — needs
  whatever `ncryptor_sample::ciphersuite::CipherSuite` default new vaults
  in `sync-tauri` should use; not yet decided since Phase A hasn't been
  built.

## 7. Task checklist

### Phase A — vault creation (macOS-testable)

- [x] Add `ncryptor-sample` as a direct dependency of `sync-tauri`.
- [x] `create_vault(path, passphrase)` Tauri command wrapping
      `Vault::create`. Hashes the raw passphrase with
      `masterkey::hash_password()` once at this boundary, per that
      function's doc contract, before it ever reaches `Vault::create`.
- [x] "Create Vault" section in `sync-tauri`'s UI (location/name/password
      fields, Create button) in `ui/index.html`. On success, fills the
      existing "Local path" field with the new vault path so it's
      immediately usable in the backup flow below it.
- [x] Verify: resulting folder contains `mk.ncryptor` + `vault.ncryptor` +
      `d/`, and can immediately be used as the `local-path` in the
      existing `backup` flow (Phase C, no changes needed there). Covered
      by `sync-tauri`'s `smoke_test::create_vault_produces_expected_layout`
      (`cargo test`), which also asserts re-creating at an existing vault
      path is rejected rather than silently overwritten.
- [x] Incidental fix: `cargo check`/`cargo build` for `sync-tauri` didn't
      actually work on Windows before this — `tauri-build` requires an
      `.ico` in `bundle.icon` to generate the exe's Windows resource file,
      and only `icon.png` existed (this crate had only ever been built on
      macOS until now). Generated `icons/icon.ico` from the existing
      `icon.png` and added it to `tauri.conf.json`'s `bundle.icon` list.

### Phase B — mount (Windows-only) — done, verified, Dokan backend

- [x] Port `drive_mount.rs` into `sync-tauri`, as `src/mount.rs`
      (`#[cfg(windows)]`-gated). Not a byte-for-byte port — swaps the
      `include_bytes!`-embed-and-extract approach for an env-var-with-
      fallback path resolver (`VAULT_MOUNT_EXE_PATH`, then the sibling
      crate's `target/release/vault-mount.exe`) and targets the **Dokan**
      backend rather than CBFS — see the §6 update below for why.
- [x] `mount_vault(vault_path, passphrase)` / `unmount_vault()` Tauri
      commands, `#[cfg(windows)]`-gated (non-Windows builds get a stub
      that returns a clear error). `mount_supported()` lets the UI know
      which build it's running in.
- [x] "Mount Vault" section in `sync-tauri`'s UI — hidden entirely
      (`display: none`) unless `mount_supported()` returns `true`, so the
      macOS build never shows a button that can't work.
- [x] Verify on a real Windows machine: vault mounts to a drive letter,
      contents readable, `MountHandle::is_running()`/unmount both work.
      **Done** — see finding below.

**Finding (2026-08-14, CBFS attempt):** `mount_smoke_test::mount_and_unmount_real_drive`
first targeted CBFS (`SafeCrypt.exe`) — the Rust-side plumbing (path
resolution, process spawn, `--stdin-passphrase` contract) worked end to
end, but the CBFS Connect kernel driver itself failed to initialize on
this machine (`CBFS initialization failed: -1`) — no `cbfs.cab` installer
found anywhere on disk, so the SDK was never installed here at all (its
`include_bytes!` source path in `drive_mount.rs`,
`C:/Users/admin/Desktop/CBFS Connect 2026 Rust Edition/...`, only ever
existed on whichever machine that branch was originally built on). CBFS
Connect is a paid SDK — fixing this needs someone with access to that
license/installer, out of scope to chase blind.

**Resolution: switched to the Dokan backend.** Dokan is free/open-source
and — unlike CBFS — its driver (`Dokan2` service, Dokan Library
2.3.1.1000) was **already installed and running** on this dev machine,
no setup needed. `mount.rs` now spawns `vault-mount.exe` (`src/bin/
vault_mount.rs`, same `--vault`/`--mount`/`--cipher`/`--stdin-passphrase`
CLI contract as the CBFS binary, plus `--removable`) instead of
`SafeCrypt.exe`. With that swap, `mount_smoke_test::mount_and_unmount_real_drive`
(`cargo test -- --ignored`) passes for real: creates a vault, mounts it
to a free drive letter, confirms the drive appears and its contents are
readable, unmounts cleanly. CBFS stays the intended production default
(`MountBackend::DEFAULT` in `ncryptor-lite`'s `drive_mount.rs`, faster —
see `docs/CBFS_MOUNT_PERFORMANCE.md`) whenever its SDK access is sorted;
switching `mount.rs` back is a one-line path change plus dropping
`--removable`, nothing else in its shape changes.

### Phase C — backup/restore/explorer (already done)

- [x] `backup`/`restore`/`remotes browse` all already built and verified
      (§ this doc, `safecrypt-sync/README.md`) — just needs Phase A's
      vault path as input. No changes anticipated.
