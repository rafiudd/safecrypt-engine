# Dokan redistributable files

Files from the Dokan project's DokanLibrary-2.3.1 release, committed
here so CI (and anyone building the MSI installer) has them without
needing Dokan installed locally. Unlike CBFS Connect, Dokan is MIT/LGPL
licensed (`license.mit.txt`/`license.lgpl.txt`, both included) — free
to redistribute, no commercial license or runtime fee.

- `dokan2.dll` (x64) — the Dokan userspace library. `dokan-sys` (the
  Rust crate `rust-ncryptor-sample`'s Dokan-backed mount binary,
  `vault_mount.rs`, links against) loads this dynamically at runtime —
  it isn't statically linked. Must sit next to that binary to run.
- `dokanctl.exe` — Dokan's official driver control utility. `dokanctl
  /i d` installs the kernel driver; `dokanctl /r d` removes it. Unlike
  CBFS (which exposes an install API the engine binary itself wraps via
  `-install`), the `dokan`/`dokan-sys` Rust crates have no programmatic
  installer — `dokanctl.exe` is the only supported way to install/
  remove the driver. Not invoked at MSI install time anymore (that
  repeatedly hit Windows Service Control Manager races on real
  hardware) — installed lazily on first mount instead, see
  `ncryptor-lite/src/services/drive_mount.rs`'s
  `ensure_dokan_driver_installed`, or manually via `SafeCrypt.exe
  doctor --fix`.
- `driver/dokan2.sys`, `driver/dokan2.cat` — the signed kernel driver.
  **Not** read from a relative `driver\` folder by `dokanctl.exe` —
  confirmed by testing directly: `dokanctl /i d` looks for the driver at
  the fixed, hardcoded path `%SystemRoot%\System32\drivers\dokan2.sys`
  and fails outright (exit 1, "Error the file ... does not exist") if
  it's not already there. The `driver\` layout here just mirrors where
  a full Dokan install happens to keep its own staging copy — it isn't
  something `dokanctl` itself consults. `wix/main.wxs` installs these
  two straight into `SystemFolder\drivers`, not next to `dokanctl.exe`.
- `driver/dokan.inf` — kept for reference (Dokan's own installer uses
  it for PnP/driver-store staging); not consumed by anything in this
  MSI, since `dokanctl.exe /i d` registers the driver as a plain Windows
  service pointing at the `.sys` path above, no INF staging involved.

Sourced from `C:\Program Files\Dokan\DokanLibrary-2.3.1\` (installed
locally from Dokan's official releases at
https://github.com/dokan-dev/dokany/releases). If Dokan is upgraded,
re-copy these files from the new version and bump the driver major
version references in `wix/main.wxs` and `Cargo.toml`'s `dokan`/
`dokan-sys` dependency versions together — they're coupled (the crate
version encodes which driver major version it links against, e.g.
`0.3.1+dokan206` links `dokan2.dll`).

## MANIFEST.json / verify_manifest.ps1

`MANIFEST.json` records each file's exact size + SHA-256 hash as of the
DokanLibrary-2.3.1 vendoring above. Run `verify_manifest.ps1` (no
arguments) any time to confirm this folder's actual contents still
match — a clean `[MATCH]` on every file means there's nothing to
re-vendor, no need to guess. When upgrading Dokan, re-hash the new
release's files and update `MANIFEST.json` by hand as a deliberate,
reviewed step (not auto-generated on every build) — that way a manifest
mismatch always means something real changed, not routine churn.
