# librclone FFI Prototype — Cloud Backup/Sync

Status: **prototype validated, not yet integrated into ncryptor-lite**.

Code lives at `rust-ncryptor-sample/librclone-proto/` (sibling to
`safecrypt-ffi/`), independent crate — not part of a Cargo workspace, same
as `ncryptor-sample`/`safecrypt-ffi`/`ncryptor-lite` aren't unified either.
Three binaries: `librclone_proto` (local-to-local copy smoke test),
`test_cloud` (`operations/about` against real configured remotes),
`config_paths` (prints which config file librclone actually reads). Run
with `cargo run --bin <name>` from that directory. `librclone.dylib` /
`librclone.h` are gitignored (regenerate via §3 below) — a copy is already
in place in that directory so `cargo run` works immediately without
rebuilding Go first.

## 1. Why

The request: back up/sync vault data (e.g. Sentry USB drive contents, per
[ClevX USBtoCloud](https://www.datawaysecurity.com/management-services/40-clevx-usbtocloud.html))
to cloud storage, and the file explorer work already underway is the
"browse the cloud without needing the drive" half of the same feature.

The proposal: use `librclone` — the Go rclone engine, exposed as a C
shared library — to do the actual sync, instead of reimplementing
diffing/retry/resume logic per cloud provider ourselves (which is what
`services/dropbox.rs`, `services/onedrive.rs`, etc. currently do, piecemeal,
provider by provider).

This doc records the spike that confirmed the approach works before
committing to building it out for real.

## 2. What was tested

The `safesync` monorepo root (`/Users/rafiudd/Documents/go-workspace/safesync`)
is itself a fork of rclone, with a `librclone/` directory
(`github.com/dlsafelabs/safesync/librclone`) that builds the whole rclone
engine — every backend, `sync`/`operations` RPC handlers, mount — into a
single C-ABI shared library. See `librclone/README.md` for the upstream
docs this is based on.

Three things needed proving:
1. Can Rust call into the Go shared library at all (FFI bridge)?
2. Does data actually move through it (not just "the call returns")?
3. Does it work against a **real** cloud account, not just local files?

All three: **yes.**

## 3. Building the shared library

```bash
cd /Users/rafiudd/Documents/go-workspace/safesync
GOARCH=arm64 GOOS=darwin CGO_ENABLED=1 go build --buildmode=c-shared \
  -o rust-ncryptor-sample/librclone-proto/librclone.dylib \
  github.com/dlsafelabs/safesync/librclone
```

`-o` must point into `librclone-proto/` — that's where `build.rs`
(`CARGO_MANIFEST_DIR`-relative link search path) expects to find it. A
bare `-o librclone.dylib` run from the `safesync` root writes it to the
wrong directory and `cargo build` won't find it.

Produces `librclone.dylib` (~80 MB — every backend + mount + cmount +
sync/operations RPC handlers statically linked in) and `librclone.h`,
both gitignored since they're regenerable Go build output (see note
at the top of this doc).

**Gotcha:** the Go toolchain on this machine defaults to `GOARCH=amd64`
(Rosetta) even on an Apple Silicon Mac (`go env GOOS GOARCH` → `darwin
amd64`), while Rust's host target is `aarch64-apple-darwin`. Building
without `GOARCH=arm64` produces a dylib Rust can't link against. Verify
with `file librclone.dylib` → should say `arm64`, not `x86_64`.

## 4. Calling it from Rust

No external crate — raw FFI, matching `librclone.go`'s four exported
functions exactly:

```rust
#[repr(C)]
struct RcloneRpcResult { output: *mut c_char, status: c_int }

unsafe extern "C" {
    fn RcloneInitialize();
    fn RcloneFinalize();
    fn RcloneRPC(method: *const c_char, input: *const c_char) -> RcloneRpcResult;
    fn RcloneFreeString(s: *mut c_char);
}
```

`build.rs` links the dylib and embeds an rpath so the binary finds it at
runtime without `DYLD_LIBRARY_PATH`:

```rust
println!("cargo:rustc-link-search=native={dir}");
println!("cargo:rustc-link-lib=dylib=rclone");
println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
```

The whole interface is two JSON strings in, one JSON string + HTTP-style
status code out — same shape as rclone's [remote control
API](https://rclone.org/rc/), just called in-process instead of over HTTP.
Rust never touches rclone's internals directly; it sends a method name
(e.g. `"sync/copy"`) and a JSON params blob, and gets a JSON result back.

Note the crates.io `librclone` crate exists as a ready-made binding
(mentioned in `librclone/README.md`) — this prototype used raw FFI instead
since it's a handful of lines and avoids depending on a third-party
crate's own build-script assumptions during a spike. Worth reconsidering
for the real integration.

## 5. Test results

### 5.1 Local-to-local copy (no cloud credentials needed)

Proves the FFI bridge and the sync engine actually move bytes, not just
that the call returns:

```rust
rpc("core/version", "{}");
// → status 200, { "arch": "arm64", "version": "v1.0.0-DEV", ... }

rpc("sync/copy", r#"{"srcFs":"<tmp>/src","dstFs":"<tmp>/dst"}"#);
// → status 200, {}
```

Verified by reading the copied file back from `<tmp>/dst` — content
matched exactly.

### 5.2 Real cloud — read-only (`operations/about`)

The local machine already has an rclone-family config with live,
authorized remotes. Tested against those rather than fabricating new
credentials:

```rust
rpc("operations/about", r#"{"fs":"mydropbox:"}"#);
// → status 200, { "free": 2007280022, "total": 2147483648, "used": 140203626 }

rpc("operations/about", r#"{"fs":"myvault_fhilgers:"}"#);
// → status 200, same real Dropbox quota numbers

rpc("operations/about", r#"{"fs":"myvault:"}"#);
// → status 404, "failed to open vault: object not found"
```

`mydropbox` / `myvault_fhilgers` returned genuine Dropbox account quota —
confirms the whole chain (Rust → FFI → Go → OAuth-authenticated Dropbox
API call → real response) works end to end. `myvault` 404ing is itself
informative: it's configured as a `crypt`/cryptomator-backend remote
pointing at a vault path that doesn't currently exist — relevant since
`backend/cryptomator` (this fork's Cryptomator-format backend, confirmed
byte-compatible with `ncryptor-sample`'s vault format in earlier research)
is reachable through this same RPC interface.

No write/upload was attempted against real accounts in this pass —
stopped at read-only calls deliberately, since these are live personal
cloud accounts, not test fixtures.

### 5.3 Config file discovery — this fork uses its own config, not rclone's

Important gotcha for anyone repeating this: this fork is rebranded
end-to-end, including the config file. `~/.config/rclone/rclone.conf`
(the standard rclone location, which on this machine has remotes named
`test-dropbox` / `MySentry5_USB-BACKUP`) is **not** what librclone reads.

```rust
rpc("config/paths", "{}");
// → { "config": "/Users/rafiudd/.config/safesync/safesync.conf", ... }
```

That file is also encrypted (`SAFESYNC_ENCRYPT_V0:` prefix, rclone's
config-encryption feature under the fork's own magic string) — remote
*names* are still listable via `config/listremotes` without a password
prompt in this environment, but section contents aren't readable by
just `cat`-ing the file.

## 6. Open questions / next steps

- **Write path untested.** `sync/copy`/`sync/sync` against a real remote
  (actual upload) hasn't been tried yet — needs either a disposable test
  remote or explicit sign-off before pointing it at `mydropbox` et al.
- **Binary size.** ~80 MB dylib because every backend is compiled in. If
  this ships in the app, worth trimming to just the backends we need via
  Go build tags (`-tags`) rather than the default `backend/all` import.
- **Raw FFI vs. the `librclone` crate** — decide which for the real
  integration; raw FFI worked fine for a spike but the crate may handle
  edge cases (string encoding, error paths) more robustly.
- **Where this lives.** Now `rust-ncryptor-sample/librclone-proto/`,
  alongside `safecrypt-ffi`. Still just the spike code (three
  smoke-test binaries) — turning it into the real integration (a proper
  API over `sync`/`operations` RPC calls, wired into `ncryptor-lite`'s
  vault backup flow) is separate follow-up work.
- **Packaging the dylib.** Bundling a Go cgo shared library inside a
  Rust/iced desktop app's release build (macOS `.app`, Windows installer)
  hasn't been figured out yet — signing/notarization implications for a
  Go-built dylib specifically are unverified.
