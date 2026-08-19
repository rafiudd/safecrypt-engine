# safecrypt-sync

Cloud sync for SafeCrypt vaults, over [rclone](https://rclone.org). The vault
stays encrypted end to end: rclone moves the ciphertext, and never sees a key.

| Crate | What it is |
|---|---|
| `sync-core` | The library — remotes, transfers, progress, and the FFI surface |
| `sync-cli` | A command-line front end for it |

The Tauri desktop shell and the web UI are deliberately not here; GUIs live in
their own repositories.

## Building

`sync-core` links **librclone**, a shared library built from rclone's Go
source. It is about 80 MB, so it is built rather than committed, and neither
crate links until it is present:

```
error: linking with `cc` failed
  ld: library 'rclone' not found
```

Build it from an rclone checkout and copy it beside `sync-core`'s manifest,
which is where `build.rs` looks:

```bash
# in the rclone (or safesync) tree
go build -buildmode=c-shared -o librclone.dylib ./librclone      # macOS
go build -buildmode=c-shared -o rclone.dll      ./librclone      # Windows

cp librclone.dylib librclone.h  safecrypt-sync/sync-core/        # macOS
cp rclone.dll rclone.lib        safecrypt-sync/sync-core/        # Windows
```

Then:

```bash
cd safecrypt-sync/sync-cli && cargo build --release
```

`build.rs` embeds an rpath on macOS so the built binary finds the dylib
without `DYLD_LIBRARY_PATH`, and copies `rclone.dll` next to the executable on
Windows, which has no rpath equivalent.

`sync-core` depends on the engine at the repository root (`path = "../.."`),
so it must stay at this depth for that to resolve.

## Testing

```bash
./smoke_test.sh              # exercises the CLI end to end
./benchmark_checksum.sh
```

## librclone-proto

`../librclone-proto` is the spike this came out of — a bare harness for calling
librclone from Rust, with `test_cloud` and `config_paths` bins for poking at a
remote. Kept because it is the smallest thing that reproduces an FFI problem;
it is not part of the product.
