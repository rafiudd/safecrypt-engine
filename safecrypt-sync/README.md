# safecrypt-sync

Standalone sync engine CLI: backs up/syncs a local folder to cloud storage
via `librclone`, decoupled from any UI (see
[`SYNC_ENGINE_CLI_PLAN.md`](../docs/SYNC_ENGINE_CLI_PLAN.md)
for the full design and phase plan, and
[`LIBRCLONE_PROTOTYPE.md`](../docs/LIBRCLONE_PROTOTYPE.md)
for the FFI spike this builds on).

```
safecrypt-sync/
  sync-core/   # lib crate: safe librclone FFI wrapper, remotes, transfers, progress model
  sync-cli/    # bin crate: thin CLI over sync-core, JSONL stdout
  sync-web/    # bin crate: minimal local web UI, proves "any UI can read it" (plan §7 Phase 6)
```

## Prerequisites

`sync-core/librclone.dylib` must exist — `sync-core/build.rs` links against it
and `sync-cli/build.rs` embeds an rpath to it. It's gitignored (~80MB Go
build output). If missing, copy it from `librclone-proto/librclone.dylib`
(or regenerate per `LIBRCLONE_PROTOTYPE.md` §3), then fix its install name:

```bash
cp librclone-proto/librclone.dylib safecrypt-sync/sync-core/librclone.dylib
install_name_tool -id "@rpath/librclone.dylib" safecrypt-sync/sync-core/librclone.dylib
```

The `install_name_tool` step is required. The Go `c-shared` build tags the
dylib with a bare `librclone.dylib` install name (no `@rpath/` prefix), which
macOS's dyld silently ignores `LC_RPATH` for — binaries linked against it
will fail with `Library not loaded: librclone.dylib` when run directly
(`./target/debug/sync-cli`), even though `cargo run` appears to work (Cargo
injects `DYLD_LIBRARY_PATH` for the child process it spawns, masking the
issue). Re-tagging the install name as `@rpath/librclone.dylib` once, on the
copy under `sync-core/`, fixes direct invocation for good.

## Build & run

Build from **inside `sync-cli/`**, not from `safecrypt-sync/` or the repo
root. There's no `[workspace]` tying these crates to the root
`rust-ncryptor-sample/Cargo.toml` — running `cargo build` from the wrong
directory silently walks up and builds the unrelated root `ncryptor-sample`
crate instead.

```bash
cd safecrypt-sync/sync-cli
cargo build
./target/debug/sync-cli remotes list
```

Or `cargo run -- <args>` to build-and-run in one step.

## CLI usage

```bash
sync-cli remotes list
sync-cli remotes about <name>                    # <name> is bare, no trailing ':'
sync-cli backup <local-path> <remote>:<path>
sync-cli status <job-id>
```

### `remotes list`

```
$ sync-cli remotes list
{"remote":"mydropbox"}
{"remote":"myvault"}
```

### `remotes about <name>`

```
$ sync-cli remotes about mydropbox
{"about":{"free":2007280022,"total":2147483648,"used":140203626},"remote":"mydropbox"}
```

### `remotes browse <remote>:<path>`

One level deep, not recursive — a typical file-explorer view. Wraps
`operations/list`. `<path>` is optional (`mydropbox:` browses the root);
directories report `size: -1` and a placeholder `mod_time` since rclone
doesn't track those for folders on most backends:

```
$ sync-cli remotes browse mydropbox:poc-test
{"name":"mk.ncryptor","path":"mk.ncryptor","size":300,"is_dir":false,"mod_time":"2026-05-12T15:53:52Z"}
{"name":"d","path":"d","size":-1,"is_dir":true,"mod_time":"2000-01-01T00:00:00Z"}
```

This is what backs "browse the cloud without needing a local mount/drive" —
no vault-aware logic here either, same opaque-listing philosophy as
`backup`/`restore` (plan §8).

### `backup <local-path> <remote>:<path>`

Streams one JSON object per line to stdout: `started` once, `progress`
repeatedly, then exactly one of `completed`/`error`. Works for local-to-local
paths too (useful for testing without touching a real cloud remote):

Compares files by **hash** by default, not size+modtime (rclone's own
default) — `sync/copy` is called with `_config: {"CheckSum": true}` (see
`checksum_config()` in `sync-core/src/transfer.rs`). It reads whatever hash
the destination already exposes as metadata (S3 ETag, Dropbox content hash,
Drive's `md5Checksum`, etc.), no download needed to compare. Toggle it with
`--checksum true|false` to A/B against rclone's default:

```bash
sync-cli backup <local-path> <remote>:<path> --checksum false
```

Measured locally (`./benchmark_checksum.sh`, 2000 files, ~976MB): a no-op
re-sync (nothing changed) is **~2.75x slower with checksum on** (3.98s vs
1.45s) — it still reads and hashes every file on both sides to confirm
nothing changed, where size+modtime is a free `stat()`. Fresh-copy cost is
close either way (already reading every byte to write it). The accuracy
side (does checksum mode catch a change size+modtime would miss?) wasn't
conclusively provable against a local-to-local destination in this
benchmark — see the script's own comments; a real remote is needed to
confirm against actual cloud-side ETag/hash metadata (Phase 5).

```
$ sync-cli backup ./some-folder /tmp/test-dest
{"event":"started","job_id":1,"src":"./some-folder","dst":"/tmp/test-dest"}
{"event":"progress","job_id":1,"bytes_done":0,"bytes_total":0,"speed_bps":0.0,"eta_secs":null,"current_file":null}
{"event":"progress","job_id":1,"bytes_done":27,"bytes_total":27,"speed_bps":0.0,"eta_secs":null,"current_file":null}
{"event":"completed","job_id":1,"success":true,"duration_secs":1.0}
```

Exit code reflects success: `0` on `completed(success=true)`, `1` on a clean
job failure (already reported via an `error` event) or an RPC-layer error
(unknown remote, malformed request, etc.) — the latter is also reported as a
JSONL `error` event rather than a raw panic or Go error string:

```
$ sync-cli remotes about does-not-exist
{"event":"error","job_id":null,"message":"rclone RPC operations/about failed (status 500): {...}"}
```

### `status <job-id>`

One-shot poll of an existing async job, mainly for debugging `backup`'s own
polling loop.

**Limitation:** `librclone`'s job registry is in-memory and scoped to a
single process. A job started by one `sync-cli backup` invocation is
invisible to a separate `sync-cli status` invocation — there's currently no
way to poll a backup's progress from outside the process that started it.
Job id `1` also returns a phantom `finished:false` record in a fresh
registry instead of erroring (any other unused id errors correctly) — worth
knowing if you're testing this by hand.

## Testing

```bash
./smoke_test.sh
```

Builds `sync-cli` and exercises every subcommand end-to-end against the real
`librclone` engine — local-to-local `backup` (content-verified), `status`
(both the same-process-only limitation above and the not-found error path),
`remotes list`, and `remotes about` on an unknown remote (structured JSONL
error, not a panic). Doesn't touch real cloud accounts.

```bash
./benchmark_checksum.sh [file_count] [file_size_kb]   # default: 2000 x 500KB
```

A/B's `--checksum true` vs `false` (see the `backup` section above) —
fresh-copy and no-op-resync timing, plus an accuracy check. Local-to-local
only; generates its own throwaway dataset, doesn't touch real cloud
accounts.

## `sync-web` — minimal UI POC

A throwaway local web UI proving the CLI plan's core claim (§1/§6): *any* UI
can drive this by spawning `sync-cli` and reading its JSONL stdout — no FFI,
no linking `sync-core` directly. `sync-web` only ever shells out to the
`sync-cli` binary, same as a UI in any other language would.

```bash
cd sync-cli && cargo build && cd ..   # sync-cli must be built first
cd sync-web && cargo build
./target/debug/sync-web
```

Open `http://127.0.0.1:7878`. Pick a remote (populated from a real
`sync-cli remotes list` call), type a local path, toggle Backup/Restore, hit
Start — progress streams in from the same JSONL events `smoke_test.sh`
checks, polled over plain HTTP (`GET /api/transfer?id=<job>&since=<n>`, no
WebSocket/SSE). `sync-cli`'s own `backup` subcommand is used for both
directions — restore just swaps which side gets `<remote>:<path>`.

If `sync-cli`'s debug binary isn't at `../sync-cli/target/debug/sync-cli`
(e.g. a release build), point `SYNC_CLI_PATH` at it instead.

## Status

Phase 1 (scaffold), Phase 2 (read-only `remotes` subcommands, now including
`browse`), and both a `sync-web` and `sync-tauri` POC for Phase 6 ("any UI
can read it") are done. `backup` already exercises Phase 4's
async-job/progress-polling path (see `sync-core/src/transfer.rs`). Not yet
done: a real write test against a disposable cloud remote (Phase 5, needs
explicit sign-off first). See the plan doc's task checklist for the current
state of each phase.

Planned next: creating and mounting a vault from `sync-tauri` itself, so the
whole story (create → mount → backup/restore) lives in one place — see
[`VAULT_CREATE_MOUNT_SYNC_POC_PLAN.md`](../docs/VAULT_CREATE_MOUNT_SYNC_POC_PLAN.md).
Mounting is Windows-only (Dokan/CBFS) and unverified until built on a
Windows machine; vault creation itself has no such constraint.
