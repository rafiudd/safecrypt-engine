# Sync Engine CLI — Project Plan

Status: **planning — not started**. Builds on the validated spike in
[`LIBRCLONE_PROTOTYPE.md`](LIBRCLONE_PROTOTYPE.md).

## 1. Why this shape

Context (paraphrased):
- librclone POC confirmed working (Go ↔ Rust FFI bridge).
- Priority shifts to the **core sync engine**, not the UI.
- Current `iced` UI has been a source of friction, and a native UI is
  being considered for better polish — but that's a separate, later
  decision.
- Current `iced` app (`ncryptor-lite`) **stays intact**, untouched, while
  this is built.
- The engine should be built **CLI-first**, decoupled from any UI, with
  output structured enough that *any* future UI — the current `iced` app
  or a native replacement — can just read it.

The core design consequence: the sync engine is not a Rust module living
inside `ncryptor-lite`. It's an independent binary + library that
`ncryptor-lite` (or whatever UI comes next) will eventually shell out to
and read structured output from, not link against directly.

## 2. Goal

A standalone Rust CLI that backs up/syncs a local folder (a vault) to
cloud storage via `librclone`, with:
- Zero dependency on `iced` or any UI framework.
- Structured (JSON Lines) progress/status output on stdout, so a UI only
  needs to spawn the process and parse lines — no FFI, no shared memory,
  no coupling to Rust internals.

## 3. Non-goals (for now)

- Not building or picking the native UI — that decision is separate and
  later.
- Not modifying `ncryptor-lite`/`iced` code at all in this phase.
- Not deciding how vault encryption and this sync engine relate yet
  (see open questions, §8) — this phase is about proving the sync
  mechanics work standalone.

## 4. Architecture

New location: `rust-ncryptor-sample/safecrypt-sync/` — sibling to
`ncryptor-lite`, `safecrypt-ffi`, and `librclone-proto` (which stays as
the spike/reference code; this is the real thing, informed by it). See
[`safecrypt-sync/README.md`](../../safecrypt-sync/README.md) for build/run
instructions and CLI usage.

```
safecrypt-sync/
  sync-core/     # lib crate: FFI bindings + sync operations + progress model
  sync-cli/      # bin crate: thin CLI over sync-core, JSONL stdout
```

Two crates instead of one so the engine logic (`sync-core`) is
independently reusable later — e.g. if a native UI ends up being written
in Rust too (egui, Tauri backend, etc.), it can depend on `sync-core`
directly instead of shelling out to the CLI. The CLI is the
universal-compatibility path (any language/UI can spawn a process and
read stdout); the lib is the optional fast path for a Rust-based
consumer.

## 5. Core engine design

**FFI layer** — promote `librclone-proto`'s raw `extern "C"` bindings
into a safe wrapper instead of copy-pasted `unsafe` blocks per call site:

```rust
pub struct RcloneClient { /* initialized once */ }
impl RcloneClient {
    pub fn new() -> Self { /* RcloneInitialize */ }
    pub fn rpc(&self, method: &str, input: &serde_json::Value)
        -> Result<serde_json::Value, RcloneError> { ... }
}
impl Drop for RcloneClient {
    fn drop(&mut self) { /* RcloneFinalize */ }
}
```

**Async jobs, not blocking calls** — the prototype's `sync/copy` call
blocks until the whole transfer finishes, which can't report progress
mid-transfer. rclone's RC API supports async jobs (`_async: true` on the
request, then poll `job/status` / `core/stats`) — the CLI needs this to
stream live progress instead of going silent until completion.

**Progress output — JSON Lines on stdout**, one event per line, e.g.:

```json
{"event":"started","job_id":123,"src":"...","dst":"..."}
{"event":"progress","job_id":123,"bytes_done":1048576,"bytes_total":52428800,"speed_bps":524288,"eta_secs":98,"current_file":"Documents/report.pdf"}
{"event":"completed","job_id":123,"success":true,"duration_secs":102}
{"event":"error","job_id":123,"message":"..."}
```

Exact schema isn't locked yet — this is illustrative, to be finalized in
Phase 4 once real `core/stats` output shape is confirmed against it.

**Remote config** — MVP reuses the existing `safesync.conf` remote setup
(see `LIBRCLONE_PROTOTYPE.md` §5.3 for where that file lives and its
`SAFESYNC_ENCRYPT_V0:` encryption). How real end users get their own
OneDrive/etc. credentials into this system without hand-editing a config
file is an open question (§8), not solved in this phase.

## 6. CLI surface (initial)

- `sync-cli remotes list` — wraps `config/listremotes`.
- `sync-cli remotes about <name>` — wraps `operations/about`; same call
  already proven against a real Dropbox remote in the prototype.
- `sync-cli remotes browse <remote>:<path>` — wraps `operations/list`,
  one level deep; backs cloud file-explorer UI without a local mount
  (added post-Phase-6, per client request — see `safecrypt-sync/README.md`).
- `sync-cli backup <local-path> <remote>:<path> [--checksum true|false]` —
  starts an async `sync/copy` job, streams JSONL progress to stdout until
  it completes. `--checksum` (default `true`) compares files by hash
  against the destination's stored metadata hash instead of rclone's
  default size+modtime — see `safecrypt-sync/README.md`'s `backup` section
  and `benchmark_checksum.sh` for the measured performance trade-off.
- `sync-cli status <job-id>` — one-shot poll, mainly useful for
  debugging the `backup` command's own polling loop.

## 7. Phases

- **Phase 0 — done.** `librclone-proto` spike: FFI bridge validated,
  local-to-local copy proven, real read-only Dropbox call proven
  (`operations/about`). See `LIBRCLONE_PROTOTYPE.md`.
- **Phase 1.** Scaffold `sync-core` + `sync-cli`. Port the FFI bindings
  from `librclone-proto` into the safe `RcloneClient` wrapper above.
- **Phase 2.** `remotes list` / `remotes about` subcommands with JSONL
  output — lowest risk, purely read-only, reuses exactly what Phase 0
  already proved works.
- **Phase 3.** `backup` using **blocking** `sync/copy` first (simplest
  correct version, no progress streaming yet) — validate local-to-local,
  then against a disposable/test cloud remote.
- **Phase 4.** Switch `backup` to the async job API + progress polling;
  lock down the JSONL progress schema against real `core/stats` output.
- **Phase 5.** First real **write** test against an actual cloud
  remote — needs explicit sign-off first, same caution as the read-only
  testing in Phase 0 (these are live personal accounts, not fixtures).
- **Phase 6 — later, separate effort.** Prove "any UI can read it" by
  wiring this CLI as a subprocess from the *current* `iced` UI — or hold
  off until the native-UI decision lands, since that UI would consume it
  the same way.

## 8. Open questions

- **Vault relationship.** Does this sync raw encrypted vault folders
  (the `d/`-tree `mk.ncryptor` structure) as opaque bytes — matching the
  "backup doesn't need cryptomator-format awareness" conclusion from the
  earlier mount research — or does the engine need any vault-aware
  logic at all? Current assumption: no, it's opaque-folder sync, same as
  Phase 0's local-to-local test. Flag if that assumption breaks.
- **Remote credential UX.** Real users won't hand-edit `safesync.conf`.
  Needs a provisioning path — CLI subcommand to add a remote
  interactively? Reuse `ncryptor-lite`'s existing OAuth flows
  (`dropbox.rs` etc.) and translate tokens into rclone remote config?
  Unsolved.
- **Config password.** `safesync.conf` encryption — does the CLI need a
  flag/env var to unlock it non-interactively (for automation), and
  what's the security posture of that?
- **Binary size / packaging.** ~80 MB dylib (Phase 0 finding) — matters
  more once this needs to ship, not during CLI development.
- **Native UI timeline.** Not this project's problem yet, but the JSONL
  contract (§5) is the thing that has to stay stable once a UI starts
  depending on it — worth treating it as a versioned interface from
  early on rather than an afterthought.
- **`status <job-id>` is same-process-only.** Found while smoke-testing
  Phase 1/2: `librclone`'s job registry is in-memory per-process, so a job
  started by one `sync-cli backup` invocation is invisible to a separate
  `sync-cli status` invocation (fresh process, empty registry — job id `1`
  even returns a phantom `finished:false` record instead of erroring). Not
  a blocker for Phase 6 as scoped (a UI reads a spawned `backup`'s own
  stdout directly, never needs cross-process `status`), but rules out any
  future design where a UI polls a backup's progress from a *different*
  process than the one that started it — see
  `safecrypt-sync/README.md`'s `status` section and `smoke_test.sh`.

## 9. Explicitly out of scope right now

- Any `iced`/`ncryptor-lite` code changes.
- Native UI framework selection or spike.
- Production credential/config management UX.

## 10. Task checklist

Mirrors §7's phases, broken into concrete steps. Check off as work lands.

### Phase 1 — scaffold

- [x] Create `rust-ncryptor-sample/safecrypt-sync/` with `sync-core` (lib)
      and `sync-cli` (bin) crates.
- [x] Port the four `extern "C"` declarations from `librclone-proto` into
      `sync-core`.
- [x] Wrap them in a safe `RcloneClient` (`new`/`rpc`/`Drop`) instead of
      raw `unsafe` blocks at call sites.
- [x] `sync-core` `rpc()` returns `Result<serde_json::Value, RcloneError>`,
      not a raw JSON string.
- [x] `sync-cli` builds and links against `sync-core` + the dylib, same
      `build.rs` rpath approach as the prototype.
- [x] `cargo build`/`cargo run` works from a clean checkout (rebuild the
      dylib per `LIBRCLONE_PROTOTYPE.md` §3, confirm no stale-path issues).
      Note: this needed one fix beyond the prototype's approach — see
      `safecrypt-sync/README.md`'s Prerequisites section for the
      `install_name_tool` step required for direct binary invocation (not
      just `cargo run`) to find the dylib at runtime.

### Phase 2 — read-only subcommands

- [x] `sync-cli remotes list` → `config/listremotes`, JSONL output.
- [x] `sync-cli remotes about <name>` → `operations/about`, JSONL output.
- [x] Re-verify against the same real remotes proven in Phase 0
      (`mydropbox`, `myvault_fhilgers`) — should match prior results.
- [x] Error path: unknown remote name produces a structured JSONL error
      event, not a panic/raw Go error string.

### Phase 3 — blocking backup

- [ ] `sync-cli backup <local-path> <remote>:<path>` using blocking
      `sync/copy`.
- [ ] Validate local-to-local (same test shape as Phase 0's prototype).
- [ ] Validate against one disposable/test cloud remote (not a
      production account).
- [ ] Confirm exit code reflects success/failure for scripting use.

### Phase 4 — async + progress

- [ ] Switch `backup` to `_async: true` + `job/status` polling.
- [ ] Pull live numbers from `core/stats` while the job runs.
- [ ] Lock the JSONL progress event schema (`started`/`progress`/
      `completed`/`error`) against real observed output — update §5's
      illustrative schema to match reality.
- [ ] Polling interval is sane (not busy-looping, not laggy for a human
      watching progress).

### Phase 5 — real write test

- [ ] Explicit sign-off obtained before targeting a real personal cloud
      account.
- [ ] Run `backup` against that account with a small, clearly-named test
      file/folder.
- [ ] Verify uploaded content matches source (checksum or byte compare).
- [ ] Clean up the test data from the remote afterward.

### Phase 6 — UI can read it (separate effort, not blocking Phases 1–5)

- [ ] Spawn `sync-cli backup ...` as a subprocess from somewhere (a
      throwaway harness is fine — doesn't need to be `iced` itself).
- [ ] Parse its JSONL stdout line by line and print/display progress.
- [ ] Confirms the "any UI can read it" contract before a real UI
      (current `iced` or native) depends on it.
