# Cloud-backed mount — decision: sync-then-mount (Option B)

Status: **Decided** (2026-08-20) — design only, no code in this doc.
Implementation is a separate, follow-up task once this is reviewed.

## 1. The question

Kean's idea: the mount system (`src/nfs_fs.rs`, NFS on macOS / Dokan on
Windows) should be able to mount a vault whose contents live in the cloud,
not just a local vault — mirroring what Explorer UI's cloud engine
(`safecrypt-sync`, rclone-based) already does for bulk file management.

Two options were on the table:

- **Option A — live cloud-backed mount.** Wire rclone's own VFS/cache
  layer (the thing `rclone mount` uses upstream) into the mount path, so
  reads/writes hit the remote directly with random-access + local caching.
- **Option B — sync, then mount locally.** Pull the whole vault to a local
  staging folder via the existing `backup`/`restore`, mount that folder
  exactly as today, push changes back periodically.

## 2. Decision

**Option B.** Sync the vault to local staging, mount the staging folder
with the existing, unmodified mount code, and push changes back
periodically.

## 3. Why

- **No requirement for live-edit yet.** Nothing in the current product ask
  says a user needs to open and edit a multi-GB file streamed live from
  the cloud. Until that's a confirmed requirement, building for it is
  speculative — see §7 for the one thing that would flip this decision.
- **Mount code stays untouched.** `nfs_fs.rs` / `vault_mount.rs` already
  have a history of being the fragile part of this codebase (the FIPS
  dynamic-linking issue in the README, the doctor-hang CI incident). Not
  touching that code at all for this feature is a meaningful risk
  reduction, not just convenience.
- **Reuses tested primitives.** `backup`/`restore` already have 25
  passing smoke-test checks covering the full AES-256-GCM path, including
  wrong-password and ciphertext verification. Option A would need new
  work to prove rclone's generic VFS layer plays correctly with our
  per-file cipher selection (`.c9g` GCM vs `.c9r` CTR+HMAC) and SIV'd
  filenames — an open question Option B avoids entirely by never handing
  ciphertext to a generic caching layer.
- **Effort is scoped and estimable.** Option A requires open-ended
  research (rclone VFS API from Rust — FFI into librclone again, or a
  separate process) before its own effort can even be sized. Option B's
  remaining work (below) is small and bounded.
- **Doesn't foreclose Option A.** If live-edit-from-cloud becomes a real
  requirement later, this staging-based flow still exists as the fallback
  for the common case, and Option A can be scoped as its own project with
  a working baseline to compare against.

## 4. Follow-up scoping: when does sync trigger?

Recommended default, to validate with product before implementation:

| Trigger | Behavior | Notes |
|---|---|---|
| **On mount** | Pull vault from remote to staging before exposing the mount point. | Blocking — user waits for the pull. Show progress via the existing `sync-cli` JSONL event stream (`started`/`completed`) rather than a silent hang. |
| **On unmount** | Push staging back to remote. | Also blocking, same reasoning. This is the point that must not be skippable — an unmount that drops pending local changes is a data-loss bug, not a UX inconvenience. |
| **Periodic, while mounted** | Push on an interval (e.g. every N minutes) so a crash or forced unmount between the last push and now loses at most N minutes of work. | Needs a debounce so a burst of writes doesn't trigger overlapping pushes; reuse `sync-cli`'s existing job-status mechanism to know when one push is still in flight. |
| **Manual** | Expose an explicit "sync now" action in the UI. | Cheap to add given the periodic mechanism already exists; useful before a user walks away from the machine. |

Recommendation: implement **on-mount + on-unmount** first (minimum viable,
matches the "sync then work offline" framing from the issue), add
periodic + manual once the flow is proven.

## 5. Follow-up scoping: conflict handling

Because sync is not live, the vault can diverge in two ways: another
device pushes to the remote while this one has the vault mounted, or this
staging folder is mounted twice (shouldn't happen, but worth guarding).

Recommended approach:

- **On mount**, compare the remote's vault state against a locally-stored
  marker (e.g. the remote revision/version or a content hash captured at
  last successful push) before pulling. If the remote has moved since our
  last known state, warn before overwriting the local staging copy —
  don't silently pull over a local copy that might itself have unpushed
  changes.
- **On unmount/push**, use the same marker check in reverse: if the
  remote changed since this mount session started, the naive push would
  silently clobber someone else's changes. Fail the push and require an
  explicit resolution rather than last-write-wins — data loss from a
  silent overwrite is worse than a blocked sync the user has to act on.
- **Scope for v1: single active mount, no true merge.** Don't attempt
  file-level diff/merge across devices in the first version — vault
  contents are encrypted, so a generic diff can't be filename- or
  content-aware anyway. Detect-and-block is enough to prevent silent data
  loss; real conflict resolution (if ever needed) is its own project.
- Concretely, this likely reuses `sync-core`'s existing `about`/`list`
  primitives to fingerprint remote state — needs a short technical spike
  to confirm what metadata librclone actually exposes for this (mtime?
  hash? revision?) before finalizing the marker format.

## 6. Non-goals for this phase

- No true live mount (that's Option A, not pursued now).
- No multi-device concurrent-edit merge — detect-and-block only (§5).
- No change to `nfs_fs.rs`, `vault_mount.rs`, or any vault crypto code.

## 7. What would change this decision

A confirmed product requirement for editing large files (bigger than
comfortable local disk headroom, or workflows like video editing) directly
from cloud without a full local copy first. If that surfaces, re-open
Option A as its own scoped project — this document's reasoning doesn't
apply to that case.
