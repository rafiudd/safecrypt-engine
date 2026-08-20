# sync-tauri: welcome screen + cloud provider scoping

Status: reference material already provided (nc-iOS welcome screen
screenshot, provider icon row), ready to implement. This plan covers two
related tasks from the same issue thread:

- **Task 1** — new welcome screen in `sync-tauri/ui/`, styled after the
  nc-iOS reference.
- **Task 2** — narrow the "Add Remote" provider list in
  `REMOTE_TYPE_FIELDS` to the providers actually shown on that welcome
  screen's "Works with your cloud storage" row.

Both live in the same file, `safecrypt-sync/sync-tauri/ui/index.html`
(currently 988 lines, no separate JS/CSS files, no framework — plain
HTML/CSS/vanilla JS with a tab-based step UI). Everything below is scoped
against that file as it exists today.

## 1. Current state (baseline)

- The UI is a single `index.html` with a sidebar of five step-tabs
  (`Create Vault` → `Mount` → `Remotes` → `Transfer` → `Explorer`), driven
  by `.step-tab` / `.step-panel` show/hide logic (`showStep()`,
  around line 342).
- Step 1 (`data-step="1"`, line 183) is `Create Vault` and is the first
  thing the user sees today — no welcome/landing screen exists yet.
  `step-tab`/`step-panel` elements are static HTML, toggled by
  `data-step` attribute matching; adding a new first screen means adding
  a new tab+panel pair and adjusting default active state and any
  index-based logic that assumes step 1 is `Create Vault`.
- Step 3 (`Remotes`, line 221) has the "Add Remote" form with a
  `<datalist id="remoteTypePresets">` (line 235-244) offering 8 types —
  `local, sftp, s3, webdav, ftp, dropbox, drive, onedrive` — and a parallel
  `REMOTE_TYPE_FIELDS` JS object (line 398-428) that drives which
  parameter input rows get auto-generated per type
  (`applyRemoteTypePreset()`, line 467).
- CSS uses custom properties under `:root` (line 7-19) for a blue Windows-
  Fluent-style accent theme — the welcome screen's red gradient will need
  its own local styling, not the shared accent, since the rest of the app
  should keep its current palette.

## 2. Task 1 — Welcome screen

### 2.1 Open item to confirm before implementing

The provider icon row and exact CTA copy are known from the issue text,
but the precise assets (which icon set, exact gradient stops, font
sizing) come from the linked screenshot images, which aren't machine-
readable from this repo. Confirm against the actual screenshot (issue
attachments `d12650d4…` and `54ab58fe…`) before pixel-matching — the
structure below is implementable now, the exact visual polish (gradient
color stops, icon SVGs) needs a final look at the image during
implementation.

### 2.2 Where it goes

Add as a new first step, before `Create Vault`:

- New `step-tab` is **not** needed in the sidebar — the reference is a
  one-time landing/choice screen (pick MySafeConsole vs SafeConsole), not
  a persistent tab a user revisits like the other five. Two reasonable
  approaches:
  - **(a)** A standalone overlay/screen shown on load, dismissed once the
    user picks a path or dismisses it, then the existing 5-tab UI
    underneath is revealed as today. Simplest to bolt on without
    disturbing the existing `step-tab`/`data-step` numbering.
  - **(b)** A real `data-step="0"` panel wired into the existing tab
    system, with its own sidebar entry or no sidebar entry (hidden tab,
    reachable only via the flow, not clickable directly).
  - Recommendation: **(a)**. It matches how the reference behaves (a
    welcome/onboarding screen, not a navigable section) and avoids
    renumbering every other `data-step` value and the `showStep()`/
    `step-next`/`data-goto` logic that assumes steps `1..5`.

### 2.3 Structure (matching the reference layout)

```
┌─────────────────────────────────────┐
│ ⚙                SafeCrypt        👤 │   ← header: settings (left),
│                                       │     app name (center), profile (right)
│         (red → white/grey            │
│          gradient background)        │
│                                       │
│   ┌─────────────────────────────┐   │
│   │ MySafeConsole                 │   │   ← rounded card, thin red
│   │ Sign In or Create Account     │   │     border, white bg
│   │ Learn more about MySafeConsole│   │
│   └─────────────────────────────┘   │
│                                       │
│   ┌─────────────────────────────┐   │
│   │ SafeConsole                   │   │
│   │ Register to your SafeConsole  │   │
│   │ server                        │   │
│   │ Learn more about SafeConsole  │   │
│   └─────────────────────────────┘   │
│                                       │
│      Works with your cloud storage   │
│      [icon] [icon] [icon] [icon] …   │   ← see Task 2 for final set
└─────────────────────────────────────┘
```

Concrete plan:

- New `<section id="welcomeScreen">` block, placed before `.app-layout`
  in the DOM, `position: fixed`/full-viewport overlay (or simply the only
  visible thing until dismissed) with its own scoped CSS block (gradient
  background, card styles) so it doesn't leak into the existing Fluent
  theme.
- Header row: 3-column flex (`justify-content: space-between`), gear icon
  button left, `"SafeCrypt"` title centered, profile icon button right.
  Both icons can be inert placeholders for now (no settings/profile
  screens exist yet) — wire `console.log`/no-op click handlers, not dead
  links, so review doesn't flag them as broken buttons.
- Two CTA cards: reuse the existing `fieldset`/card visual language
  (border-radius, shadow) but override border to a thin red
  (`--welcome-accent: #c0392b`-ish, exact value from screenshot) and
  white background per the reference. Each card: bold red action line
  ("Sign In or Create Account" / "Register to your SafeConsole server")
  + small "Learn more about …" link underneath.
  - **Functional scope for this task**: these are visual/navigational
    entry points, not full auth flows. MySafeConsole and SafeConsole
    sign-in/registration are out of scope here (no existing SafeConsole
    integration in `sync-tauri`/`sync-core` today) — clicking them can
    dismiss the welcome screen and fall through to the existing step UI,
    or show a "coming soon" state. Confirm with Kean which is expected
    before wiring click behavior; don't build a fake auth flow.
- "Works with your cloud storage" footer: small centered label + a
  horizontal row of provider icons — this row should visually reflect
  whatever provider set Task 2 settles on, so implement it after (or
  alongside) Task 2 rather than independently, to avoid advertising a
  provider the Add Remote form doesn't prioritize.
- Dismissal: any click on a CTA (or an explicit "Skip"/"×" if the
  reference has one — check the screenshot) hides `#welcomeScreen` and
  reveals `.app-layout`, which today is presumably always visible — will
  need `.app-layout { display: none }` initially and toggled on
  dismissal.

### 2.4 Non-goals

- No real MySafeConsole/SafeConsole auth implementation (separate,
  larger task — needs broker/server integration per
  `docs/VAULT_CREATE_MOUNT_SYNC_POC_PLAN.md` §3's note that the broker-
  backed multi-device system is intentionally out of scope for POC work
  so far).
- No settings or profile screens behind the gear/profile icons yet.

## 3. Task 2 — Narrow provider list to the scoped set

### 3.1 Confirm the exact provider list

The issue references a specific icon row image (`54ab58fe…`) read
left-to-right, but the exact provider names in that row need confirming
against the image at implementation time — don't guess-map icons to
names from description alone, since a wrong mapping here silently
mis-scopes the Add Remote UI. Cross-check against rclone's supported
backend list so whatever's picked has a matching `REMOTE_TYPE_FIELDS`
entry (or one gets added if the reference includes a provider not
currently in the map, e.g. Box, iCloud, or a generic WebDAV-based one).

Today's full set for reference: `local, sftp, s3, webdav, ftp, dropbox,
drive, onedrive`.

### 3.2 What "narrow/prioritize" means concretely

Two changes, both scoped to `index.html`:

1. **`<datalist id="remoteTypePresets">` (line 235-244)** — reorder so
   the scoped providers appear first (datalists render in document
   order, and typing filters, so order mainly affects the case where a
   user opens the native suggestion list without typing). Remove entries
   not in the scoped set, or keep them but move to the end — decide based
   on whether "cli sync engine only supports those cloud services" (Kean's
   quote) means the others should be fully hidden, or just deprioritized.
   Recommendation: since Kean's framing is "start by only supporting
   those", **remove the non-scoped presets from the datalist** rather than
   just reordering — the free-text `<input>` still accepts any type
   string, so a user isn't blocked from configuring an unlisted remote by
   hand (e.g. `local` for the existing local-to-local backup/restore POC
   flow, which must not be dropped since it's the only path
   `smoke_test.sh` and the existing POC docs exercise) — just not
   suggested.
2. **`REMOTE_TYPE_FIELDS` (line 398-428)** — no functional need to remove
   entries for unscoped types (the object is just a lookup used by
   `applyRemoteTypePreset()` when a recognized type is entered — leaving
   extra entries is harmless dead weight, not a bug). But for
   consistency with "prioritize", reorder the object's keys to match the
   scoped list's order first (JS object key order is preserve-on-insert
   for string keys, though nothing currently iterates this object's keys
   directly for display, so this is cosmetic/for-maintainers rather than
   user-visible).
3. Keep `local` available regardless of what's in the screenshot's cloud
   row — it's not a "cloud storage" provider so it's reasonably absent
   from an iOS "Works with your cloud storage" row, but it's load-bearing
   for the existing local-to-local flow already proven end-to-end
   (`docs/VAULT_CREATE_MOUNT_SYNC_POC_PLAN.md`).

### 3.3 Non-goals

- No change to `sync-core`'s actual rclone backend wiring — this is a UI
  preset/prioritization change only, not restricting which backends
  `librclone` itself supports. A user typing an unlisted type by hand
  still works exactly as before.
- No change to `REMOTE_TYPE_FIELDS`' per-provider parameter definitions
  (host/user/pass/token fields etc.) — only which entries are
  surfaced/ordered.

## 4. Suggested implementation order

1. Confirm exact provider list from the screenshot (blocks both the
   welcome screen's icon row and the datalist/`REMOTE_TYPE_FIELDS`
   reorder — do this first).
2. Task 2 (provider scoping) — small, self-contained, testable by hand
   (open Add Remote, confirm dropdown suggestions).
3. Task 1 (welcome screen) — larger, references the now-settled provider
   set for its icon row.

## 5. Acceptance criteria

- Welcome screen renders on load in `sync-tauri`, matches the reference
  layout (header, gradient, two CTA cards, cloud-provider row), and
  dismisses into the existing step UI without breaking the existing
  `Create Vault → Mount → Remotes → Transfer → Explorer` flow.
- Add Remote's type suggestions (datalist) show the scoped provider set
  first/only, `local` remains available, and manually typing any
  rclone-supported type string still works (no functional restriction,
  UI-only prioritization).
