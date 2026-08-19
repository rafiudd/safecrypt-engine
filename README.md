# SafeCrypt Engine

The core of DataLocker SafeCrypt: it mounts vaults, and owns every SafeConsole
interaction. One Rust crate, one binary, two platforms — the GUIs on macOS and
Windows are front ends that shell out to it, so anything they can do, this can
do from a terminal.

The GUIs live in their own repositories. This one is the engine alone.

## Building

```bash
./build.sh
```

Picks the mount interceptor for the host — NFS on macOS, Dokan on Windows —
and stages what the binary needs beside it. Use it rather than a bare
`cargo build`: on macOS the aws-lc FIPS build produces a *dynamic* libcrypto,
links it as `@rpath/…` and emits no `LC_RPATH`, so an unstaged binary exits
with "Library not loaded" and nothing else to go on.

```bash
cargo build --release --features nfs-mount   --bin SafeCrypt   # macOS
cargo build --release --features dokan-mount --bin SafeCrypt   # Windows
```

Requires Go and CMake, which aws-lc's FIPS build shells out to.

### Signing (macOS)

Secrets live in the data-protection keychain, which is reachable only by a
process whose signature carries a `keychain-access-groups` entitlement. An
ad-hoc build cannot use it and falls back to the file-based keychain, where
every run raises a permission dialog — and, because it creates its own profile
key there, a vault made by a signed build will not open under an ad-hoc one.
See `src/safeconsole/keychain.rs`.

## Running

```
SafeCrypt <subcommand> [flags]                    # management
SafeCrypt --vault <path> --mount <point> [flags]  # mount (no subcommand)
```

With no recognised subcommand the arguments fall through to the mount parser,
so `--vault`/`--mount` is effectively the default command.

| Subcommand | What it does |
|---|---|
| `list` | Every vault this machine knows about |
| `info` | One vault's details |
| `status` | SafeConsole registration state |
| `policy` | The server's password policy |
| `discover` | Probe a SafeConsole server |
| `register` | Register a device with SafeConsole |
| `doctor` | Check what mounting needs, and report what is missing |
| `backup` / `restore` | Export and import a vault's security token |
| `change-password` | Change a vault password |
| `password-reset` | Redeem a SafeConsole recovery code |
| `remove` | Drop a vault from the registry |
| `qr-code` | Render a TOTP enrolment barcode, offline |
| `totp-verify` | Check a TOTP code (macOS) |

Every command that prompts for a password also accepts one on stdin —
`--stdin-raw-password`, `--stdin-passwords`, `--stdin-password` — which is how
the GUIs drive it.

## What a vault looks like

Two content ciphers coexist inside one vault, chosen per file by extension:
`.c9g`/`.c9gs` are AES-256-GCM, `.c9r`/`.c9s` are AES-256-CTR + HMAC-SHA256.
New files are GCM. Filenames and directory paths are AES-256-SIV in both.
Nothing rewrites existing files, so mixed directories are normal.

`vault.scm`'s `cipherCombo` does **not** select the content cipher — it is
always `SIV_CTRMAC` and describes the filename layer. Branch on the extension.

Two password derivations also exist, and a vault records neither: this engine
feeds scrypt `hex(SHA-256(password))`, while vaults written by older iOS builds
feed it the password as typed. Opening probes both and remembers which worked,
so a correct password is never reported as wrong.

## Where things are kept

| | macOS | Windows |
|---|---|---|
| Vault registry | `~/Library/Application Support/DataLocker/SafeCrypt/vaults.plist` | Registry, `HKCU\Software\DataLocker\SafeCrypt` |
| Secret wrapping | One profile key in the keychain; ciphertext in the plist | DPAPI; ciphertext in the registry |
| Mounting | System NFS client — no kernel extension, no admin rights | Dokan |

Key material is mirrored into the registry and the vault's own `mk.scm` /
`vault.scm` are then deleted, so the registry copy becomes the only one. Set
`SAFECRYPT_KEEP_KEY_FILES=1` to keep them — needed when the files themselves
are the deliverable, such as handing a vault to another client.

## Tests

```bash
cargo test --release --lib
```
