//! Which content cipher a given file uses. Not embedded in the file's
//! own bytes (a single guessed tag byte would have a real, if small,
//! chance of colliding with legitimate ciphertext/nonce bytes across a
//! whole vault) — instead it's the on-disk file's *extension*, decided
//! once at creation and never ambiguous to detect: `.c9r`/`.c9s` (legacy,
//! Cryptomator-compatible) vs. `.c9g`/`.c9gs` (AES-256-GCM). See
//! `stream_gcm.rs`'s module doc for why GCM exists as a second cipher
//! rather than a replacement.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    /// AES-256-CTR + HMAC-SHA256, Cryptomator's own on-disk format.
    CtrHmacSha256,
    /// AES-256-GCM (aws-lc-rs) — not Cryptomator-compatible, ~2-3x faster
    /// on this project's benchmarks (see docs/CBFS_MOUNT_PERFORMANCE.md).
    Aes256Gcm,
}

impl CipherSuite {
    /// New files default to this — GCM, unless the caller has a specific
    /// reason to request the legacy suite (e.g. explicit
    /// Cryptomator-interop tooling like `main.rs`'s `convert` command).
    pub const DEFAULT: CipherSuite = CipherSuite::Aes256Gcm;

    pub fn full_name_extension(self) -> &'static str {
        match self {
            CipherSuite::CtrHmacSha256 => "c9r",
            CipherSuite::Aes256Gcm => "c9g",
        }
    }

    pub fn shortened_extension(self) -> &'static str {
        match self {
            CipherSuite::CtrHmacSha256 => "c9s",
            CipherSuite::Aes256Gcm => "c9gs",
        }
    }

    /// Identify a suite from an on-disk file's extension. `None` if the
    /// extension isn't a file-entry extension at all (e.g. a directory).
    pub fn from_extension(ext: &str) -> Option<(CipherSuite, bool /* is_shortened */)> {
        match ext.to_ascii_lowercase().as_str() {
            "c9r" => Some((CipherSuite::CtrHmacSha256, false)),
            "c9s" => Some((CipherSuite::CtrHmacSha256, true)),
            "c9g" => Some((CipherSuite::Aes256Gcm, false)),
            "c9gs" => Some((CipherSuite::Aes256Gcm, true)),
            _ => None,
        }
    }

    /// Stable identifier used on the wire between the GUI and the mount
    /// binaries (`--cipher` CLI flag) and persisted in the vault registry —
    /// unlike `full_name_extension`, this never changes meaning even if the
    /// on-disk extension scheme does.
    pub fn cli_value(self) -> &'static str {
        match self {
            CipherSuite::CtrHmacSha256 => "ctr",
            CipherSuite::Aes256Gcm => "gcm",
        }
    }

    /// Parses `cli_value`'s output. Unknown/empty input falls back to
    /// `DEFAULT` rather than erroring, so an empty/legacy registry entry
    /// (no cipher_suite recorded yet) behaves the same as before this
    /// setting existed.
    pub fn from_cli_value(value: &str) -> CipherSuite {
        match value {
            "ctr" => CipherSuite::CtrHmacSha256,
            _ => CipherSuite::DEFAULT,
        }
    }

    /// Human-readable label for GUI pickers.
    pub fn label(self) -> &'static str {
        match self {
            CipherSuite::CtrHmacSha256 => "AES-256-CTR + HMAC-SHA256",
            CipherSuite::Aes256Gcm => "AES-256-GCM",
        }
    }
}
