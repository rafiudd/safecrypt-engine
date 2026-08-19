//! Sync engine core: safe `librclone` FFI bindings, remote inspection, and
//! backup/sync transfers with progress reporting.
//!
//! Decoupled from any UI or CLI framework (requirements §NFR1) so it can be
//! consumed directly by a Rust UI, or driven by `sync-cli`'s thin JSONL
//! wrapper.

mod client;
mod ffi;

pub mod crypto;
pub mod error;
pub mod progress;
pub mod remotes;
pub mod transfer;

pub use client::RcloneClient;
pub use error::RcloneError;
pub use progress::{JobId, ProgressEvent};