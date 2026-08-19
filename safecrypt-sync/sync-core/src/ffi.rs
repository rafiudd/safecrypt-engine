//! Raw `extern "C"` bindings to `librclone`'s four exported functions.
//!
//! Matches `librclone.go`'s C shim exactly. Nothing outside
//! [`crate::client`] should call these directly — [`crate::client::RcloneClient`]
//! is the safe wrapper every other module uses.

use std::os::raw::{c_char, c_int};

#[repr(C)]
pub(crate) struct RcloneRpcResult {
    pub output: *mut c_char,
    pub status: c_int,
}

unsafe extern "C" {
    pub(crate) fn RcloneInitialize();
    pub(crate) fn RcloneFinalize();
    pub(crate) fn RcloneRPC(method: *const c_char, input: *const c_char) -> RcloneRpcResult;
    pub(crate) fn RcloneFreeString(s: *mut c_char);
}