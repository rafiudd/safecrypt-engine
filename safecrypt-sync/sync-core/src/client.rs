use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::Value;

use crate::error::{RcloneError, RpcErrorBody};
use crate::ffi;

/// Only one `RcloneClient` may be alive per process — `RcloneInitialize`/
/// `RcloneFinalize` are global C calls, not per-instance.
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Safe wrapper over `librclone`'s C ABI. Initializes the Go rclone engine
/// on construction and tears it down on drop.
pub struct RcloneClient {
    _private: (),
}

impl RcloneClient {
    /// Initializes `librclone`. Fails if a client is already alive in this
    /// process.
    pub fn new() -> Result<Self, RcloneError> {
        INITIALIZED
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| RcloneError::AlreadyInitialized)?;

        unsafe { ffi::RcloneInitialize() };
        Ok(Self { _private: () })
    }

    /// Calls an rclone RPC method (e.g. `"sync/copy"`, `"operations/about"`)
    /// with a JSON params object, matching rclone's [remote control
    /// API](https://rclone.org/rc/). Returns the parsed JSON result, or an
    /// error if the call failed or returned malformed JSON.
    pub fn rpc(&self, method: &str, input: &Value) -> Result<Value, RcloneError> {
        let method_c = CString::new(method).expect("RPC method has no interior NUL");
        let input_c = CString::new(input.to_string()).expect("RPC input JSON has no interior NUL");

        let (body, status) = unsafe {
            let result = ffi::RcloneRPC(method_c.as_ptr(), input_c.as_ptr());
            let body = CStr::from_ptr(result.output).to_string_lossy().into_owned();
            ffi::RcloneFreeString(result.output);
            (body, result.status)
        };

        let parsed: Result<Value, _> = serde_json::from_str(&body);

        if !(200..300).contains(&status) {
            let error_body = match &parsed {
                Ok(v) => RpcErrorBody::Json(v.clone()),
                Err(_) => RpcErrorBody::Raw(body),
            };
            return Err(RcloneError::Rpc {
                method: method.to_string(),
                status,
                body: error_body,
            });
        }

        parsed.map_err(|source| RcloneError::InvalidResponse {
            method: method.to_string(),
            source,
        })
    }
}

impl Drop for RcloneClient {
    fn drop(&mut self) {
        unsafe { ffi::RcloneFinalize() };
        INITIALIZED.store(false, Ordering::SeqCst);
    }
}