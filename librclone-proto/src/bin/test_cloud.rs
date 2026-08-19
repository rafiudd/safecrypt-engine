use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};

#[repr(C)]
struct RcloneRpcResult { output: *mut c_char, status: c_int }

unsafe extern "C" {
    fn RcloneInitialize();
    fn RcloneFinalize();
    fn RcloneRPC(method: *const c_char, input: *const c_char) -> RcloneRpcResult;
    fn RcloneFreeString(s: *mut c_char);
}

fn rpc(method: &str, input: &str) -> (String, i32) {
    let m = CString::new(method).unwrap();
    let i = CString::new(input).unwrap();
    unsafe {
        let r = RcloneRPC(m.as_ptr(), i.as_ptr());
        let out = CStr::from_ptr(r.output).to_string_lossy().into_owned();
        RcloneFreeString(r.output);
        (out, r.status)
    }
}

fn main() {
    unsafe { RcloneInitialize(); }

    for remote in ["mydropbox", "myvault", "myvault_fhilgers"] {
        println!("=== operations/about {remote}: (read-only) ===");
        let req = format!(r#"{{"fs":"{remote}:"}}"#);
        let (out, status) = rpc("operations/about", &req);
        println!("status={status}\n{out}\n");
    }

    unsafe { RcloneFinalize(); }
}
