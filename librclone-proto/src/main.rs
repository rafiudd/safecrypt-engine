use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};

#[repr(C)]
struct RcloneRpcResult {
    output: *mut c_char,
    status: c_int,
}

unsafe extern "C" {
    fn RcloneInitialize();
    fn RcloneFinalize();
    fn RcloneRPC(method: *const c_char, input: *const c_char) -> RcloneRpcResult;
    fn RcloneFreeString(s: *mut c_char);
}

fn rpc(method: &str, input: &str) -> (String, i32) {
    let method_c = CString::new(method).unwrap();
    let input_c = CString::new(input).unwrap();
    unsafe {
        let result = RcloneRPC(method_c.as_ptr(), input_c.as_ptr());
        let output = CStr::from_ptr(result.output).to_string_lossy().into_owned();
        let status = result.status;
        RcloneFreeString(result.output);
        (output, status)
    }
}

fn main() {
    unsafe { RcloneInitialize(); }

    println!("=== core/version ===");
    let (out, status) = rpc("core/version", "{}");
    println!("status={status}\n{out}\n");

    // Prove actual data movement through the Go sync engine — local-to-local
    // copy needs no cloud credentials, so it validates the FFI bridge +
    // rclone's sync/copy path end-to-end without any external dependency.
    let src = std::env::temp_dir().join("librclone_proto_src");
    let dst = std::env::temp_dir().join("librclone_proto_dst");
    std::fs::create_dir_all(&src).unwrap();
    let _ = std::fs::remove_dir_all(&dst);
    std::fs::write(src.join("hello.txt"), b"hello from rust via librclone\n").unwrap();

    println!("=== sync/copy {} -> {} ===", src.display(), dst.display());
    let req = format!(
        r#"{{"srcFs":"{}","dstFs":"{}"}}"#,
        src.display(),
        dst.display()
    );
    let (out, status) = rpc("sync/copy", &req);
    println!("status={status}\n{out}\n");

    let copied = dst.join("hello.txt");
    match std::fs::read_to_string(&copied) {
        Ok(content) => println!("✅ verified: {} contains: {}", copied.display(), content.trim()),
        Err(e) => println!("❌ copy verification failed: {e}"),
    }

    unsafe { RcloneFinalize(); }
}
