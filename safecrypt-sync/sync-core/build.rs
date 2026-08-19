fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-lib=dylib=rclone");

    if cfg!(target_os = "windows") {
        // Windows has no rpath equivalent — copy rclone.dll next to the
        // final binary so the OS loader finds it (the exe's own
        // directory is always first in the DLL search order). OUT_DIR is
        // target/<profile>/build/sync-core-<hash>/out; three levels up
        // is target/<profile>, where cargo puts the built binaries.
        let out_dir = std::env::var("OUT_DIR").unwrap();
        if let Some(target_dir) = std::path::Path::new(&out_dir).ancestors().nth(3) {
            let dll_src = std::path::Path::new(&dir).join("rclone.dll");
            if dll_src.exists() {
                let _ = std::fs::copy(&dll_src, target_dir.join("rclone.dll"));
            }
        }
    } else {
        // Embed an rpath so the built binary finds librclone.dylib at
        // runtime without needing DYLD_LIBRARY_PATH set.
        println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
    }

    println!("cargo:rerun-if-changed=librclone.dylib");
    println!("cargo:rerun-if-changed=rclone.dll");
}