fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-lib=dylib=rclone");
    // Embed an rpath so the built binary finds librclone.dylib at runtime
    // without needing DYLD_LIBRARY_PATH set — fine for this prototype since
    // the dylib lives right next to the binary's source dir.
    println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
}
