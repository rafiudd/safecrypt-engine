fn main() {
    // `sync-core`'s build.rs already emits `rustc-link-lib`/`rustc-link-search`
    // for `librclone`, which Cargo propagates to this binary's final link
    // step. `rustc-link-arg` (used there for the dylib's rpath) does *not*
    // propagate across crates, so this binary needs its own rpath pointing
    // at where `sync-core` keeps `librclone.dylib`.
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let sync_core_dir = std::path::Path::new(&dir)
        .parent()
        .expect("sync-cli has a parent directory")
        .join("sync-core");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{}", sync_core_dir.display());
    println!("cargo:rerun-if-changed=build.rs");
}
