fn main() {
    // The service runs as SYSTEM and the UI as whoever signs in. The DLLs the programs import
    // (kernel32, fltlib, wintrust, newdev, ...) are all Windows' own, so the loader is told to
    // find them in System32 alone (LOAD_LIBRARY_SEARCH_SYSTEM32). Otherwise a DLL missing from
    // System32, or one not on the KnownDLLs list, would be looked for in the folders of PATH too,
    // where a writable folder lets anyone plant a DLL for SYSTEM to load. The C runtime is linked
    // statically (.cargo/config.toml), so no runtime DLL is expected beside the programs.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
