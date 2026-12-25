fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|arch| arch == "wasm32") {
        // wasm-ld runs every constructor again on each call into the module
        // unless __wasm_call_ctors is exported. src/wasm.rs then runs it once.
        println!("cargo::rustc-cdylib-link-arg=--export=__wasm_call_ctors");
    }
}
