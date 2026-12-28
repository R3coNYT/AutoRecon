fn main() {
    println!("cargo:rerun-if-changed=../../core/VERSION");
    // Address and checksum of the engine, for a release (see setup.rs)
    println!("cargo:rerun-if-env-changed=AUTORECON_ENGINE_URL");
    println!("cargo:rerun-if-env-changed=AUTORECON_ENGINE_SHA256");
    tauri_build::build()
}
