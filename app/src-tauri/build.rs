fn main() {
    println!("cargo:rerun-if-changed=../../core/VERSION");
    tauri_build::build()
}
