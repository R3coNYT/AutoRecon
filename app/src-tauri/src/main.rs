#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use autorecon_desktop::{admin, engine::Engine, run};
use std::process::exit;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        // For the uninstallers. 10: nothing else uses the engine
        ["--leave-engine"] => exit(if Engine::locate().leave() { 10 } else { 0 }),
        ["--remove-engine"] => exit(if Engine::locate().remove().is_ok() { 0 } else { 1 }),
        ["--after", process] => {
            if let Ok(process) = process.parse() {
                admin::wait_for(process);
            }
        }
        _ => {}
    }
    run()
}
