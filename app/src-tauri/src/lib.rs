//! Shell of the AutoRecon app. The interface can only call the commands listed in run().

pub mod engine;
pub mod process;
pub mod results;
pub mod scan;

use engine::{Engine, State as EngineState};
use scan::Scan;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tauri::ipc::Channel;
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScanRequest {
    client: String,
    target: String,
    nmap_mode: String,
    nmap_args: String,
    options: BTreeMap<String, bool>,
}

/// Run file or process work away from the interface thread.
async fn background<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work).await.map_err(|e| e.to_string())
}

#[tauri::command]
fn engine_status(engine: State<Engine>) -> engine::Status {
    engine.status()
}

#[tauri::command]
async fn list_results(engine: State<'_, Engine>) -> Result<results::Listing, String> {
    let folder = engine.results();
    background(move || results::list(&folder)).await
}

#[tauri::command]
async fn read_report(engine: State<'_, Engine>, id: String) -> Result<results::Report, String> {
    let folder = engine.results();
    background(move || results::read(&folder, &id)).await?
}

/// Open the folder of a scan, or one of its files.
#[tauri::command]
async fn open_item(engine: State<'_, Engine>, id: String, file: Option<String>) -> Result<(), String> {
    let folder = engine.results();
    background(move || {
        let path = results::resolve(&folder, &id, file.as_deref())?;
        if file.is_none() || results::safe_to_open(&path) {
            tauri_plugin_opener::open_path(&path, None::<&str>)
        } else {
            tauri_plugin_opener::reveal_item_in_dir(&path)
        }
        .map_err(|e| format!("Could not open it: {e}"))
    })
    .await?
}

#[tauri::command]
async fn start_scan(engine: State<'_, Engine>, scan: State<'_, Scan>, request: ScanRequest) -> Result<(), String> {
    let status = engine.status();
    if !status.can_scan {
        return Err(match status.state {
            EngineState::Newer => "The engine is newer than this app. Update the app to scan.",
            EngineState::Outdated => "The engine must be updated before scanning.",
            _ => "The engine is not fully installed.",
        }
        .into());
    }
    let mut request = serde_json::to_value(request).map_err(|e| e.to_string())?;
    request["action"] = json!("scan");
    let (scan, mut bridge) = (scan.inner().clone(), engine.bridge());
    background(move || scan.start(&mut bridge, &request)).await?
}

#[tauri::command]
fn watch_scan(scan: State<Scan>, channel: Channel<Value>) {
    scan.watch(Box::new(move |event| {
        let _ = channel.send(event.clone());
    }));
}

#[tauri::command]
fn stop_scan(scan: State<Scan>) {
    scan.stop();
}

/// Called once the user confirmed that closing stops the scan.
#[tauri::command]
async fn quit(app: AppHandle, scan: State<'_, Scan>) -> Result<(), String> {
    let scan = scan.inner().clone();
    background(move || scan.stop_and_wait()).await?;
    app.exit(0);
    Ok(())
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .manage(Engine::locate())
        .manage(Scan::default())
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.state::<Scan>().is_running() {
                    api.prevent_close();
                    let _ = window.emit("close-requested", ());
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            engine_status,
            list_results,
            read_report,
            open_item,
            start_scan,
            watch_scan,
            stop_scan,
            quit
        ])
        .run(tauri::generate_context!())
        .expect("the window could not be created");
}
