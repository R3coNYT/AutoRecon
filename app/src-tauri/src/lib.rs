//! Shell of the AutoRecon app. The interface can only call the commands listed in run().

pub mod admin;
pub mod engine;
pub mod process;
pub mod query;
pub mod results;
pub mod scan;
pub mod setup;

use engine::{Engine, State as EngineState};
use scan::Scan;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use setup::{Setup, Sources};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;
use tauri::ipc::Channel;
use tauri::window::{ProgressBarState, ProgressBarStatus};
use tauri::{AppHandle, Emitter, Manager, State, UserAttentionType, WindowEvent};
use tauri_plugin_dialog::DialogExt;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScanRequest {
    client: String,
    target: String,
    nmap_mode: String,
    nmap_args: String,
    options: BTreeMap<String, bool>,
    /// Finish the interrupted scan of this target. The engine then takes the options from its report.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    resume: bool,
}

/// An account to test with. `kind`: password, cookie or token. The engine keeps the secret: it never comes back, and
/// None leaves it as it is.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    url: String,
    login: String,
    kind: String,
    password: Option<String>,
}

/// What was agreed for a target (see core/scope.py).
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Scope {
    targets: Vec<String>,
    credentials: Vec<Credential>,
    technologies: Vec<String>,
    out_of_scope: Vec<String>,
    rules: Vec<String>,
    forbidden: Vec<String>,
}

/// What someone thinks of a finding (see core/review.py). `version` and `against` are the scans on the screen.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    key: String,
    state: String,
    note: String,
    version: Option<String>,
    against: Option<String>,
}

/// What runs besides scans: a plugin, a map or the installation of a tool.
#[derive(Clone, Default)]
struct Job(Scan);

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum JobRequest {
    Plugin { id: String, values: BTreeMap<String, String> },
    Map { client: String, target: String, replace: bool },
    Install { tool: String },
}

/// Only what changes. An API key goes to the engine and never comes back.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SettingsChanges {
    #[serde(skip_serializing_if = "Option::is_none")]
    nmap_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nmap_args: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shodan_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ai: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ai_provider: Option<AiProvider>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openai_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    claude_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openai_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    claude_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum AiProvider {
    Openai,
    Claude,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum ImageKind {
    Logo,
    Sign,
}

/// Refuse to run an engine this app does not know.
fn ready(engine: &Engine) -> Result<(), String> {
    let status = engine.status();
    if status.can_scan {
        return Ok(());
    }
    Err(match status.state {
        EngineState::Newer => "The engine is newer than this app. Update the app first.",
        EngineState::Outdated => "The engine must be updated first.",
        _ => "The engine is not fully installed.",
    }
    .into())
}

async fn ask(engine: &Engine, request: Value) -> Result<Value, String> {
    ready(engine)?;
    let mut api = engine.api();
    background(move || query::ask(&mut api, &request, Duration::from_secs(120))).await?
}

/// Run file or process work away from the interface thread.
async fn background<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work).await.map_err(|e| e.to_string())
}

#[tauri::command]
fn engine_status(engine: State<Engine>) -> engine::Status {
    engine.status()
}

/// Install, repair or update the engine. Lasts until it ends. False if the user stopped it.
#[tauri::command]
async fn install_engine(
    engine: State<'_, Engine>,
    setup: State<'_, Setup>,
    scan: State<'_, Scan>,
    job: State<'_, Job>,
    channel: Channel<setup::Event>,
) -> Result<bool, setup::Failure> {
    if scan.is_running() || job.0.is_running() {
        return Err("Something is running. Wait for it to end, or stop it.".into());
    }
    let (engine, setup) = (engine.inner().clone(), setup.inner().clone());
    background(move || setup.run(&engine, &Sources::of_this_build(), &|event| drop(channel.send(event)))).await?
}

#[tauri::command]
fn stop_engine_install(setup: State<Setup>) {
    setup.stop();
}

#[tauri::command]
fn restart_as_admin(app: AppHandle, setup: State<Setup>, scan: State<Scan>, job: State<Job>) -> Result<(), String> {
    if setup.is_running() || scan.is_running() || job.0.is_running() {
        return Err("Something is running. Wait for it to end, or stop it.".into());
    }
    admin::restart()?;
    app.exit(0);
    Ok(())
}

#[tauri::command]
async fn list_results(engine: State<'_, Engine>) -> Result<results::Listing, String> {
    let folder = engine.results();
    background(move || results::list(&folder)).await
}

#[tauri::command]
async fn read_report(
    engine: State<'_, Engine>,
    id: String,
    version: Option<String>,
) -> Result<results::Report, String> {
    let folder = engine.results();
    background(move || results::read(&folder, &id, version.as_deref())).await?
}

/// The bytes of a file of a scan, for the viewer of the app.
#[tauri::command]
async fn read_file(
    engine: State<'_, Engine>,
    id: String,
    file: String,
    version: Option<String>,
) -> Result<tauri::ipc::Response, String> {
    let folder = engine.results();
    let content = background(move || results::read_file(&folder, &id, &file, version.as_deref())).await??;
    Ok(tauri::ipc::Response::new(content))
}

/// Copy a file of a scan where the user chooses. Returns false if they cancel.
#[tauri::command]
async fn save_copy(
    app: AppHandle,
    engine: State<'_, Engine>,
    id: String,
    file: String,
    version: Option<String>,
) -> Result<bool, String> {
    let folder = engine.results();
    let name = file.rsplit('/').next().unwrap_or(&file).to_string();
    let content = background(move || results::read_file(&folder, &id, &file, version.as_deref())).await??;
    let mut dialog = app.dialog().file().set_file_name(name);
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }
    let Some(chosen) = background(move || dialog.blocking_save_file()).await? else { return Ok(false) };
    let path = chosen.into_path().map_err(|e| e.to_string())?;
    background(move || std::fs::write(path, content))
        .await?
        .map_err(|e| format!("The copy could not be saved: {e}"))?;
    Ok(true)
}

/// Open a web address of a report in the browser of the user.
#[tauri::command]
async fn open_link(url: String) -> Result<(), String> {
    if !is_web(&url) {
        return Err("Only web addresses can be opened.".into());
    }
    background(move || tauri_plugin_opener::open_url(&url, None::<&str>))
        .await?
        .map_err(|e| format!("Could not open it: {e}"))
}

fn is_web(url: &str) -> bool {
    tauri::Url::parse(url).is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
}

/// The findings of a scan with the decisions about them, how to fix them, and what changed since another scan.
#[tauri::command]
async fn examine(
    engine: State<'_, Engine>,
    id: String,
    version: Option<String>,
    against: Option<String>,
) -> Result<Value, String> {
    ask(&engine, json!({ "action": "findings", "id": id, "version": version, "against": against })).await
}

/// Keep what the user decides about a finding, for this scan and the next ones.
#[tauri::command]
async fn decide(engine: State<'_, Engine>, id: String, decision: Decision) -> Result<Value, String> {
    let mut request = serde_json::to_value(decision).map_err(|e| e.to_string())?;
    request["action"] = json!("decide");
    request["id"] = json!(id);
    ask(&engine, request).await
}

#[tauri::command]
async fn count_findings(engine: State<'_, Engine>) -> Result<Value, String> {
    ask(&engine, json!({ "action": "countFindings" })).await
}

/// Make the PDF report, or bring it up to date with the decisions.
#[tauri::command]
async fn prepare_pdf(engine: State<'_, Engine>, id: String) -> Result<Value, String> {
    ask(&engine, json!({ "action": "reportPdf", "id": id })).await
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
    ready(&engine)?;
    let mut request = serde_json::to_value(request).map_err(|e| e.to_string())?;
    request["action"] = json!("scan");
    let (scan, mut bridge) = (scan.inner().clone(), engine.bridge());
    background(move || scan.start(&mut bridge, &request)).await?
}

#[tauri::command]
fn watch_scan(app: AppHandle, scan: State<Scan>, channel: Channel<Value>) {
    let target = Mutex::new(String::new());
    scan.watch(Box::new(move |event| {
        if let (Some(window), Ok(mut target)) = (app.get_webview_window("main"), target.lock()) {
            if let Some(name) = event["request"]["target"].as_str() {
                *target = name.into();
            }
            if let Some((title, running)) = announcement(event, &target) {
                // Nothing here may wait for the interface thread, which may be waiting for the scan
                let status = if running { ProgressBarStatus::Indeterminate } else { ProgressBarStatus::None };
                let _ = window.set_title(&title);
                let _ = window.set_progress_bar(ProgressBarState { status: Some(status), progress: None });
                if !running {
                    // Does nothing when the window is already in front
                    let _ = window.request_user_attention(Some(UserAttentionType::Informational));
                }
            }
        }
        let _ = channel.send(event.clone());
    }));
}

/// Title of the window when a scan starts or ends, and whether it is running.
fn announcement(event: &Value, target: &str) -> Option<(String, bool)> {
    let (text, running) = match (event["type"].as_str()?, event["state"].as_str()) {
        ("requested", _) => ("Scanning", true),
        ("finished", Some("completed")) => ("Scan completed:", false),
        ("finished", Some("cancelled")) => ("Scan stopped:", false),
        ("finished", Some("no_hosts")) => ("No host found:", false),
        ("finished", _) => ("Scan failed:", false),
        ("lost", _) => ("Scan ended:", false),
        _ => return None,
    };
    Some((format!("{text} {target} - AutoRecon"), running))
}

#[tauri::command]
fn stop_scan(scan: State<Scan>) {
    scan.stop();
}

#[tauri::command]
async fn start_job(engine: State<'_, Engine>, job: State<'_, Job>, request: JobRequest) -> Result<(), String> {
    ready(&engine)?;
    let request = serde_json::to_value(request).map_err(|e| e.to_string())?;
    let (job, mut bridge) = (job.0.clone(), engine.bridge());
    background(move || job.start(&mut bridge, &request)).await?
}

#[tauri::command]
fn watch_job(job: State<Job>, channel: Channel<Value>) {
    job.0.watch(Box::new(move |event| {
        let _ = channel.send(event.clone());
    }));
}

#[tauri::command]
fn stop_job(job: State<Job>) {
    job.0.stop();
}

#[tauri::command]
async fn read_settings(engine: State<'_, Engine>) -> Result<Value, String> {
    ask(&engine, json!({ "action": "settings" })).await
}

#[tauri::command]
async fn save_settings(engine: State<'_, Engine>, changes: SettingsChanges) -> Result<Value, String> {
    ask(&engine, json!({ "action": "saveSettings", "changes": changes })).await
}

/// The models of an AI. With a saved key, the engine asks the company that made it.
#[tauri::command]
async fn list_models(engine: State<'_, Engine>, provider: AiProvider) -> Result<Value, String> {
    ask(&engine, json!({ "action": "models", "provider": provider })).await
}

/// Let the user pick the logo or the signature of the reports. Returns null if they cancel.
#[tauri::command]
async fn choose_image(app: AppHandle, engine: State<'_, Engine>, kind: ImageKind) -> Result<Value, String> {
    ready(&engine)?;
    let mut dialog = app.dialog().file().add_filter("PNG or JPEG image", &["png", "jpg", "jpeg"]);
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }
    let Some(file) = background(move || dialog.blocking_pick_file()).await? else { return Ok(Value::Null) };
    let path = file.into_path().map_err(|e| e.to_string())?;
    let path = path.to_str().ok_or("The name of this file cannot be read.")?;
    ask(&engine, json!({ "action": "setImage", "kind": kind, "path": path })).await
}

#[tauri::command]
async fn list_scopes(engine: State<'_, Engine>) -> Result<Value, String> {
    ask(&engine, json!({ "action": "scopes" })).await
}

/// Save the scope of a target, or remove it when it is empty. Returns every scope.
#[tauri::command]
async fn save_scope(engine: State<'_, Engine>, client: String, target: String, scope: Scope) -> Result<Value, String> {
    ask(&engine, json!({ "action": "saveScope", "client": client, "target": target, "scope": scope })).await
}

/// Read a brief written by people.
#[tauri::command]
async fn parse_scope(engine: State<'_, Engine>, text: String) -> Result<Value, String> {
    ask(&engine, json!({ "action": "parseScope", "text": text })).await
}

#[tauri::command]
async fn list_tools(engine: State<'_, Engine>) -> Result<Value, String> {
    ask(&engine, json!({ "action": "tools" })).await
}

#[tauri::command]
async fn list_plugins(engine: State<'_, Engine>) -> Result<Value, String> {
    ask(&engine, json!({ "action": "plugins" })).await
}

#[tauri::command]
async fn list_maps(engine: State<'_, Engine>) -> Result<Value, String> {
    ask(&engine, json!({ "action": "maps" })).await
}

#[tauri::command]
async fn attach_map(engine: State<'_, Engine>, map: String, report: String) -> Result<Value, String> {
    ask(&engine, json!({ "action": "attachMap", "map": map, "report": report })).await
}

/// Open the page of a map in the browser. It runs scripts, so it never opens inside the app.
#[tauri::command]
async fn open_map(engine: State<'_, Engine>, id: String) -> Result<(), String> {
    let folder = engine.maps();
    background(move || {
        let page = results::resolve(&folder, &id, Some("topology.html"))?;
        tauri_plugin_opener::open_path(&page, None::<&str>).map_err(|e| format!("Could not open it: {e}"))
    })
    .await?
}

#[tauri::command]
async fn open_plugins_folder(engine: State<'_, Engine>) -> Result<(), String> {
    let folder = engine.plugins();
    background(move || {
        tauri_plugin_opener::open_path(&folder, None::<&str>).map_err(|e| format!("Could not open it: {e}"))
    })
    .await?
}

/// Called once the user confirmed that closing stops what is running.
#[tauri::command]
async fn quit(
    app: AppHandle,
    scan: State<'_, Scan>,
    job: State<'_, Job>,
    setup: State<'_, Setup>,
) -> Result<(), String> {
    let (scan, job, setup) = (scan.inner().clone(), job.0.clone(), setup.inner().clone());
    background(move || {
        scan.stop();
        setup.stop_and_wait();
        job.stop_and_wait();
        scan.stop_and_wait();
    })
    .await?;
    app.exit(0);
    Ok(())
}

pub fn run() {
    let engine = Engine::locate();
    engine.join();
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .manage(engine)
        .manage(Setup::default())
        .manage(Scan::default())
        .manage(Job::default())
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.state::<Scan>().is_running()
                    || window.state::<Job>().0.is_running()
                    || window.state::<Setup>().is_running()
                {
                    api.prevent_close();
                    let _ = window.emit("close-requested", ());
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            engine_status,
            install_engine,
            stop_engine_install,
            restart_as_admin,
            list_results,
            read_report,
            open_item,
            read_file,
            save_copy,
            open_link,
            examine,
            decide,
            count_findings,
            prepare_pdf,
            start_scan,
            watch_scan,
            stop_scan,
            start_job,
            watch_job,
            stop_job,
            read_settings,
            save_settings,
            list_models,
            choose_image,
            list_scopes,
            save_scope,
            parse_scope,
            list_tools,
            list_plugins,
            list_maps,
            attach_map,
            open_map,
            open_plugins_folder,
            quit
        ])
        .run(tauri::generate_context!())
        .expect("the window could not be created");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interface_can_only_ask_for_known_jobs() {
        let job = |request: Value| serde_json::from_value::<JobRequest>(request).map(|job| json!(job));
        let install = json!({ "action": "install", "tool": "httpx" });
        assert_eq!(job(install.clone()).unwrap(), install);
        assert!(job(json!({ "action": "plugin", "id": "ping", "values": { "target": "a" } })).is_ok());
        assert!(job(json!({ "action": "scan", "target": "a" })).is_err());
        assert!(job(json!({ "action": "install", "tool": "httpx", "url": "http://a" })).is_err());
        assert!(job(json!({ "action": "map", "client": "a", "target": "b" })).is_err(), "replacing is explicit");
    }

    #[test]
    fn only_web_addresses_are_opened() {
        assert!(is_web("https://nvd.nist.gov/vuln/detail/CVE-2021-1") && is_web("http://203.0.113.10:8080/a?b=c"));
        for url in [
            "file:///C:/Windows/notepad.exe",
            "javascript:alert(1)",
            "C:\\a.exe",
            "ms-settings:",
            "mailto:a@b",
            "",
            "http:",
        ] {
            assert!(!is_web(url), "{url}");
        }
    }

    #[test]
    fn the_window_says_when_a_scan_starts_and_ends() {
        let title = |event: Value| announcement(&event, "a.example");
        assert_eq!(title(json!({ "type": "requested" })), Some(("Scanning a.example - AutoRecon".into(), true)));
        let done = json!({ "type": "finished", "state": "completed" });
        assert_eq!(title(done), Some(("Scan completed: a.example - AutoRecon".into(), false)));
        assert!(title(json!({ "type": "step", "state": "done" })).is_none());
    }

    #[test]
    fn only_changed_settings_are_sent() {
        let changes: SettingsChanges = serde_json::from_value(json!({ "ai": false, "openaiKey": "" })).unwrap();
        assert_eq!(json!(changes), json!({ "ai": false, "openaiKey": "" }));
        let claude = json!({ "aiProvider": "claude", "claudeKey": "k", "claudeModel": "m" });
        assert_eq!(json!(serde_json::from_value::<SettingsChanges>(claude.clone()).unwrap()), claude);
        for unknown in [json!({ "PATH": "x" }), json!({ "aiProvider": "other" })] {
            assert!(serde_json::from_value::<SettingsChanges>(unknown).is_err());
        }
    }
}
