//! The real bridge, with the fake scan tools of tests/fake_engine.py.

use autorecon_desktop::query;
use autorecon_desktop::scan::Scan;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn python() -> PathBuf {
    std::env::var_os("AUTORECON_PYTHON").map(PathBuf::from).unwrap_or_else(|| {
        repo().join("autorecon_env").join(if cfg!(windows) { "Scripts/python.exe" } else { "bin/python3" })
    })
}

fn bridge(results: &Path, scenario: &str) -> Command {
    let mut command = Command::new(python());
    command.arg(repo().join("tests/fake_engine.py")).arg(results).arg(scenario).env("PYTHONPATH", repo().join("tests"));
    command
}

fn request(target: &str) -> Value {
    json!({ "action": "scan", "client": "acme", "target": target, "nmapMode": "auto", "nmapArgs": "",
            "options": { "pdf": false } })
}

fn listen(scan: &Scan) -> Receiver<Value> {
    let (sender, receiver) = channel();
    scan.watch(Box::new(move |event| drop(sender.send(event.clone()))));
    receiver
}

fn until(events: &Receiver<Value>, done: impl Fn(&Value) -> bool) -> Value {
    loop {
        let event = events.recv_timeout(Duration::from_secs(30)).expect("the event never came");
        if done(&event) {
            return event;
        }
    }
}

fn pids(file: PathBuf) -> Vec<String> {
    for _ in 0..200 {
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        if text.split_whitespace().count() == 2 {
            return text.split_whitespace().map(str::to_string).collect();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("{} never appeared", file.display())
}

fn alive(pid: &str) -> bool {
    let code = format!("import psutil,sys; sys.exit(0 if psutil.pid_exists({pid}) and psutil.Process({pid}).status() != 'zombie' else 1)");
    Command::new(python()).args(["-c", &code]).status().unwrap().success()
}

fn assert_gone(pids: &[String]) {
    std::thread::sleep(Duration::from_millis(300));
    for pid in pids {
        assert!(!alive(pid), "process {pid} is still running");
    }
}

#[test]
fn a_scan_from_start_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let scan = Scan::default();
    let events = listen(&scan);
    scan.start(&mut bridge(dir.path(), "normal"), &request("example.com")).unwrap();
    assert!(scan.start(&mut bridge(dir.path(), "normal"), &request("example.com")).is_err(), "one scan at a time");
    assert_eq!(events.recv().unwrap()["type"], "requested");
    assert_eq!(until(&events, |e| e["type"] == "finished")["state"], "completed");
    while scan.is_running() {
        std::thread::sleep(Duration::from_millis(20));
    }
    // A reloaded interface gets the whole scan again
    let again = listen(&scan);
    assert_eq!(again.recv().unwrap()["type"], "requested");
    until(&again, |e| e["type"] == "finished");
    let listing = autorecon_desktop::results::list(dir.path());
    assert_eq!((listing.reports[0].id.as_str(), listing.reports[0].hosts.len()), ("acme/example.com", 2));
    // And another scan can start
    scan.start(&mut bridge(dir.path(), "normal"), &request("--help")).unwrap();
    assert_eq!(until(&events_after(&scan), |e| e["type"] == "finished")["state"], "failed");
}

fn events_after(scan: &Scan) -> Receiver<Value> {
    listen(scan)
}

#[test]
fn stopping_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let scan = Scan::default();
    let events = listen(&scan);
    scan.start(&mut bridge(dir.path(), "slow"), &request("example.com")).unwrap();
    let tools = pids(dir.path().join("pids-www.example.com"));
    assert!(tools.iter().all(|pid| alive(pid)));
    scan.stop_and_wait();
    assert!(!scan.is_running());
    assert_eq!(until(&events, |e| e["type"] == "finished")["state"], "cancelled");
    assert_gone(&tools);
}

#[test]
fn a_crash_is_reported_and_its_tools_are_killed() {
    let dir = tempfile::tempdir().unwrap();
    let scan = Scan::default();
    let events = listen(&scan);
    scan.start(&mut bridge(dir.path(), "crash-with-tool"), &request("example.com")).unwrap();
    let lost = until(&events, |e| e["type"] == "lost" || e["type"] == "finished");
    assert_eq!(lost["type"], "lost");
    assert!(lost["detail"].as_str().unwrap().contains("simulated crash"), "{lost}");
    assert_gone(&pids(dir.path().join("pids-www.example.com")));
}

#[test]
fn a_missing_engine_is_an_error() {
    let scan = Scan::default();
    assert!(scan.start(&mut Command::new("does-not-exist"), &request("example.com")).is_err());
    assert!(!scan.is_running());
}

#[test]
fn a_job_runs_next_to_a_scan() {
    let (dir, plugins) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let demo = plugins.path().join("demo");
    std::fs::create_dir(&demo).unwrap();
    std::fs::write(
        demo.join("manifest.json"),
        r#"{"name": "Demo", "entry": "demo.py", "class": "Plugin", "app": {"fields": []}}"#,
    )
    .unwrap();
    std::fs::write(demo.join("demo.py"), "class Plugin:\n    def run_app(self, values, log): log('hello')\n").unwrap();
    let (scan, job) = (Scan::default(), Scan::default());
    scan.start(&mut bridge(dir.path(), "slow"), &request("www.example.com")).unwrap();
    let events = listen(&job);
    job.start(&mut bridge(plugins.path(), "plugin"), &json!({ "action": "plugin", "id": "demo", "values": {} }))
        .unwrap();
    assert_eq!(until(&events, |e| e["type"] == "log")["text"], "hello");
    assert_eq!(until(&events, |e| e["type"] == "finished")["state"], "completed");
    assert!(scan.is_running());
    scan.stop_and_wait();
}

fn api(code: &str) -> Command {
    let mut command = Command::new(python());
    command.args(["-c", code]).current_dir(repo());
    command
}

#[test]
fn questions_and_their_failures() {
    let ask = |command: &mut Command, seconds| {
        query::ask(command, &json!({ "action": "plugins" }), Duration::from_secs(seconds))
    };
    let mut real = Command::new(python());
    real.args(["-m", "core.app_api"]).current_dir(repo());
    assert_eq!(ask(&mut real, 30).unwrap()[0]["id"], "mapping");
    assert_eq!(ask(&mut api(r#"print('{"error": "Sorry"}')"#), 30).unwrap_err(), "Sorry");
    assert!(ask(&mut api("print('oops')"), 30).unwrap_err().contains("stopped"));
    assert!(ask(&mut api("import time; time.sleep(60)"), 1).unwrap_err().contains("too long"));
    assert!(ask(&mut Command::new("does-not-exist"), 1).is_err());
}
