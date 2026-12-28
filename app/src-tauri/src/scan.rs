//! A run of the engine, one at a time, and its events. The app has one for scans and one for jobs.

use crate::process::{self, ProcessTree};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const MAX_LOGS: usize = 5000;
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

pub type Listener = Box<dyn Fn(&Value) + Send>;

#[derive(Default)]
struct State {
    run: Option<Run>,
    runs: u64,
    started: Option<Instant>,
    /// Events of the current or last scan, so that a reloaded interface catches up.
    history: VecDeque<Value>,
    logs: usize,
    listener: Option<Listener>,
}

struct Run {
    id: u64,
    stdin: ChildStdin,
    tree: Arc<ProcessTree>,
}

#[derive(Clone, Default)]
pub struct Scan(Arc<(Mutex<State>, Condvar)>);

impl State {
    fn send(&mut self, event: Value) {
        if event["type"] == "started" {
            self.started = Some(Instant::now());
        }
        if event["type"] == "log" {
            self.logs += 1;
            if self.logs > MAX_LOGS {
                if let Some(oldest) = self.history.iter().position(|e| e["type"] == "log") {
                    self.history.remove(oldest);
                }
            }
        }
        if let Some(listener) = &self.listener {
            listener(&event);
        }
        self.history.push_back(event);
    }
}

impl Scan {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0 .0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn is_running(&self) -> bool {
        self.state().run.is_some()
    }

    /// Start the bridge and give it the request. Its events go to the listener.
    pub fn start(&self, bridge: &mut Command, request: &Value) -> Result<(), String> {
        let mut state = self.state();
        if state.run.is_some() {
            return Err("Something is already running. Wait for it to end, or stop it.".into());
        }
        bridge.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let (mut child, tree) = process::spawn(bridge).map_err(|e| format!("The engine could not start: {e}"))?;
        let mut stdin = child.stdin.take().expect("stdin is piped");
        writeln!(stdin, "{request}").map_err(|e| format!("The engine did not answer: {e}"))?;

        state.runs += 1;
        let id = state.runs;
        let tree = Arc::new(tree);
        state.run = Some(Run { id, stdin, tree: tree.clone() });
        state.history.clear();
        state.logs = 0;
        state.started = None;
        state.send(json!({ "type": "requested", "request": request }));
        drop(state);

        let scan = self.clone();
        thread::spawn(move || scan.follow(child, &tree));
        Ok(())
    }

    fn follow(&self, mut child: Child, tree: &ProcessTree) {
        let stderr = child.stderr.take().expect("stderr is piped");
        let errors = thread::spawn(move || tail(stderr));
        let mut finished = false;
        let mut lines = BufReader::new(child.stdout.take().expect("stdout is piped"));
        let mut line = Vec::new();
        while matches!(lines.read_until(b'\n', &mut line), Ok(count) if count > 0) {
            if let Ok(event @ Value::Object(_)) = serde_json::from_slice::<Value>(&line) {
                finished |= event["type"] == "finished";
                self.state().send(event);
            }
            line.clear();
        }
        // The bridge is gone; after a crash its tools may still be there
        tree.kill();
        let _ = child.wait();
        let detail = errors.join().unwrap_or_default();

        let mut state = self.state();
        if !finished {
            state.send(json!({ "type": "lost", "detail": detail }));
        }
        state.run = None;
        self.0 .1.notify_all();
    }

    /// Send past events to the listener, then the next ones as they come.
    pub fn watch(&self, listener: Listener) {
        let mut state = self.state();
        state.history.iter().for_each(&listener);
        if let (Some(_), Some(started)) = (&state.run, state.started) {
            listener(&json!({ "type": "clock", "at": started.elapsed().as_secs_f64() }));
        }
        state.listener = Some(listener);
    }

    /// Ask the bridge to stop. If it does not obey in time, kill it with all its tools.
    pub fn stop(&self) {
        let mut state = self.state();
        if state.run.is_some() {
            state.send(json!({ "type": "stopping" }));
        }
        let Some(run) = &mut state.run else { return };
        let (id, tree) = (run.id, run.tree.clone());
        if writeln!(run.stdin, r#"{{"action": "stop"}}"#).is_err() {
            return tree.kill();
        }
        drop(state);
        let scan = self.clone();
        thread::spawn(move || {
            if !scan.wait(id, STOP_TIMEOUT) {
                tree.kill();
            }
        });
    }

    /// Stop and wait until nothing of the scan is left.
    pub fn stop_and_wait(&self) {
        let Some(id) = self.state().run.as_ref().map(|run| run.id) else { return };
        self.stop();
        self.wait(id, STOP_TIMEOUT + Duration::from_secs(5));
    }

    /// Whether run id ended before the timeout.
    fn wait(&self, id: u64, timeout: Duration) -> bool {
        let busy = |state: &mut State| state.run.as_ref().is_some_and(|run| run.id == id);
        let (_state, result) =
            self.0 .1.wait_timeout_while(self.state(), timeout, busy).unwrap_or_else(|poisoned| poisoned.into_inner());
        !result.timed_out()
    }
}

/// Last lines of the error output, which explain a crash.
fn tail(mut stream: impl Read) -> String {
    let mut kept = Vec::new();
    let mut buffer = [0; 4096];
    while let Ok(count @ 1..) = stream.read(&mut buffer) {
        kept.extend_from_slice(&buffer[..count]);
        let excess = kept.len().saturating_sub(16 * 1024);
        kept.drain(..excess);
    }
    let text = String::from_utf8_lossy(&kept);
    let lines: Vec<&str> = text.lines().filter(|line| !line.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(8)..].join("\n")
}
