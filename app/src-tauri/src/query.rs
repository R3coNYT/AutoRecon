//! Short questions to the engine: one JSON request, one JSON answer (see core/app_api.py).

use crate::process;
use serde_json::Value;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::thread;
use std::time::Duration;

pub fn ask(api: &mut Command, request: &Value, timeout: Duration) -> Result<Value, String> {
    api.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    // Dropping the tree ends whatever the engine left running
    let (mut child, tree) = process::spawn(api).map_err(|e| format!("The engine could not start: {e}"))?;
    let sent = writeln!(child.stdin.take().expect("stdin is piped"), "{request}");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let (sender, answer) = channel();
    thread::spawn(move || {
        let mut text = Vec::new();
        let _ = stdout.read_to_end(&mut text);
        let _ = sender.send(text);
    });
    let text = answer.recv_timeout(timeout);
    tree.kill();
    let _ = child.wait();
    sent.map_err(|e| format!("The engine did not answer: {e}"))?;
    let text = text.map_err(|_| "The engine took too long to answer.")?;
    match serde_json::from_slice(&text) {
        Ok(Value::Object(mut answer)) => match (answer.remove("ok"), answer.remove("error")) {
            (Some(value), _) => Ok(value),
            (None, Some(Value::String(error))) => Err(error),
            _ => Err("The engine gave an unexpected answer.".into()),
        },
        _ => Err("The engine stopped before answering.".into()),
    }
}
