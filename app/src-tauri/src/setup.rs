//! Installs, repairs or updates the engine. What must work on a computer without Python is here;
//! the rest is in core/install.py, which the CLI uses too.

use crate::engine::{hex, Engine, State};
use crate::process::{self, ProcessTree};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const STALL: Duration = Duration::from_secs(60);

/// A file whose content is known in advance.
#[derive(Clone, Debug)]
pub struct Download {
    pub url: String,
    pub sha256: String,
}

/// Python for computers that have none, from the python-build-standalone project.
#[cfg(windows)]
const PYTHON: (&str, &str) = (
    "cpython-3.14.11+20261215-x86_64-pc-windows-msvc-install_only_stripped.tar.gz",
    "2f672c11688b2da2978d8cdad544ae6b8260e015a913f0890b57855da0d7a69d",
);
#[cfg(not(windows))]
const PYTHON: (&str, &str) = (
    "cpython-3.14.11+20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
    "af8720bd1e0d71d84f3da6cbf0d8ac93fc1bc381e868f173c880a3f134bd0b19",
);

pub struct Sources {
    /// None in a build that was not made for a release
    pub engine: Option<Download>,
    pub python: Download,
    /// Use the Python of the computer when it has a suitable one, before downloading it
    pub system_python: bool,
}

impl Sources {
    pub fn of_this_build() -> Self {
        let setting = |name: &str, built: Option<&str>| {
            let tested = if cfg!(debug_assertions) { std::env::var(name).ok() } else { None };
            tested.or(built.map(str::to_string)).filter(|value| !value.is_empty())
        };
        let url = setting("AUTORECON_ENGINE_URL", option_env!("AUTORECON_ENGINE_URL"));
        let sha256 = setting("AUTORECON_ENGINE_SHA256", option_env!("AUTORECON_ENGINE_SHA256"));
        let (file, python_sha256) = PYTHON;
        Self {
            engine: url.zip(sha256).map(|(url, sha256)| Download { url, sha256 }),
            python: Download {
                url: format!(
                    "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/{}",
                    file.replace('+', "%2B")
                ),
                sha256: python_sha256.into(),
            },
            system_python: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Event {
    /// engine, python, packages, then files
    Step {
        name: String,
    },
    Progress {
        percent: u64,
    },
    Log {
        text: String,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
    pub message: String,
    /// The account may not write in the folder of the engine
    pub needs_admin: bool,
}

impl<T: Into<String>> From<T> for Failure {
    fn from(message: T) -> Self {
        Self { message: message.into(), needs_admin: false }
    }
}

type Send<'a> = &'a dyn Fn(Event);

#[derive(Default)]
struct Inner {
    running: AtomicBool,
    stopped: AtomicBool,
    child: Mutex<Option<Arc<ProcessTree>>>,
}

#[derive(Clone, Default)]
pub struct Setup(Arc<Inner>);

/// Removes the temporary folder and frees the place, however the installation ends.
struct Cleanup<'a>(&'a Inner, PathBuf);

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.1);
        self.0.running.store(false, Ordering::SeqCst);
    }
}

impl Setup {
    pub fn is_running(&self) -> bool {
        self.0.running.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.0.stopped.store(true, Ordering::SeqCst);
        if let Some(child) = &*self.child() {
            child.kill();
        }
    }

    pub fn stop_and_wait(&self) {
        self.stop();
        let start = Instant::now();
        while self.is_running() && start.elapsed() < Duration::from_secs(15) {
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn child(&self) -> std::sync::MutexGuard<'_, Option<Arc<ProcessTree>>> {
        self.0.child.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn check(&self) -> Result<(), Failure> {
        if self.0.stopped.load(Ordering::SeqCst) {
            Err("Stopped.".into())
        } else {
            Ok(())
        }
    }

    /// Bring the engine to the version of this app. Returns false if the user stopped it.
    pub fn run(&self, engine: &Engine, sources: &Sources, send: Send) -> Result<bool, Failure> {
        if self.0.running.swap(true, Ordering::SeqCst) {
            return Err("The engine is already being installed.".into());
        }
        self.0.stopped.store(false, Ordering::SeqCst);
        let work = engine.root.join(".download");
        let _cleanup = Cleanup(&self.0, work.clone());
        match self.install(engine, sources, &work, send) {
            Ok(()) => Ok(true),
            Err(_) if self.0.stopped.load(Ordering::SeqCst) => Ok(false),
            Err(failure) => Err(failure),
        }
    }

    fn install(&self, engine: &Engine, sources: &Sources, work: &Path, send: Send) -> Result<(), Failure> {
        let step = |name: &str| send(Event::Step { name: name.into() });
        let state = engine.status().state;
        if state == State::Newer {
            return Err("The engine is newer than this app. Update the app instead.".into());
        }
        make_root(engine)?;
        let _ = fs::remove_dir_all(work);
        fs::create_dir_all(work).map_err(|e| format!("Could not write in {}: {e}", work.display()))?;

        let mut code = engine.root.clone();
        if state != State::Incomplete && state != State::Current {
            step("engine");
            let source = sources.engine.as_ref().ok_or(
                "This build of the app cannot download the engine. Use a build from the releases page, or install the CLI.",
            )?;
            code = work.join("engine");
            self.fetch(source, work, &code, send)?;
        }

        step("python");
        let python = self.python(engine, sources, work, send)?;

        let mut command = Command::new(python);
        command.args(["-m", "core.install"]).current_dir(&code);
        if code == engine.root {
            step("packages");
            command.args(["env", "--program", "app", "--json"]);
        } else {
            command.args(["apply", "--program", "app", "--json", "--to"]).arg(&engine.root);
        }
        self.follow(&mut command, send).map_err(|message| Failure { message, needs_admin: !engine.writable() })
    }

    /// Run core.install and pass its events on.
    fn follow(&self, command: &mut Command, send: Send) -> Result<(), String> {
        command.env_remove("PYTHONHOME").env_remove("PYTHONPATH");
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        let (mut child, tree) = process::spawn(command).map_err(|e| format!("Python could not start: {e}"))?;
        let tree = Arc::new(tree);
        *self.child() = Some(tree.clone());
        if self.check().is_err() {
            tree.kill(); // stopped just before the process was known
        }
        let mut error = None;
        for line in BufReader::new(child.stdout.take().expect("stdout is piped")).split(b'\n').map_while(Result::ok) {
            let Ok(event) = serde_json::from_slice::<Value>(&line) else { continue };
            let text = event["text"].as_str().unwrap_or_default().to_string();
            match event["type"].as_str() {
                Some("step") => send(Event::Step { name: text }),
                Some("log") => send(Event::Log { text }),
                Some("error") => error = Some(text),
                _ => {}
            }
        }
        let status = child.wait();
        *self.child() = None;
        match status {
            Ok(status) if status.success() => Ok(()),
            _ => Err(error.unwrap_or_else(|| "The installation stopped unexpectedly.".into())),
        }
    }

    /// A Python able to make the environment: the one of the engine, one of the computer, or a downloaded one.
    fn python(&self, engine: &Engine, sources: &Sources, work: &Path, send: Send) -> Result<PathBuf, Failure> {
        let own = engine.root.join("python");
        let own_python = own.join(if cfg!(windows) { "python.exe" } else { "bin/python3" });
        let known = [vec![engine.env_python().into_os_string()], vec![own_python.clone().into_os_string()]];
        let system = if sources.system_python { system_pythons() } else { Vec::new() };
        for (index, candidate) in known.into_iter().chain(system).enumerate() {
            self.check()?;
            // Only the environment of the engine may be one
            if let Some(python) = usable(&candidate, index == 0) {
                send(Event::Log { text: format!("Using {}", python.display()) });
                return Ok(python);
            }
        }
        self.fetch(&sources.python, work, work, send)?;
        let _ = fs::remove_dir_all(&own);
        fs::rename(work.join("python"), &own).map_err(|e| format!("Python could not be installed: {e}"))?;
        usable(&[own_python.into_os_string()], false)
            .ok_or_else(|| "Python was installed but does not start. An antivirus may have blocked it.".into())
    }

    /// Download, verify, then unpack.
    fn fetch(&self, source: &Download, work: &Path, target: &Path, send: Send) -> Result<(), Failure> {
        let file = work.join("download.tar.gz");
        self.download(source, &file, send)?;
        send(Event::Log { text: "Unpacking".into() });
        let unpack = || -> std::io::Result<()> {
            fs::create_dir_all(target)?;
            let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(BufReader::new(File::open(&file)?)));
            for entry in archive.entries()? {
                if self.0.stopped.load(Ordering::SeqCst) {
                    return Ok(());
                }
                entry?.unpack_in(target)?;
            }
            Ok(())
        };
        unpack().map_err(|e| format!("The download could not be unpacked: {e}"))?;
        self.check()
    }

    fn download(&self, source: &Download, file: &Path, send: Send) -> Result<(), Failure> {
        send(Event::Log { text: format!("Downloading {}", source.url) });
        // In a thread of its own, so that a silent server never blocks the Stop button
        let (sender, chunks) = sync_channel::<Result<(u64, Vec<u8>), String>>(8);
        let url = source.url.clone();
        thread::spawn(move || {
            if let Err(error) = read(&url, |total, chunk| sender.send(Ok((total, chunk))).is_ok()) {
                let _ = sender.send(Err(error));
            }
        });
        let mut output = File::create(file).map_err(|e| format!("Could not write the download: {e}"))?;
        let (mut digest, mut done, mut shown) = (Sha256::new(), 0, 0);
        let mut last = Instant::now();
        loop {
            self.check()?;
            match chunks.recv_timeout(Duration::from_millis(200)) {
                Ok(Ok((total, chunk))) => {
                    last = Instant::now();
                    digest.update(&chunk);
                    output.write_all(&chunk).map_err(|e| format!("Could not write the download: {e}"))?;
                    done += chunk.len() as u64;
                    let percent = (done * 100).checked_div(total).unwrap_or(0).min(100);
                    if percent > shown {
                        shown = percent;
                        send(Event::Progress { percent });
                    }
                }
                Ok(Err(error)) => return Err(format!("The download failed: {error}").into()),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) if last.elapsed() > STALL => {
                    return Err("The download failed: the server stopped answering.".into())
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
        if hex(&digest.finalize()) != source.sha256 {
            return Err("The downloaded file is not the expected one. Nothing was installed.".into());
        }
        send(Event::Log { text: "Checksum verified".into() });
        Ok(())
    }
}

/// Give the content of a page piece by piece, until take returns false.
fn read(url: &str, take: impl Fn(u64, Vec<u8>) -> bool) -> Result<(), String> {
    let local = url.starts_with("http://127.0.0.1:");
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(!local)
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        .build()
        .into();
    let response = agent.get(url).call().map_err(|e| e.to_string())?;
    let length = response.headers().get("content-length").and_then(|value| value.to_str().ok()?.parse().ok());
    let mut body = response.into_body().into_reader();
    let mut buffer = vec![0; 1 << 17];
    loop {
        match body.read(&mut buffer).map_err(|e| e.to_string())? {
            0 => return Ok(()),
            count if !take(length.unwrap_or(0), buffer[..count].to_vec()) => return Ok(()),
            _ => {}
        }
    }
}

type Candidate = Vec<std::ffi::OsString>;

fn system_pythons() -> Vec<Candidate> {
    let versions = (10..=14).rev();
    if cfg!(windows) {
        let launcher = versions.map(|minor| vec!["py".into(), format!("-3.{minor}").into()]);
        launcher.chain([vec!["python".into()]]).collect()
    } else {
        let named = versions.map(|minor| vec![format!("python3.{minor}").into()]);
        std::iter::once(vec!["python3".into()]).chain(named).collect()
    }
}

/// Path of the interpreter if it can make an environment and packages exist for it.
fn usable(candidate: &[std::ffi::OsString], environment: bool) -> Option<PathBuf> {
    // ensurepip is missing on Debian without python3-venv
    const CODE: &str = "import sys, venv, ensurepip\n\
        ok = (3, 10) <= sys.version_info[:2] <= (3, 14) and sys.maxsize > 2**32\n\
        print(sys.executable if ok else '', sys.prefix != sys.base_prefix, sep='\\n')";
    let mut command = Command::new(&candidate[0]);
    command.args(&candidate[1..]).args(["-X", "utf8", "-c", CODE]);
    command.env_remove("PYTHONHOME").env_remove("PYTHONPATH");
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let (mut child, tree) = process::spawn(&mut command).ok()?;
    let mut stdout = child.stdout.take()?;
    let (sender, answer) = sync_channel(1);
    thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        let _ = sender.send(text);
    });
    let text = answer.recv_timeout(Duration::from_secs(20)).unwrap_or_default();
    tree.kill();
    let _ = child.wait();
    let mut lines = text.lines().map(str::trim);
    let path = PathBuf::from(lines.next().filter(|path| !path.is_empty())?);
    let in_environment = lines.next()? == "True";
    // The Python of the Microsoft Store redirects files: an environment made with it does not last
    let store = path.components().any(|part| part.as_os_str().eq_ignore_ascii_case("WindowsApps"));
    (in_environment == environment && !store).then_some(path)
}

/// Create the folder of the engine, and make sure this account can write in it.
fn make_root(engine: &Engine) -> Result<(), Failure> {
    let root = &engine.root;
    match fs::create_dir_all(root) {
        Ok(()) if engine.writable() => return Ok(()),
        Err(e) if e.kind() != ErrorKind::PermissionDenied => {
            return Err(format!("{} could not be created: {e}", root.display()).into())
        }
        Err(_) if cfg!(target_os = "linux") => {
            if ask_for_folder(root) && engine.writable() {
                return Ok(());
            }
            return Err(format!("AutoRecon needs your password once, to create {}.", root.display()).into());
        }
        _ => {}
    }
    Err(Failure { message: format!("Your account cannot write in {}.", root.display()), needs_admin: true })
}

#[cfg(target_os = "linux")]
fn ask_for_folder(root: &Path) -> bool {
    // SAFETY: these calls cannot fail
    let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
    Command::new("pkexec")
        .args(["install", "-d", "-m", "755", "-o", &user.to_string(), "-g", &group.to_string()])
        .arg(root)
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(not(target_os = "linux"))]
fn ask_for_folder(_: &Path) -> bool {
    false
}
