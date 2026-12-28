//! Finds the engine shared with the CLI and tells whether this app can use it.

use crate::admin;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Engine this version of the app was built for.
pub const REQUIRED: &str = include_str!("../../../core/VERSION");

#[derive(Clone, Debug)]
pub struct Engine {
    pub root: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Current,
    Outdated,
    /// Its major version is newer than what this app knows.
    Newer,
    /// The code is there but not all of its Python environment.
    Incomplete,
    Missing,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub state: State,
    pub version: Option<String>,
    pub required: String,
    pub path: String,
    pub can_scan: bool,
    /// Whether this account can write in the folder of the engine. True when there is no folder yet
    pub writable: bool,
    /// Whether starting the app again as administrator would give more rights
    pub can_elevate: bool,
}

impl Engine {
    pub fn locate() -> Self {
        let root = dev_override("AUTORECON_ENGINE").unwrap_or_else(|| {
            if cfg!(debug_assertions) {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").components().fold(
                    PathBuf::new(),
                    |mut path, part| {
                        match part {
                            std::path::Component::ParentDir => drop(path.pop()),
                            part => path.push(part),
                        }
                        path
                    },
                )
            } else if cfg!(windows) {
                r"C:\Tools\AutoRecon".into()
            } else {
                "/opt/autorecon".into()
            }
        });
        Self { root }
    }

    pub fn results(&self) -> PathBuf {
        self.root.join("results")
    }

    fn python(&self) -> PathBuf {
        dev_override("AUTORECON_PYTHON").unwrap_or_else(|| self.env_python())
    }

    pub fn env_python(&self) -> PathBuf {
        self.root.join("autorecon_env").join(if cfg!(windows) { "Scripts/python.exe" } else { "bin/python3" })
    }

    /// Whether the Python environment can be used, without starting it: this is asked often.
    fn has_packages(&self) -> bool {
        if dev_override("AUTORECON_PYTHON").is_some() {
            return true;
        }
        let env = self.root.join("autorecon_env");
        let Ok(python) = fs::canonicalize(self.env_python()) else { return false };
        // The Python it was made with may have been removed, or replaced by the next version
        let config = fs::read_to_string(env.join("pyvenv.cfg")).unwrap_or_default();
        let setting = |name: &str| {
            config
                .lines()
                .filter_map(|line| line.split_once('='))
                .find(|(key, _)| key.trim() == name)
                .map(|(_, v)| v.trim())
        };
        if setting("home").is_some_and(|home| !Path::new(home).is_dir()) {
            return false;
        }
        if let (Some(made_with), Some(now)) =
            (setting("version"), python.file_name().and_then(|name| name.to_str()?.strip_prefix("python3.")))
        {
            if now.parse::<u32>().is_ok() && made_with.split('.').nth(1) != Some(now) {
                return false;
            }
        }
        // Written by core/install.py. Environments made before it have none
        match (fs::read_to_string(env.join(".requirements")), fs::read(self.root.join("requirements.txt"))) {
            (Ok(installed), Ok(mut wanted)) => {
                wanted.retain(|byte| *byte != b'\r');
                installed.trim() == hex(&Sha256::digest(&wanted))
            }
            _ => true,
        }
    }

    /// Asks for the right to add files, without adding any.
    pub fn writable(&self) -> bool {
        #[cfg(windows)]
        let allowed = {
            use std::os::windows::fs::OpenOptionsExt;
            const ADD_FILE_AND_FOLDER: u32 = 0x2 | 0x4;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000; // needed to open a folder
            fs::OpenOptions::new()
                .access_mode(ADD_FILE_AND_FOLDER)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&self.root)
                .map(drop)
        };
        #[cfg(unix)]
        let allowed = {
            use std::os::unix::ffi::OsStrExt;
            let path = std::ffi::CString::new(self.root.as_os_str().as_bytes()).unwrap_or_default();
            // SAFETY: the path ends with a zero
            match unsafe { libc::access(path.as_ptr(), libc::W_OK | libc::X_OK) } {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            }
        };
        allowed.is_ok() || allowed.is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    }

    fn is_installed(&self) -> bool {
        self.root.join("core/orchestrator.py").is_file()
    }

    /// "cli" and "app": who uses the engine. The same rules as programs() in core/install.py.
    fn programs(&self) -> Vec<String> {
        #[derive(serde::Deserialize)]
        struct Users {
            programs: Vec<String>,
        }
        match fs::read(self.root.join("engine.json")) {
            Ok(data) => {
                serde_json::from_slice::<Users>(&data).map_or_else(|_| vec!["cli".into()], |users| users.programs)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && !self.is_installed() => vec![],
            Err(_) => vec!["cli".into()],
        }
    }

    fn set_programs(&self, programs: &[String]) -> io::Result<()> {
        let temporary = self.root.join("engine.json.tmp");
        fs::write(&temporary, format!("{}\n", serde_json::json!({ "programs": programs })))?;
        fs::rename(temporary, self.root.join("engine.json"))
    }

    /// Say that this app uses the engine, so that removing the CLI does not take it away.
    pub fn join(&self) {
        let mut programs = self.programs();
        if self.status().can_scan && !programs.iter().any(|name| name == "app") {
            programs.push("app".into());
            let _ = self.set_programs(&programs); // read-only engine: it is not ours to remove either
        }
    }

    /// Say that this app no longer uses the engine. Returns whether nothing uses it any more.
    pub fn leave(&self) -> bool {
        let before = self.programs();
        let after: Vec<String> = before.iter().filter(|name| *name != "app").cloned().collect();
        before.len() != after.len() && self.set_programs(&after).is_ok() && after.is_empty()
    }

    /// Remove an engine that nothing uses. Results, settings and added plugins stay.
    pub fn remove(&self) -> io::Result<()> {
        // A clone may hold work that is nowhere else
        if !self.is_installed() || !self.programs().is_empty() || self.root.join(".git").exists() {
            return Err(io::Error::other("the engine is in use"));
        }
        // First what Windows refuses to delete while a scan is running
        for folder in
            ["autorecon_env", "python", "bin", "Sublist3r", "sqlmap-dev", "core", ".update", ".download", ".locks"]
        {
            match fs::remove_dir_all(self.root.join(folder)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        for plugin in ["mapping", "ping"].map(|name| self.root.join("plugins").join(name)) {
            for item in
                fs::read_dir(&plugin).into_iter().flatten().flatten().filter(|item| item.file_name() != "results")
            {
                let _ = if item.file_type()?.is_dir() {
                    fs::remove_dir_all(item.path())
                } else {
                    fs::remove_file(item.path())
                };
            }
            let _ = fs::remove_dir(plugin);
        }
        for file in [
            "AutoRecon.py",
            "main.py",
            "requirements.txt",
            "requirements-optional.txt",
            "README.md",
            "LICENSE",
            ".env.example",
            "AutoRecon.sh",
            "install.ps1",
            "update.ps1",
            "update.sh",
            "engine.json",
            "wordlists/File_Dir.txt",
        ] {
            let _ = fs::remove_file(self.root.join(file));
        }
        // Only those left empty
        for folder in ["wordlists", "plugins", "."] {
            let _ = fs::remove_dir(self.root.join(folder));
        }
        Ok(())
    }

    pub fn status(&self) -> Status {
        let version = std::fs::read_to_string(self.root.join("core/VERSION")).ok().map(|text| text.trim().to_string());
        let known = version.as_deref().and_then(parse);
        let required = parse(REQUIRED).expect("core/VERSION is a version");
        let state = if !self.is_installed() {
            State::Missing
        } else if known.is_some_and(|v| v.0 > required.0) {
            State::Newer
        } else if known.is_none_or(|v| v < required) {
            State::Outdated
        } else if !self.has_packages() {
            State::Incomplete
        } else {
            State::Current
        };
        Status {
            state,
            version,
            required: REQUIRED.trim().into(),
            path: self.root.display().to_string(),
            can_scan: state == State::Current,
            writable: self.writable(),
            can_elevate: admin::can_elevate(),
        }
    }

    pub fn plugins(&self) -> PathBuf {
        self.root.join("plugins")
    }

    pub fn maps(&self) -> PathBuf {
        self.root.join("plugins/mapping/results")
    }

    /// Runs a scan or a job, with live events.
    pub fn bridge(&self) -> Command {
        self.module("core.app_bridge")
    }

    /// Answers one short request.
    pub fn api(&self) -> Command {
        self.module("core.app_api")
    }

    fn module(&self, name: &str) -> Command {
        let mut command = Command::new(self.python());
        command.args(["-m", name]).current_dir(&self.root);
        command
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn dev_override(name: &str) -> Option<PathBuf> {
    if cfg!(debug_assertions) {
        std::env::var_os(name).map(PathBuf::from)
    } else {
        None
    }
}

fn parse(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.trim().split('.').map(|part| part.parse().ok());
    let parsed = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn engine(version: Option<&str>, python: bool) -> (tempfile::TempDir, Status) {
        std::env::remove_var("AUTORECON_PYTHON"); // set for tests/bridge.rs, it would hide the environment
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("core")).unwrap();
        fs::write(dir.path().join("core/orchestrator.py"), "").unwrap();
        if let Some(version) = version {
            fs::write(dir.path().join("core/VERSION"), version).unwrap();
        }
        let engine = Engine { root: dir.path().into() };
        if python {
            fs::create_dir_all(engine.env_python().parent().unwrap()).unwrap();
            fs::write(engine.env_python(), "").unwrap();
        }
        let status = engine.status();
        (dir, status)
    }

    #[test]
    fn states() {
        let next_major = format!("{}.0.0", parse(REQUIRED).unwrap().0 + 1);
        for (version, python, expected) in [
            (Some(REQUIRED), true, State::Current),
            (Some(REQUIRED), false, State::Incomplete),
            (Some("0.9.9"), true, State::Outdated),
            (None, true, State::Outdated),
            (Some("garbage"), true, State::Outdated),
            (Some(next_major.as_str()), true, State::Newer),
        ] {
            let status = engine(version, python).1;
            assert_eq!(status.state, expected, "{version:?}");
            assert_eq!(status.can_scan, expected == State::Current);
        }
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(Engine { root: empty.path().into() }.status().state, State::Missing);
    }

    #[test]
    fn an_environment_without_its_python_or_its_packages_is_incomplete() {
        let (dir, _) = engine(Some(REQUIRED), true);
        let engine = Engine { root: dir.path().into() };
        let state = || engine.status().state;
        let write = |name: &str, text: &str| fs::write(dir.path().join(name), text).unwrap();
        write("requirements.txt", "requests\r\nrich\r\n");
        write("autorecon_env/.requirements", &hex(&Sha256::digest(b"requests\nrich\n")));
        write("autorecon_env/pyvenv.cfg", &format!("home = {}\nversion = 3.14.2\n", dir.path().display()));
        assert_eq!(state(), State::Current);
        write("autorecon_env/.requirements", "installing");
        assert_eq!(state(), State::Incomplete);
        fs::remove_file(dir.path().join("autorecon_env/.requirements")).unwrap();
        assert_eq!(state(), State::Current, "made before this file existed");
        write("autorecon_env/pyvenv.cfg", "home = /nowhere/python\n");
        assert_eq!(state(), State::Incomplete);
    }

    #[test]
    fn the_engine_stays_while_another_program_uses_it() {
        let (dir, _) = engine(Some(REQUIRED), true);
        let engine = Engine { root: dir.path().into() };
        assert!(!engine.leave(), "it came with the CLI, which this app never joined");
        engine.join();
        assert_eq!(engine.programs(), ["cli", "app"]);
        assert!(!engine.leave());
        assert_eq!(engine.programs(), ["cli"]);
        assert!(engine.remove().is_err());
        assert!(engine.is_installed());
    }

    #[test]
    fn removing_the_engine_keeps_what_the_user_made() {
        let (dir, _) = engine(Some(REQUIRED), true);
        let engine = Engine { root: dir.path().into() };
        let mine = [
            ".env",
            "results/acme/report.json",
            "personalize_pdf/name.txt",
            "plugins/mine/plugin.py",
            "plugins/ping/results/a.txt",
            "wordlists/mine.txt",
        ];
        for name in mine.iter().chain(&["plugins/ping/plugin.py", "bin/httpx", "main.py", "wordlists/File_Dir.txt"]) {
            fs::create_dir_all(dir.path().join(name).parent().unwrap()).unwrap();
            fs::write(dir.path().join(name), "").unwrap();
        }
        engine.set_programs(&["app".into()]).unwrap();
        assert!(engine.leave());
        engine.remove().unwrap();
        assert!(mine.iter().all(|name| dir.path().join(name).exists()));
        for name in ["core", "autorecon_env", "bin", "main.py", "engine.json", "plugins/ping/plugin.py"] {
            assert!(!dir.path().join(name).exists(), "{name}");
        }
        assert_eq!(engine.status().state, State::Missing);
    }

    #[test]
    fn compares_numbers_not_text() {
        assert!(parse("1.10.0") > parse("1.9.0"));
        assert_eq!(parse("1.2"), None);
        assert_eq!(parse("1.2.3.4"), None);
    }
}
