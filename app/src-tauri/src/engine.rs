//! Finds the engine shared with the CLI and tells whether this app can use it.

use serde::Serialize;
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
    /// The code is there but not its Python environment.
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
        dev_override("AUTORECON_PYTHON").unwrap_or_else(|| {
            self.root.join("autorecon_env").join(if cfg!(windows) { "Scripts/python.exe" } else { "bin/python3" })
        })
    }

    pub fn status(&self) -> Status {
        let version = std::fs::read_to_string(self.root.join("core/VERSION")).ok().map(|text| text.trim().to_string());
        let known = version.as_deref().and_then(parse);
        let required = parse(REQUIRED).expect("core/VERSION is a version");
        let state = if !self.root.join("core/orchestrator.py").is_file() {
            State::Missing
        } else if known.is_some_and(|v| v.0 > required.0) {
            State::Newer
        } else if known.is_none_or(|v| v < required) {
            State::Outdated
        } else if !self.python().is_file() {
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
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("core")).unwrap();
        fs::write(dir.path().join("core/orchestrator.py"), "").unwrap();
        if let Some(version) = version {
            fs::write(dir.path().join("core/VERSION"), version).unwrap();
        }
        let engine = Engine { root: dir.path().into() };
        if python {
            fs::create_dir_all(engine.python().parent().unwrap()).unwrap();
            fs::write(engine.python(), "").unwrap();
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
    fn compares_numbers_not_text() {
        assert!(parse("1.10.0") > parse("1.9.0"));
        assert_eq!(parse("1.2"), None);
        assert_eq!(parse("1.2.3.4"), None);
    }
}
