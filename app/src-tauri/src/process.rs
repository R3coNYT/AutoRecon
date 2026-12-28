//! A child process that can be killed together with everything it started.

use std::io;
use std::process::{Child, Command};

pub use os::ProcessTree;

/// Start command so that ProcessTree::kill, or the end of this app, takes all its descendants.
pub fn spawn(command: &mut Command) -> io::Result<(Child, ProcessTree)> {
    os::spawn(command)
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::os::windows::{io::AsRawHandle, process::CommandExt};
    use std::{mem, ptr};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::*;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// A job object. Windows kills its processes when the last handle closes, even if the app crashes.
    pub struct ProcessTree(HANDLE);

    // SAFETY: a job handle may be used from any thread
    unsafe impl Send for ProcessTree {}
    unsafe impl Sync for ProcessTree {}

    pub fn spawn(command: &mut Command) -> io::Result<(Child, ProcessTree)> {
        // SAFETY: plain Win32 calls, each result is checked
        let tree = unsafe {
            let job = CreateJobObjectW(ptr::null(), ptr::null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let tree = ProcessTree(job);
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let size = mem::size_of_val(&limits) as u32;
            if SetInformationJobObject(job, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size) == 0 {
                return Err(io::Error::last_os_error());
            }
            tree
        };
        let mut child = command.creation_flags(CREATE_NO_WINDOW).spawn()?;
        // SAFETY: both handles are open
        if unsafe { AssignProcessToJobObject(tree.0, child.as_raw_handle() as HANDLE) } == 0 {
            let error = io::Error::last_os_error();
            let _ = child.kill();
            return Err(error);
        }
        Ok((child, tree))
    }

    impl ProcessTree {
        pub fn kill(&self) {
            // SAFETY: the handle is open until drop
            unsafe { TerminateJobObject(self.0, 1) };
        }
    }

    impl Drop for ProcessTree {
        fn drop(&mut self) {
            // SAFETY: closed once, here
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(unix)]
mod os {
    use super::*;
    use std::{fs, thread, time::Duration};

    const MARK: &str = "AUTORECON_SCAN_ID";

    /// Descendants inherit a unique environment variable, which finds them even once their parent
    /// is dead or when they changed session, as masscan does.
    pub struct ProcessTree {
        mark: Vec<u8>,
    }

    pub fn spawn(command: &mut Command) -> io::Result<(Child, ProcessTree)> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let id = format!("{}-{}", std::process::id(), now.as_nanos());
        let child = command.env(MARK, &id).spawn()?;
        let tree = ProcessTree { mark: format!("{MARK}={id}").into_bytes() };
        Ok((child, tree))
    }

    impl ProcessTree {
        fn members(&self) -> Vec<i32> {
            let Ok(processes) = fs::read_dir("/proc") else { return vec![] };
            processes
                .flatten()
                .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
                .filter(|pid| {
                    fs::read(format!("/proc/{pid}/environ"))
                        .is_ok_and(|env| env.split(|byte| *byte == 0).any(|item| item == self.mark))
                })
                .collect()
        }

        pub fn kill(&self) {
            // A process may be starting another one during the first pass
            for _ in 0..5 {
                let members = self.members();
                if members.is_empty() {
                    return;
                }
                for pid in members {
                    // SAFETY: only signals processes carrying our mark
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    impl Drop for ProcessTree {
        fn drop(&mut self) {
            self.kill();
        }
    }
}
