//! Administrator rights on Windows. The app never asks for them by itself.

#[cfg(windows)]
mod os {
    use std::ptr;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    pub fn can_elevate() -> bool {
        // SAFETY: no argument
        unsafe { IsUserAnAdmin() == 0 }
    }

    /// Start this app again as administrator, after Windows asked the user.
    pub fn restart() -> Result<(), String> {
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let program = std::env::current_exe().map_err(|e| e.to_string())?;
        let program = wide(program.to_str().ok_or("The path of the app cannot be read.")?);
        let (verb, arguments) = (wide("runas"), wide(&format!("--after {}", std::process::id())));
        // SAFETY: every string ends with a zero and outlives the call
        let result = unsafe {
            ShellExecuteW(
                ptr::null_mut(),
                verb.as_ptr(),
                program.as_ptr(),
                arguments.as_ptr(),
                ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if result as isize > 32 {
            Ok(())
        } else {
            Err("Windows did not start AutoRecon as administrator.".into())
        }
    }

    /// Only one window of the app may exist: let the former one close first.
    pub fn wait_for(process: u32) {
        // SAFETY: the handle is checked, then closed once
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, process);
            if !handle.is_null() {
                WaitForSingleObject(handle, 15_000);
                CloseHandle(handle);
            }
        }
        // Its web view ends just after it
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[cfg(not(windows))]
mod os {
    pub fn can_elevate() -> bool {
        false
    }

    pub fn restart() -> Result<(), String> {
        Err("Only available on Windows.".into())
    }

    pub fn wait_for(_process: u32) {}
}

pub use os::{can_elevate, restart, wait_for};
