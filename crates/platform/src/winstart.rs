//! Reads and watches Windows 11's Start Menu pinned layout (`start2.bin`).
use crate::Post;
use smooth_core::config::StartFolder;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::core::HSTRING;
use windows::Win32::Foundation::WAIT_OBJECT_0;
use windows::Win32::Storage::FileSystem::{FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE};
use windows::Win32::System::Threading::{WaitForSingleObject, INFINITE};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WinStartLayout {
    pub hash: String,
    pub pins: Vec<String>,
    pub folders: Vec<StartFolder>,
}

pub fn start2_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(PathBuf::from(base).join(r"Packages\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\LocalState\start2.bin"))
}

/// Read and decode `start2.bin`, retrying briefly in case Windows is mid-write.
pub fn load() -> Option<WinStartLayout> {
    let path = start2_path()?;
    for attempt in 0..3 {
        if let Ok(bytes) = std::fs::read(&path) {
            if let Some((pins, folders)) = smooth_core::winstart::decode(&bytes) {
                return Some(WinStartLayout { hash: crate::util::sha256(&bytes), pins, folders });
            }
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    None
}

/// Watch `start2.bin` for changes and invoke `post(())` (debounced 500 ms).
pub fn watch(post: Post<()>) {
    crate::util::thread("winstart-watch", move || {
        let Some(dir) = start2_path().and_then(|p| p.parent().map(|d| d.to_path_buf())) else { return };
        if !dir.is_dir() {
            return;
        }
        let flags = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
        let Ok(handle) = (unsafe { FindFirstChangeNotificationW(&HSTRING::from(dir.as_os_str()), false, flags) }) else {
            return;
        };
        if handle.is_invalid() {
            return;
        }
        let mut last_fire = Instant::now() - Duration::from_secs(10);
        loop {
            let res = unsafe { WaitForSingleObject(handle, INFINITE) };
            if res != WAIT_OBJECT_0 {
                break;
            }
            if unsafe { FindNextChangeNotification(handle) }.is_err() {
                break;
            }
            // Debounce burst writes from StartMenuExperienceHost.
            let deadline = Instant::now() + Duration::from_millis(500);
            while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                let r = unsafe { WaitForSingleObject(handle, rem.as_millis().min(500) as u32) };
                if r == WAIT_OBJECT_0 {
                    if unsafe { FindNextChangeNotification(handle) }.is_err() {
                        unsafe {
                            let _ = FindCloseChangeNotification(handle);
                        }
                        return;
                    }
                } else {
                    break;
                }
            }
            if last_fire.elapsed() >= Duration::from_millis(200) {
                last_fire = Instant::now();
                post(());
            }
        }
        unsafe {
            let _ = FindCloseChangeNotification(handle);
        }
    });
}
