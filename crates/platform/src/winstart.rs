//! Reads, writes, and watches Windows 11's Start Menu pinned layout (`start2.bin`).
use crate::Post;
use smooth_core::config::StartFolder;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows::core::HSTRING;
use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::{FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE};
use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};

static WRITE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WinStartLayout {
    pub sig: String,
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
                let sig = smooth_core::winstart::layout_signature(&pins, &folders);
                return Some(WinStartLayout { sig, pins, folders });
            }
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    None
}

/// Stop `StartMenuExperienceHost.exe` briefly so it does not flush an older in-memory layout over our write.
fn stop_start_menu_host() {
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return };
        let mut pe = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let len = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..len]);
                if name.eq_ignore_ascii_case("StartMenuExperienceHost.exe") {
                    if let Ok(h) = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pe.th32ProcessID) {
                        let _ = TerminateProcess(h, 0);
                        let _ = WaitForSingleObject(h, 1500);
                        let _ = CloseHandle(h);
                    }
                }
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
}

/// Write Smooth's Start menu layout back into Windows 11's `start2.bin` (self-verified before write).
pub fn save(pins: &[String], folders: &[StartFolder]) -> bool {
    let _guard = WRITE_LOCK.lock().ok();
    let Some(path) = start2_path() else { return false };
    let Ok(orig) = std::fs::read(&path) else { return false };

    let bak = path.with_file_name("start2.bin.smooth.bak");
    if !bak.exists() {
        let _ = std::fs::write(&bak, &orig);
    }

    if let Some((cur_pins, cur_folders)) = smooth_core::winstart::decode(&orig) {
        if smooth_core::winstart::layout_signature(&cur_pins, &cur_folders) == smooth_core::winstart::layout_signature(pins, folders) {
            return true;
        }
    }

    let unix_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    let Some(encoded) = smooth_core::winstart::encode(&orig, pins, folders, unix_ms) else {
        return false;
    };

    stop_start_menu_host();
    std::thread::sleep(Duration::from_millis(150));
    std::fs::write(&path, encoded).is_ok()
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
