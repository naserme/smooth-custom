//! Active Windows keyboard input language (HKL) detection and switching.
use windows::core::w;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::Globalization::GetLocaleInfoW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{ActivateKeyboardLayout, GetKeyboardLayout, GetKeyboardLayoutList, HKL, KLF_SETFORPROCESS};
use windows::Win32::UI::WindowsAndMessaging::{FindWindowExW, GetClassNameW, GetForegroundWindow, GetGUIThreadInfo, GetWindowThreadProcessId, IsWindow, PostMessageW, GUITHREADINFO, WM_INPUTLANGCHANGEREQUEST};

const LOCALE_SNATIVELANGUAGENAME: u32 = 0x0004;
const LOCALE_SISO639LANGNAME: u32 = 0x0059;
const LOCALE_SISO639LANGNAME2: u32 = 0x0067;
const LOCALE_SENGLISHLANGUAGENAME: u32 = 0x1001;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    pub hkl: isize,
    pub short: String,
    pub name: String,
}

/// Short badge text matching Windows 11 conventions (e.g. `ENG`, `PER`).
pub fn format_short(lang_id: u32, iso3: &str, iso2: &str) -> String {
    if lang_id & 0x3FF == 0x29 {
        return "PER".into();
    }
    let iso3 = iso3.trim();
    if !iso3.is_empty() {
        return iso3.to_ascii_uppercase();
    }
    let iso2 = iso2.trim();
    if !iso2.is_empty() {
        return iso2.to_ascii_uppercase();
    }
    format!("{lang_id:04X}")
}

/// Friendly display name combining English and native names when distinct.
pub fn format_name(english: &str, native: &str) -> String {
    let english = english.trim();
    let native = native.trim();
    match (english.is_empty(), native.is_empty()) {
        (false, false) if !english.eq_ignore_ascii_case(native) => format!("{english} ({native})"),
        (false, _) => english.to_string(),
        (_, false) => native.to_string(),
        _ => String::new(),
    }
}

/// Pick the next installed layout HKL after `current`, wrapping around.
pub fn next_hkl(current: isize, list: &[Layout]) -> Option<isize> {
    if list.len() < 2 {
        return None;
    }
    match list.iter().position(|l| l.hkl == current) {
        Some(i) => Some(list[(i + 1) % list.len()].hkl),
        None => Some(list[0].hkl),
    }
}

fn locale_string(lang_id: u32, lc_type: u32) -> String {
    let mut buf = [0u16; 128];
    let n = unsafe { GetLocaleInfoW(lang_id, lc_type, Some(&mut buf)) };
    if n <= 0 {
        return String::new();
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(n as usize);
    String::from_utf16_lossy(&buf[..len])
}

fn layout_from_hkl(hkl: HKL) -> Layout {
    let raw = hkl.0 as isize;
    let lang_id = (raw as usize & 0xFFFF) as u32;
    let iso3 = locale_string(lang_id, LOCALE_SISO639LANGNAME2);
    let iso2 = locale_string(lang_id, LOCALE_SISO639LANGNAME);
    let eng = locale_string(lang_id, LOCALE_SENGLISHLANGUAGENAME);
    let nat = locale_string(lang_id, LOCALE_SNATIVELANGUAGENAME);
    let short = format_short(lang_id, &iso3, &iso2);
    let mut name = format_name(&eng, &nat);
    if name.is_empty() {
        name = short.clone();
    }
    Layout { hkl: raw, short, name }
}

fn resolve_uwp_child(h: HWND) -> HWND {
    if h.0.is_null() {
        return h;
    }
    let mut buf = [0u16; 64];
    let n = unsafe { GetClassNameW(h, &mut buf) };
    if n > 0 && String::from_utf16_lossy(&buf[..n as usize]) == "ApplicationFrameWindow" {
        if let Ok(child) = unsafe { FindWindowExW(Some(h), None, w!("Windows.UI.Core.CoreWindow"), None) } {
            if !child.0.is_null() {
                return child;
            }
        }
    }
    h
}

fn focused_hwnd(fallback: isize) -> HWND {
    if fallback != 0 {
        let h = HWND(fallback as *mut core::ffi::c_void);
        if unsafe { IsWindow(Some(h)) }.as_bool() {
            return resolve_uwp_child(h);
        }
    }
    let mut gti = GUITHREADINFO { cbSize: core::mem::size_of::<GUITHREADINFO>() as u32, ..Default::default() };
    if unsafe { GetGUIThreadInfo(0, &mut gti) }.is_ok() {
        if !gti.hwndFocus.0.is_null() {
            return resolve_uwp_child(gti.hwndFocus);
        }
        if !gti.hwndActive.0.is_null() {
            return resolve_uwp_child(gti.hwndActive);
        }
    }
    resolve_uwp_child(unsafe { GetForegroundWindow() })
}

/// Active keyboard layout for the focused window (or `fallback_hwnd` if provided).
pub fn current(fallback_hwnd: isize) -> Layout {
    let h = focused_hwnd(fallback_hwnd);
    let tid = if !h.0.is_null() { unsafe { GetWindowThreadProcessId(h, None) } } else { 0 };
    let mut hkl = unsafe { GetKeyboardLayout(tid) };
    if hkl.0.is_null() {
        hkl = unsafe { GetKeyboardLayout(0) };
    }
    if hkl.0.is_null() {
        return Layout::default();
    }
    layout_from_hkl(hkl)
}

/// All keyboard layouts currently loaded in Windows, deduplicated by HKL.
pub fn installed() -> Vec<Layout> {
    let count = unsafe { GetKeyboardLayoutList(None) };
    if count <= 0 {
        return vec![];
    }
    let mut raw = vec![HKL::default(); count as usize];
    let got = unsafe { GetKeyboardLayoutList(Some(&mut raw)) };
    if got <= 0 {
        return vec![];
    }
    raw.truncate(got as usize);
    let mut out: Vec<Layout> = Vec::with_capacity(raw.len());
    for hkl in raw {
        if hkl.0.is_null() {
            continue;
        }
        let id = hkl.0 as isize;
        if !out.iter().any(|l| l.hkl == id) {
            out.push(layout_from_hkl(hkl));
        }
    }
    out
}

/// Ask `target_hwnd` (or the focused window) to switch to keyboard layout `hkl`.
pub fn switch_to(target_hwnd: isize, hkl: isize) -> bool {
    if hkl == 0 {
        return false;
    }
    let h = focused_hwnd(target_hwnd);
    if h.0.is_null() {
        return false;
    }
    let tid = unsafe { GetWindowThreadProcessId(h, None) };
    if tid == unsafe { GetCurrentThreadId() } {
        let _ = unsafe { ActivateKeyboardLayout(HKL(hkl as *mut core::ffi::c_void), KLF_SETFORPROCESS) };
    }
    unsafe { PostMessageW(Some(h), WM_INPUTLANGCHANGEREQUEST, WPARAM(0), LPARAM(hkl)) }.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_persian_and_iso_codes() {
        assert_eq!(format_short(0x0429, "fas", "fa"), "PER");
        assert_eq!(format_short(0x0409, "eng", "en"), "ENG");
        assert_eq!(format_short(0x0415, "", "pl"), "PL");
        assert_eq!(format_short(0x0407, "", ""), "0407");
    }

    #[test]
    fn formats_english_and_native_names() {
        assert_eq!(format_name("Persian", "فارسی"), "Persian (فارسی)");
        assert_eq!(format_name("English", "English"), "English");
        assert_eq!(format_name("English", "english"), "English");
        assert_eq!(format_name("", "Deutsch"), "Deutsch");
        assert_eq!(format_name("French", ""), "French");
        assert_eq!(format_name("", ""), "");
    }

    #[test]
    fn cycles_installed_layouts() {
        let en = Layout { hkl: 0x04090409, short: "ENG".into(), name: "English".into() };
        let fa = Layout { hkl: 0x04290429, short: "PER".into(), name: "Persian".into() };
        assert_eq!(next_hkl(0x04090409, std::slice::from_ref(&en)), None);
        assert_eq!(next_hkl(0x04090409, &[en.clone(), fa.clone()]), Some(0x04290429));
        assert_eq!(next_hkl(0x04290429, &[en.clone(), fa.clone()]), Some(0x04090409));
        assert_eq!(next_hkl(0x04070407, &[en, fa]), Some(0x04090409));
    }
}
