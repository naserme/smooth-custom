//! Windows taskbar Jump Lists: custom destinations (`*.customDestinations-ms`)
//! and automatic recent/frequent items (`IApplicationDocumentLists`).
use crate::util::take;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use windows::core::*;
use windows::Win32::Foundation::PROPERTYKEY;
use windows::Win32::System::Com::{CoCreateInstance, IPersistFile, IPersistStream, IStream, CLSCTX_INPROC_SERVER, STGM_READ};
use windows::Win32::UI::Shell::Common::IObjectArray;
use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
use windows::Win32::UI::Shell::{
    ApplicationDocumentLists, IApplicationDocumentLists, IShellItem, IShellLinkW, SHCreateMemStream, SHLoadIndirectString, ShellExecuteW, ShellLink, ADLT_FREQUENT, ADLT_RECENT, APPDOCLISTTYPE,
    SIGDN_FILESYSPATH, SIGDN_NORMALDISPLAY, SLGP_RAWPATH,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// `PKEY_Title` = `{F29F85E0-4FF9-1068-AB91-08002B27B3D9}:2`
const PKEY_TITLE: PROPERTYKEY = PROPERTYKEY { fmtid: GUID::from_u128(0xF29F85E0_4FF9_1068_AB91_08002B27B3D9), pid: 2 };
/// `PKEY_AppUserModel_ID` = `{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}:5`
const PKEY_APPID: PROPERTYKEY = PROPERTYKEY { fmtid: GUID::from_u128(0x9F4C2855_9F79_4B39_A8D0_E1D42DE1D5F3), pid: 5 };
/// `PKEY_AppUserModel_IsDestListSeparator` = `{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}:6`
const PKEY_IS_SEPARATOR: PROPERTYKEY = PROPERTYKEY { fmtid: GUID::from_u128(0x9F4C2855_9F79_4B39_A8D0_E1D42DE1D5F3), pid: 6 };

const MAX_PER_SECTION: usize = 8;
const MAX_TASKS: usize = 4;
const MAX_TOTAL: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpItem {
    pub title: String,
    pub target: String,
    pub args: String,
    pub workdir: String,
    pub is_task: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpSection {
    pub title: String,
    pub items: Vec<JumpItem>,
}

/// Standard Windows Jump List CRC-64 over UTF-16LE bytes of the upper-cased AppID.
pub fn appid_crc64(s: &str) -> String {
    const POLY: u64 = 0x92C6_4265_D321_39A4;
    let mut crc = 0xFFFF_FFFF_FFFF_FFFFu64;
    for unit in s.to_uppercase().encode_utf16() {
        for b in unit.to_le_bytes() {
            let mut v = (crc ^ b as u64) & 0xFF;
            for _ in 0..8 {
                v = if v & 1 != 0 { (v >> 1) ^ POLY } else { v >> 1 };
            }
            crc = v ^ (crc >> 8);
        }
    }
    format!("{crc:016x}")
}

fn is_hex16(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn recent_dir(sub: &str) -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Recent").join(sub))
}

fn utf16_text(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

fn resolve_indirect(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('@') {
        return trimmed.to_string();
    }
    let mut out = [0u16; 512];
    unsafe {
        if SHLoadIndirectString(&HSTRING::from(trimmed), &mut out, None).is_ok() {
            let s = utf16_text(&out);
            if !s.is_empty() {
                return s;
            }
        }
    }
    trimmed.to_string()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extract a clean display name from common Jump List argument forms.
pub fn title_from_args(args: &str) -> Option<String> {
    let a = args.trim();
    if a.is_empty() {
        return None;
    }
    if let Some(pos) = a.find("file:///") {
        let rest = &a[pos + 8..];
        let end = rest.find(['"', '\'']).unwrap_or(rest.len());
        let decoded = percent_decode(rest[..end].trim_end_matches('/'));
        let name = decoded.rsplit(['/', '\\']).next().unwrap_or("").trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    let unquoted = a.trim_matches('"').trim_matches('\'').trim_end_matches(['\\', '/']);
    if !unquoted.starts_with('-') && (unquoted.contains('\\') || unquoted.contains('/')) {
        let name = unquoted.rsplit(['\\', '/']).next().unwrap_or("").trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

fn lnk_aumid(path: &str) -> Option<String> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        link.cast::<IPersistFile>().ok()?.Load(&HSTRING::from(path), STGM_READ).ok()?;
        let store: IPropertyStore = link.cast().ok()?;
        let v = store.GetValue(&PKEY_APPID).ok()?;
        let s = v.to_string();
        (!s.is_empty()).then_some(s)
    }
}

fn extract_link(link: &IShellLinkW, is_task: bool) -> Option<JumpItem> {
    unsafe {
        let ps = link.cast::<IPropertyStore>().ok();
        if let Some(store) = &ps {
            if let Ok(v) = store.GetValue(&PKEY_IS_SEPARATOR) {
                if bool::try_from(&v) == Ok(true) {
                    return None;
                }
            }
        }
        let mut buf = [0u16; 1024];
        let _ = link.GetPath(&mut buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32);
        let mut target = utf16_text(&buf);
        if target.is_empty() {
            buf.fill(0);
            let _ = link.GetPath(&mut buf, std::ptr::null_mut(), 0);
            target = utf16_text(&buf);
        }
        if target.is_empty() {
            return None;
        }
        buf.fill(0);
        let _ = link.GetArguments(&mut buf);
        let args = utf16_text(&buf);
        buf.fill(0);
        let _ = link.GetWorkingDirectory(&mut buf);
        let workdir = utf16_text(&buf);
        buf.fill(0);
        let _ = link.GetDescription(&mut buf);
        let desc = resolve_indirect(&utf16_text(&buf));

        let prop_title = ps.as_ref().and_then(|s| s.GetValue(&PKEY_TITLE).ok()).map(|v| resolve_indirect(&v.to_string())).filter(|s| !s.is_empty());

        let title = prop_title
            .or_else(|| (!desc.is_empty()).then_some(desc))
            .or_else(|| title_from_args(&args))
            .or_else(|| Path::new(&target).file_stem().map(|s| s.to_string_lossy().into_owned()).filter(|s| !s.is_empty()))?;

        Some(JumpItem { title, target, args, workdir, is_task })
    }
}

fn read_auto_list(app_id: &str, kind: APPDOCLISTTYPE, limit: u32) -> Vec<JumpItem> {
    if app_id.is_empty() {
        return vec![];
    }
    let read = || -> Result<Vec<JumpItem>> {
        unsafe {
            let adl: IApplicationDocumentLists = CoCreateInstance(&ApplicationDocumentLists, None, CLSCTX_INPROC_SERVER)?;
            adl.SetAppID(&HSTRING::from(app_id))?;
            let arr: IObjectArray = adl.GetList(kind, limit)?;
            let n = arr.GetCount()?;
            let mut out = Vec::new();
            for i in 0..n {
                if let Ok(item) = arr.GetAt::<IShellItem>(i) {
                    let title = item.GetDisplayName(SIGDN_NORMALDISPLAY).map(take).unwrap_or_default();
                    let target = item.GetDisplayName(SIGDN_FILESYSPATH).map(take).unwrap_or_default();
                    if !title.is_empty() && !target.is_empty() {
                        out.push(JumpItem { title, target, args: String::new(), workdir: String::new(), is_task: false });
                    }
                } else if let Ok(link) = arr.GetAt::<IShellLinkW>(i) {
                    if let Some(it) = extract_link(&link, false) {
                        out.push(it);
                    }
                }
            }
            Ok(out)
        }
    };
    read().unwrap_or_default()
}

fn read_exact(stm: &IStream, dst: &mut [u8]) -> bool {
    let mut done = 0usize;
    while done < dst.len() {
        let mut read = 0u32;
        let hr = unsafe { stm.Read(dst[done..].as_mut_ptr() as _, (dst.len() - done) as u32, Some(&mut read)) };
        if hr.is_err() || read == 0 {
            return false;
        }
        done += read as usize;
    }
    true
}

fn read_u32(stm: &IStream) -> Option<u32> {
    let mut b = [0u8; 4];
    read_exact(stm, &mut b).then(|| u32::from_le_bytes(b))
}

fn read_u16(stm: &IStream) -> Option<u16> {
    let mut b = [0u8; 2];
    read_exact(stm, &mut b).then(|| u16::from_le_bytes(b))
}

fn read_guid(stm: &IStream) -> Option<GUID> {
    let mut b = [0u8; 16];
    read_exact(stm, &mut b).then(|| GUID {
        data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        data2: u16::from_le_bytes([b[4], b[5]]),
        data3: u16::from_le_bytes([b[6], b[7]]),
        data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
    })
}

fn read_custom_file(file: &Path, app_id: &str) -> Vec<JumpSection> {
    let Ok(bytes) = std::fs::read(file) else { return vec![] };
    if bytes.len() < 12 {
        return vec![];
    }
    let Some(stm) = (unsafe { SHCreateMemStream(Some(&bytes)) }) else { return vec![] };
    let (Some(_ver), Some(cat_count), Some(_unk)) = (read_u32(&stm), read_u32(&stm), read_u32(&stm)) else {
        return vec![];
    };
    if cat_count == 0 || cat_count > 16 {
        return vec![];
    }
    let clsid_lnk = ShellLink;
    let mut sections = Vec::new();

    for c in 0..cat_count {
        let Some(ctype) = read_u32(&stm) else { break };
        match ctype {
            0 => {
                let Some(slen) = read_u16(&stm) else { break };
                if slen > 256 {
                    break;
                }
                let mut tb = vec![0u8; slen as usize * 2];
                if !read_exact(&stm, &mut tb) {
                    break;
                }
                let title_raw = String::from_utf16_lossy(&tb.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect::<Vec<_>>());
                let title = resolve_indirect(&title_raw);
                let Some(count) = read_u32(&stm) else { break };
                if count > 64 {
                    break;
                }
                let mut items = Vec::new();
                let mut ok = true;
                for _ in 0..count {
                    let Some(g) = read_guid(&stm) else {
                        ok = false;
                        break;
                    };
                    if g != clsid_lnk {
                        ok = false;
                        break;
                    }
                    let item = unsafe {
                        let Ok(link) = CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER) else {
                            ok = false;
                            break;
                        };
                        let Ok(ps) = link.cast::<IPersistStream>() else {
                            ok = false;
                            break;
                        };
                        if ps.Load(&stm).is_err() {
                            ok = false;
                            break;
                        }
                        extract_link(&link, false)
                    };
                    if let Some(it) = item {
                        items.push(it);
                    }
                }
                if !items.is_empty() {
                    sections.push(JumpSection { title: if title.is_empty() { "Recent".into() } else { title }, items });
                }
                if !ok {
                    break;
                }
            }
            1 => {
                let Some(known_id) = read_u32(&stm) else { break };
                let (title, kind) = match known_id {
                    1 => ("Frequent", ADLT_FREQUENT),
                    2 => ("Recent", ADLT_RECENT),
                    _ => {
                        let _ = read_u32(&stm);
                        continue;
                    }
                };
                let items = read_auto_list(app_id, kind, MAX_PER_SECTION as u32);
                if !items.is_empty() {
                    sections.push(JumpSection { title: title.into(), items });
                }
            }
            2 => {
                let Some(count) = read_u32(&stm) else { break };
                if count > 32 {
                    break;
                }
                let mut items = Vec::new();
                let mut ok = true;
                for _ in 0..count {
                    let Some(g) = read_guid(&stm) else {
                        ok = false;
                        break;
                    };
                    if g != clsid_lnk {
                        ok = false;
                        break;
                    }
                    let item = unsafe {
                        let Ok(link) = CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER) else {
                            ok = false;
                            break;
                        };
                        let Ok(ps) = link.cast::<IPersistStream>() else {
                            ok = false;
                            break;
                        };
                        if ps.Load(&stm).is_err() {
                            ok = false;
                            break;
                        }
                        extract_link(&link, true)
                    };
                    if let Some(it) = item {
                        items.push(it);
                    }
                }
                if !items.is_empty() {
                    sections.push(JumpSection { title: "Tasks".into(), items });
                }
                if !ok {
                    break;
                }
            }
            _ => break,
        }
        if c + 1 < cat_count && read_u32(&stm).is_none() {
            break;
        }
    }
    sections
}

fn cap_and_dedup(mut sections: Vec<JumpSection>) -> Vec<JumpSection> {
    // Non-task sections first (e.g. Recent Folders / Recent), Tasks last.
    sections.sort_by_key(|s| s.title.eq_ignore_ascii_case("Tasks"));
    let mut seen = HashSet::new();
    let mut total = 0usize;
    let mut out = Vec::new();
    for s in sections {
        if total >= MAX_TOTAL {
            break;
        }
        let limit = if s.title.eq_ignore_ascii_case("Tasks") { MAX_TASKS } else { MAX_PER_SECTION };
        let mut items = Vec::new();
        for it in s.items {
            if items.len() >= limit || total >= MAX_TOTAL {
                break;
            }
            let key = (it.title.to_lowercase(), it.target.to_lowercase(), it.args.to_lowercase());
            if seen.insert(key) {
                items.push(it);
                total += 1;
            }
        }
        if !items.is_empty() {
            out.push(JumpSection { title: s.title, items });
        }
    }
    out
}

/// Read the Windows taskbar Jump List sections for an app.
pub fn for_app(id: &str, target: &str) -> Vec<JumpSection> {
    let mut candidates: Vec<(String, String)> = Vec::new();
    if id.to_lowercase().ends_with(".lnk") {
        if let Some(aumid) = lnk_aumid(id) {
            let h = appid_crc64(&aumid);
            candidates.push((aumid, h));
        }
        if let Some(parent) = Path::new(id).parent().and_then(|p| p.file_name()).map(|s| s.to_string_lossy().into_owned()) {
            if is_hex16(&parent) {
                candidates.push((String::new(), parent.to_lowercase()));
            }
        }
    } else if !id.is_empty() {
        candidates.push((id.to_string(), appid_crc64(id)));
    }
    if !target.is_empty() && !target.eq_ignore_ascii_case(id) {
        candidates.push((target.to_string(), appid_crc64(target)));
    }

    if let Some(cust_dir) = recent_dir("CustomDestinations") {
        for (app_id, hash) in &candidates {
            let p = cust_dir.join(format!("{hash}.customDestinations-ms"));
            if p.is_file() {
                let secs = read_custom_file(&p, app_id);
                if !secs.is_empty() {
                    return cap_and_dedup(secs);
                }
            }
        }
    }

    for (app_id, _) in &candidates {
        if app_id.is_empty() {
            continue;
        }
        let recent = read_auto_list(app_id, ADLT_RECENT, MAX_PER_SECTION as u32);
        if !recent.is_empty() {
            return cap_and_dedup(vec![JumpSection { title: "Recent".into(), items: recent }]);
        }
        let freq = read_auto_list(app_id, ADLT_FREQUENT, MAX_PER_SECTION as u32);
        if !freq.is_empty() {
            return cap_and_dedup(vec![JumpSection { title: "Frequent".into(), items: freq }]);
        }
    }
    vec![]
}

/// Launch a Jump List item via `ShellExecuteW`.
pub fn launch(item: &JumpItem) -> bool {
    let dir = if !item.workdir.is_empty() && Path::new(&item.workdir).is_dir() {
        item.workdir.clone()
    } else {
        Path::new(&item.target).parent().filter(|p| p.is_dir()).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
    };
    let target_h = HSTRING::from(&item.target);
    let args_h = HSTRING::from(&item.args);
    let dir_h = HSTRING::from(&dir);
    let args_p = if item.args.is_empty() { PCWSTR::null() } else { PCWSTR(args_h.as_ptr()) };
    let dir_p = if dir.is_empty() { PCWSTR::null() } else { PCWSTR(dir_h.as_ptr()) };
    unsafe { ShellExecuteW(None, w!("open"), &target_h, args_p, dir_p, SW_SHOWNORMAL).0 as isize > 32 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appid_hashes_match_windows() {
        assert_eq!(appid_crc64("Microsoft.VisualStudioCode"), "1ced32d74a95c7bc");
        assert_eq!(appid_crc64("Chrome"), "5d696d521de238c3");
        assert_eq!(appid_crc64("Microsoft.Windows.Explorer"), "f01b4d95cf55d32a");
    }

    #[test]
    fn extracts_titles_from_args() {
        assert_eq!(title_from_args(r#""E:\my projects\nemora""#), Some("nemora".into()));
        assert_eq!(title_from_args(r#"--folder-uri "file:///e%3A/Projects/ifund/ifund-front""#), Some("ifund-front".into()));
    }

    #[test]
    fn guid_wire_bytes_match_shell_link() {
        let b = [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
        let g = GUID {
            data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_le_bytes([b[4], b[5]]),
            data3: u16::from_le_bytes([b[6], b[7]]),
            data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        };
        assert_eq!(g, ShellLink);
    }
}
