use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use jwalk::WalkDir;

use crate::models::{ConfidenceLevel, FindingCategory, ScanFinding};
use crate::native_win32;

/// Protected Start Menu folders belonging to Windows itself that must never be touched.
const PROTECTED_START_MENU_SUBPATHS: &[&str] = &[
    r"\administrative tools\",
    r"\system tools\",
    r"\windows accessories\",
    r"\windows administrative tools\",
    r"\windows ease of access\",
    r"\windows powershell\",
    r"\windows system\",
    r"\accessibility\",
    r"\maintenance\",
    r"\startup\",
];

/// Expected Shell Link CLSID (`00021401-0000-0000-C000-000000000046`) in binary `.lnk` headers.
const SHELL_LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// Scans Start Menu `Programs` folders (Current User + All Users) for broken `.lnk`
/// shortcuts pointing to missing targets on mounted fixed local drives.
///
/// Uses a pure-Rust MS-SHLLINK binary parser (zero `powershell.exe`, zero `WScript.Shell`,
/// zero `unsafe`), strictly skipping MSI advertised (`HasDarwinID`) and env-var shortcuts.
pub fn scan_broken_shortcuts() -> Vec<ScanFinding> {
    let mut roots = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        roots.push(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs"),
        );
    }
    if let Ok(progdata) = std::env::var("ProgramData") {
        roots.push(
            PathBuf::from(progdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs"),
        );
    }

    let mut seen = HashSet::new();
    let mut findings = Vec::new();

    for root in roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(&root)
            .parallelism(jwalk::Parallelism::Serial)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let is_lnk = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
            if !is_lnk {
                continue;
            }

            let lnk_str = path.to_string_lossy().to_string();
            let lower_lnk = lnk_str.to_lowercase();
            if PROTECTED_START_MENU_SUBPATHS
                .iter()
                .any(|seg| lower_lnk.contains(seg))
            {
                continue;
            }

            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let Some(target) = parse_lnk_local_target(&bytes) else {
                continue;
            };

            if target.len() < 4 || !is_drive_letter_path(&target) {
                continue;
            }
            let target_lower = target.to_lowercase();
            if target_lower.contains(r"\windows\system32\")
                || target_lower.contains(r"\windows\syswow64\")
                || target_lower.contains(r"\windowsapps\")
                || target_lower.contains(r"\windows\installer\")
            {
                continue;
            }

            let drive_root = &target[..3];
            if !native_win32::is_fixed_drive_mounted(drive_root) {
                continue;
            }
            if Path::new(&target).exists() {
                continue;
            }
            if !seen.insert(lower_lnk.clone()) {
                continue;
            }

            let meta = fs::metadata(&path).ok();
            let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let last_modified = meta
                .and_then(|m| m.modified().ok())
                .map(|st| DateTime::<Utc>::from(st).to_rfc3339());

            let base_name = path
                .file_stem()
                .and_then(|n| n.to_str())
                .unwrap_or("Shortcut");
            let parent_folder = path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("Start Menu");

            let display_name = if parent_folder.eq_ignore_ascii_case("programs") {
                format!("{base_name}.lnk")
            } else {
                format!("{parent_folder} — {base_name}")
            };

            findings.push(ScanFinding {
                id: format!("lnk:{lower_lnk}"),
                category: FindingCategory::Temp,
                name: display_name,
                path: lnk_str.clone(),
                display_subtitle: Some(format!("Broken shortcut → {target}")),
                size_bytes,
                file_count: 1,
                reason: format!(
                    "Broken Start Menu shortcut pointing to deleted target '{target}'."
                ),
                confidence_score: 96,
                confidence_level: ConfidenceLevel::High,
                source_root: "Start Menu".to_string(),
                has_user_data: false,
                last_modified,
                evidence: vec![
                    format!("Shortcut: {lnk_str}"),
                    format!("Missing target (not found on disk): {target}"),
                ],
                identified_app: Some(parent_folder.to_string()),
                identified_vendor: None,
                app_category: Some("Broken Shortcut".to_string()),
                knowledge_note: Some(
                    "Orphaned Windows Start Menu shortcut left behind after uninstalling or moving software."
                        .to_string(),
                ),
                content_tags: Vec::new(),
            });
        }
    }

    findings
}

/// Parses a Windows `.lnk` (MS-SHLLINK) binary file and returns its local target path
/// from the `LinkInfo` block when it is a plain local filesystem shortcut (never MSI Darwin).
pub fn parse_lnk_local_target(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 76 {
        return None;
    }
    let header_size = read_u32_le(bytes, 0)?;
    if header_size != 0x4C {
        return None;
    }
    if bytes.get(4..20)? != SHELL_LINK_CLSID {
        return None;
    }

    let flags = read_u32_le(bytes, 20)?;
    let has_id_list = (flags & 0x0000_0001) != 0;
    let has_link_info = (flags & 0x0000_0002) != 0;
    let has_exp_string = (flags & 0x0000_0200) != 0;
    let has_darwin_id = (flags & 0x0000_1000) != 0;

    // Skip MSI Advertised (Darwin) shortcuts and environment-variable expanded shortcuts
    if !has_link_info || has_darwin_id || has_exp_string {
        return None;
    }

    let mut pos: usize = 76;
    if has_id_list {
        let id_list_size = usize::from(read_u16_le(bytes, pos)?);
        pos = pos.checked_add(2)?.checked_add(id_list_size)?;
    }

    let link_info_size = read_u32_le(bytes, pos)? as usize;
    let link_info_end = pos.checked_add(link_info_size)?;
    if link_info_size < 0x1C || link_info_end > bytes.len() {
        return None;
    }
    let li = bytes.get(pos..link_info_end)?;

    let li_header_size = read_u32_le(li, 4)? as usize;
    let li_flags = read_u32_le(li, 8)?;
    // Bit 0: VolumeIDAndLocalBasePath must be set (skip pure network shares)
    if (li_flags & 0x01) == 0 {
        return None;
    }

    // Prefer Unicode offsets when LinkInfoHeaderSize >= 0x24
    let (base_path, suffix) = if li_header_size >= 0x24 {
        let base_off = read_u32_le(li, 28)? as usize;
        let suf_off = read_u32_le(li, 32)? as usize;
        (
            read_utf16le_z(li, base_off).unwrap_or_default(),
            read_utf16le_z(li, suf_off).unwrap_or_default(),
        )
    } else {
        let base_off = read_u32_le(li, 16)? as usize;
        let suf_off = read_u32_le(li, 24)? as usize;
        (
            read_ansi_z(li, base_off).unwrap_or_default(),
            read_ansi_z(li, suf_off).unwrap_or_default(),
        )
    };

    if base_path.is_empty() {
        return None;
    }
    if suffix.is_empty() {
        Some(base_path)
    } else if base_path.ends_with('\\') || suffix.starts_with('\\') {
        Some(format!("{base_path}{suffix}"))
    } else {
        Some(format!("{base_path}\\{suffix}"))
    }
}

fn is_drive_letter_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_ansi_z(bytes: &[u8], off: usize) -> Option<String> {
    if off == 0 || off >= bytes.len() {
        return None;
    }
    let slice = bytes.get(off..)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    Some(String::from_utf8_lossy(&slice[..end]).to_string())
}

fn read_utf16le_z(bytes: &[u8], off: usize) -> Option<String> {
    if off == 0 || off >= bytes.len() {
        return None;
    }
    let slice = bytes.get(off..)?;
    let mut units = Vec::new();
    for &[lo, hi] in slice.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([lo, hi]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Some(String::from_utf16_lossy(&units))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_lnk(flags: u32, local_path: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 76];
        buf[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        buf[4..20].copy_from_slice(&SHELL_LINK_CLSID);
        buf[20..24].copy_from_slice(&flags.to_le_bytes());

        // LinkInfo (header 0x1C + LocalBasePath + CommonPathSuffix "\0")
        let mut li = vec![0u8; 0x1C];
        let base_off = 0x1Cu32;
        li.extend_from_slice(local_path.as_bytes());
        li.push(0);
        let suf_off = li.len() as u32;
        li.push(0);

        let li_size = li.len() as u32;
        li[0..4].copy_from_slice(&li_size.to_le_bytes());
        li[4..8].copy_from_slice(&0x1Cu32.to_le_bytes());
        li[8..12].copy_from_slice(&0x01u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        li[16..20].copy_from_slice(&base_off.to_le_bytes());
        li[24..28].copy_from_slice(&suf_off.to_le_bytes());

        buf.extend_from_slice(&li);
        buf
    }

    #[test]
    fn parses_local_lnk_target_and_skips_msi_darwin_shortcuts() {
        let normal = build_synthetic_lnk(0x0000_0002, r"E:\OldApp\app.exe");
        assert_eq!(
            parse_lnk_local_target(&normal).as_deref(),
            Some(r"E:\OldApp\app.exe")
        );

        let darwin = build_synthetic_lnk(0x0000_1002, r"C:\Program Files\Office\app.exe");
        assert_eq!(parse_lnk_local_target(&darwin), None);
    }
}
