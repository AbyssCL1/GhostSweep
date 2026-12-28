use std::collections::HashSet;
use std::path::Path;

use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::{RegKey, RegValue, HKEY};

use crate::inventory::ActiveInventory;
use crate::knowledge_base::{BrainResolution, KnowledgeBase};
use crate::models::{
    ConfidenceLevel, FindingCategory, InventoryMatch, ScanFinding, WhitelistDecision,
};

/// Registry subtrees under HKCU\Software and HKLM\Software that are Windows/OS
/// internals and must never be flagged.
const SKIPPED_SOFTWARE_ROOTS: &[&str] = &[
    "microsoft",
    "windows",
    "classes",
    "clients",
    "policies",
    "registeredapplications",
    "wow6432node",
    "odbc",
    "partners",
    "khronos",
    "mozilla",
    "google",
    "intel",
    "nvidia corporation",
    "amd",
    "ati technologies",
    "realtek",
    "valve",
    "steam",
    "riot games",
    "epic games",
];

/// Scans Windows Registry (strictly read-only) for:
/// 1. Orphan vendor/app keys in `HKCU\Software` and `HKLM\SOFTWARE` confirmed uninstalled by the Forensic Brain
/// 2. Broken `.exe`/`.dll`/`.ico` path references (`Path not found`) in `HKCU\Software`, `HKLM\SOFTWARE`, `WOW6432Node`
/// 3. Broken Startup (`Run`) entries pointing to deleted executables
/// 4. Broken `App Paths` entries pointing to deleted executables
pub fn scan_broken_registry(inventory: &ActiveInventory, kb: &KnowledgeBase) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let mut seen_keys = HashSet::new();

    scan_software_hive(
        HKEY_CURRENT_USER,
        "HKCU",
        "Software",
        inventory,
        kb,
        &mut seen_keys,
        &mut findings,
    );
    scan_software_hive(
        HKEY_LOCAL_MACHINE,
        "HKLM",
        "SOFTWARE",
        inventory,
        kb,
        &mut seen_keys,
        &mut findings,
    );
    scan_software_hive(
        HKEY_LOCAL_MACHINE,
        "HKLM",
        r"SOFTWARE\WOW6432Node",
        inventory,
        kb,
        &mut seen_keys,
        &mut findings,
    );

    scan_broken_run_entries(
        HKEY_CURRENT_USER,
        "HKCU",
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        &mut seen_keys,
        &mut findings,
    );
    scan_broken_run_entries(
        HKEY_LOCAL_MACHINE,
        "HKLM",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        &mut seen_keys,
        &mut findings,
    );

    scan_broken_app_paths(
        HKEY_CURRENT_USER,
        "HKCU",
        r"Software\Microsoft\Windows\CurrentVersion\App Paths",
        inventory,
        &mut seen_keys,
        &mut findings,
    );
    scan_broken_app_paths(
        HKEY_LOCAL_MACHINE,
        "HKLM",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        inventory,
        &mut seen_keys,
        &mut findings,
    );

    scan_ghost_uninstall_entries(
        HKEY_LOCAL_MACHINE,
        "HKLM",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        inventory,
        &mut seen_keys,
        &mut findings,
    );
    scan_ghost_uninstall_entries(
        HKEY_LOCAL_MACHINE,
        "HKLM",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        inventory,
        &mut seen_keys,
        &mut findings,
    );
    scan_ghost_uninstall_entries(
        HKEY_CURRENT_USER,
        "HKCU",
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        inventory,
        &mut seen_keys,
        &mut findings,
    );

    findings
}

/// Detects ghost entries in Windows "Add or Remove Programs" (`Uninstall` keys) whose
/// non-MSI uninstaller `.exe`, `InstallLocation`, and `DisplayIcon` executable are ALL
/// missing from disk on a mounted drive.
fn scan_ghost_uninstall_entries(
    hive: HKEY,
    hive_label: &str,
    subkey: &str,
    inventory: &ActiveInventory,
    seen_keys: &mut HashSet<String>,
    findings: &mut Vec<ScanFinding>,
) {
    let root = RegKey::predef(hive);
    let Ok(uninst_root) = root.open_subkey_with_flags(subkey, KEY_READ) else {
        return;
    };

    for child_name in uninst_root.enum_keys().flatten() {
        let Ok(entry_key) = uninst_root.open_subkey_with_flags(&child_name, KEY_READ) else {
            continue;
        };

        let display_name: String = entry_key
            .get_value::<String, _>("DisplayName")
            .unwrap_or_default()
            .trim()
            .to_string();
        if display_name.is_empty() {
            continue;
        }

        // Skip OS/Windows Installer components, patches, and protected vendors
        if entry_key
            .get_value::<u32, _>("SystemComponent")
            .unwrap_or(0)
            == 1
            || entry_key
                .get_value::<u32, _>("WindowsInstaller")
                .unwrap_or(0)
                == 1
            || entry_key.get_value::<String, _>("ParentKeyName").is_ok()
        {
            continue;
        }

        let publisher: String = entry_key
            .get_value::<String, _>("Publisher")
            .unwrap_or_default()
            .trim()
            .to_string();
        if inventory.whitelist().check_folder_name(&display_name) != WhitelistDecision::Allowed {
            continue;
        }
        if !publisher.is_empty()
            && inventory.whitelist().check_folder_name(&publisher) != WhitelistDecision::Allowed
        {
            continue;
        }

        let uninstall_str: String = entry_key
            .get_value::<String, _>("UninstallString")
            .unwrap_or_default();
        if uninstall_str.is_empty() {
            continue;
        }
        let uninst_lower = uninstall_str.to_lowercase();
        if uninst_lower.contains("msiexec")
            || uninst_lower.contains("rundll32")
            || uninst_lower.contains("steam://")
            || uninst_lower.contains("com.epicgames.launcher://")
        {
            continue;
        }

        let Some(uninst_exe) = extract_first_exe_path(&uninstall_str) else {
            continue;
        };

        // Only consider mounted drives (`X:\` exists) and skip Windows system binaries
        let exe_lower = uninst_exe.to_lowercase();
        if exe_lower.contains(r"\windows\system32\")
            || exe_lower.contains(r"\windows\syswow64\")
            || exe_lower.contains(r"\windowsapps\")
        {
            continue;
        }
        if uninst_exe.len() < 4 || !Path::new(&uninst_exe[..3]).exists() {
            continue;
        }
        if Path::new(&uninst_exe).exists() {
            continue;
        }

        // Double-check InstallLocation & DisplayIcon: if either still exists on disk, DO NOT flag
        let install_loc: String = entry_key
            .get_value::<String, _>("InstallLocation")
            .unwrap_or_default()
            .trim()
            .trim_matches('"')
            .to_string();
        if !install_loc.is_empty() && Path::new(&install_loc).exists() {
            continue;
        }

        if let Ok(icon_raw) = entry_key.get_value::<String, _>("DisplayIcon") {
            if let Some(icon_exe) = extract_first_exe_path(&icon_raw) {
                if Path::new(&icon_exe).exists() {
                    continue;
                }
            }
        }

        let full_path = format!(r"{hive_label}\{subkey}\{child_name}");
        if !seen_keys.insert(full_path.to_lowercase()) {
            continue;
        }

        findings.push(ScanFinding {
            id: format!("reg:{}", full_path.to_lowercase()),
            category: FindingCategory::Registry,
            name: format!("{display_name} (Ghost Uninstall Entry)"),
            path: full_path.clone(),
            display_subtitle: Some(format!("Missing uninstaller: {uninst_exe}")),
            size_bytes: 0,
            file_count: 1,
            reason: format!(
                "Ghost entry in Add/Remove Programs: uninstaller '{uninst_exe}' no longer exists on disk."
            ),
            confidence_score: 95,
            confidence_level: ConfidenceLevel::High,
            source_root: "Uninstall Registry".to_string(),
            has_user_data: false,
            last_modified: None,
            evidence: vec![
                format!("Registry key: {full_path}"),
                format!("Missing uninstaller executable: {uninst_exe}"),
                "InstallLocation and DisplayIcon targets also do not exist on disk.".to_string(),
            ],
            identified_app: Some(display_name),
            identified_vendor: if publisher.is_empty() {
                None
            } else {
                Some(publisher)
            },
            app_category: Some("Ghost Uninstall Entry".to_string()),
            knowledge_note: Some(
                "Orphaned entry in Windows Settings → Installed Apps pointing to a removed program."
                    .to_string(),
            ),
            content_tags: Vec::new(),
        });
    }
}

fn extract_first_exe_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = after_quote.find('"') {
            let candidate = after_quote[..end_quote].trim();
            if is_local_exe_path(candidate) {
                return Some(candidate.to_string());
            }
        }
    }
    let lower = trimmed.to_lowercase();
    for ext in [".exe", ".bat", ".cmd"] {
        if let Some(idx) = lower.find(ext) {
            let end = idx + ext.len();
            let candidate = trimmed[..end].trim().trim_matches('"');
            if is_local_exe_path(candidate) {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

fn is_local_exe_path(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    bytes.len() > 6 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' && {
        let l = candidate.to_lowercase();
        l.ends_with(".exe") || l.ends_with(".bat") || l.ends_with(".cmd")
    }
}

fn scan_software_hive(
    hive: HKEY,
    hive_label: &str,
    base_subkey: &str,
    inventory: &ActiveInventory,
    kb: &KnowledgeBase,
    seen_keys: &mut HashSet<String>,
    findings: &mut Vec<ScanFinding>,
) {
    let root = RegKey::predef(hive);
    let Ok(software_key) = root.open_subkey_with_flags(base_subkey, KEY_READ) else {
        return;
    };

    for vendor_name in software_key.enum_keys().flatten() {
        let vendor_lower = vendor_name.to_lowercase();
        if SKIPPED_SOFTWARE_ROOTS.contains(&vendor_lower.as_str()) {
            continue;
        }
        if inventory.whitelist().check_folder_name(&vendor_name) != WhitelistDecision::Allowed {
            continue;
        }

        let Ok(vendor_key) = software_key.open_subkey_with_flags(&vendor_name, KEY_READ) else {
            continue;
        };

        let vendor_full_path = format!(r"{}\{}\{}", hive_label, base_subkey, vendor_name);

        // 1. Check Forensic Brain: if this top-level Software key belongs to software
        //    confirmed NOT installed, flag the whole orphan root key cleanly!
        if inventory.match_candidate(&vendor_name, None) == InventoryMatch::Unmatched {
            if let BrainResolution::ConfirmedUninstalled { signature } =
                kb.resolve(&vendor_name, inventory)
            {
                if seen_keys.insert(vendor_full_path.to_lowercase()) {
                    findings.push(ScanFinding {
                        id: format!("reg:{}", vendor_full_path.to_lowercase()),
                        category: FindingCategory::Registry,
                        name: vendor_name.clone(),
                        path: vendor_full_path.clone(),
                        display_subtitle: Some(format!(
                            "Orphan key for {} (not installed) in {}\\{}",
                            signature.app_name, hive_label, base_subkey
                        )),
                        size_bytes: 0,
                        file_count: 1,
                        reason: format!(
                            "Orphan Registry key confirmed by Knowledge Base: belongs to '{}' (not installed)",
                            signature.app_name
                        ),
                        confidence_score: 96,
                        confidence_level: ConfidenceLevel::High,
                        source_root: format!(r"{}\{}", hive_label, base_subkey),
                        has_user_data: false,
                        last_modified: None,
                        evidence: vec![
                            format!(
                                "Knowledge Base: '{}' ({}) is not installed in Uninstall, Steam, Epic, or local drives",
                                signature.app_name, signature.vendor
                            ),
                            format!("Registry key: {}", vendor_full_path),
                        ],
                        identified_app: Some(signature.app_name),
                        identified_vendor: Some(signature.vendor),
                        app_category: Some(signature.category),
                        knowledge_note: Some(format!(
                            "Residual Windows Registry configuration left behind by {}.",
                            vendor_name
                        )),
                        content_tags: Vec::new(),
                    });
                    // No need to emit duplicate child keys under the same orphan root
                    continue;
                }
            }
        }

        // 2. Otherwise inspect subtree for broken `.exe`/`.dll`/`.ico` references
        inspect_registry_subtree(
            &vendor_key,
            &vendor_name,
            &vendor_name,
            &vendor_full_path,
            hive_label,
            0,
            2,
            inventory,
            seen_keys,
            findings,
        );
    }
}

/// Scans Windows Startup (`Run`) keys for entries launching an `.exe` that no longer exists.
fn scan_broken_run_entries(
    hive: HKEY,
    hive_label: &str,
    subkey: &str,
    seen_keys: &mut HashSet<String>,
    findings: &mut Vec<ScanFinding>,
) {
    let root = RegKey::predef(hive);
    let Ok(run_key) = root.open_subkey_with_flags(subkey, KEY_READ) else {
        return;
    };

    for (val_name, reg_val) in run_key.enum_values().flatten() {
        let Some(raw_str) = reg_value_to_string(&reg_val) else {
            continue;
        };
        let Some(target_file) = extract_local_binary_path(&raw_str) else {
            continue;
        };

        let lower = target_file.to_lowercase();
        if lower.contains(r"\windows\") || lower.contains(r"\windowsapps\") {
            continue;
        }
        if !is_drive_mounted(&target_file) || Path::new(&target_file).exists() {
            continue;
        }

        let full_path = format!(r"{}\{}\{}", hive_label, subkey, val_name);
        if !seen_keys.insert(full_path.to_lowercase()) {
            continue;
        }

        findings.push(ScanFinding {
            id: format!("reg:{}", full_path.to_lowercase()),
            category: FindingCategory::Registry,
            name: format!("Startup: {}", val_name),
            path: full_path,
            display_subtitle: Some(format!("Missing startup executable: {}", target_file)),
            size_bytes: 0,
            file_count: 1,
            reason: format!(
                "Broken Windows startup entry pointing to deleted executable '{}'",
                target_file
            ),
            confidence_score: 97,
            confidence_level: ConfidenceLevel::High,
            source_root: format!(r"{}\Run (Startup)", hive_label),
            has_user_data: false,
            last_modified: None,
            evidence: vec![
                format!("Run value: '{}'", val_name),
                format!("Missing executable: {}", target_file),
            ],
            identified_app: Some(val_name),
            identified_vendor: None,
            app_category: Some("Windows Startup".to_string()),
            knowledge_note: Some(
                "Orphan auto-start entry whose target program was removed from disk.".to_string(),
            ),
            content_tags: Vec::new(),
        });
    }
}

/// Scans `App Paths` keys for registered `.exe` shortcuts pointing to missing binaries.
fn scan_broken_app_paths(
    hive: HKEY,
    hive_label: &str,
    subkey: &str,
    inventory: &ActiveInventory,
    seen_keys: &mut HashSet<String>,
    findings: &mut Vec<ScanFinding>,
) {
    let root = RegKey::predef(hive);
    let Ok(app_paths_key) = root.open_subkey_with_flags(subkey, KEY_READ) else {
        return;
    };

    for exe_key_name in app_paths_key.enum_keys().flatten() {
        let Ok(entry_key) = app_paths_key.open_subkey_with_flags(&exe_key_name, KEY_READ) else {
            continue;
        };
        let Ok(raw_exe) = entry_key.get_value::<String, _>("") else {
            continue;
        };
        let Some(target_file) = extract_local_binary_path(&raw_exe) else {
            continue;
        };

        let lower = target_file.to_lowercase();
        if lower.contains(r"\windows\") || lower.contains(r"\windowsapps\") {
            continue;
        }
        if !is_drive_mounted(&target_file) || Path::new(&target_file).exists() {
            continue;
        }

        // Skip if the app still exists via another install location in ActiveInventory
        let stem = Path::new(&exe_key_name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&exe_key_name);
        if inventory.match_candidate(stem, None) != InventoryMatch::Unmatched {
            continue;
        }

        let full_path = format!(r"{}\{}\{}", hive_label, subkey, exe_key_name);
        if !seen_keys.insert(full_path.to_lowercase()) {
            continue;
        }

        findings.push(ScanFinding {
            id: format!("reg:{}", full_path.to_lowercase()),
            category: FindingCategory::Registry,
            name: exe_key_name.clone(),
            path: full_path,
            display_subtitle: Some(format!("Broken App Path: {}", target_file)),
            size_bytes: 0,
            file_count: 1,
            reason: format!(
                "Orphan App Path entry pointing to deleted executable '{}'",
                target_file
            ),
            confidence_score: 96,
            confidence_level: ConfidenceLevel::High,
            source_root: format!(r"{}\App Paths", hive_label),
            has_user_data: false,
            last_modified: None,
            evidence: vec![
                format!("Registered executable: {}", exe_key_name),
                format!("Path not found: {}", target_file),
            ],
            identified_app: Some(stem.to_string()),
            identified_vendor: None,
            app_category: Some("App Paths".to_string()),
            knowledge_note: Some(
                "System App Paths registration whose executable no longer exists on disk."
                    .to_string(),
            ),
            content_tags: Vec::new(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_registry_subtree(
    key: &RegKey,
    vendor_name: &str,
    current_label: &str,
    full_key_path: &str,
    hive_label: &str,
    depth: usize,
    max_depth: usize,
    inventory: &ActiveInventory,
    seen_keys: &mut HashSet<String>,
    findings: &mut Vec<ScanFinding>,
) {
    let mut broken_refs: Vec<(String, String)> = Vec::new();

    for (val_name, reg_val) in key.enum_values().flatten() {
        let Some(raw_str) = reg_value_to_string(&reg_val) else {
            continue;
        };

        if let Some(target_file) = extract_local_binary_path(&raw_str) {
            if is_drive_mounted(&target_file) && !Path::new(&target_file).exists() {
                let lower = target_file.to_lowercase();
                if lower.contains(r"\windows\") || lower.contains(r"\windowsapps\") {
                    continue;
                }
                broken_refs.push((val_name, target_file));
            }
        }
    }

    if !broken_refs.is_empty() && seen_keys.insert(full_key_path.to_lowercase()) {
        let vendor_match = inventory.match_candidate(vendor_name, None);
        let current_match = inventory.match_candidate(current_label, None);

        let is_completely_unmatched =
            vendor_match == InventoryMatch::Unmatched && current_match == InventoryMatch::Unmatched;

        // Only surface verified orphan keys of uninstalled software (100% safe to clean)
        if !is_completely_unmatched {
            return;
        }

        let score = 95u8;
        let reason = format!(
            "Orphan Registry key pointing to missing executable/resource ({})",
            broken_refs[0].1
        );

        let mut evidence: Vec<String> = broken_refs
            .iter()
            .take(4)
            .map(|(v, p)| {
                let display_val = if v.is_empty() { "(Default)" } else { v };
                format!("Value '{}' -> Path not found: {}", display_val, p)
            })
            .collect();

        if broken_refs.len() > 4 {
            evidence.push(format!(
                "... and {} additional broken reference(s)",
                broken_refs.len() - 4
            ));
        }

        let display_name = if vendor_name.eq_ignore_ascii_case(current_label) {
            vendor_name.to_string()
        } else {
            format!("{} / {}", vendor_name, current_label)
        };

        findings.push(ScanFinding {
            id: format!("reg:{}", full_key_path.to_lowercase()),
            category: FindingCategory::Registry,
            name: display_name,
            path: full_key_path.to_string(),
            display_subtitle: Some(format!("Missing path: {}", broken_refs[0].1)),
            size_bytes: 0,
            file_count: broken_refs.len(),
            reason,
            confidence_score: score,
            confidence_level: ConfidenceLevel::from_score(score),
            source_root: format!(r"{}\Software", hive_label),
            has_user_data: false,
            last_modified: None,
            evidence,
            identified_app: None,
            identified_vendor: Some(vendor_name.to_string()),
            app_category: Some("Registry".to_string()),
            knowledge_note: Some(
                "Windows Registry key referencing an executable or icon that no longer exists on disk."
                    .to_string(),
            ),
            content_tags: Vec::new(),
        });
    }

    if depth >= max_depth {
        return;
    }

    for sub_name in key.enum_keys().flatten() {
        if let Ok(sub_key) = key.open_subkey_with_flags(&sub_name, KEY_READ) {
            let sub_path = format!(r"{}\{}", full_key_path, sub_name);
            inspect_registry_subtree(
                &sub_key,
                vendor_name,
                &sub_name,
                &sub_path,
                hive_label,
                depth + 1,
                max_depth,
                inventory,
                seen_keys,
                findings,
            );
        }
    }
}

fn reg_value_to_string(val: &RegValue) -> Option<String> {
    use winreg::enums::{REG_EXPAND_SZ, REG_SZ};
    if val.vtype != REG_SZ && val.vtype != REG_EXPAND_SZ {
        return None;
    }
    let u16s: Vec<u16> = val
        .bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&w| w != 0)
        .collect();
    let s = String::from_utf16_lossy(&u16s).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Extracts an absolute local drive file path pointing to `.exe`, `.dll`, or `.ico`
/// from a registry value string (handling quotes, icon indexes `,0`, and CLI arguments).
pub fn extract_local_binary_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 7 {
        return None;
    }

    if trimmed.starts_with('@')
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with(r"\\")
    {
        return None;
    }

    let expanded = expand_common_vars(trimmed);
    let candidate = if let Some(rest) = expanded.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim().to_string()
    } else {
        expanded.clone()
    };

    let no_icon_idx = candidate.split(',').next().unwrap_or("").trim();

    let bytes = no_icon_idx.as_bytes();
    if bytes.len() < 7
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return None;
    }

    let lower = no_icon_idx.to_lowercase();
    for ext in [".exe", ".dll", ".ico"] {
        if let Some(pos) = lower.find(ext) {
            let end = pos + ext.len();
            if end == no_icon_idx.len()
                || matches!(
                    no_icon_idx.as_bytes()[end],
                    b' ' | b'"' | b',' | b';' | b'/'
                )
            {
                let path = no_icon_idx[..end].replace('/', "\\");
                if !path.contains('*') && !path.contains('?') {
                    return Some(path);
                }
            }
        }
    }

    None
}

fn is_drive_mounted(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    let drive_root = format!(r"{}:\", bytes[0] as char);
    Path::new(&drive_root).exists()
}

fn expand_common_vars(input: &str) -> String {
    let mut out = input.to_string();
    for var in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "LOCALAPPDATA",
        "APPDATA",
        "USERPROFILE",
        "SystemRoot",
    ] {
        let token = format!("%{}%", var);
        if out.to_lowercase().contains(&token.to_lowercase()) {
            if let Ok(val) = std::env::var(var) {
                let lower_out = out.to_lowercase();
                let lower_tok = token.to_lowercase();
                let mut rebuilt = String::with_capacity(out.len());
                let mut last = 0;
                for (idx, _) in lower_out.match_indices(&lower_tok) {
                    rebuilt.push_str(&out[last..idx]);
                    rebuilt.push_str(&val);
                    last = idx + token.len();
                }
                rebuilt.push_str(&out[last..]);
                out = rebuilt;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_binary_paths_from_registry_strings() {
        assert_eq!(
            extract_local_binary_path(r#""C:\Program Files\OldApp\app.exe",0"#),
            Some(r"C:\Program Files\OldApp\app.exe".to_string())
        );
        assert_eq!(
            extract_local_binary_path(r"D:\Games\RemovedGame\launcher.exe --silent"),
            Some(r"D:\Games\RemovedGame\launcher.exe".to_string())
        );
        assert_eq!(
            extract_local_binary_path(r"@C:\Windows\System32\shell32.dll,-101"),
            None
        );
        assert_eq!(
            extract_local_binary_path(r"https://example.com/setup.exe"),
            None
        );
    }
}
