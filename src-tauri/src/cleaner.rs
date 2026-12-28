use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WRITE,
};
use winreg::{RegKey, HKEY};

use crate::error::{validate_safe_existing_path, AppError};
use crate::models::{
    CleanupItemResult, CleanupItemStatus, CleanupReport, CleanupTarget, FindingCategory,
    RecycleBinInfo, WhitelistDecision,
};
use crate::native_win32;
use crate::whitelist::SystemWhitelist;

const FIREWALL_RULES_PREFIX: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules\";
const HKCU_RUN_PREFIX: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\";
const HKLM_RUN_PREFIX: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\";

/// Protected registry vendor/root prefixes that the cleaner MUST NEVER delete.
const PROTECTED_REGISTRY_ROOTS: &[&str] = &[
    "microsoft",
    "windows",
    "classes",
    "clients",
    "policies",
    "registeredapplications",
    "nvidia corporation",
    "amd",
    "ati technologies",
    "intel",
    "realtek",
    "valve",
    "steam",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum RegistryTarget {
    /// Delete ONLY a single named value inside a container key (e.g. FirewallRules or Run).
    SingleValue {
        hive_name: &'static str,
        hive: HKEY,
        subkey: String,
        value_name: String,
    },
    /// Delete an entire orphan subkey (e.g. `HKCU\Software\BraveSoftware`).
    Subkey {
        hive_name: &'static str,
        hive: HKEY,
        parent_subkey: String,
        leaf_name: String,
        full_reg_exe_path: String,
    },
}

/// Returns the root directory where GhostSweep stores timestamped `.reg` backups
/// and cleanup session manifests (`%APPDATA%\GhostSweep\backups`).
pub fn backups_root_dir() -> Result<PathBuf, AppError> {
    let appdata = std::env::var("APPDATA")
        .map_err(|_| AppError::Io("APPDATA environment variable was not found.".to_string()))?;
    Ok(PathBuf::from(appdata).join("GhostSweep").join("backups"))
}

/// Executes a safe, reversible cleanup batch:
/// - Filesystem items (`Folder`, `Saves`, `Temp`) are re-validated against `dunce` +
///   `SystemWhitelist` and sent strictly to the Windows Recycle Bin (`trash::delete`).
/// - Registry & Firewall items are backed up to `.reg` files FIRST (aborting deletion
///   if the backup fails!) and only then removed.
pub fn execute_safe_cleanup(targets: Vec<CleanupTarget>) -> Result<CleanupReport, AppError> {
    if targets.is_empty() {
        return Err(AppError::InvalidPath(
            "No items were selected for cleanup.".to_string(),
        ));
    }

    let now = Utc::now();
    let session_id = format!("session_{}", now.format("%Y-%m-%d_%H-%M-%S"));
    let session_dir = backups_root_dir()?.join(&session_id);
    fs::create_dir_all(&session_dir)?;

    let whitelist = SystemWhitelist::new();
    let mut results = Vec::with_capacity(targets.len());
    let mut reg_backup_files = Vec::new();
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;
    let mut requires_admin_count = 0usize;
    let mut total_freed_bytes = 0u64;

    for (idx, target) in targets.iter().enumerate() {
        let item_result = match target.category {
            FindingCategory::Folder | FindingCategory::Saves | FindingCategory::Temp => {
                clean_filesystem_target(target, &whitelist)
            }
            FindingCategory::Registry | FindingCategory::Firewall => {
                clean_registry_or_firewall_target(target, &session_dir, idx + 1)
            }
        };

        match item_result.status {
            CleanupItemStatus::SentToTrash | CleanupItemStatus::DeletedWithRegBackup => {
                succeeded_count += 1;
                total_freed_bytes = total_freed_bytes.saturating_add(item_result.freed_bytes);
                if let Some(ref bfile) = item_result.backup_file {
                    if !reg_backup_files.contains(bfile) {
                        reg_backup_files.push(bfile.clone());
                    }
                }
            }
            CleanupItemStatus::RequiresAdmin => {
                requires_admin_count += 1;
                failed_count += 1;
            }
            CleanupItemStatus::BlockedByWhitelist
            | CleanupItemStatus::NotFound
            | CleanupItemStatus::Failed => {
                failed_count += 1;
            }
        }

        results.push(item_result);
    }

    let report = CleanupReport {
        session_id,
        executed_at: now.to_rfc3339(),
        backup_dir: session_dir.to_string_lossy().to_string(),
        total_requested: targets.len(),
        succeeded_count,
        failed_count,
        requires_admin_count,
        total_freed_bytes,
        reg_backup_files,
        results,
    };

    // Persist manifest.json for audit trail and History view
    let manifest_path = session_dir.join("manifest.json");
    if let Ok(json) = serde_json::to_string_pretty(&report) {
        let _ = fs::write(manifest_path, json);
    }

    Ok(report)
}

/// Queries real total size (bytes) and item count across all drives' Windows Recycle Bins
/// directly via native Win32 `SHQueryRecycleBinW` (zero PowerShell).
pub fn get_recycle_bin_info() -> RecycleBinInfo {
    let native = native_win32::query_recycle_bin();
    RecycleBinInfo {
        total_bytes: native.total_bytes,
        item_count: native.item_count,
    }
}

/// Permanently empties the Windows Recycle Bin across all local drives directly via native
/// Win32 `SHEmptyRecycleBinW` (called ONLY after explicit user confirmation).
pub fn empty_recycle_bin() -> Result<RecycleBinInfo, AppError> {
    let refreshed = native_win32::empty_recycle_bin_native().map_err(AppError::Io)?;
    Ok(RecycleBinInfo {
        total_bytes: refreshed.total_bytes,
        item_count: refreshed.item_count,
    })
}

/// Lists all past cleanup sessions from `%APPDATA%\GhostSweep\backups`, newest first.
pub fn list_cleanup_sessions() -> Vec<CleanupReport> {
    let Ok(root) = backups_root_dir() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };

    let mut sessions = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let manifest_path = path.join("manifest.json");
        let Ok(raw) = fs::read_to_string(&manifest_path) else {
            continue;
        };
        if let Ok(report) = serde_json::from_str::<CleanupReport>(&raw) {
            sessions.push(report);
        }
    }

    sessions.sort_by(|a, b| b.executed_at.cmp(&a.executed_at));
    sessions
}

fn clean_filesystem_target(
    target: &CleanupTarget,
    whitelist: &SystemWhitelist,
) -> CleanupItemResult {
    // 1. Strict canonicalization, anti-path-traversal (`..`), and hard-whitelist check
    let canonical = match validate_safe_existing_path(&target.path) {
        Ok(p) => p,
        Err(AppError::NotFound(_)) => {
            return CleanupItemResult {
                id: target.id.clone(),
                name: target.name.clone(),
                path: target.path.clone(),
                category: target.category,
                status: CleanupItemStatus::NotFound,
                freed_bytes: 0,
                backup_file: None,
                message: "File or folder no longer exists on disk.".to_string(),
            };
        }
        Err(AppError::ProtectedSystemPath(reason)) => {
            return CleanupItemResult {
                id: target.id.clone(),
                name: target.name.clone(),
                path: target.path.clone(),
                category: target.category,
                status: CleanupItemStatus::BlockedByWhitelist,
                freed_bytes: 0,
                backup_file: None,
                message: format!("Blocked for safety: {reason}"),
            };
        }
        Err(err) => {
            return CleanupItemResult {
                id: target.id.clone(),
                name: target.name.clone(),
                path: target.path.clone(),
                category: target.category,
                status: CleanupItemStatus::Failed,
                freed_bytes: 0,
                backup_file: None,
                message: err.to_string(),
            };
        }
    };

    // 2. For top-level folders/saves, also enforce static SystemProtected exclusions
    if matches!(
        target.category,
        FindingCategory::Folder | FindingCategory::Saves
    ) {
        if let WhitelistDecision::SystemProtected { matched_rule } =
            whitelist.check_path(&canonical)
        {
            return CleanupItemResult {
                id: target.id.clone(),
                name: target.name.clone(),
                path: target.path.clone(),
                category: target.category,
                status: CleanupItemStatus::BlockedByWhitelist,
                freed_bytes: 0,
                backup_file: None,
                message: format!("Protected by system whitelist ({matched_rule})."),
            };
        }
    }

    // 3. For verified Temp artifacts, clear Windows read-only attribute if set so Recycle Bin accepts it
    if target.category == FindingCategory::Temp && canonical.is_file() {
        if let Ok(meta) = fs::metadata(&canonical) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(&canonical, perms);
            }
        }
    }

    // 4. Send strictly to the Windows Recycle Bin (NEVER permanent deletion)
    match trash::delete(&canonical) {
        Ok(()) => CleanupItemResult {
            id: target.id.clone(),
            name: target.name.clone(),
            path: target.path.clone(),
            category: target.category,
            status: CleanupItemStatus::SentToTrash,
            freed_bytes: target.size_bytes,
            backup_file: None,
            message: "Moved to Windows Recycle Bin (reversible).".to_string(),
        },
        Err(err) => {
            let err_str = err.to_string();
            let lower = err_str.to_lowercase();
            let is_in_use = lower.contains("sharing")
                || lower.contains("in use")
                || lower.contains("used by another")
                || lower.contains("0x80070020");
            let is_access_denied = !is_in_use
                && (lower.contains("access is denied")
                    || lower.contains("acceso denegado")
                    || lower.contains("permission denied")
                    || lower.contains("os error 5")
                    || lower.contains("0x80070005"));
            let status = if is_access_denied {
                CleanupItemStatus::RequiresAdmin
            } else {
                CleanupItemStatus::Failed
            };
            CleanupItemResult {
                id: target.id.clone(),
                name: target.name.clone(),
                path: target.path.clone(),
                category: target.category,
                status,
                freed_bytes: 0,
                backup_file: None,
                message: if is_in_use {
                    "File is currently in use by another process.".to_string()
                } else if status == CleanupItemStatus::RequiresAdmin {
                    "Administrator privileges required to move this item.".to_string()
                } else {
                    format!("Could not move to Recycle Bin: {err_str}")
                },
            }
        }
    }
}

fn clean_registry_or_firewall_target(
    target: &CleanupTarget,
    session_dir: &Path,
    seq: usize,
) -> CleanupItemResult {
    let parsed = match validate_safe_registry_target(&target.path, target.category) {
        Ok(t) => t,
        Err(reason) => {
            return CleanupItemResult {
                id: target.id.clone(),
                name: target.name.clone(),
                path: target.path.clone(),
                category: target.category,
                status: CleanupItemStatus::BlockedByWhitelist,
                freed_bytes: 0,
                backup_file: None,
                message: reason,
            };
        }
    };

    let safe_slug = sanitize_filename(&target.name);
    let backup_path = session_dir.join(format!("{seq:02}_{safe_slug}.reg"));

    match parsed {
        RegistryTarget::SingleValue {
            hive_name,
            hive,
            subkey,
            value_name,
        } => {
            let root = RegKey::predef(hive);
            let read_key = match root.open_subkey_with_flags(&subkey, KEY_QUERY_VALUE) {
                Ok(k) => k,
                Err(_) => {
                    return CleanupItemResult {
                        id: target.id.clone(),
                        name: target.name.clone(),
                        path: target.path.clone(),
                        category: target.category,
                        status: CleanupItemStatus::NotFound,
                        freed_bytes: 0,
                        backup_file: None,
                        message: "Registry key no longer exists.".to_string(),
                    };
                }
            };

            let raw_val: String = match read_key.get_value(&value_name) {
                Ok(v) => v,
                Err(_) => {
                    return CleanupItemResult {
                        id: target.id.clone(),
                        name: target.name.clone(),
                        path: target.path.clone(),
                        category: target.category,
                        status: CleanupItemStatus::NotFound,
                        freed_bytes: 0,
                        backup_file: None,
                        message: "Registry value or rule no longer exists.".to_string(),
                    };
                }
            };

            // 1. Write mandatory `.reg` backup FIRST — abort if backup fails!
            let reg_content =
                build_single_string_value_reg_backup(hive_name, &subkey, &value_name, &raw_val);
            if let Err(err) = write_utf16le_reg_file(&backup_path, &reg_content) {
                return CleanupItemResult {
                    id: target.id.clone(),
                    name: target.name.clone(),
                    path: target.path.clone(),
                    category: target.category,
                    status: CleanupItemStatus::Failed,
                    freed_bytes: 0,
                    backup_file: None,
                    message: format!(".reg backup failed (deletion aborted for safety): {err}"),
                };
            }

            // 2. Open with KEY_SET_VALUE and remove ONLY this specific named value
            let write_key = match root.open_subkey_with_flags(&subkey, KEY_SET_VALUE) {
                Ok(k) => k,
                Err(err) => {
                    return map_registry_write_error(target, err, Some(backup_path));
                }
            };

            match write_key.delete_value(&value_name) {
                Ok(()) => CleanupItemResult {
                    id: target.id.clone(),
                    name: target.name.clone(),
                    path: target.path.clone(),
                    category: target.category,
                    status: CleanupItemStatus::DeletedWithRegBackup,
                    freed_bytes: 0,
                    backup_file: Some(backup_path.to_string_lossy().to_string()),
                    message: "Removed from Registry with reversible .reg backup.".to_string(),
                },
                Err(err) => map_registry_write_error(target, err, Some(backup_path)),
            }
        }
        RegistryTarget::Subkey {
            hive,
            parent_subkey,
            leaf_name,
            full_reg_exe_path,
            ..
        } => {
            // 1. Export full key tree using official `reg.exe export` BEFORE deleting!
            if let Err(err) = export_reg_key_with_reg_exe(&full_reg_exe_path, &backup_path) {
                return CleanupItemResult {
                    id: target.id.clone(),
                    name: target.name.clone(),
                    path: target.path.clone(),
                    category: target.category,
                    status: CleanupItemStatus::Failed,
                    freed_bytes: 0,
                    backup_file: None,
                    message: format!(".reg backup failed (deletion aborted for safety): {err}"),
                };
            }

            // 2. Verify backup exists and is non-empty before proceeding
            let backup_valid = fs::metadata(&backup_path)
                .map(|m| m.len() > 16)
                .unwrap_or(false);
            if !backup_valid {
                return CleanupItemResult {
                    id: target.id.clone(),
                    name: target.name.clone(),
                    path: target.path.clone(),
                    category: target.category,
                    status: CleanupItemStatus::Failed,
                    freed_bytes: 0,
                    backup_file: None,
                    message: ".reg backup file is empty; deletion aborted for safety.".to_string(),
                };
            }

            // 3. Delete target subkey
            let root = RegKey::predef(hive);
            let parent = match root.open_subkey_with_flags(&parent_subkey, KEY_WRITE) {
                Ok(k) => k,
                Err(err) => return map_registry_write_error(target, err, Some(backup_path)),
            };

            match parent.delete_subkey_all(&leaf_name) {
                Ok(()) => CleanupItemResult {
                    id: target.id.clone(),
                    name: target.name.clone(),
                    path: target.path.clone(),
                    category: target.category,
                    status: CleanupItemStatus::DeletedWithRegBackup,
                    freed_bytes: 0,
                    backup_file: Some(backup_path.to_string_lossy().to_string()),
                    message: "Registry key removed with full .reg backup.".to_string(),
                },
                Err(err) => map_registry_write_error(target, err, Some(backup_path)),
            }
        }
    }
}

fn map_registry_write_error(
    target: &CleanupTarget,
    err: std::io::Error,
    backup_path: Option<PathBuf>,
) -> CleanupItemResult {
    let is_denied =
        err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(5);

    CleanupItemResult {
        id: target.id.clone(),
        name: target.name.clone(),
        path: target.path.clone(),
        category: target.category,
        status: if is_denied {
            CleanupItemStatus::RequiresAdmin
        } else {
            CleanupItemStatus::Failed
        },
        freed_bytes: 0,
        backup_file: backup_path.map(|p| p.to_string_lossy().to_string()),
        message: if is_denied {
            "Administrator privileges required to modify this HKLM key (no changes made)."
                .to_string()
        } else {
            format!("Registry modification failed: {err}")
        },
    }
}

/// Validates and parses a registry/firewall target path, strictly forbidding root
/// hives, critical Windows keys, or protected vendor roots.
fn validate_safe_registry_target(
    raw_path: &str,
    category: FindingCategory,
) -> Result<RegistryTarget, String> {
    let path = raw_path.trim();
    if path.is_empty() || path.contains('\0') {
        return Err("Invalid registry path.".to_string());
    }

    // 1. Firewall Rules: ALWAYS delete single named value inside FirewallRules, NEVER the key!
    if category == FindingCategory::Firewall {
        if let Some(rule_id) = strip_prefix_ignore_ascii_case(path, FIREWALL_RULES_PREFIX) {
            if !rule_id.is_empty() {
                return Ok(RegistryTarget::SingleValue {
                    hive_name: "HKEY_LOCAL_MACHINE",
                    hive: HKEY_LOCAL_MACHINE,
                    subkey: r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules".to_string(),
                    value_name: rule_id.to_string(),
                });
            }
        }
        return Err("Unauthorized Firewall rule path.".to_string());
    }

    // 2. Startup `Run` single value entries
    if let Some(val_name) = strip_prefix_ignore_ascii_case(path, HKCU_RUN_PREFIX) {
        if !val_name.is_empty() && !val_name.contains('\\') {
            return Ok(RegistryTarget::SingleValue {
                hive_name: "HKEY_CURRENT_USER",
                hive: HKEY_CURRENT_USER,
                subkey: r"Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
                value_name: val_name.to_string(),
            });
        }
        return Err("Invalid Run entry.".to_string());
    }
    if let Some(val_name) = strip_prefix_ignore_ascii_case(path, HKLM_RUN_PREFIX) {
        if !val_name.is_empty() && !val_name.contains('\\') {
            return Ok(RegistryTarget::SingleValue {
                hive_name: "HKEY_LOCAL_MACHINE",
                hive: HKEY_LOCAL_MACHINE,
                subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
                value_name: val_name.to_string(),
            });
        }
        return Err("Invalid HKLM Run entry.".to_string());
    }

    // 3. Allowed orphan subkey roots ONLY:
    //    - HKCU\Software\<Vendor>...
    //    - HKLM\SOFTWARE\<Vendor>...
    //    - HKLM\SOFTWARE\WOW6432Node\<Vendor>...
    //    - HKCU/HKLM\Software\Microsoft\Windows\CurrentVersion\App Paths\<app.exe>
    let (hive_name, hive, rest) = if let Some(r) = strip_prefix_ignore_ascii_case(path, r"HKCU\") {
        ("HKEY_CURRENT_USER", HKEY_CURRENT_USER, r)
    } else if let Some(r) = strip_prefix_ignore_ascii_case(path, r"HKLM\") {
        ("HKEY_LOCAL_MACHINE", HKEY_LOCAL_MACHINE, r)
    } else {
        return Err("Only HKCU or HKLM registry keys are allowed.".to_string());
    };

    let segments: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return Err("Blocked: deleting root Registry keys is forbidden.".to_string());
    }

    let first = segments[0].to_lowercase();
    if first != "software" {
        return Err("Blocked: only subkeys under Software can be cleaned.".to_string());
    }

    // Allow explicit App Paths leaf deletion (e.g. Software\Microsoft\Windows\CurrentVersion\App Paths\old.exe)
    let rest_lower = rest.to_lowercase();
    let app_paths_prefix = r"software\microsoft\windows\currentversion\app paths\";
    if let Some(exe_leaf) = strip_prefix_ignore_ascii_case(&rest_lower, app_paths_prefix) {
        if !exe_leaf.is_empty() && !exe_leaf.contains('\\') {
            let original_leaf = segments.last().copied().unwrap_or_default();
            return Ok(RegistryTarget::Subkey {
                hive_name,
                hive,
                parent_subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths".to_string(),
                leaf_name: original_leaf.to_string(),
                full_reg_exe_path: format!(r"{hive_name}\{rest}"),
            });
        }
        return Err("Invalid App Paths key.".to_string());
    }

    // Allow explicit Uninstall leaf deletion ONLY (never the Uninstall container itself)
    for (prefix, parent_subkey) in [
        (
            r"software\microsoft\windows\currentversion\uninstall\",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            r"software\wow6432node\microsoft\windows\currentversion\uninstall\",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ] {
        if let Some(uninst_leaf) = strip_prefix_ignore_ascii_case(&rest_lower, prefix) {
            if !uninst_leaf.is_empty() && !uninst_leaf.contains('\\') {
                let original_leaf = segments.last().copied().unwrap_or_default();
                return Ok(RegistryTarget::Subkey {
                    hive_name,
                    hive,
                    parent_subkey: parent_subkey.to_string(),
                    leaf_name: original_leaf.to_string(),
                    full_reg_exe_path: format!(r"{hive_name}\{rest}"),
                });
            }
            return Err("Invalid Uninstall key.".to_string());
        }
    }

    // Determine vendor segment (skip WOW6432Node container)
    let vendor_idx = if segments[1].eq_ignore_ascii_case("wow6432node") {
        if segments.len() < 3 {
            return Err("Blocked: deleting WOW6432Node is forbidden.".to_string());
        }
        2
    } else {
        1
    };

    let vendor_lower = segments[vendor_idx].to_lowercase();
    if PROTECTED_REGISTRY_ROOTS.contains(&vendor_lower.as_str()) {
        return Err(format!(
            "Blocked for safety: '{}' is a protected system branch.",
            segments[vendor_idx]
        ));
    }

    let Some((leaf, parent_parts)) = segments.split_last() else {
        return Err("Empty registry key.".to_string());
    };

    Ok(RegistryTarget::Subkey {
        hive_name,
        hive,
        parent_subkey: parent_parts.join(r"\"),
        leaf_name: (*leaf).to_string(),
        full_reg_exe_path: format!(r"{hive_name}\{rest}"),
    })
}

fn export_reg_key_with_reg_exe(full_key_path: &str, dest_file: &Path) -> Result<(), String> {
    let output = Command::new("reg.exe")
        .arg("export")
        .arg(full_key_path)
        .arg(dest_file)
        .arg("/y")
        .output()
        .map_err(|e| format!("Failed to launch reg.exe: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("reg.exe export failed: {}", stderr.trim()));
    }
    Ok(())
}

/// Generates a standard Windows Registry Editor Version 5.00 snippet that restores
/// a single REG_SZ value cleanly on double-click.
pub fn build_single_string_value_reg_backup(
    hive_name: &str,
    subkey: &str,
    value_name: &str,
    value_data: &str,
) -> String {
    let esc_name = escape_reg_string(value_name);
    let esc_val = escape_reg_string(value_data);
    format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{hive_name}\\{subkey}]\r\n\"{esc_name}\"=\"{esc_val}\"\r\n"
    )
}

fn escape_reg_string(input: &str) -> String {
    input.replace('\\', r"\\").replace('"', r#"\""#)
}

/// Writes a Windows standard UTF-16LE with BOM `.reg` file.
fn write_utf16le_reg_file(dest: &Path, content: &str) -> Result<(), std::io::Error> {
    let mut bytes = Vec::with_capacity(2 + content.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]); // UTF-16LE BOM
    for unit in content.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(dest, bytes)
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    if cleaned.is_empty() {
        "backup".to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_dangerous_registry_roots_and_allows_orphan_software_keys() {
        // Must NEVER allow deleting Windows, Microsoft, Run container, or FirewallRules container
        assert!(
            validate_safe_registry_target(r"HKLM\SOFTWARE", FindingCategory::Registry).is_err()
        );
        assert!(validate_safe_registry_target(
            r"HKCU\Software\Microsoft\Windows",
            FindingCategory::Registry
        )
        .is_err());
        assert!(validate_safe_registry_target(
            r"HKLM\SOFTWARE\WOW6432Node",
            FindingCategory::Registry
        )
        .is_err());
        assert!(
            validate_safe_registry_target(
                r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules\",
                FindingCategory::Firewall
            )
            .is_err()
        );

        // Must ALLOW orphan third-party software key
        assert!(matches!(
            validate_safe_registry_target(
                r"HKCU\Software\BraveSoftware",
                FindingCategory::Registry
            ),
            Ok(RegistryTarget::Subkey { leaf_name, .. }) if leaf_name == "BraveSoftware"
        ));

        // Must ALLOW single Firewall rule value deletion
        assert!(matches!(
            validate_safe_registry_target(
                r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules\{ABC-123}",
                FindingCategory::Firewall
            ),
            Ok(RegistryTarget::SingleValue { value_name, .. }) if value_name == "{ABC-123}"
        ));

        // Must ALLOW single Run startup value deletion
        assert!(matches!(
            validate_safe_registry_target(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OldApp",
                FindingCategory::Registry
            ),
            Ok(RegistryTarget::SingleValue { value_name, .. }) if value_name == "OldApp"
        ));
    }

    #[test]
    fn generates_valid_windows_reg_v5_backup_snippet() {
        let reg = build_single_string_value_reg_backup(
            "HKEY_LOCAL_MACHINE",
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
            "Rule1",
            r#"v2.31|App=E:\Games\Old\game.exe|Name="Old""#,
        );
        assert!(reg.starts_with("Windows Registry Editor Version 5.00\r\n"));
        assert!(reg.contains(r#"\"Old\""#));
        assert!(reg.contains(r"E:\\Games\\Old\\game.exe"));
    }
}
