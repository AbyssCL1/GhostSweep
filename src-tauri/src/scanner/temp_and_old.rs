use std::collections::HashSet;
use std::fs;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use rayon::prelude::*;

use crate::knowledge_base::KnowledgeBase;
use crate::models::{ConfidenceLevel, FindingCategory, ScanFinding, WhitelistDecision};
use crate::whitelist::SystemWhitelist;

const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const MAX_LOCK_PROBES_PER_DIR: usize = 4096;
const MAX_RECYCLE_BIN_PATH_LEN: usize = 250;

/// Minimum age before temporary files/folders are considered stale (1 hour).
const TEMP_STALE_SECS: u64 = 3600;
/// Minimum age before `.old` files/folders are considered unused (7 days).
const OLD_STALE_SECS: u64 = 7 * 24 * 3600;
/// Ignore tiny loose temp files under 4 KB to avoid flooding the UI with 0-byte locks.
const MIN_LOOSE_TEMP_FILE_BYTES: u64 = 4 * 1024;
/// Safety cap on loose temp/old findings so the report stays crisp and responsive.
const MAX_TEMP_ENTRIES_PER_ROOT: usize = 120;
const MAX_OLD_ENTRIES: usize = 150;

/// Scans stale temporary folders/files (`%TEMP%`, `C:\Windows\Temp`, `CrashDumps`)
/// and unused `.old` files/folders across AppData, ProgramData, Program Files, and Documents.
/// Strictly read-only.
pub fn scan_temp_and_old(kb: &KnowledgeBase) -> Vec<ScanFinding> {
    let (mut temp_findings, old_findings) = rayon::join(
        || scan_stale_temp_locations(kb),
        || scan_unused_old_files(kb),
    );

    temp_findings.extend(old_findings);
    temp_findings
}

/// Scans standard Windows temporary and crash-dump locations for stale items (>24h old).
fn scan_stale_temp_locations(kb: &KnowledgeBase) -> Vec<ScanFinding> {
    let mut roots: Vec<(&'static str, PathBuf, bool)> = Vec::new();
    let mut seen_roots = HashSet::new();

    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let local_path = PathBuf::from(&local);
        let user_temp = local_path.join("Temp");
        if user_temp.is_dir() && seen_roots.insert(user_temp.to_string_lossy().to_lowercase()) {
            roots.push((r"AppData\Local\Temp", user_temp, false));
        }

        let crash_dumps = local_path.join("CrashDumps");
        if crash_dumps.is_dir() && seen_roots.insert(crash_dumps.to_string_lossy().to_lowercase()) {
            roots.push((r"AppData\Local\CrashDumps", crash_dumps, true));
        }
    }

    if let Ok(sys_root) = std::env::var("SystemRoot") {
        let win_temp = PathBuf::from(sys_root).join("Temp");
        if win_temp.is_dir() && seen_roots.insert(win_temp.to_string_lossy().to_lowercase()) {
            roots.push((r"Windows\Temp", win_temp, false));
        }
    }

    let now = SystemTime::now();

    roots
        .into_par_iter()
        .flat_map(|(label, root_path, is_crash_dump)| {
            scan_single_temp_root(label, &root_path, is_crash_dump, now, kb)
        })
        .collect()
}

fn scan_single_temp_root(
    label: &str,
    root_path: &Path,
    is_crash_dump: bool,
    now: SystemTime,
    kb: &KnowledgeBase,
) -> Vec<ScanFinding> {
    let Ok(read_dir) = fs::read_dir(root_path) else {
        return Vec::new();
    };

    let mut findings = Vec::new();

    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };

        let attrs = meta.file_attributes();
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs & FILE_ATTRIBUTE_SYSTEM) != 0 {
            continue;
        }

        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };

        let is_dir = meta.is_dir();

        // Windows Shell Recycle Bin (`IFileOperation`) rejects paths near MAX_PATH (260).
        if path.to_string_lossy().len() >= MAX_RECYCLE_BIN_PATH_LEN {
            continue;
        }

        if is_dir {
            if is_dir_handle_locked(&path) {
                continue; // Directory handle locked by an active process
            }
            let (size_bytes, file_count, newest_mod, has_locked_files) = measure_dir_serial(&path);
            if has_locked_files {
                continue; // Contains actively locked/in-use files — do not show
            }
            let reference_time = newest_mod.or_else(|| meta.modified().ok());
            let age_secs = reference_time
                .and_then(|t| now.duration_since(t).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            if age_secs < TEMP_STALE_SECS {
                continue; // Active/recent temp folder (<24h)
            }

            let age_days = age_secs / 86_400;
            let brain_sig = kb.lookup_folder(&name);
            let score: u8 = if age_days >= 7 { 96 } else { 93 };

            let (identified_app, identified_vendor, knowledge_note) = match brain_sig {
                Some(sig) => (
                    Some(sig.app_name.clone()),
                    Some(sig.vendor.clone()),
                    Some(format!(
                        "Temporary folder created by {} ({}). Safe to move to Recycle Bin.",
                        sig.app_name, sig.vendor
                    )),
                ),
                None => (
                    Some(if is_crash_dump {
                        "Windows Crash Dumps".to_string()
                    } else {
                        "Windows Temp Folder".to_string()
                    }),
                    Some("Temp / Cache".to_string()),
                    Some(
                        "Inactive temporary folder (>1h). Safe to move to Recycle Bin.".to_string(),
                    ),
                ),
            };

            findings.push(ScanFinding {
                id: format!("temp:{}", path.to_string_lossy().to_lowercase()),
                category: FindingCategory::Temp,
                name,
                path: path.to_string_lossy().to_string(),
                display_subtitle: None,
                size_bytes,
                file_count,
                reason: if age_days >= 1 {
                    format!(
                        "Stale temporary folder in {} (inactive for {} day(s))",
                        label, age_days
                    )
                } else {
                    format!(
                        "Inactive temporary folder in {} (unused for {}h)",
                        label,
                        age_secs / 3600
                    )
                },
                confidence_score: score,
                confidence_level: ConfidenceLevel::from_score(score),
                source_root: label.to_string(),
                has_user_data: false,
                last_modified: reference_time.map(|t| DateTime::<Utc>::from(t).to_rfc3339()),
                evidence: vec![
                    format!("Temp location: {}", label),
                    format!("Last activity: {} day(s) ago", age_days),
                    format!("{} file(s) inside", file_count),
                ],
                identified_app,
                identified_vendor,
                app_category: Some(if is_crash_dump {
                    "Crash Dump".to_string()
                } else {
                    "Temporary".to_string()
                }),
                knowledge_note,
                content_tags: Vec::new(),
            });
        } else if meta.is_file() {
            let size_bytes = meta.len();
            if !is_crash_dump && size_bytes < MIN_LOOSE_TEMP_FILE_BYTES {
                continue;
            }

            let modified = meta.modified().ok();
            let age_secs = modified
                .and_then(|t| now.duration_since(t).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            if age_secs < TEMP_STALE_SECS {
                continue;
            }

            if is_file_locked_or_in_use(&path) {
                continue; // File is currently open/locked by a running process
            }

            let age_days = age_secs / 86_400;
            let score: u8 = if is_crash_dump { 97 } else { 94 };

            findings.push(ScanFinding {
                id: format!("temp:{}", path.to_string_lossy().to_lowercase()),
                category: FindingCategory::Temp,
                name,
                path: path.to_string_lossy().to_string(),
                display_subtitle: None,
                size_bytes,
                file_count: 1,
                reason: if is_crash_dump {
                    format!("Old crash dump file ({} day(s) old)", age_days)
                } else if age_days >= 1 {
                    format!(
                        "Stale temporary file in {} (unused for {} day(s))",
                        label, age_days
                    )
                } else {
                    format!(
                        "Inactive temporary file in {} (unused for {}h)",
                        label,
                        age_secs / 3600
                    )
                },
                confidence_score: score,
                confidence_level: ConfidenceLevel::from_score(score),
                source_root: label.to_string(),
                has_user_data: false,
                last_modified: modified.map(|t| DateTime::<Utc>::from(t).to_rfc3339()),
                evidence: vec![
                    format!("Temp location: {}", label),
                    format!("Unmodified for {} day(s)", age_days),
                ],
                identified_app: Some(if is_crash_dump {
                    "Crash Dump (.dmp)".to_string()
                } else {
                    "Temporary File".to_string()
                }),
                identified_vendor: Some("Windows Temp".to_string()),
                app_category: Some(if is_crash_dump {
                    "Crash Dump".to_string()
                } else {
                    "Temporary".to_string()
                }),
                knowledge_note: Some(if is_crash_dump {
                    "Diagnostic dump created when an application crashed. Safe to remove."
                        .to_string()
                } else {
                    "Stale temporary file in Windows Temp. Safe to remove.".to_string()
                }),
                content_tags: Vec::new(),
            });
        }
    }

    // Prioritize largest stale temp items first and keep count clean
    findings.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    findings.truncate(MAX_TEMP_ENTRIES_PER_ROOT);
    findings
}

/// Scans user/application roots for unused `.old` files and folders (stale >= 7 days),
/// strictly skipping OS/system critical paths (never touches `C:\Windows.old` or System32).
fn scan_unused_old_files(kb: &KnowledgeBase) -> Vec<ScanFinding> {
    let wl = SystemWhitelist::new();
    let now = SystemTime::now();

    let mut roots: Vec<(&'static str, PathBuf, bool)> = Vec::new();
    if let Ok(roaming) = std::env::var("APPDATA") {
        roots.push((r"AppData\Roaming", PathBuf::from(roaming), false));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        roots.push((r"AppData\Local", PathBuf::from(local), false));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(profile);
        roots.push((
            r"AppData\LocalLow",
            p.join("AppData").join("LocalLow"),
            false,
        ));
        roots.push(("Documents", p.join("Documents"), true));
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        roots.push(("ProgramData", PathBuf::from(pd), false));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        roots.push(("Program Files", PathBuf::from(pf), false));
    }
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        roots.push(("Program Files (x86)", PathBuf::from(pf86), false));
    }

    let mut findings: Vec<ScanFinding> = roots
        .into_par_iter()
        .flat_map(|(label, root_path, is_docs)| {
            scan_old_in_root(label, &root_path, is_docs, now, &wl, kb)
        })
        .collect();

    findings.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    findings.truncate(MAX_OLD_ENTRIES);
    findings
}

fn scan_old_in_root(
    label: &str,
    root_path: &Path,
    is_docs: bool,
    now: SystemTime,
    wl: &SystemWhitelist,
    kb: &KnowledgeBase,
) -> Vec<ScanFinding> {
    if !root_path.is_dir() {
        return Vec::new();
    }

    let mut out = Vec::new();

    for entry in WalkDir::new(root_path)
        .parallelism(jwalk::Parallelism::Serial)
        .follow_links(false)
        .skip_hidden(false)
        .max_depth(5)
        .process_read_dir(|_depth, _path, _state, children| {
            children.retain(|child_res| {
                let Ok(child) = child_res else {
                    return false;
                };
                if child.file_type().is_symlink() {
                    return false;
                }
                if child.file_type().is_dir() {
                    let name = child.file_name().to_string_lossy().to_lowercase();
                    // Skip massive OS/package/cache internals and Temp (handled separately)
                    if matches!(
                        name.as_str(),
                        "microsoft"
                            | "packages"
                            | "package cache"
                            | "windowsapps"
                            | "temp"
                            | "node_modules"
                            | ".git"
                            | "target"
                    ) {
                        return false;
                    }
                }
                true
            });
        })
        .into_iter()
        .flatten()
    {
        if entry.depth() == 0 {
            continue;
        }

        let name = entry.file_name().to_string_lossy().to_string();
        if !is_old_artifact_name(&name) {
            continue;
        }

        let path = entry.path();
        if matches!(
            wl.check_path(&path),
            WhitelistDecision::HardProtected { .. }
        ) {
            continue;
        }

        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let attrs = meta.file_attributes();
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs & FILE_ATTRIBUTE_SYSTEM) != 0 {
            continue;
        }

        let is_dir = meta.is_dir();
        let (size_bytes, file_count, modified) = if is_dir {
            if is_dir_handle_locked(&path) {
                continue;
            }
            let (sz, fc, newest, has_locked) = measure_dir_serial(&path);
            if has_locked {
                continue;
            }
            (sz, fc, newest.or_else(|| meta.modified().ok()))
        } else {
            if is_file_locked_or_in_use(&path) {
                continue;
            }
            (meta.len(), 1, meta.modified().ok())
        };

        let age_secs = modified
            .and_then(|t| now.duration_since(t).ok())
            .map(|d: Duration| d.as_secs())
            .unwrap_or(0);

        if age_secs < OLD_STALE_SECS {
            continue; // Recently rotated (<7 days) — skip for safety!
        }

        let age_days = age_secs / 86_400;
        let name_lower = name.to_lowercase();
        let is_rotated_log =
            !is_dir && (name_lower == "log.old" || name_lower.ends_with(".log.old"));

        // Only surface 100% safe .old artifacts: rotated LevelDB/app logs (>=7d) or
        // non-Documents .old backups inactive for >=30 days.
        if is_docs || (!is_rotated_log && age_days < 30) {
            continue;
        }

        let score: u8 = if is_rotated_log { 95 } else { 94 };

        let owner_folder = path
            .strip_prefix(root_path)
            .ok()
            .and_then(|rel| rel.components().next())
            .map(|c| c.as_os_str().to_string_lossy().to_string());

        let brain_sig = owner_folder
            .as_deref()
            .and_then(|folder| kb.lookup_folder(folder));

        let (identified_app, identified_vendor, knowledge_note) = match brain_sig {
            Some(sig) => (
                Some(sig.app_name.clone()),
                Some(sig.vendor.clone()),
                Some(if is_rotated_log {
                    format!(
                        "Rotated LevelDB/Chromium session log (LOG.old) from {}. Never read again and automatically overwritten.",
                        sig.app_name
                    )
                } else {
                    format!(
                        "Unused .old backup left behind by {} after an update.",
                        sig.app_name
                    )
                }),
            ),
            None => (
                owner_folder.clone().map(|f| {
                    if is_rotated_log {
                        format!("Rotated log (LOG.old) — {}", f)
                    } else {
                        format!(".old archive — {}", f)
                    }
                }),
                None,
                Some(if is_rotated_log {
                    "Rotated LevelDB/Chromium session log (LOG.old) used by Electron/WebView2 apps. Safe to remove."
                        .to_string()
                } else {
                    "Unused .old file or folder left behind after a software update. Safe to remove."
                        .to_string()
                }),
            ),
        };

        out.push(ScanFinding {
            id: format!("old:{}", path.to_string_lossy().to_lowercase()),
            category: FindingCategory::Temp,
            name,
            path: path.to_string_lossy().to_string(),
            display_subtitle: None,
            size_bytes,
            file_count,
            reason: if is_rotated_log {
                format!(
                    "Unused rotated log (LOG.old) in {} (inactive for {} days)",
                    label, age_days
                )
            } else {
                format!(
                    "Unused .old {} in {} (inactive for {} days)",
                    if is_dir { "folder" } else { "file" },
                    label,
                    age_days
                )
            },
            confidence_score: score,
            confidence_level: ConfidenceLevel::from_score(score),
            source_root: format!("{} (.old)", label),
            has_user_data: false,
            last_modified: modified.map(|t| DateTime::<Utc>::from(t).to_rfc3339()),
            evidence: vec![
                if is_rotated_log {
                    format!("LevelDB/Chromium rotated log: LOG.old ({})", label)
                } else {
                    format!("Obsolete .old suffix ({})", label)
                },
                format!("Unmodified for {} days", age_days),
                owner_folder
                    .map(|f| format!("Parent folder: {}", f))
                    .unwrap_or_else(|| "Standalone file".to_string()),
            ],
            identified_app,
            identified_vendor,
            app_category: Some(if is_rotated_log {
                "Rotated Log".to_string()
            } else {
                ".old File".to_string()
            }),
            knowledge_note,
            content_tags: Vec::new(),
        });
    }

    out
}

fn measure_dir_serial(dir: &Path) -> (u64, usize, Option<SystemTime>, bool) {
    let mut size_bytes = 0u64;
    let mut file_count = 0usize;
    let mut newest: Option<SystemTime> = None;
    let mut has_locked_files = false;

    for entry_res in WalkDir::new(dir)
        .parallelism(jwalk::Parallelism::Serial)
        .follow_links(false)
        .skip_hidden(false)
        .max_depth(8)
    {
        let Ok(entry) = entry_res else {
            // Unreadable/access-denied child inside temp dir -> cannot move cleanly to Recycle Bin
            has_locked_files = true;
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        let child_path = entry.path();
        if child_path.to_string_lossy().len() >= MAX_RECYCLE_BIN_PATH_LEN {
            has_locked_files = true;
            continue;
        }
        if entry.file_type().is_dir() {
            if !has_locked_files && is_dir_handle_locked(&child_path) {
                has_locked_files = true;
            }
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        file_count += 1;
        if !has_locked_files
            && file_count <= MAX_LOCK_PROBES_PER_DIR
            && is_file_locked_or_in_use(&child_path)
        {
            has_locked_files = true;
        }
        if let Ok(meta) = entry.metadata() {
            size_bytes = size_bytes.saturating_add(meta.len());
            if let Ok(m) = meta.modified() {
                newest = match newest {
                    Some(prev) if prev >= m => Some(prev),
                    _ => Some(m),
                };
            }
        }
    }

    (size_bytes, file_count, newest, has_locked_files)
}

/// Non-destructive Windows exclusive lock probe (pure safe stdlib, zero unsafe):
/// Requests `DELETE` access with `share_mode(0)` without altering the file or timestamps.
/// Succeeds ONLY if zero other processes currently hold ANY open handle on the file AND
/// the caller has delete permission — matching Windows Recycle Bin (`IFileOperation`) requirements.
pub fn is_file_locked_or_in_use(path: &Path) -> bool {
    fs::OpenOptions::new()
        .access_mode(DELETE_ACCESS)
        .share_mode(0)
        .open(path)
        .is_err()
}

/// Non-destructive check for whether a directory itself is locked (e.g. active CWD or SYSTEM-owned).
fn is_dir_handle_locked(path: &Path) -> bool {
    fs::OpenOptions::new()
        .access_mode(DELETE_ACCESS)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .is_err()
}

pub fn is_old_artifact_name(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    lower.len() > 4 && lower.ends_with(".old")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_old_artifacts() {
        assert!(is_old_artifact_name("settings.json.old"));
        assert!(is_old_artifact_name("Cache.OLD"));
        assert!(is_old_artifact_name("app.exe.old"));
        assert!(!is_old_artifact_name(".old"));
        assert!(!is_old_artifact_name("folder_old_backup"));
    }

    #[test]
    fn detects_exclusively_locked_temp_files_without_modifying_them() {
        let probe_path =
            std::env::temp_dir().join(format!("ghostsweep_lock_test_{}.tmp", std::process::id()));

        {
            let _lock_holder = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .share_mode(0x0000_0001) // FILE_SHARE_READ: simulates active in-use lock
                .open(&probe_path);
            assert!(_lock_holder.is_ok());
            assert!(is_file_locked_or_in_use(&probe_path));
        }

        // Once the process closes its handle, file is unlocked and safe to delete
        assert!(!is_file_locked_or_in_use(&probe_path));
        let _ = fs::remove_file(&probe_path);
    }
}
