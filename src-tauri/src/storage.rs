//! Microsoft PC Manager-style Large Files Scanner powered by direct NTFS `$MFT` reading
//! (WizTree-class <1–2s speed) with automatic OS/Program Files/AppData filtering and
//! reversible batch Recycle Bin cleanup.
//!
//! 100% pure safe Rust (`#[deny(unsafe_code)]`), zero external processes, zero panics.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use chrono::{DateTime, Utc};
use jwalk::WalkDir;

use crate::error::AppError;
use crate::models::{
    LargeFileCategory, LargeFileDeleteResult, LargeFileIconTarget, LargeFileItem,
    LargeFileScanReport, StorageDriveInfo, StorageScanProgressEvent, WhitelistDecision,
};
use crate::native_win32::{enumerate_storage_drives_native, extract_shell_file_icon_rgba};
use crate::ntfs_mft::{self, MftScanOutput, NTFS_ROOT_DIR_RECORD};
use crate::whitelist::{normalize_windows_path, SystemWhitelist};

/// Base threshold matching Microsoft PC Manager (`> 10 MB`).
/// Client-side thresholds (`> 10 MB`, `> 50 MB`, `> 100 MB`, `> 500 MB`, `> 1 GB`) filter instantaneously.
pub const LARGE_FILE_MIN_BYTES: u64 = 10 * 1024 * 1024;
const MAX_LARGE_FILES_RETURNED: usize = 3_000;

static CANCEL_FLAG: AtomicBool = AtomicBool::new(false);

struct LargeFileCache {
    drive_path: String,
    files: Vec<LargeFileItem>,
    total_bytes: u64,
    total_count: usize,
}

static LAST_SCAN_CACHE: OnceLock<Mutex<Option<LargeFileCache>>> = OnceLock::new();

fn cache_slot() -> &'static Mutex<Option<LargeFileCache>> {
    LAST_SCAN_CACHE.get_or_init(|| Mutex::new(None))
}

/// Requests cancellation of any currently running Large Files scan.
pub fn cancel_storage_scan() {
    CANCEL_FLAG.store(true, Ordering::SeqCst);
}

/// Enumerates all mounted Windows fixed and removable drives with live capacity metrics.
pub fn list_storage_drives() -> Vec<StorageDriveInfo> {
    enumerate_storage_drives_native()
        .into_iter()
        .map(|d| {
            let used_bytes = d.total_bytes.saturating_sub(d.free_bytes);
            let used_percent = if d.total_bytes > 0 {
                ((used_bytes as f64 / d.total_bytes as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            StorageDriveInfo {
                root_path: d.root_path,
                device_id: d.device_id,
                label: d.label,
                file_system: d.file_system,
                is_removable: d.is_removable,
                total_bytes: d.total_bytes,
                free_bytes: d.free_bytes,
                used_bytes,
                used_percent,
            }
        })
        .collect()
}

fn system_time_to_unix_secs(st: Option<SystemTime>) -> Option<i64> {
    st.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

fn unix_secs_to_rfc3339(secs: Option<i64>) -> Option<String> {
    secs.and_then(|s| DateTime::<Utc>::from_timestamp(s, 0).map(|dt| dt.to_rfc3339()))
}

fn extract_extension_lower(name: &str) -> Option<String> {
    let dot = name.rfind('.')?;
    let ext = &name[dot + 1..];
    if ext.is_empty() || ext.len() > 14 {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Classifies a file extension into Microsoft PC Manager's 6 Large File categories.
pub fn classify_large_file_category(ext_lower: Option<&str>) -> LargeFileCategory {
    let Some(ext) = ext_lower else {
        return LargeFileCategory::Other;
    };
    match ext {
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "rtf" | "odt"
        | "ods" | "odp" | "csv" | "md" | "epub" | "wps" | "et" | "dps" | "pages" | "numbers"
        | "key" => LargeFileCategory::Document,
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "tif" | "tiff" | "svg" | "ico"
        | "heic" | "heif" | "avif" | "raw" | "cr2" | "nef" | "arw" | "dng" | "psd" | "ai"
        | "xcf" | "exr" | "hdr" | "dds" | "tga" | "jxl" => LargeFileCategory::Picture,
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "zst" | "iso" | "cab" | "wim"
        | "esd" | "img" | "dmg" | "tgz" | "tbz2" | "lz4" | "lzh" | "arj" | "ace" => {
            LargeFileCategory::Compressed
        }
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "webm" | "m4v" | "mpg" | "mpeg" | "ts"
        | "m2ts" | "3gp" | "vob" | "ogv" | "mts" | "rmvb" | "rm" | "asf" | "braw" | "r3d" => {
            LargeFileCategory::Video
        }
        "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "wma" | "opus" | "aiff" | "aif"
        | "alac" | "mid" | "midi" | "ac3" | "dts" | "amr" | "ape" | "wv" => {
            LargeFileCategory::Audio
        }
        _ => LargeFileCategory::Other,
    }
}

/// Top-level directories excluded from Large Files scans (Windows OS, installed programs,
/// `$`-prefixed Windows/NTFS staging dirs like `$WinREAgent`/`$Recycle.Bin`, and system caches —
/// matching Microsoft PC Manager's clean user-file focus).
fn is_excluded_top_level_dir(name_lower: &str) -> bool {
    if name_lower.starts_with('$') {
        return true;
    }
    matches!(
        name_lower,
        "windows"
            | "windows.old"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "windowsapps"
            | "wpsystem"
            | "recovery"
            | "boot"
            | "perflogs"
            | "msocache"
            | "config.msi"
            | "system volume information"
            | "deliveryoptimization"
            | "wudownloadcache"
            | "onedrivetemp"
            | "system32"
            | "syswow64"
    )
}

/// System/hidden directories excluded regardless of nesting depth.
fn is_excluded_anywhere_dir(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "$recycle.bin" | "system volume information" | "windowsapps"
    )
}

/// System files excluded from Large Files results (paging, hibernation, registry hives, metafiles).
fn is_excluded_system_file(name_lower: &str) -> bool {
    if name_lower.starts_with('$')
        || name_lower.starts_with("ntuser.dat")
        || name_lower.starts_with("usrclass.dat")
    {
        return true;
    }
    matches!(
        name_lower,
        "pagefile.sys"
            | "hiberfil.sys"
            | "swapfile.sys"
            | "dumpstack.log"
            | "dumpstack.log.tmp"
            | "bootmgr"
            | "bootnxt"
            | "ntldr"
            | "desktop.ini"
            | "thumbs.db"
    )
}

/// Checks whether a normalized full path (e.g. `c:\users\abyss\appdata\local\foo.dat`)
/// belongs to an excluded OS, Program Files, ProgramData, AppData, or system directory.
pub fn is_excluded_large_file_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let norm = normalize_windows_path(&raw);
    let segments: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return true;
    }

    // segments[0] is drive like "c:"
    let top = segments[1];
    if is_excluded_top_level_dir(top) {
        return true;
    }

    if top == "users" {
        if segments.len() >= 3 {
            let user_seg = segments[2];
            if matches!(user_seg, "default" | "default user" | "all users") {
                return true;
            }
        }
        if segments.len() >= 4 {
            let user_sub = segments[3];
            if matches!(
                user_sub,
                "appdata"
                    | "application data"
                    | "local settings"
                    | "cookies"
                    | "nethood"
                    | "printhood"
                    | "recent"
                    | "sendto"
                    | "start menu"
                    | "templates"
            ) {
                return true;
            }
        }
    }

    // Check intermediate directory names and filename
    for &seg in &segments[1..] {
        if is_excluded_anywhere_dir(seg) {
            return true;
        }
    }
    if let Some(&leaf) = segments.last() {
        if is_excluded_system_file(leaf) {
            return true;
        }
    }

    false
}

/// Strict safety gate before moving any Large File to the Recycle Bin.
fn is_large_file_protected(path: &Path, wl: &SystemWhitelist) -> bool {
    let raw = path.to_string_lossy();
    let norm = normalize_windows_path(&raw);
    if norm.len() <= 3 && norm.ends_with(':') {
        return true;
    }
    if is_excluded_large_file_path(path) {
        return true;
    }
    matches!(wl.check_path(path), WhitelistDecision::HardProtected { .. })
}

fn clean_display_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if stripped.len() == 2 && stripped.ends_with(':') {
        format!("{stripped}\\")
    } else {
        stripped.to_string()
    }
}

fn parse_drive_root_letter(path: &str) -> Option<char> {
    let b = path.trim().as_bytes();
    if (b.len() == 2 && b[1] == b':' && b[0].is_ascii_alphabetic())
        || (b.len() == 3
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/')
            && b[0].is_ascii_alphabetic())
    {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Ultra-fast MFT post-processor for Large Files:
/// prunes OS/Program Files/ProgramData/AppData subtrees in O(1) using integer MFT IDs
/// and only materializes path strings for directories that contain a >= 10 MB user file.
fn build_large_files_from_mft(
    drive_letter: char,
    mft: MftScanOutput,
    started: Instant,
) -> LargeFileScanReport {
    let root_display = format!("{drive_letter}:\\");
    let drive_label = format!("{drive_letter}:");

    // 1. Index non-reparse directories: record_id -> (parent_id, name, name_lower)
    struct DirMeta {
        parent_id: u64,
        name: String,
        name_lower: String,
    }
    let mut dirs: HashMap<u64, DirMeta> = HashMap::with_capacity(mft.entries.len() / 6 + 64);
    for e in &mft.entries {
        if e.is_dir && !e.is_reparse && e.record_id != NTFS_ROOT_DIR_RECORD {
            let name_lower = e.name.to_ascii_lowercase();
            dirs.insert(
                e.record_id,
                DirMeta {
                    parent_id: e.parent_id,
                    name: e.name.clone(),
                    name_lower,
                },
            );
        }
    }

    // 2. Classify every directory's reachability & user-scope in one memoized pass:
    //    `Some(depth)` = allowed user directory at depth from root (root = 0)
    //    `None` = unreachable, cyclic, or excluded OS/Program Files/ProgramData/AppData subtree
    let mut allowed_depth: HashMap<u64, Option<u16>> = HashMap::with_capacity(dirs.len() + 1);
    allowed_depth.insert(NTFS_ROOT_DIR_RECORD, Some(0));

    let all_dir_ids: Vec<u64> = dirs.keys().copied().collect();
    let mut chain: Vec<u64> = Vec::with_capacity(32);

    for start_id in all_dir_ids {
        if allowed_depth.contains_key(&start_id) {
            continue;
        }
        chain.clear();
        let mut cur = start_id;
        let mut base: Option<u16> = None;

        for _ in 0..128 {
            if let Some(&known) = allowed_depth.get(&cur) {
                base = known;
                break;
            }
            if chain.contains(&cur) {
                base = None;
                break;
            }
            chain.push(cur);
            if let Some(meta) = dirs.get(&cur) {
                if meta.parent_id == cur || is_excluded_anywhere_dir(&meta.name_lower) {
                    base = None;
                    break;
                }
                cur = meta.parent_id;
            } else {
                base = None;
                break;
            }
        }

        let Some(mut depth) = base else {
            for &id in &chain {
                allowed_depth.insert(id, None);
            }
            continue;
        };

        // Walk shallowest -> deepest along the chain so top-level & Users\<user>\AppData
        // rules prune an entire branch immediately.
        let mut blocked = false;
        let mut under_users = false;
        // Check if our known ancestor is already inside `Users` (depth >= 1)
        if depth >= 1 {
            // Walk up from `cur` to depth 1 to see if top-level is "users"
            let mut probe = cur;
            for _ in 0..128 {
                let Some(meta) = dirs.get(&probe) else {
                    break;
                };
                if meta.parent_id == NTFS_ROOT_DIR_RECORD {
                    under_users = meta.name_lower == "users";
                    break;
                }
                probe = meta.parent_id;
            }
        }

        for &id in chain.iter().rev() {
            depth = depth.saturating_add(1);
            if blocked {
                allowed_depth.insert(id, None);
                continue;
            }
            let Some(meta) = dirs.get(&id) else {
                blocked = true;
                allowed_depth.insert(id, None);
                continue;
            };

            if depth == 1 {
                if is_excluded_top_level_dir(&meta.name_lower) {
                    blocked = true;
                } else if meta.name_lower == "users" {
                    under_users = true;
                }
            } else if under_users && depth == 2 {
                if matches!(
                    meta.name_lower.as_str(),
                    "default" | "default user" | "all users"
                ) {
                    blocked = true;
                }
            } else if under_users
                && depth == 3
                && matches!(
                    meta.name_lower.as_str(),
                    "appdata"
                        | "application data"
                        | "local settings"
                        | "cookies"
                        | "nethood"
                        | "printhood"
                        | "recent"
                        | "sendto"
                        | "start menu"
                        | "templates"
                )
            {
                blocked = true;
            }

            if blocked {
                allowed_depth.insert(id, None);
            } else {
                allowed_depth.insert(id, Some(depth));
            }
        }
    }

    // 3. Collect ONLY user-owned files >= 10 MB and lazily cache parent directory strings
    let mut path_cache: HashMap<u64, String> = HashMap::with_capacity(512);
    path_cache.insert(NTFS_ROOT_DIR_RECORD, root_display.clone());

    let resolve_dir_path = |dir_id: u64,
                            dirs: &HashMap<u64, DirMeta>,
                            cache: &mut HashMap<u64, String>|
     -> Option<String> {
        if let Some(p) = cache.get(&dir_id) {
            return Some(p.clone());
        }
        let mut stack = Vec::with_capacity(16);
        let mut cur = dir_id;
        while !cache.contains_key(&cur) {
            let meta = dirs.get(&cur)?;
            stack.push(cur);
            cur = meta.parent_id;
            if stack.len() > 128 {
                return None;
            }
        }
        let mut built = cache.get(&cur)?.clone();
        for id in stack.into_iter().rev() {
            let meta = dirs.get(&id)?;
            if !built.ends_with('\\') {
                built.push('\\');
            }
            built.push_str(&meta.name);
            cache.insert(id, built.clone());
        }
        Some(built)
    };

    let mut collected: Vec<LargeFileItem> = Vec::with_capacity(512);
    let mut total_bytes: u64 = 0;
    let mut total_count: usize = 0;

    for e in mft.entries {
        if e.is_dir || e.size_bytes < LARGE_FILE_MIN_BYTES {
            continue;
        }
        if allowed_depth.get(&e.parent_id).copied().flatten().is_none() {
            continue;
        }
        let name_lower = e.name.to_ascii_lowercase();
        if is_excluded_system_file(&name_lower) {
            continue;
        }
        let Some(parent_dir) = resolve_dir_path(e.parent_id, &dirs, &mut path_cache) else {
            continue;
        };
        let full_path = if parent_dir.ends_with('\\') {
            format!("{parent_dir}{}", e.name)
        } else {
            format!("{parent_dir}\\{}", e.name)
        };
        let ext = extract_extension_lower(&e.name);
        let category = classify_large_file_category(ext.as_deref());

        total_bytes = total_bytes.saturating_add(e.size_bytes);
        total_count += 1;

        collected.push(LargeFileItem {
            id: normalize_windows_path(&full_path),
            name: e.name,
            path: full_path,
            parent_dir,
            size_bytes: e.size_bytes,
            extension: ext,
            category,
            last_modified: unix_secs_to_rfc3339(e.modified_unix_secs),
        });
    }

    collected.sort_unstable_by_key(|f| Reverse(f.size_bytes));
    collected.truncate(MAX_LARGE_FILES_RETURNED);

    if let Ok(mut guard) = cache_slot().lock() {
        *guard = Some(LargeFileCache {
            drive_path: root_display.clone(),
            files: collected.clone(),
            total_bytes,
            total_count,
        });
    }

    LargeFileScanReport {
        scanned_at: Utc::now().to_rfc3339(),
        drive_path: root_display,
        drive_letter: drive_label,
        duration_ms: started.elapsed().as_millis() as u64,
        min_size_bytes: LARGE_FILE_MIN_BYTES,
        total_bytes,
        total_count,
        canceled: mft.canceled,
        files: collected,
    }
}

/// Scans a drive (or directory) for user-owned Large Files (>= 10 MB), excluding Windows OS,
/// Program Files, ProgramData, AppData, and protected system files.
///
/// Uses the WizTree-class direct NTFS `$MFT` sequential reader (~0.5–1.5s on SSDs), falling
/// back automatically to pruned parallel `jwalk` on non-NTFS drives (exFAT/FAT32) or subfolders.
pub fn scan_large_files<F>(
    target_path: &str,
    on_progress: F,
) -> Result<LargeFileScanReport, AppError>
where
    F: Fn(StorageScanProgressEvent) + Sync + Send,
{
    CANCEL_FLAG.store(false, Ordering::SeqCst);

    let trimmed = target_path.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidPath(
            "Target drive path cannot be empty.".to_string(),
        ));
    }

    let root_buf = if trimmed.len() == 2 && trimmed.ends_with(':') {
        PathBuf::from(format!("{trimmed}\\"))
    } else {
        PathBuf::from(trimmed)
    };
    if !root_buf.is_dir() {
        return Err(AppError::InvalidPath(format!(
            "Drive or directory does not exist: {}",
            root_buf.display()
        )));
    }

    let started = Instant::now();
    let root_display = clean_display_path(&root_buf);

    on_progress(StorageScanProgressEvent {
        files_scanned: 0,
        dirs_scanned: 1,
        bytes_scanned: 0,
        current_path: root_display.clone(),
        elapsed_ms: 0,
    });

    // Fast path: Direct NTFS $MFT sequential reader (~0.5–1.5s per SSD)
    if let Some(letter) = parse_drive_root_letter(trimmed) {
        if let Ok(mft_out) = ntfs_mft::scan_ntfs_drive_mft(letter, &CANCEL_FLAG, &on_progress) {
            if !mft_out.entries.is_empty() {
                let report = build_large_files_from_mft(letter, mft_out, started);
                on_progress(StorageScanProgressEvent {
                    files_scanned: report.total_count as u64,
                    dirs_scanned: 0,
                    bytes_scanned: report.total_bytes,
                    current_path: report.drive_path.clone(),
                    elapsed_ms: report.duration_ms,
                });
                return Ok(report);
            }
        }
    }

    // Fallback path: pruned parallel `jwalk` (for exFAT/FAT32 USB drives, subfolders, or non-admin)
    let drive_letter = parse_drive_root_letter(trimmed)
        .map(|c| format!("{c}:"))
        .unwrap_or_else(|| root_display.clone());

    let mut files: Vec<LargeFileItem> = Vec::with_capacity(512);
    let mut total_bytes: u64 = 0;
    let mut total_count: usize = 0;
    let mut scanned_files: u64 = 0;
    let mut scanned_dirs: u64 = 0;
    let mut canceled = false;
    let mut last_emit = Instant::now();

    let walker = WalkDir::new(&root_buf)
        .skip_hidden(false)
        .follow_links(false)
        .process_read_dir(|_depth, _path, _state, children| {
            children.retain(|entry_res| {
                let Ok(entry) = entry_res else {
                    return false;
                };
                if entry.file_type.is_dir() {
                    let p = entry.path();
                    return !is_excluded_large_file_path(&p);
                }
                true
            });
        });

    for entry_res in walker {
        if CANCEL_FLAG.load(Ordering::Relaxed) {
            canceled = true;
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let ft = entry.file_type();
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            scanned_dirs += 1;
            continue;
        }
        if !ft.is_file() {
            continue;
        }

        scanned_files += 1;
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let size = meta.len();

        if size >= LARGE_FILE_MIN_BYTES && !is_excluded_large_file_path(&path) {
            let name = entry.file_name().to_string_lossy().to_string();
            let full_path = clean_display_path(&path);
            let parent_dir = path
                .parent()
                .map(clean_display_path)
                .unwrap_or_else(|| root_display.clone());
            let ext = extract_extension_lower(&name);
            let category = classify_large_file_category(ext.as_deref());
            let mtime = unix_secs_to_rfc3339(system_time_to_unix_secs(meta.modified().ok()));

            total_bytes = total_bytes.saturating_add(size);
            total_count += 1;

            files.push(LargeFileItem {
                id: normalize_windows_path(&full_path),
                name,
                path: full_path,
                parent_dir,
                size_bytes: size,
                extension: ext,
                category,
                last_modified: mtime,
            });
        }

        if last_emit.elapsed() >= Duration::from_millis(90) {
            last_emit = Instant::now();
            on_progress(StorageScanProgressEvent {
                files_scanned: scanned_files,
                dirs_scanned: scanned_dirs,
                bytes_scanned: total_bytes,
                current_path: clean_display_path(&path),
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }
    }

    files.sort_unstable_by_key(|f| Reverse(f.size_bytes));
    files.truncate(MAX_LARGE_FILES_RETURNED);

    let duration_ms = started.elapsed().as_millis() as u64;
    on_progress(StorageScanProgressEvent {
        files_scanned: scanned_files,
        dirs_scanned: scanned_dirs,
        bytes_scanned: total_bytes,
        current_path: root_display.clone(),
        elapsed_ms: duration_ms,
    });

    if let Ok(mut guard) = cache_slot().lock() {
        *guard = Some(LargeFileCache {
            drive_path: root_display.clone(),
            files: files.clone(),
            total_bytes,
            total_count,
        });
    }

    Ok(LargeFileScanReport {
        scanned_at: Utc::now().to_rfc3339(),
        drive_path: root_display,
        drive_letter,
        duration_ms,
        min_size_bytes: LARGE_FILE_MIN_BYTES,
        total_bytes,
        total_count,
        canceled,
        files,
    })
}

/// Safely moves one or more selected Large Files into the Windows Recycle Bin
/// (never permanent deletion) and updates the in-memory cache cleanly.
pub fn delete_large_files(target_paths: &[String]) -> Result<LargeFileDeleteResult, AppError> {
    if target_paths.is_empty() {
        return Err(AppError::InvalidPath(
            "No files selected for deletion.".to_string(),
        ));
    }

    let wl = SystemWhitelist::new();
    let mut deleted_paths = Vec::with_capacity(target_paths.len());
    let mut failed_paths = Vec::new();
    let mut deleted_keys = HashSet::with_capacity(target_paths.len());
    let mut total_freed_bytes: u64 = 0;

    for raw in target_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains("..") {
            failed_paths.push(raw.clone());
            continue;
        }
        let path = PathBuf::from(trimmed);
        if is_large_file_protected(&path, &wl) {
            return Err(AppError::ProtectedSystemPath(format!(
                "Refusing to delete protected Windows system path: {}",
                path.display()
            )));
        }
        if !path.is_file() {
            failed_paths.push(trimmed.to_string());
            continue;
        }

        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        match trash::delete(&path) {
            Ok(()) => {
                total_freed_bytes = total_freed_bytes.saturating_add(size);
                deleted_keys.insert(normalize_windows_path(trimmed));
                deleted_paths.push(trimmed.to_string());
            }
            Err(_) => {
                failed_paths.push(trimmed.to_string());
            }
        }
    }

    let mut updated_files = Vec::new();
    let mut updated_total_bytes = 0u64;
    let mut updated_total_count = 0usize;

    if let Ok(mut guard) = cache_slot().lock() {
        if let Some(cache) = guard.as_mut() {
            let _ = &cache.drive_path;
            cache.files.retain(|f| !deleted_keys.contains(&f.id));
            cache.total_bytes = cache.total_bytes.saturating_sub(total_freed_bytes);
            cache.total_count = cache.total_count.saturating_sub(deleted_paths.len());
            updated_files = cache.files.clone();
            updated_total_bytes = cache.total_bytes;
            updated_total_count = cache.total_count;
        }
    }

    Ok(LargeFileDeleteResult {
        deleted_paths,
        failed_paths,
        total_freed_bytes,
        updated_files,
        updated_total_bytes,
        updated_total_count,
    })
}

fn encode_icon_rgba_to_png_data_url(w: u32, h: u32, rgba: &[u8]) -> Option<String> {
    let mut png_bytes = Vec::with_capacity(2048);
    {
        let mut encoder = png::Encoder::new(&mut png_bytes, w, h);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
    Some(format!("data:image/png;base64,{b64}"))
}

/// Resolves authentic Windows Explorer shell icons for a deduplicated batch of file extensions
/// (or concrete `.exe`/`.ico` paths) and returns `key -> "data:image/png;base64,..."`.
pub fn load_large_file_icons(targets: &[LargeFileIconTarget]) -> HashMap<String, String> {
    let mut out = HashMap::with_capacity(targets.len());
    for target in targets {
        if out.contains_key(&target.key) {
            continue;
        }
        // Reject any path traversal in concrete file specs
        if !target.use_file_attributes && target.spec.contains("..") {
            continue;
        }
        if let Some((w, h, rgba)) =
            extract_shell_file_icon_rgba(&target.spec, target.use_file_attributes)
        {
            if let Some(data_url) = encode_icon_rgba_to_png_data_url(w, h, &rgba) {
                out.insert(target.key.clone(), data_url);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_pc_manager_large_file_categories_accurately() {
        assert_eq!(
            classify_large_file_category(Some("pdf")),
            LargeFileCategory::Document
        );
        assert_eq!(
            classify_large_file_category(Some("docx")),
            LargeFileCategory::Document
        );
        assert_eq!(
            classify_large_file_category(Some("png")),
            LargeFileCategory::Picture
        );
        assert_eq!(
            classify_large_file_category(Some("psd")),
            LargeFileCategory::Picture
        );
        assert_eq!(
            classify_large_file_category(Some("zip")),
            LargeFileCategory::Compressed
        );
        assert_eq!(
            classify_large_file_category(Some("rar")),
            LargeFileCategory::Compressed
        );
        assert_eq!(
            classify_large_file_category(Some("mp4")),
            LargeFileCategory::Video
        );
        assert_eq!(
            classify_large_file_category(Some("mkv")),
            LargeFileCategory::Video
        );
        assert_eq!(
            classify_large_file_category(Some("flac")),
            LargeFileCategory::Audio
        );
        assert_eq!(
            classify_large_file_category(Some("mp3")),
            LargeFileCategory::Audio
        );
        assert_eq!(
            classify_large_file_category(Some("ress")),
            LargeFileCategory::Other
        );
        assert_eq!(
            classify_large_file_category(Some("onnx")),
            LargeFileCategory::Other
        );
        assert_eq!(classify_large_file_category(None), LargeFileCategory::Other);
    }

    #[test]
    fn excludes_os_program_files_appdata_while_keeping_user_large_files() {
        // Excluded OS / Program Files / ProgramData / AppData / root system files
        assert!(is_excluded_large_file_path(Path::new(
            r"C:\Windows\System32\ntoskrnl.exe"
        )));
        assert!(is_excluded_large_file_path(Path::new(
            r"C:\Program Files\Steam\steamapps\common\Game\big.pak"
        )));
        assert!(is_excluded_large_file_path(Path::new(
            r"C:\Program Files (x86)\App\data.bin"
        )));
        assert!(is_excluded_large_file_path(Path::new(
            r"C:\ProgramData\NVIDIA\cache.bin"
        )));
        assert!(is_excluded_large_file_path(Path::new(
            r"C:\Users\Abyss\AppData\Local\Temp\big.tmp"
        )));
        assert!(is_excluded_large_file_path(Path::new(
            r"C:\Users\Abyss\AppData\Roaming\Discord\Cache\file.bin"
        )));
        assert!(is_excluded_large_file_path(Path::new(
            r"C:\$WinREAgent\Scratch\update.wim"
        )));
        assert!(is_excluded_large_file_path(Path::new(r"C:\pagefile.sys")));
        assert!(is_excluded_large_file_path(Path::new(r"C:\hiberfil.sys")));
        assert!(is_excluded_large_file_path(Path::new(
            r"C:\Users\Abyss\NTUSER.DAT"
        )));

        // Included real user files (matching Microsoft PC Manager's exact behavior!)
        assert!(!is_excluded_large_file_path(Path::new(
            r"C:\Users\Abyss\Desktop\TrashDay\sharedassets0.assets.resS"
        )));
        assert!(!is_excluded_large_file_path(Path::new(
            r"C:\Users\Abyss\.affinity\Common\3\SegmentationEncoder_2.6.onnx"
        )));
        assert!(!is_excluded_large_file_path(Path::new(
            r"C:\Users\Abyss\Java\jvm.zip"
        )));
        assert!(!is_excluded_large_file_path(Path::new(
            r"C:\Users\Abyss\Saved Games\Respawn\psoCache.pso"
        )));
        assert!(!is_excluded_large_file_path(Path::new(
            r"C:\Users\Abyss\.gradle\caches\modules\flashback.jar"
        )));
        assert!(!is_excluded_large_file_path(Path::new(
            r"E:\Videos\gameplay_capture.mp4"
        )));
    }

    #[test]
    fn protects_critical_paths_from_large_file_deletion() {
        let wl = SystemWhitelist::new();
        assert!(is_large_file_protected(
            Path::new(r"C:\Windows\System32\kernel32.dll"),
            &wl
        ));
        assert!(is_large_file_protected(
            Path::new(r"C:\Users\Abyss\AppData\Local\test.dat"),
            &wl
        ));
        assert!(!is_large_file_protected(
            Path::new(r"C:\Users\Abyss\Downloads\movie.mkv"),
            &wl
        ));
    }

    #[test]
    fn detects_drive_root_letters_cleanly() {
        assert_eq!(parse_drive_root_letter("C:\\"), Some('C'));
        assert_eq!(parse_drive_root_letter("e:"), Some('E'));
        assert_eq!(parse_drive_root_letter("D:/"), Some('D'));
        assert_eq!(parse_drive_root_letter("C:\\Users"), None);
        assert_eq!(parse_drive_root_letter(""), None);
    }

    #[test]
    fn lists_real_windows_drives_cleanly() {
        let drives = list_storage_drives();
        assert!(!drives.is_empty(), "Expected at least one Windows drive");
        assert!(drives.iter().all(|d| d.total_bytes > 0));
    }

    #[test]
    fn extracts_real_windows_shell_file_type_icons() {
        let targets = vec![
            LargeFileIconTarget {
                key: "ext:zip".to_string(),
                spec: "file.zip".to_string(),
                use_file_attributes: true,
            },
            LargeFileIconTarget {
                key: "ext:txt".to_string(),
                spec: "file.txt".to_string(),
                use_file_attributes: true,
            },
        ];
        let icons = load_large_file_icons(&targets);
        assert!(
            icons
                .get("ext:zip")
                .is_some_and(|u| u.starts_with("data:image/png;base64,")),
            "Expected valid PNG data URL for .zip shell icon"
        );
        assert!(
            icons
                .get("ext:txt")
                .is_some_and(|u| u.starts_with("data:image/png;base64,")),
            "Expected valid PNG data URL for .txt shell icon"
        );
    }
}
