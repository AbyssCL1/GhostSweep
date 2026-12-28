use std::collections::HashSet;
use std::fs;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use rayon::prelude::*;

use crate::inventory::ActiveInventory;
use crate::knowledge_base::{AppSignature, BrainResolution, KnowledgeBase};
use crate::models::{ConfidenceLevel, FindingCategory, InventoryMatch, ScanFinding};

const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// Extensions that strongly indicate user saves, settings, or personal documents.
pub const USER_DATA_EXTENSIONS: &[&str] = &[
    "sav", "save", "savegame", "slot", "sl2", "json", "xml", "yaml", "yml", "ini", "cfg", "conf",
    "toml", "db", "sqlite", "sqlite3", "mdb", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf",
    "txt", "md", "rtf", "csv", "psd", "ai", "blend", "fbx", "obj", "png", "jpg", "jpeg", "webp",
    "mp4", "mkv", "mov", "mp3", "wav", "flac", "zip", "7z", "rar", "kdbx", "key", "pem",
];

const SETTINGS_EXTENSIONS: &[&str] = &[
    "ini",
    "cfg",
    "conf",
    "json",
    "xml",
    "yaml",
    "yml",
    "toml",
    "properties",
];

const SAVE_EXTENSIONS: &[&str] = &["sav", "save", "savegame", "slot", "sl2", "ess", "fos"];

const MEDIA_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "webp", "bmp", "mp4", "mkv", "mov", "avi", "wav", "mp3", "flac", "psd",
    "blend", "pdf", "docx", "xlsx",
];

const DB_EXTENSIONS: &[&str] = &["db", "sqlite", "sqlite3", "mdb"];

const DISPOSABLE_EXTENSIONS: &[&str] = &[
    "log",
    "tmp",
    "temp",
    "bak",
    "old",
    "dmp",
    "mdmp",
    "cache",
    "etl",
    "evtx",
    "chk",
    "dat",
    "lock",
    "lck",
    "pid",
    "part",
    "crdownload",
];

const CACHE_FOLDER_HINTS: &[&str] = &[
    "cache",
    "caches",
    "code cache",
    "gpucache",
    "dawncache",
    "dawngraphitecache",
    "dawnwebgpucache",
    "shadercache",
    "crashpad",
    "crashreports",
    "logs",
    "log",
    "temp",
    "tmp",
    "blob_storage",
    "service worker",
    "session storage",
    "webcache",
];

#[derive(Debug, Clone)]
struct ScanRoot {
    label: &'static str,
    path: PathBuf,
    is_documents_root: bool,
    is_program_files_root: bool,
    is_locallow_root: bool,
}

#[derive(Debug, Default)]
struct FolderStats {
    size_bytes: u64,
    file_count: usize,
    user_data_files: usize,
    disposable_files: usize,
    executable_files: usize,
    cache_subdir_hits: usize,
    has_uninstaller_remnant: bool,
    newest_modified: Option<SystemTime>,
    sample_user_extensions: Vec<String>,
    has_settings_content: bool,
    has_saves_content: bool,
    has_media_content: bool,
    has_db_or_mods_content: bool,
    is_electron_or_chromium: bool,
    is_unity_folder: bool,
    is_unreal_folder: bool,
}

impl FolderStats {
    fn build_content_tags(&self) -> Vec<String> {
        let mut tags = Vec::new();
        if self.has_saves_content {
            tags.push("Saves".to_string());
        }
        if self.has_settings_content {
            tags.push("Settings".to_string());
        }
        if self.has_media_content {
            tags.push("Media".to_string());
        }
        if self.has_db_or_mods_content {
            tags.push("Mods / DB".to_string());
        }
        tags
    }
}

/// Scans standard Windows application locations for verified leftover directories
/// (Junk Folders and Saves & Configs), strictly excluding uncertain/ambiguous items.
pub fn scan_orphan_folders(inventory: &ActiveInventory, kb: &KnowledgeBase) -> Vec<ScanFinding> {
    let roots = resolve_scan_roots();

    let mut candidates: Vec<(ScanRoot, String, PathBuf)> = Vec::new();
    for root in roots {
        if !root.path.is_dir() {
            continue;
        }
        let Ok(read_dir) = fs::read_dir(&root.path) else {
            continue;
        };

        for entry in read_dir.flatten() {
            let entry_path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };

            if !meta.is_dir() {
                continue;
            }
            let attrs = meta.file_attributes();
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs & FILE_ATTRIBUTE_SYSTEM) != 0 {
                continue;
            }

            let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };

            candidates.push((root.clone(), name, entry_path));
        }
    }

    candidates
        .into_par_iter()
        .filter_map(|(root, folder_name, full_path)| {
            analyze_candidate_folder(&root, &folder_name, &full_path, inventory, kb)
        })
        .collect()
}

/// Non-destructive check verifying the current process has `DELETE` permission on the
/// candidate folder and its immediate entries (filters out TrustedInstaller/SYSTEM-locked
/// folders such as Windows-Update hardware helpers in `Program Files`).
fn is_folder_locked_or_access_denied(dir: &Path) -> bool {
    if fs::OpenOptions::new()
        .access_mode(DELETE_ACCESS)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .is_err()
    {
        return true;
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return true;
    };

    for entry in entries.take(32).flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            return true;
        };
        let mut opts = fs::OpenOptions::new();
        opts.access_mode(DELETE_ACCESS).share_mode(0);
        if meta.is_dir() {
            opts.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
        }
        if opts.open(&p).is_err() {
            return true;
        }
    }

    false
}

fn resolve_scan_roots() -> Vec<ScanRoot> {
    let mut roots = Vec::new();

    if let Ok(roaming) = std::env::var("APPDATA") {
        roots.push(ScanRoot {
            label: r"AppData\Roaming",
            path: PathBuf::from(roaming),
            is_documents_root: false,
            is_program_files_root: false,
            is_locallow_root: false,
        });
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        roots.push(ScanRoot {
            label: r"AppData\Local",
            path: PathBuf::from(local),
            is_documents_root: false,
            is_program_files_root: false,
            is_locallow_root: false,
        });
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let profile_path = PathBuf::from(&profile);
        roots.push(ScanRoot {
            label: r"AppData\LocalLow",
            path: profile_path.join("AppData").join("LocalLow"),
            is_documents_root: false,
            is_program_files_root: false,
            is_locallow_root: true,
        });
        roots.push(ScanRoot {
            label: "Documents",
            path: profile_path.join("Documents"),
            is_documents_root: true,
            is_program_files_root: false,
            is_locallow_root: false,
        });
    }
    if let Ok(program_data) = std::env::var("ProgramData") {
        roots.push(ScanRoot {
            label: "ProgramData",
            path: PathBuf::from(program_data),
            is_documents_root: false,
            is_program_files_root: false,
            is_locallow_root: false,
        });
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        roots.push(ScanRoot {
            label: "Program Files",
            path: PathBuf::from(pf),
            is_documents_root: false,
            is_program_files_root: true,
            is_locallow_root: false,
        });
    }
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        roots.push(ScanRoot {
            label: "Program Files (x86)",
            path: PathBuf::from(pf86),
            is_documents_root: false,
            is_program_files_root: true,
            is_locallow_root: false,
        });
    }

    roots
}

fn analyze_candidate_folder(
    root: &ScanRoot,
    folder_name: &str,
    full_path: &Path,
    inventory: &ActiveInventory,
    kb: &KnowledgeBase,
) -> Option<ScanFinding> {
    if inventory.match_candidate(folder_name, Some(full_path)) != InventoryMatch::Unmatched {
        return None;
    }

    let lower_name = folder_name.to_lowercase();
    let is_updater_folder = lower_name.ends_with("-updater");

    if let Some(structural_owner) = extract_structural_owner_token(&lower_name) {
        if inventory.match_candidate(&structural_owner, None) != InventoryMatch::Unmatched {
            return None;
        }
        if matches!(
            kb.resolve(&structural_owner, inventory),
            BrainResolution::ActiveOwned { .. }
        ) {
            return None;
        }
    }

    let mut matched_signature: Option<AppSignature> = None;
    match kb.resolve(folder_name, inventory) {
        BrainResolution::ActiveOwned { .. } => return None,
        BrainResolution::ConfirmedUninstalled { signature } => {
            matched_signature = Some(signature);
        }
        BrainResolution::Unknown => {
            if is_updater_folder {
                let base = lower_name.trim_end_matches("-updater");
                match kb.resolve(base, inventory) {
                    BrainResolution::ActiveOwned { .. } => return None,
                    BrainResolution::ConfirmedUninstalled { signature } => {
                        matched_signature = Some(signature);
                    }
                    BrainResolution::Unknown => {}
                }
            }

            if root.is_locallow_root && matched_signature.is_none() {
                match check_unity_child_subfolders(full_path, inventory, kb) {
                    UnityChildCheck::Active => return None,
                    UnityChildCheck::UninstalledSignature(sig) => matched_signature = Some(sig),
                    UnityChildCheck::None => {}
                }
            }
        }
    }

    if root.is_locallow_root && unity_player_log_points_to_existing_game(full_path) {
        return None;
    }

    // Never surface TrustedInstaller/SYSTEM-protected or actively locked folders that cannot be deleted
    if is_folder_locked_or_access_denied(full_path) {
        return None;
    }

    let stats = measure_folder(full_path);

    // Strictly exclude uncertain / caution candidates (cryptic GUIDs, dot-hidden unknown dirs,
    // or portable apps with active executables in Program Files).
    if !is_updater_folder && matched_signature.is_none() {
        if is_cryptic_or_guid_name(folder_name) {
            return None;
        }
        if root.is_program_files_root
            && stats.executable_files > 0
            && !stats.has_uninstaller_remnant
        {
            return None;
        }
    }

    let content_tags = stats.build_content_tags();
    let (mut score, mut reason, mut evidence) = score_folder_candidate(root, folder_name, &stats);

    let identified_app;
    let identified_vendor;
    let app_category;
    let knowledge_note;

    let locallow_child_games = if root.is_locallow_root {
        list_immediate_child_dirs(full_path)
    } else {
        Vec::new()
    };

    let mut force_junk_folder = false;

    if is_updater_folder {
        force_junk_folder = true;
        let base_label = matched_signature
            .as_ref()
            .map(|s| s.app_name.clone())
            .unwrap_or_else(|| folder_name.trim_end_matches("-updater").to_string());
        score = 97;
        reason = format!(
            "Auto-updater cache (*-updater) from '{}' (not installed)",
            base_label
        );
        identified_app = Some(format!("{} Updater", base_label));
        identified_vendor = matched_signature.as_ref().map(|s| s.vendor.clone());
        app_category = Some("Updater Cache".to_string());
        knowledge_note = Some(format!(
            "Temporary directory where electron-updater downloads installer packages for '{}'. Safe to remove.",
            base_label
        ));
        evidence.insert(
            0,
            format!(
                "Matched *-updater pattern: update installer cache for '{}'",
                base_label
            ),
        );
    } else if let Some(sig) = matched_signature.clone() {
        let resolved_app_name = if !locallow_child_games.is_empty()
            && !locallow_child_games
                .iter()
                .any(|g| sig.app_name.to_lowercase().contains(&g.to_lowercase()))
        {
            format!("{} — {}", sig.app_name, locallow_child_games.join(", "))
        } else {
            sig.app_name.clone()
        };

        evidence.insert(
            0,
            format!(
                "Knowledge Base: belongs to '{}' ({}) — not installed on this PC",
                resolved_app_name, sig.vendor
            ),
        );

        let is_empty_or_cache = stats.file_count == 0
            || (stats.user_data_files == 0
                && stats.executable_files == 0
                && content_tags.is_empty());

        if !sig.contains_user_saves && !root.is_documents_root {
            force_junk_folder = true;
            score = if stats.file_count == 0 { 99 } else { 96 };
            reason = format!(
                "Confirmed cache/leftover from '{}' (not installed)",
                resolved_app_name
            );
        } else if is_empty_or_cache && sig.safe_when_empty {
            force_junk_folder = true;
            score = if stats.file_count == 0 { 99 } else { 97 };
            reason = format!(
                "Confirmed leftover folder from '{}' (not installed, no user data)",
                resolved_app_name
            );
        } else if !content_tags.is_empty() || root.is_documents_root {
            score = score.clamp(76, 86);
            reason = format!(
                "Saved data from '{}' (not installed): contains {}",
                resolved_app_name,
                if content_tags.is_empty() {
                    "configuration or user files".to_string()
                } else {
                    content_tags.join(", ")
                }
            );
        } else {
            score = score.clamp(88, 94);
            reason = format!(
                "Identified leftover folder from '{}' (not installed)",
                resolved_app_name
            );
        }

        identified_app = Some(resolved_app_name);
        identified_vendor = Some(sig.vendor);
        app_category = Some(sig.category);
        knowledge_note = Some(if !locallow_child_games.is_empty() {
            format!(
                "{} Detected game subfolder(s): {}.",
                sig.description,
                locallow_child_games.join(", ")
            )
        } else {
            sig.description
        });
    } else {
        let (auto_app, auto_vendor, auto_cat, auto_note) =
            auto_identify_unknown_folder(folder_name, root, &stats, &locallow_child_games);
        identified_app = auto_app;
        identified_vendor = auto_vendor;
        app_category = auto_cat;
        knowledge_note = auto_note;
    }

    // Never surface uncertain / low-confidence findings
    if ConfidenceLevel::from_score(score) == ConfidenceLevel::Low {
        return None;
    }

    let is_saves_or_configs = !force_junk_folder
        && stats.file_count > 0
        && (root.is_documents_root
            || !content_tags.is_empty()
            || stats.has_saves_content
            || stats.has_settings_content);

    let category = if is_saves_or_configs {
        FindingCategory::Saves
    } else {
        FindingCategory::Folder
    };

    // Junk Folders must be 100% verified safe (empty, cache-only, updater, or Brain-confirmed junk)
    if category == FindingCategory::Folder && score < 90 {
        return None;
    }

    let last_modified = stats
        .newest_modified
        .map(|st| DateTime::<Utc>::from(st).to_rfc3339());

    evidence.push(format!("Root location: {}", root.label));
    if stats.file_count == 0 {
        evidence.push("Completely empty folder (0 files)".to_string());
    } else {
        evidence.push(format!(
            "{} file(s) scanned ({} config/save file(s))",
            stats.file_count, stats.user_data_files
        ));
    }

    if !content_tags.is_empty() {
        evidence.push(format!("Detected content: {}", content_tags.join(" · ")));
    }

    if !stats.sample_user_extensions.is_empty() {
        evidence.push(format!(
            "Detected extensions: {}",
            stats.sample_user_extensions.join(", ")
        ));
    }

    let id = format!(
        "{}:{}",
        if category == FindingCategory::Saves {
            "saves"
        } else {
            "folder"
        },
        full_path.to_string_lossy().to_lowercase()
    );

    Some(ScanFinding {
        id,
        category,
        name: folder_name.to_string(),
        path: full_path.to_string_lossy().to_string(),
        display_subtitle: None,
        size_bytes: stats.size_bytes,
        file_count: stats.file_count,
        reason,
        confidence_score: score,
        confidence_level: ConfidenceLevel::from_score(score),
        source_root: root.label.to_string(),
        has_user_data: is_saves_or_configs,
        last_modified,
        evidence,
        identified_app,
        identified_vendor,
        app_category,
        knowledge_note,
        content_tags,
    })
}

fn extract_structural_owner_token(lower_name: &str) -> Option<String> {
    if lower_name.starts_with("regid.") {
        return lower_name
            .rsplit('.')
            .next()
            .filter(|s| s.len() >= 3)
            .map(|s| s.to_string());
    }

    if let Some(base) = lower_name.strip_suffix("-updater") {
        if base.len() >= 2 {
            return Some(base.to_string());
        }
    }

    if lower_name.contains("-s-1-5-") {
        if let Some(prefix) = lower_name.split('-').next() {
            if prefix.len() >= 3 {
                return Some(prefix.to_string());
            }
        }
    }

    if let Some((prefix, rest)) = lower_name.split_once('-') {
        if prefix.len() >= 4
            && rest.len() >= 8
            && rest
                .chars()
                .take(8)
                .all(|c| c.is_ascii_hexdigit() || c == '-')
        {
            return Some(prefix.to_string());
        }
    }

    None
}

fn auto_identify_unknown_folder(
    folder_name: &str,
    root: &ScanRoot,
    stats: &FolderStats,
    locallow_child_games: &[String],
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    if root.is_locallow_root && !locallow_child_games.is_empty() {
        return (
            Some(format!(
                "{} — {}",
                folder_name,
                locallow_child_games.join(", ")
            )),
            Some(folder_name.to_string()),
            Some("Unity Game (LocalLow)".to_string()),
            Some(format!(
                "Unity studio directory detected with game subfolder(s): {}.",
                locallow_child_games.join(", ")
            )),
        );
    }

    if stats.is_unreal_folder {
        return (
            Some(folder_name.to_string()),
            None,
            Some("Unreal Engine Game".to_string()),
            Some(
                "Unreal Engine directory structure (Saved / Config / SaveGames) detected automatically."
                    .to_string(),
            ),
        );
    }

    if stats.is_electron_or_chromium {
        return (
            Some(folder_name.to_string()),
            None,
            Some("Electron / Chromium App".to_string()),
            Some(
                "Electron/Chromium cache and storage structure detected automatically.".to_string(),
            ),
        );
    }

    if stats.is_unity_folder {
        return (
            Some(folder_name.to_string()),
            None,
            Some("Unity App / Game".to_string()),
            Some("Unity engine folder structure detected automatically.".to_string()),
        );
    }

    let lower = folder_name.to_lowercase();
    if (lower.starts_with("com.") || lower.starts_with("org.") || lower.starts_with("io."))
        && folder_name.matches('.').count() >= 2
    {
        let parts: Vec<&str> = folder_name.split('.').collect();
        let app = parts.last().copied().unwrap_or(folder_name);
        let vendor = parts.get(1).copied().unwrap_or("");
        return (
            Some(app.to_string()),
            if vendor.is_empty() {
                None
            } else {
                Some(vendor.to_string())
            },
            Some("Reverse-DNS App".to_string()),
            Some(format!(
                "Reverse-DNS package folder belonging to '{}' (vendor '{}').",
                app, vendor
            )),
        );
    }

    if stats.file_count == 0 {
        return (
            Some(folder_name.to_string()),
            None,
            Some("Empty Folder".to_string()),
            Some(format!(
                "Empty leftover directory in {} with no matching installed software.",
                root.label
            )),
        );
    }

    (
        Some(folder_name.to_string()),
        None,
        Some(if root.is_documents_root {
            "Documents Folder".to_string()
        } else {
            "App Data".to_string()
        }),
        Some(format!(
            "Unmatched directory in {} ({} file(s)). Inspect before removing.",
            root.label, stats.file_count
        )),
    )
}

fn unity_player_log_points_to_existing_game(studio_dir: &Path) -> bool {
    let Ok(children) = fs::read_dir(studio_dir) else {
        return false;
    };
    for child in children.flatten().take(6) {
        let log_path = child.path().join("Player.log");
        if !log_path.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(&log_path) else {
            continue;
        };
        let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(2048)]);
        for line in preview.lines().take(15) {
            if let Some(start) = line.find("Mono path[0] = '") {
                let rest = &line[start + 16..];
                if let Some(end) = rest.find('\'') {
                    let managed_path = rest[..end].replace('/', "\\");
                    if Path::new(&managed_path).exists() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

enum UnityChildCheck {
    Active,
    UninstalledSignature(AppSignature),
    None,
}

fn list_immediate_child_dirs(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if !p.is_dir() {
                return None;
            }
            let name = e.file_name().to_str()?.to_string();
            let lower = name.to_lowercase();
            if lower.starts_with('.')
                || matches!(
                    lower.as_str(),
                    "cache" | "logs" | "temp" | "crashpad" | "unity"
                )
            {
                return None;
            }
            Some(name)
        })
        .take(3)
        .collect()
}

fn check_unity_child_subfolders(
    studio_dir: &Path,
    inventory: &ActiveInventory,
    kb: &KnowledgeBase,
) -> UnityChildCheck {
    let Ok(entries) = fs::read_dir(studio_dir) else {
        return UnityChildCheck::None;
    };

    let mut candidate_sig: Option<AppSignature> = None;

    for entry in entries.flatten().take(12) {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let Some(child_name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };

        if inventory.match_candidate(&child_name, None) != InventoryMatch::Unmatched {
            return UnityChildCheck::Active;
        }

        match kb.resolve(&child_name, inventory) {
            BrainResolution::ActiveOwned { .. } => return UnityChildCheck::Active,
            BrainResolution::ConfirmedUninstalled { signature } => {
                if candidate_sig.is_none() {
                    candidate_sig = Some(signature);
                }
            }
            BrainResolution::Unknown => {}
        }
    }

    match candidate_sig {
        Some(sig) => UnityChildCheck::UninstalledSignature(sig),
        None => UnityChildCheck::None,
    }
}

fn measure_folder(path: &Path) -> FolderStats {
    let mut stats = FolderStats::default();
    let mut seen_user_exts = HashSet::new();

    for entry in WalkDir::new(path)
        .parallelism(jwalk::Parallelism::Serial)
        .follow_links(false)
        .skip_hidden(false)
        .max_depth(12)
        .into_iter()
        .flatten()
    {
        if entry.depth() == 0 {
            continue;
        }

        let file_type = entry.file_type();
        if file_type.is_symlink() {
            continue;
        }

        let name_lower = entry.file_name().to_string_lossy().to_lowercase();

        if file_type.is_dir() {
            if CACHE_FOLDER_HINTS.contains(&name_lower.as_str()) {
                stats.cache_subdir_hits += 1;
            }
            if matches!(
                name_lower.as_str(),
                "gpucache" | "code cache" | "dawngraphitecache" | "local storage"
            ) {
                stats.is_electron_or_chromium = true;
            }
            if matches!(name_lower.as_str(), "unity") {
                stats.is_unity_folder = true;
            }
            if matches!(name_lower.as_str(), "windowsnoeditor" | "savegames") {
                stats.is_unreal_folder = true;
            }
            if matches!(name_lower.as_str(), "settings" | "config") {
                stats.has_settings_content = true;
            }
            if matches!(
                name_lower.as_str(),
                "savegames" | "saves" | "profiles" | "player_prefs"
            ) {
                stats.has_saves_content = true;
            }
            if matches!(name_lower.as_str(), "mods" | "replays") {
                stats.has_db_or_mods_content = true;
            }
            continue;
        }

        if !file_type.is_file() {
            continue;
        }

        stats.file_count += 1;

        if name_lower.starts_with("unins") || name_lower.contains("uninstall") {
            stats.has_uninstaller_remnant = true;
        }
        if name_lower == "player.log" || name_lower == "output_log.txt" {
            stats.is_unity_folder = true;
        }
        if name_lower == "local state" || name_lower == "preferences" {
            stats.is_electron_or_chromium = true;
        }
        if name_lower.starts_with("profsave") {
            stats.has_settings_content = true;
            stats.has_saves_content = true;
            stats.user_data_files += 1;
        }

        if let Ok(meta) = entry.metadata() {
            stats.size_bytes = stats.size_bytes.saturating_add(meta.len());
            if let Ok(modified) = meta.modified() {
                stats.newest_modified = match stats.newest_modified {
                    Some(prev) if prev >= modified => Some(prev),
                    _ => Some(modified),
                };
            }
        }

        if let Some(ext) = entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_lowercase())
        {
            if ext == "exe" {
                stats.executable_files += 1;
            } else {
                if SAVE_EXTENSIONS.contains(&ext.as_str()) {
                    stats.has_saves_content = true;
                }
                if SETTINGS_EXTENSIONS.contains(&ext.as_str()) {
                    stats.has_settings_content = true;
                }
                if MEDIA_EXTENSIONS.contains(&ext.as_str()) {
                    stats.has_media_content = true;
                }
                if DB_EXTENSIONS.contains(&ext.as_str()) {
                    stats.has_db_or_mods_content = true;
                }

                if is_user_data_extension(&ext) {
                    stats.user_data_files += 1;
                    if seen_user_exts.len() < 5 && seen_user_exts.insert(ext.clone()) {
                        stats.sample_user_extensions.push(format!(".{}", ext));
                    }
                } else if DISPOSABLE_EXTENSIONS.contains(&ext.as_str()) {
                    stats.disposable_files += 1;
                }
            }
        }
    }

    stats
}

fn score_folder_candidate(
    root: &ScanRoot,
    folder_name: &str,
    stats: &FolderStats,
) -> (u8, String, Vec<String>) {
    let mut evidence = Vec::new();

    if is_cryptic_or_guid_name(folder_name) {
        evidence.push("Cryptic name, hidden dot-prefix, or GUID identifier".to_string());
        return (
            42,
            "Cryptic or GUID folder name — excluded from cleanup".to_string(),
            evidence,
        );
    }

    if root.is_program_files_root && stats.executable_files > 0 && !stats.has_uninstaller_remnant {
        evidence.push(format!(
            "Contains {} executable(s) (.exe) without Uninstall entry",
            stats.executable_files
        ));
        return (
            48,
            "Program Files directory with executables — possible portable app".to_string(),
            evidence,
        );
    }

    let days_since_modified = stats
        .newest_modified
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .map(|d: Duration| d.as_secs() / 86_400);

    let is_stale = days_since_modified.map(|d| d >= 30).unwrap_or(false);
    if let Some(days) = days_since_modified {
        if days >= 30 {
            evidence.push(format!("Inactive for {} days", days));
        } else {
            evidence.push(format!("Last modified {} day(s) ago", days));
        }
    }

    if root.is_documents_root {
        if stats.file_count == 0 {
            return (
                91,
                "Empty folder in Documents with no installed software".to_string(),
                evidence,
            );
        }
        return (
            74,
            "Documents folder from uninstalled software — review saved files before deleting"
                .to_string(),
            evidence,
        );
    }

    if stats.file_count == 0 {
        return (
            94,
            "Empty leftover folder with no matching installed software".to_string(),
            evidence,
        );
    }

    let purely_disposable = stats.user_data_files == 0
        && stats.executable_files == 0
        && (stats.disposable_files == stats.file_count
            || stats.cache_subdir_hits > 0
            || stats.has_uninstaller_remnant);

    if purely_disposable {
        let score = if is_stale { 95 } else { 92 };
        evidence
            .push("Contains only caches, logs, or uninstaller remnants (no user data)".to_string());
        return (
            score,
            "Cache/log leftover from software not in active inventory".to_string(),
            evidence,
        );
    }

    if stats.user_data_files > 0 {
        let score = if is_stale { 78 } else { 68 };
        return (
            score,
            "Uninstalled app folder containing configuration or save files".to_string(),
            evidence,
        );
    }

    if is_stale {
        (
            84,
            "Unmatched software directory with no recent activity".to_string(),
            evidence,
        )
    } else {
        (
            68,
            "Unmatched software directory with recent activity".to_string(),
            evidence,
        )
    }
}

pub fn is_user_data_extension(ext_lower: &str) -> bool {
    USER_DATA_EXTENSIONS.contains(&ext_lower)
}

fn is_cryptic_or_guid_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.len() <= 2 || trimmed.starts_with('.') || trimmed.starts_with('$') {
        return true;
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.len() >= 32 {
        return true;
    }
    if trimmed.len() >= 16
        && trimmed
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-' || c == '_')
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_structural_owners_from_regid_updater_and_sid_names() {
        assert_eq!(
            extract_structural_owner_token("regid.2010-01.com.zerotier"),
            Some("zerotier".to_string())
        );
        assert_eq!(
            extract_structural_owner_token("chm-updater"),
            Some("chm".to_string())
        );
        assert_eq!(
            extract_structural_owner_token("mozilla-1de4eec8-1241-4177-a864-e594e8d1fb38"),
            Some("mozilla".to_string())
        );
        assert_eq!(
            extract_structural_owner_token("raycast-startup-production-s-1-5-21-429356"),
            Some("raycast".to_string())
        );
    }

    #[test]
    fn detects_cryptic_and_guid_names() {
        assert!(is_cryptic_or_guid_name(
            "{12345678-1234-1234-1234-1234567890AB}"
        ));
        assert!(is_cryptic_or_guid_name(".config"));
        assert!(is_cryptic_or_guid_name("a9f0c2e41b8d3f67901a"));
        assert!(!is_cryptic_or_guid_name("Obsidian"));
        assert!(!is_cryptic_or_guid_name("Cyberpunk 2077"));
    }

    #[test]
    fn scores_empty_and_cache_folders_high_and_user_data_medium() {
        let appdata_root = ScanRoot {
            label: r"AppData\Local",
            path: PathBuf::from(r"C:\Users\Test\AppData\Local"),
            is_documents_root: false,
            is_program_files_root: false,
            is_locallow_root: false,
        };

        let empty_stats = FolderStats::default();
        let (score_empty, _, _) = score_folder_candidate(&appdata_root, "OldGame", &empty_stats);
        assert!(score_empty >= 90);

        let user_data_stats = FolderStats {
            size_bytes: 1024,
            file_count: 3,
            user_data_files: 2,
            ..Default::default()
        };
        let (score_user, _, _) = score_folder_candidate(&appdata_root, "OldGame", &user_data_stats);
        assert!((60..90).contains(&score_user));

        let (score_guid, _, _) = score_folder_candidate(
            &appdata_root,
            "{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}",
            &empty_stats,
        );
        assert!(score_guid < 60);
    }
}
