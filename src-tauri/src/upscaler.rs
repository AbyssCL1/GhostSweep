//! Automatic DLSS / XeSS Swapper Engine (1-Click Update + 1-Click Reversible Backup).
//!
//! Discovers installed games across Steam, Epic Games, Xbox/Game Pass, GOG, Ubisoft, EA,
//! and custom game libraries, reads exact PE `VS_FIXEDFILEINFO` versions from
//! `nvngx_dlss.dll`, `nvngx_dlssg.dll`, `nvngx_dlssd.dll`, and `libxess.dll`, automatically
//! blocks games protected by kernel/online anti-cheat (BattlEye, EAC, ACE, Vanguard, Ricochet),
//! downloads official NVIDIA/Intel signed releases on demand with MD5 verification via
//! Windows native `winhttp.dll`, and maintains byte-exact reversible original backups.
//!
//! 100% pure safe Rust (`#[deny(unsafe_code)]`), zero external processes, zero panics.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use chrono::Utc;
use jwalk::WalkDir;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use wmi::{COMLibrary, Variant, WMIConnection};

use crate::error::AppError;
use crate::models::{
    GameUpscalerDll, UpscalerActionResult, UpscalerCatalogEntry, UpscalerGame, UpscalerKind,
    UpscalerReport,
};
use crate::native_win32::{
    enumerate_storage_drives_native, read_pe_file_version_native, winhttp_download_https_native,
};
use crate::whitelist::normalize_windows_path;

const MANIFEST_URL: &str =
    "https://raw.githubusercontent.com/beeradmoore/dlss-swapper-manifest-builder/main/manifest.json";
const MANIFEST_MAX_BYTES: usize = 8 * 1024 * 1024; // 8 MiB safety cap
const DLL_ZIP_MAX_BYTES: usize = 120 * 1024 * 1024; // 120 MiB safety cap
const MANIFEST_TTL_SECS: u64 = 12 * 3600;

#[derive(Debug, Default, Deserialize)]
struct RawManifest {
    #[serde(default)]
    dlss: Vec<RawManifestItem>,
    #[serde(default)]
    dlss_g: Vec<RawManifestItem>,
    #[serde(default)]
    dlss_d: Vec<RawManifestItem>,
    #[serde(default)]
    xess: Vec<RawManifestItem>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawManifestItem {
    version: String,
    version_number: u64,
    md5_hash: String,
    #[serde(default)]
    zip_md5_hash: String,
    download_url: String,
    #[serde(default)]
    signed_datetime: String,
    #[serde(default)]
    is_signature_valid: bool,
    #[serde(default)]
    is_dev_file: bool,
    #[serde(default)]
    file_size: u64,
    #[serde(default)]
    zip_file_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupRecord {
    dll_path: String,
    backup_file: String,
    original_version: String,
    swapped_version: String,
    swapped_at: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct BackupLedger {
    entries: HashMap<String, BackupRecord>,
}

fn upscaler_data_root() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"));
    base.join("GhostSweep").join("upscaler")
}

fn manifest_cache_path() -> PathBuf {
    upscaler_data_root().join("manifest.json")
}

fn dll_cache_dir() -> PathBuf {
    upscaler_data_root().join("cache")
}

fn backup_dir() -> PathBuf {
    upscaler_data_root().join("backups")
}

fn backup_ledger_path() -> PathBuf {
    backup_dir().join("ledger.json")
}

fn load_backup_ledger() -> BackupLedger {
    let path = backup_ledger_path();
    fs::read_to_string(&path)
        .ok()
        .and_then(|txt| serde_json::from_str(&txt).ok())
        .unwrap_or_default()
}

fn save_backup_ledger(ledger: &BackupLedger) -> Result<(), AppError> {
    let dir = backup_dir();
    fs::create_dir_all(&dir)?;
    let json = serde_json::to_string_pretty(ledger)
        .map_err(|e| AppError::Io(format!("Failed to serialize backup ledger: {e}")))?;
    fs::write(backup_ledger_path(), json)?;
    Ok(())
}

fn md5_hex_upper(bytes: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

fn expected_dll_filename(kind: UpscalerKind) -> &'static str {
    match kind {
        UpscalerKind::Dlss => "nvngx_dlss.dll",
        UpscalerKind::DlssG => "nvngx_dlssg.dll",
        UpscalerKind::DlssD => "nvngx_dlssd.dll",
        UpscalerKind::Xess => "libxess.dll",
    }
}

fn kind_from_filename(name_lower: &str) -> Option<UpscalerKind> {
    match name_lower {
        "nvngx_dlss.dll" => Some(UpscalerKind::Dlss),
        "nvngx_dlssg.dll" => Some(UpscalerKind::DlssG),
        "nvngx_dlssd.dll" => Some(UpscalerKind::DlssD),
        "libxess.dll" => Some(UpscalerKind::Xess),
        _ => None,
    }
}

fn kind_slug(kind: UpscalerKind) -> &'static str {
    match kind {
        UpscalerKind::Dlss => "dlss",
        UpscalerKind::DlssG => "dlss_g",
        UpscalerKind::DlssD => "dlss_d",
        UpscalerKind::Xess => "xess",
    }
}

fn cached_dll_path(entry: &UpscalerCatalogEntry) -> PathBuf {
    let safe_ver = entry
        .version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
        .collect::<String>();
    let short_hash: String = entry.md5_hash.chars().take(12).collect();
    dll_cache_dir().join(format!(
        "{}_v{}_{}.dll",
        kind_slug(entry.kind),
        safe_ver,
        short_hash
    ))
}

fn parse_manifest_json(bytes: &[u8]) -> Option<Vec<UpscalerCatalogEntry>> {
    let raw: RawManifest = serde_json::from_slice(bytes).ok()?;
    let mut entries = Vec::new();
    let mut push_group = |kind: UpscalerKind, list: Vec<RawManifestItem>| {
        let mut filtered: Vec<UpscalerCatalogEntry> = list
            .into_iter()
            .filter(|i| !i.is_dev_file && i.is_signature_valid && !i.download_url.is_empty())
            .map(|i| {
                let mut e = UpscalerCatalogEntry {
                    kind,
                    version: i.version,
                    version_number: i.version_number,
                    md5_hash: i.md5_hash.to_ascii_uppercase(),
                    zip_md5_hash: i.zip_md5_hash.to_ascii_uppercase(),
                    download_url: i.download_url,
                    file_size: i.file_size,
                    zip_file_size: i.zip_file_size,
                    signed_datetime: i.signed_datetime,
                    is_cached_locally: false,
                };
                e.is_cached_locally = cached_dll_path(&e).is_file();
                e
            })
            .collect();
        // Sort newest version first and keep top 18 stable versions per kind for crisp UI
        filtered.sort_by_key(|a| std::cmp::Reverse(a.version_number));
        filtered.dedup_by(|a, b| a.version == b.version);
        filtered.truncate(18);
        entries.extend(filtered);
    };

    push_group(UpscalerKind::Dlss, raw.dlss);
    push_group(UpscalerKind::DlssG, raw.dlss_g);
    push_group(UpscalerKind::DlssD, raw.dlss_d);
    push_group(UpscalerKind::Xess, raw.xess);
    Some(entries)
}

/// Loads the official DLSS Swapper manifest (using local cache if <12h old, or refreshing via WinHTTP).
fn load_catalog(force_refresh: bool) -> (Vec<UpscalerCatalogEntry>, bool) {
    let cache_path = manifest_cache_path();
    let cache_fresh = !force_refresh
        && fs::metadata(&cache_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
            .is_some_and(|age| age < Duration::from_secs(MANIFEST_TTL_SECS));

    if cache_fresh {
        if let Ok(bytes) = fs::read(&cache_path) {
            if let Some(entries) = parse_manifest_json(&bytes) {
                return (entries, true);
            }
        }
    }

    if let Ok(bytes) = winhttp_download_https_native(MANIFEST_URL, MANIFEST_MAX_BYTES) {
        if let Some(entries) = parse_manifest_json(&bytes) {
            let _ = fs::create_dir_all(upscaler_data_root());
            let _ = fs::write(&cache_path, &bytes);
            return (entries, true);
        }
    }

    // Offline fallback: stale cache if present
    if let Ok(bytes) = fs::read(&cache_path) {
        if let Some(entries) = parse_manifest_json(&bytes) {
            return (entries, false);
        }
    }

    (Vec::new(), false)
}

/// Detects the user's primary discrete GPU to determine DLSS & RTX 40/50 Frame Generation support.
pub fn detect_gpu_upscaler_capabilities() -> (Option<String>, bool, bool) {
    let Ok(com) = COMLibrary::new() else {
        return (None, false, false);
    };
    let Ok(wmi) = WMIConnection::new(com) else {
        return (None, false, false);
    };
    let Ok(rows) =
        wmi.raw_query::<HashMap<String, Variant>>("SELECT Name FROM Win32_VideoController")
    else {
        return (None, false, false);
    };

    let names: Vec<String> = rows
        .into_iter()
        .filter_map(|row| match row.get("Name") {
            Some(Variant::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        })
        .collect();

    // Prefer discrete NVIDIA/AMD/Intel Arc GPU over integrated graphics
    let primary = names
        .iter()
        .find(|n| {
            let l = n.to_ascii_lowercase();
            l.contains("rtx") || l.contains("gtx") || l.contains("radeon rx") || l.contains("arc ")
        })
        .or_else(|| names.first())
        .cloned();

    let (supports_dlss, supports_fg) = primary
        .as_deref()
        .map(evaluate_gpu_dlss_support)
        .unwrap_or((false, false));

    (primary, supports_dlss, supports_fg)
}

pub fn evaluate_gpu_dlss_support(gpu_name: &str) -> (bool, bool) {
    let lower = gpu_name.to_ascii_lowercase();
    if !lower.contains("rtx") {
        return (false, false);
    }
    // RTX 40xx / 50xx / Ada / Blackwell support DLSS Frame Generation
    let supports_fg = lower.contains("rtx 40")
        || lower.contains("rtx 50")
        || lower.contains("rtx pro ")
        || lower.contains("ada generation");
    (true, supports_fg)
}

#[derive(Debug, Clone)]
struct DiscoveredGame {
    name: String,
    platform: String,
    install_dir: PathBuf,
}

fn extract_steam_library_paths() -> Vec<PathBuf> {
    let mut libs = Vec::new();
    let vdf_candidates = [
        PathBuf::from(r"C:\Program Files (x86)\Steam\steamapps\libraryfolders.vdf"),
        PathBuf::from(r"C:\Program Files\Steam\steamapps\libraryfolders.vdf"),
    ];

    for vdf in &vdf_candidates {
        if let Ok(text) = fs::read_to_string(vdf) {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("\"path\"") {
                    let parts: Vec<&str> = trimmed.split('"').collect();
                    if let Some(raw_path) = parts.get(3) {
                        let unescaped = raw_path.replace("\\\\", "\\");
                        let common = PathBuf::from(unescaped).join("steamapps").join("common");
                        if common.is_dir() {
                            libs.push(common);
                        }
                    }
                }
            }
        }
    }

    // Also probe fixed drives for standard SteamLibrary paths
    for drv in enumerate_storage_drives_native() {
        if drv.is_removable {
            continue;
        }
        let root = PathBuf::from(&drv.root_path);
        for rel in [
            r"SteamLibrary\steamapps\common",
            r"Steam\steamapps\common",
            r"Games\Steam\steamapps\common",
        ] {
            let p = root.join(rel);
            if p.is_dir() {
                libs.push(p);
            }
        }
    }

    let mut seen = HashSet::new();
    libs.retain(|p| seen.insert(normalize_windows_path(&p.to_string_lossy())));
    libs
}

fn discover_installed_games() -> Vec<DiscoveredGame> {
    let mut games = Vec::new();
    let mut seen_dirs: HashSet<String> = HashSet::new();

    let mut push_game = |name: String, platform: &str, dir: PathBuf| {
        if !dir.is_dir() {
            return;
        }
        let key = normalize_windows_path(&dir.to_string_lossy());
        if seen_dirs.insert(key) {
            games.push(DiscoveredGame {
                name,
                platform: platform.to_string(),
                install_dir: dir,
            });
        }
    };

    // 1. Steam libraries
    for common in extract_steam_library_paths() {
        if let Ok(rd) = fs::read_dir(&common) {
            for entry in rd.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let lower = name.to_ascii_lowercase();
                if lower.starts_with("steamworks") || lower == "steam controller configs" {
                    continue;
                }
                push_game(name, "Steam", path);
            }
        }
    }

    // 2. Epic Games manifests
    let epic_dir = PathBuf::from(r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests");
    if let Ok(rd) = fs::read_dir(&epic_dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("item") {
                continue;
            }
            if let Ok(txt) = fs::read_to_string(&path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                    if let (Some(name), Some(loc)) = (
                        val.get("DisplayName").and_then(|v| v.as_str()),
                        val.get("InstallLocation").and_then(|v| v.as_str()),
                    ) {
                        push_game(name.to_string(), "Epic Games", PathBuf::from(loc));
                    }
                }
            }
        }
    }

    // 3. XboxGames, GOG, Ubisoft, EA, and custom *\Games folders across fixed drives
    for drv in enumerate_storage_drives_native() {
        if drv.is_removable {
            continue;
        }
        let root = PathBuf::from(&drv.root_path);
        for (rel, platform) in [
            ("XboxGames", "Xbox"),
            (r"GOG Galaxy\Games", "GOG"),
            (r"Program Files (x86)\GOG Galaxy\Games", "GOG"),
            (
                r"Program Files (x86)\Ubisoft\Ubisoft Game Launcher\games",
                "Ubisoft",
            ),
            (r"Program Files\EA Games", "EA App"),
            ("Games", "Custom"),
        ] {
            let base = root.join(rel);
            let Ok(rd) = fs::read_dir(&base) else {
                continue;
            };
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let folder_name = entry.file_name().to_string_lossy().to_string();
                let lower = folder_name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "steam" | "steamlibrary" | "epic games" | "riot games" | "modrinthapp"
                ) {
                    // For ModrinthApp, also check `profiles/*` so shader/DLSS modpacks (e.g. Radiance) are detected!
                    if lower == "modrinthapp" {
                        let profiles = p.join("profiles");
                        if let Ok(prd) = fs::read_dir(&profiles) {
                            for pe in prd.flatten() {
                                let pp = pe.path();
                                if pp.is_dir() {
                                    let pname = pe.file_name().to_string_lossy().to_string();
                                    push_game(format!("{pname} (Modrinth)"), "Custom", pp);
                                }
                            }
                        }
                    }
                    continue;
                }
                push_game(folder_name, platform, p);
            }
        }
    }

    games
}

/// Detects whether a game directory contains kernel/online anti-cheat so GhostSweep
/// automatically protects the player from accidental bans or integrity kicks.
pub fn detect_game_anticheat(game_name: &str, game_dir: &Path) -> Option<String> {
    let name_lower = game_name.to_ascii_lowercase();

    // Known strict online anti-cheat titles
    const KNOWN_AC_TITLES: &[(&str, &str)] = &[
        ("rainbow six siege", "BattlEye"),
        ("conan exiles", "BattlEye"),
        ("delta force", "Anti-Cheat Expert (ACE)"),
        ("valorant", "Riot Vanguard"),
        ("fortnite", "Easy Anti-Cheat / BattlEye"),
        ("apex legends", "Easy Anti-Cheat"),
        ("pubg", "BattlEye / Zakynthos"),
        ("destiny 2", "BattlEye"),
        ("escape from tarkov", "BattlEye"),
        ("rust", "Easy Anti-Cheat"),
        ("dead by daylight", "Easy Anti-Cheat"),
        ("war thunder", "BattlEye"),
        ("call of duty", "Ricochet Anti-Cheat"),
        ("the finals", "Easy Anti-Cheat"),
        ("battlefield", "EA Javelin Anti-Cheat"),
        ("helldivers 2", "nProtect GameGuard"),
    ];
    for &(title_tok, ac_label) in KNOWN_AC_TITLES {
        if name_lower.contains(title_tok) {
            return Some(ac_label.to_string());
        }
    }

    // Direct filesystem probe inside the game directory (depth <= 4 for speed)
    for entry in WalkDir::new(game_dir).max_depth(4).into_iter().flatten() {
        let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if fname == "battleye" || fname.starts_with("beclient") || fname.starts_with("beservice") {
            return Some("BattlEye".to_string());
        }
        if fname == "easyanticheat"
            || fname == "easyanticheat_eos"
            || fname.starts_with("easyanticheat")
        {
            return Some("Easy Anti-Cheat".to_string());
        }
        if fname == "anticheatexpert"
            || fname.starts_with("sguard")
            || fname.starts_with("ace-base")
        {
            return Some("Anti-Cheat Expert (ACE)".to_string());
        }
        if fname == "eaanticheat" || fname.starts_with("eaanticheat") {
            return Some("EA Anti-Cheat".to_string());
        }
        if fname.contains("gameguard") {
            return Some("nProtect GameGuard".to_string());
        }
        if fname.contains("randgrid") {
            return Some("Ricochet Anti-Cheat".to_string());
        }
    }

    None
}

fn scan_game_upscaler_dlls(
    game: &DiscoveredGame,
    latest_by_kind: &HashMap<UpscalerKind, &UpscalerCatalogEntry>,
    ledger: &BackupLedger,
    supports_dlss: bool,
    supports_fg: bool,
) -> Vec<GameUpscalerDll> {
    let mut found = Vec::new();
    let mut seen_paths = HashSet::new();

    for entry in WalkDir::new(&game.install_dir)
        .max_depth(8)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        let lower = fname.to_ascii_lowercase();
        let Some(kind) = kind_from_filename(&lower) else {
            continue;
        };
        let path = entry.path();
        let full_path = path.to_string_lossy().to_string();
        let norm_key = normalize_windows_path(&full_path);
        if !seen_paths.insert(norm_key.clone()) {
            continue;
        }

        let (current_version, current_version_number) =
            read_pe_file_version_native(&path).unwrap_or_else(|| ("Unknown".to_string(), 0));

        let latest = latest_by_kind.get(&kind).copied();
        let latest_version = latest.map(|l| l.version.clone());
        let latest_version_number = latest.map(|l| l.version_number);
        let update_available = latest_version_number
            .is_some_and(|lv| current_version_number > 0 && lv > current_version_number);

        let backup = ledger.entries.get(&norm_key);
        let (gpu_supported, gpu_note) = match kind {
            UpscalerKind::Xess => (true, None),
            UpscalerKind::Dlss | UpscalerKind::DlssD => {
                if supports_dlss {
                    (true, None)
                } else {
                    (false, Some("Requires an NVIDIA RTX GPU".to_string()))
                }
            }
            UpscalerKind::DlssG => {
                if supports_fg {
                    (true, None)
                } else {
                    (
                        false,
                        Some(
                            "DLSS Frame Generation requires an RTX 40 / 50 series GPU".to_string(),
                        ),
                    )
                }
            }
        };

        found.push(GameUpscalerDll {
            id: norm_key,
            kind,
            file_name: fname,
            full_path,
            current_version,
            current_version_number,
            latest_version,
            latest_version_number,
            update_available,
            is_swapped: backup.is_some(),
            original_version: backup.map(|b| b.original_version.clone()),
            swapped_at: backup.map(|b| b.swapped_at.clone()),
            gpu_supported,
            gpu_note,
        });
    }

    // Order DLLs cleanly: DLSS -> DLSS-D -> DLSS-G -> XeSS
    let rank = |k: UpscalerKind| match k {
        UpscalerKind::Dlss => 0u8,
        UpscalerKind::DlssD => 1u8,
        UpscalerKind::DlssG => 2u8,
        UpscalerKind::Xess => 3u8,
    };
    found.sort_by_key(|d| (rank(d.kind), d.full_path.clone()));
    found
}

/// Scans all installed PC games for DLSS / XeSS DLLs and compares against the official manifest.
pub fn scan_upscaler_games(force_refresh_manifest: bool) -> UpscalerReport {
    let started = Instant::now();
    let (catalog, manifest_online) = load_catalog(force_refresh_manifest);
    let (gpu_name, supports_dlss, supports_fg) = detect_gpu_upscaler_capabilities();
    let ledger = load_backup_ledger();

    let mut latest_by_kind: HashMap<UpscalerKind, &UpscalerCatalogEntry> = HashMap::new();
    for entry in &catalog {
        latest_by_kind
            .entry(entry.kind)
            .and_modify(|cur| {
                if entry.version_number > cur.version_number {
                    *cur = entry;
                }
            })
            .or_insert(entry);
    }

    let discovered = discover_installed_games();
    let mut games: Vec<UpscalerGame> = Vec::new();

    for g in discovered {
        let dlls =
            scan_game_upscaler_dlls(&g, &latest_by_kind, &ledger, supports_dlss, supports_fg);
        if dlls.is_empty() {
            continue;
        }
        let anti_cheat = detect_game_anticheat(&g.name, &g.install_dir);
        let can_swap = anti_cheat.is_none();
        let has_update = can_swap && dlls.iter().any(|d| d.update_available);
        let has_swapped = dlls.iter().any(|d| d.is_swapped);
        let install_str = g.install_dir.to_string_lossy().to_string();

        games.push(UpscalerGame {
            id: normalize_windows_path(&install_str),
            name: g.name,
            platform: g.platform,
            install_dir: install_str,
            anti_cheat,
            can_swap,
            has_update,
            has_swapped,
            dlls,
        });
    }

    // Sort: Swapped / Updatable safe games first, then compatible up-to-date, then Anti-Cheat locked
    games.sort_by(|a, b| {
        let rank = |g: &UpscalerGame| -> u8 {
            if !g.can_swap {
                3
            } else if g.has_update {
                0
            } else if g.has_swapped {
                1
            } else {
                2
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let games_count = games.len();
    let updatable_count = games.iter().filter(|g| g.has_update).count();
    let swapped_count = games.iter().filter(|g| g.has_swapped).count();
    let anti_cheat_count = games.iter().filter(|g| !g.can_swap).count();

    UpscalerReport {
        scanned_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        gpu_name,
        supports_dlss,
        supports_frame_gen: supports_fg,
        manifest_online,
        games_count,
        updatable_count,
        swapped_count,
        anti_cheat_count,
        games,
        catalog,
    }
}

/// Ensures the requested official verified DLL version is downloaded, MD5-verified, and cached locally.
fn ensure_catalog_dll_cached(entry: &UpscalerCatalogEntry) -> Result<PathBuf, AppError> {
    let dest = cached_dll_path(entry);
    if dest.is_file() {
        if let Ok(existing) = fs::read(&dest) {
            if md5_hex_upper(&existing) == entry.md5_hash {
                return Ok(dest);
            }
        }
    }

    let zip_bytes = winhttp_download_https_native(&entry.download_url, DLL_ZIP_MAX_BYTES)
        .map_err(AppError::Io)?;

    if !entry.zip_md5_hash.is_empty() {
        let got_zip_md5 = md5_hex_upper(&zip_bytes);
        if got_zip_md5 != entry.zip_md5_hash {
            return Err(AppError::Io(format!(
                "ZIP integrity check failed (expected {}, got {got_zip_md5}). Aborted safely.",
                entry.zip_md5_hash
            )));
        }
    }

    let expected_name = expected_dll_filename(entry.kind);
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| AppError::Io(format!("Invalid ZIP archive from CDN: {e}")))?;

    let mut extracted: Option<Vec<u8>> = None;
    for i in 0..archive.len() {
        let Ok(mut file) = archive.by_index(i) else {
            continue;
        };
        let fname = Path::new(file.name())
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if fname == expected_name {
            let mut buf = Vec::with_capacity(file.size().min(100 * 1024 * 1024) as usize);
            file.read_to_end(&mut buf)?;
            extracted = Some(buf);
            break;
        }
    }

    let dll_bytes = extracted.ok_or_else(|| {
        AppError::Io(format!(
            "Downloaded archive did not contain '{expected_name}'."
        ))
    })?;

    let got_dll_md5 = md5_hex_upper(&dll_bytes);
    if got_dll_md5 != entry.md5_hash {
        return Err(AppError::Io(format!(
            "DLL MD5 verification failed (expected {}, got {got_dll_md5}). Aborted safely.",
            entry.md5_hash
        )));
    }

    fs::create_dir_all(dll_cache_dir())?;
    let tmp = dest.with_extension("dll.tmp");
    fs::write(&tmp, &dll_bytes)?;
    fs::rename(&tmp, &dest)?;
    Ok(dest)
}

/// 1-click automatic update of a single game's upscaler DLL to the requested (or latest) verified version,
/// with automatic byte-exact original backup and strict Anti-Cheat protection.
pub fn swap_upscaler_dll(
    dll_path: &str,
    target_version: Option<&str>,
) -> Result<UpscalerActionResult, AppError> {
    let trimmed = dll_path.trim();
    if trimmed.is_empty() || trimmed.contains("..") {
        return Err(AppError::InvalidPath("Invalid DLL path.".to_string()));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_file() {
        return Err(AppError::InvalidPath(format!(
            "DLL file not found on disk: {trimmed}"
        )));
    }

    let current_report = scan_upscaler_games(false);
    let norm_key = normalize_windows_path(trimmed);

    let Some(game) = current_report
        .games
        .iter()
        .find(|g| g.dlls.iter().any(|d| d.id == norm_key))
    else {
        return Err(AppError::InvalidPath(
            "Target DLL does not belong to any detected game library.".to_string(),
        ));
    };

    if !game.can_swap {
        let ac = game.anti_cheat.as_deref().unwrap_or("Anti-Cheat");
        return Err(AppError::ProtectedSystemPath(format!(
            "'{}' is protected by {ac}. Swapping DLLs in online anti-cheat games is blocked to prevent bans.",
            game.name
        )));
    }

    let Some(dll_info) = game.dlls.iter().find(|d| d.id == norm_key) else {
        return Err(AppError::InvalidPath("DLL entry not found.".to_string()));
    };

    let catalog_entry = if let Some(ver) = target_version {
        current_report
            .catalog
            .iter()
            .find(|c| c.kind == dll_info.kind && c.version == ver)
    } else {
        current_report
            .catalog
            .iter()
            .filter(|c| c.kind == dll_info.kind)
            .max_by_key(|c| c.version_number)
    }
    .ok_or_else(|| {
        AppError::Io("Could not find a verified official release in the catalog.".to_string())
    })?
    .clone();

    let cached_src = ensure_catalog_dll_cached(&catalog_entry)?;

    // Preserve the true original game DLL once before any swaps
    let mut ledger = load_backup_ledger();
    if !ledger.entries.contains_key(&norm_key) {
        fs::create_dir_all(backup_dir())?;
        let path_hash = md5_hex_upper(norm_key.as_bytes());
        let backup_file_path =
            backup_dir().join(format!("{}_{}.orig", &path_hash[..16], dll_info.file_name));
        fs::copy(&path, &backup_file_path)?;
        ledger.entries.insert(
            norm_key.clone(),
            BackupRecord {
                dll_path: path.to_string_lossy().to_string(),
                backup_file: backup_file_path.to_string_lossy().to_string(),
                original_version: dll_info.current_version.clone(),
                swapped_version: catalog_entry.version.clone(),
                swapped_at: Utc::now().to_rfc3339(),
            },
        );
    } else if let Some(existing) = ledger.entries.get_mut(&norm_key) {
        existing.swapped_version = catalog_entry.version.clone();
        existing.swapped_at = Utc::now().to_rfc3339();
    }

    // Replace game DLL safely (clear Windows read-only file attribute if present)
    if let Ok(meta) = fs::metadata(&path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(&path, perms);
        }
    }

    fs::copy(&cached_src, &path).map_err(|e| {
        AppError::Io(format!(
            "Could not replace {} (close the game if it is running): {e}",
            dll_info.file_name
        ))
    })?;

    save_backup_ledger(&ledger)?;

    let updated_report = scan_upscaler_games(false);
    Ok(UpscalerActionResult {
        dll_path: path.to_string_lossy().to_string(),
        version: catalog_entry.version.clone(),
        reverted: false,
        message: format!(
            "Updated {} in {} to v{}",
            dll_info.file_name, game.name, catalog_entry.version
        ),
        updated_report,
    })
}

/// 1-click byte-exact revert of a swapped DLL back to the game's original backed-up file.
pub fn revert_upscaler_dll(dll_path: &str) -> Result<UpscalerActionResult, AppError> {
    let trimmed = dll_path.trim();
    if trimmed.is_empty() || trimmed.contains("..") {
        return Err(AppError::InvalidPath("Invalid DLL path.".to_string()));
    }
    let norm_key = normalize_windows_path(trimmed);
    let mut ledger = load_backup_ledger();
    let Some(record) = ledger.entries.get(&norm_key).cloned() else {
        return Err(AppError::InvalidPath(
            "No backup found for this DLL.".to_string(),
        ));
    };

    let backup_src = PathBuf::from(&record.backup_file);
    if !backup_src.is_file() {
        return Err(AppError::Io(
            "Original backup file is missing on disk.".to_string(),
        ));
    }

    let dest = PathBuf::from(trimmed);
    fs::copy(&backup_src, &dest).map_err(|e| {
        AppError::Io(format!(
            "Could not restore original DLL (close the game if it is running): {e}"
        ))
    })?;

    let _ = fs::remove_file(&backup_src);
    ledger.entries.remove(&norm_key);
    save_backup_ledger(&ledger)?;

    let updated_report = scan_upscaler_games(false);
    Ok(UpscalerActionResult {
        dll_path: dest.to_string_lossy().to_string(),
        version: record.original_version.clone(),
        reverted: true,
        message: format!("Reverted to original v{}", record.original_version),
        updated_report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_gpu_dlss_and_framegen_support_accurately() {
        assert_eq!(
            evaluate_gpu_dlss_support("NVIDIA GeForce RTX 3070"),
            (true, false)
        );
        assert_eq!(
            evaluate_gpu_dlss_support("NVIDIA GeForce RTX 4080 SUPER"),
            (true, true)
        );
        assert_eq!(
            evaluate_gpu_dlss_support("NVIDIA GeForce RTX 5090"),
            (true, true)
        );
        assert_eq!(
            evaluate_gpu_dlss_support("AMD Radeon RX 7900 XTX"),
            (false, false)
        );
        assert_eq!(
            evaluate_gpu_dlss_support("NVIDIA GeForce GTX 1080 Ti"),
            (false, false)
        );
    }

    #[test]
    fn detects_anticheat_titles_and_blocks_swapping() {
        let dummy = Path::new(r"C:\NonExistentGameDir");
        assert_eq!(
            detect_game_anticheat("Tom Clancy's Rainbow Six Siege", dummy).as_deref(),
            Some("BattlEye")
        );
        assert_eq!(
            detect_game_anticheat("Delta Force", dummy).as_deref(),
            Some("Anti-Cheat Expert (ACE)")
        );
        assert_eq!(
            detect_game_anticheat("Conan Exiles", dummy).as_deref(),
            Some("BattlEye")
        );
        assert_eq!(detect_game_anticheat("Cyberpunk 2077", dummy), None);
        assert_eq!(detect_game_anticheat("Radiance (Modrinth)", dummy), None);
    }

    #[test]
    fn reads_real_windows_pe_file_version_natively() {
        let kernel = Path::new(r"C:\Windows\System32\kernel32.dll");
        if kernel.is_file() {
            let ver = read_pe_file_version_native(kernel);
            assert!(ver.is_some());
            if let Some((text, packed)) = ver {
                // Unmanifested cargo test harness sees Windows 6.2 shim on kernel32.dll;
                // real app DLLs (nvngx_dlss.dll, libxess.dll) always return exact 4-part PE versions.
                assert_eq!(text.split('.').count(), 4);
                assert!(packed > 0);
            }
        }
    }

    #[test]
    fn parses_official_manifest_and_filters_dev_files() {
        let sample = br#"{
            "dlss": [
                {"version":"310.9.16.0","version_number":87257281436057600,"md5_hash":"c77ddae731f54720ddeeee06ac356c5a","zip_md5_hash":"cbbbcdc70db1a635c04c038f7c69d676","download_url":"https://dlss-swapper-downloads.beeradmoore.com/dlss/test.zip","is_signature_valid":true,"is_dev_file":false,"file_size":100,"zip_file_size":50},
                {"version":"310.9.99.0","version_number":99999999999999999,"md5_hash":"AAAA","zip_md5_hash":"BBBB","download_url":"https://dlss-swapper-downloads.beeradmoore.com/dlss/dev.zip","is_signature_valid":true,"is_dev_file":true,"file_size":100,"zip_file_size":50}
            ],
            "dlss_g": [],
            "dlss_d": [],
            "xess": []
        }"#;
        let parsed = parse_manifest_json(sample);
        assert!(parsed.is_some());
        if let Some(list) = parsed {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].version, "310.9.16.0");
            assert_eq!(list[0].md5_hash, "C77DDAE731F54720DDEEEE06AC356C5A");
        }
    }
}
