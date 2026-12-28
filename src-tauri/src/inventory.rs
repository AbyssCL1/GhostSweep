use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rayon::prelude::*;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::{RegKey, HKEY};

use crate::models::{
    InstalledItem, InventoryMatch, InventorySource, InventorySummary, WhitelistDecision,
};
use crate::whitelist::{normalize_windows_path, SystemWhitelist};

/// Corporate suffixes stripped when building canonical matching keys so
/// "Acme Software, Inc." matches folder "Acme" or "Acme Software".
const CORPORATE_SUFFIXES: &[&str] = &[
    "inc",
    "incorporated",
    "llc",
    "ltd",
    "limited",
    "corp",
    "corporation",
    "co",
    "company",
    "gmbh",
    "sa",
    "sas",
    "sarl",
    "ab",
    "oy",
    "bv",
    "plc",
    "pte",
    "ag",
    "srl",
    "technologies",
    "technology",
    "software",
    "systems",
    "studios",
    "studio",
    "entertainment",
    "interactive",
    "digital",
    "solutions",
    "labs",
    "group",
    "holdings",
    "foundation",
];

/// Generic words that must never cause false-positive token matches by themselves.
const GENERIC_TOKENS: &[&str] = &[
    "app",
    "apps",
    "application",
    "bin",
    "cache",
    "client",
    "common",
    "config",
    "core",
    "crashhandler",
    "crashreporter",
    "data",
    "desktop",
    "driver",
    "drivers",
    "edition",
    "engine",
    "files",
    "free",
    "game",
    "games",
    "helper",
    "home",
    "install",
    "installer",
    "launcher",
    "lib",
    "local",
    "logs",
    "main",
    "manager",
    "media",
    "microsoft",
    "pack",
    "player",
    "plugin",
    "plugins",
    "pro",
    "program",
    "programs",
    "redistributable",
    "roaming",
    "runtime",
    "sdk",
    "server",
    "service",
    "services",
    "setup",
    "shared",
    "standard",
    "start",
    "studio",
    "suite",
    "support",
    "system",
    "temp",
    "tool",
    "tools",
    "unins",
    "unins000",
    "uninstall",
    "uninstaller",
    "unitycrashhandler",
    "unitycrashhandler64",
    "update",
    "updater",
    "user",
    "utility",
    "vc",
    "vcredist",
    "viewer",
    "win",
    "win32",
    "win64",
    "windows",
    "x64",
    "x86",
];

/// Container directory names on secondary drives (and non-ProgramFiles roots on C:)
/// where users commonly install programs, portable apps, or games.
const CUSTOM_APP_CONTAINERS: &[&str] = &[
    "Programas",
    "Programs",
    "Apps",
    "Aplicaciones",
    "Software",
    "Games",
    "Juegos",
    "DevTools",
    "Tools",
    "Herramientas",
    "Portable",
    "PortableApps",
];

/// Extra container names scanned ONLY on secondary drives (D:, E:, F:, ...)
/// so we don't accidentally whitelist leftovers inside C:\Program Files.
const SECONDARY_DRIVE_ONLY_CONTAINERS: &[&str] = &["Program Files", "Program Files (x86)"];

/// Dynamic, read-only snapshot of all currently installed programs, Appx/MSIX
/// packages, active Windows services, Steam/Epic games, App Paths, and custom
/// secondary-drive installations.
#[derive(Debug, Clone)]
pub struct ActiveInventory {
    pub items: Vec<InstalledItem>,
    pub summary: InventorySummary,
    whitelist: SystemWhitelist,
    /// Canonical app/service/game name -> (Original DisplayName, Source)
    name_index: HashMap<String, (String, InventorySource)>,
    /// Compact alphanumeric key (no spaces/punctuation) -> (Original DisplayName, Source)
    compact_name_index: HashMap<String, (String, InventorySource)>,
    /// Canonical publisher name -> Original Publisher
    publisher_index: HashMap<String, String>,
    /// Compact publisher key -> Original Publisher
    compact_publisher_index: HashMap<String, String>,
    /// Normalized lowercase install path -> Original DisplayName
    path_index: HashMap<String, String>,
    /// Normalized folder names extracted from install paths -> (Original DisplayName, Source)
    install_folder_name_index: HashMap<String, (String, InventorySource)>,
}

/// Send/Sync wrapper for predefined Windows Registry hives used in parallel scans.
#[derive(Debug, Clone, Copy)]
enum RegHive {
    LocalMachine,
    CurrentUser,
}

impl RegHive {
    fn as_hkey(self) -> HKEY {
        match self {
            RegHive::LocalMachine => HKEY_LOCAL_MACHINE,
            RegHive::CurrentUser => HKEY_CURRENT_USER,
        }
    }
}

impl ActiveInventory {
    /// Builds a complete live active inventory from Windows Registry, Steam/Epic
    /// manifests, App Paths, and secondary-drive installed applications (read-only).
    pub fn build_live() -> Self {
        let start = Instant::now();
        let whitelist = SystemWhitelist::new();

        // Read all Uninstall registry hives in parallel
        let sources: Vec<(RegHive, &str, InventorySource)> = vec![
            (
                RegHive::LocalMachine,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                InventorySource::HklmUninstall,
            ),
            (
                RegHive::LocalMachine,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                InventorySource::HklmWow6432Uninstall,
            ),
            (
                RegHive::CurrentUser,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                InventorySource::HkcuUninstall,
            ),
            (
                RegHive::CurrentUser,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                InventorySource::HkcuWow6432Uninstall,
            ),
        ];

        let mut items: Vec<InstalledItem> = sources
            .par_iter()
            .flat_map(|(hive, subkey, source)| read_uninstall_hive(hive.as_hkey(), subkey, *source))
            .collect();

        // Read Appx, Services, Steam/Epic, App Paths, and Custom Drive Apps in parallel
        let ((appx_items, service_items), (game_items, extra_app_items)) = rayon::join(
            || rayon::join(read_appx_packages, read_active_services),
            || {
                rayon::join(
                    || {
                        let mut games = read_steam_games();
                        games.extend(read_epic_games());
                        games
                    },
                    || {
                        let mut apps = read_app_paths();
                        apps.extend(read_custom_drive_apps());
                        apps
                    },
                )
            },
        );

        items.extend(appx_items);
        items.extend(service_items);
        items.extend(game_items);
        items.extend(extra_app_items);

        let duration_ms = start.elapsed().as_millis() as u64;
        Self::from_items(items, whitelist, duration_ms)
    }

    /// Lightweight live inventory for targeted post-uninstall sweeps (~15ms).
    /// Reads Win32 Uninstall hives, Appx, Steam, Epic, and App Paths without walking
    /// secondary drives or enumerating 700+ Windows Services.
    pub fn build_fast_for_uninstaller() -> Self {
        let start = Instant::now();
        let whitelist = SystemWhitelist::new();

        let sources: Vec<(RegHive, &str, InventorySource)> = vec![
            (
                RegHive::LocalMachine,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                InventorySource::HklmUninstall,
            ),
            (
                RegHive::LocalMachine,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                InventorySource::HklmWow6432Uninstall,
            ),
            (
                RegHive::CurrentUser,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                InventorySource::HkcuUninstall,
            ),
            (
                RegHive::CurrentUser,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                InventorySource::HkcuWow6432Uninstall,
            ),
        ];

        let mut items: Vec<InstalledItem> = sources
            .par_iter()
            .flat_map(|(hive, subkey, source)| read_uninstall_hive(hive.as_hkey(), subkey, *source))
            .collect();

        let (appx_items, (game_items, app_paths)) = rayon::join(read_appx_packages, || {
            rayon::join(
                || {
                    let mut games = read_steam_games();
                    games.extend(read_epic_games());
                    games
                },
                read_app_paths,
            )
        });

        items.extend(appx_items);
        items.extend(game_items);
        items.extend(app_paths);

        let duration_ms = start.elapsed().as_millis() as u64;
        Self::from_items(items, whitelist, duration_ms)
    }

    /// Constructs indexed lookup structures from a list of `InstalledItem`s.
    /// Useful both for live builds and deterministic unit tests.
    pub fn from_items(
        items: Vec<InstalledItem>,
        whitelist: SystemWhitelist,
        scan_duration_ms: u64,
    ) -> Self {
        let mut name_index: HashMap<String, (String, InventorySource)> = HashMap::new();
        let mut compact_name_index: HashMap<String, (String, InventorySource)> = HashMap::new();
        let mut publisher_index: HashMap<String, String> = HashMap::new();
        let mut compact_publisher_index: HashMap<String, String> = HashMap::new();
        let mut path_index: HashMap<String, String> = HashMap::new();
        let mut install_folder_name_index: HashMap<String, (String, InventorySource)> =
            HashMap::new();

        let mut hklm_programs = 0;
        let mut wow6432_programs = 0;
        let mut hkcu_programs = 0;
        let mut appx_packages = 0;
        let mut active_services = 0;
        let mut steam_and_epic_games = 0;
        let mut custom_drive_apps = 0;

        for item in &items {
            match item.source {
                InventorySource::HklmUninstall => hklm_programs += 1,
                InventorySource::HklmWow6432Uninstall => wow6432_programs += 1,
                InventorySource::HkcuUninstall | InventorySource::HkcuWow6432Uninstall => {
                    hkcu_programs += 1
                }
                InventorySource::AppxPackage => appx_packages += 1,
                InventorySource::WindowsService => active_services += 1,
                InventorySource::SteamGame | InventorySource::EpicGame => steam_and_epic_games += 1,
                InventorySource::AppPath | InventorySource::CustomDriveApp => {
                    custom_drive_apps += 1
                }
            }

            // Index canonical and compact display name
            index_name_variant(
                &item.display_name,
                &item.display_name,
                item.source,
                &mut name_index,
                &mut compact_name_index,
            );

            // Also index registry key leaf name / alias hints if non-GUID and descriptive
            if let Some(key_leaf) = item.registry_key.rsplit('\\').next() {
                if !looks_like_guid(key_leaf) {
                    index_name_variant(
                        key_leaf,
                        &item.display_name,
                        item.source,
                        &mut name_index,
                        &mut compact_name_index,
                    );
                }
            }

            // Index publisher
            if let Some(pub_name) = &item.publisher {
                let canon_pub = canonicalize_publisher(pub_name);
                if canon_pub.len() >= 2 && !is_generic_token(&canon_pub) {
                    publisher_index
                        .entry(canon_pub.clone())
                        .or_insert_with(|| pub_name.clone());

                    let compact = compact_alnum(&canon_pub);
                    if compact.len() >= 3 && !is_generic_token(&compact) {
                        compact_publisher_index
                            .entry(compact)
                            .or_insert_with(|| pub_name.clone());
                    }
                }
            }

            // Index explicit install location + inferred paths (plus alias tokens prefixed with "alias:")
            let all_paths = item
                .install_location
                .iter()
                .chain(item.inferred_paths.iter());

            for raw_entry in all_paths {
                if let Some(alias) = raw_entry.strip_prefix("alias:") {
                    index_name_variant(
                        alias,
                        &item.display_name,
                        item.source,
                        &mut name_index,
                        &mut compact_name_index,
                    );
                    continue;
                }

                let norm = normalize_windows_path(raw_entry);
                if norm.len() > 3 && !is_too_broad_path(&norm) {
                    path_index
                        .entry(norm.clone())
                        .or_insert_with(|| item.display_name.clone());

                    // Index the top folder inside Program Files / AppData / Steam / Programas
                    if let Some(folder_leaf) = extract_app_folder_from_path(&norm) {
                        let canon_leaf = canonicalize_name(&folder_leaf);
                        if canon_leaf.len() >= 3 && !is_generic_token(&canon_leaf) {
                            install_folder_name_index
                                .entry(canon_leaf.clone())
                                .or_insert_with(|| (item.display_name.clone(), item.source));
                            let compact_leaf = compact_alnum(&canon_leaf);
                            if compact_leaf.len() >= 3 && !is_generic_token(&compact_leaf) {
                                compact_name_index
                                    .entry(compact_leaf)
                                    .or_insert_with(|| (item.display_name.clone(), item.source));
                            }
                        }
                    }
                }
            }
        }

        let summary = InventorySummary {
            total_items: items.len(),
            hklm_programs,
            wow6432_programs,
            hkcu_programs,
            appx_packages,
            active_services,
            steam_and_epic_games,
            custom_drive_apps,
            unique_publishers: publisher_index.len(),
            tracked_install_paths: path_index.len(),
            scan_duration_ms,
            read_only_mode: true,
        };

        Self {
            items,
            summary,
            whitelist,
            name_index,
            compact_name_index,
            publisher_index,
            compact_publisher_index,
            path_index,
            install_folder_name_index,
        }
    }

    /// Reference to the underlying strict system whitelist.
    pub fn whitelist(&self) -> &SystemWhitelist {
        &self.whitelist
    }

    /// Checks whether a given file or folder path resides inside any actively
    /// installed program/game directory tracked in `path_index`.
    pub fn find_owning_program_by_path(&self, path: &Path) -> Option<(String, String)> {
        let norm = normalize_windows_path(&path.to_string_lossy());
        if let Some(program_name) = self.path_index.get(&norm) {
            return Some((program_name.clone(), norm));
        }

        for (installed_path, program_name) in &self.path_index {
            if is_path_ancestor_or_descendant(&norm, installed_path) {
                return Some((program_name.clone(), installed_path.clone()));
            }
        }

        None
    }

    /// Cross-references a candidate folder name and optional full path against:
    /// 1. Static System Whitelist (highest priority safety gate)
    /// 2. Active installed paths (exact, parent, or child match)
    /// 3. Active program/Appx/service/Steam/Epic/secondary-drive canonical & compact names
    /// 4. Active installed publishers
    /// 5. Reverse-DNS bundle IDs (e.g. `io.github.Author.AppName`)
    pub fn match_candidate(&self, folder_name: &str, full_path: Option<&Path>) -> InventoryMatch {
        // 1. Static system whitelist check FIRST
        if let Some(path) = full_path {
            match self.whitelist.check_path(path) {
                WhitelistDecision::HardProtected { reason } => {
                    return InventoryMatch::SystemProtected { reason };
                }
                WhitelistDecision::SystemProtected { matched_rule } => {
                    return InventoryMatch::SystemProtected {
                        reason: format!("System exclusion: {}", matched_rule),
                    };
                }
                WhitelistDecision::Allowed => {}
            }
        } else {
            match self.whitelist.check_folder_name(folder_name) {
                WhitelistDecision::HardProtected { reason } => {
                    return InventoryMatch::SystemProtected { reason };
                }
                WhitelistDecision::SystemProtected { matched_rule } => {
                    return InventoryMatch::SystemProtected {
                        reason: format!("System exclusion: {}", matched_rule),
                    };
                }
                WhitelistDecision::Allowed => {}
            }
        }

        // 2. Active install path match
        if let Some(path) = full_path {
            if let Some((program_name, matched_path)) = self.find_owning_program_by_path(path) {
                return InventoryMatch::ActiveByPath {
                    program_name,
                    matched_path,
                };
            }
        }

        // 3. Direct name matching (plus reverse-DNS tail segment like io.github.user.RapidRAW)
        if let Some(m) = self.match_name_or_publisher(folder_name) {
            return m;
        }

        if folder_name.contains('.') {
            if let Some(last_seg) = folder_name.rsplit('.').next() {
                if last_seg.len() >= 4 {
                    if let Some(m) = self.match_name_or_publisher(last_seg) {
                        return m;
                    }
                }
            }
        }

        InventoryMatch::Unmatched
    }

    fn match_name_or_publisher(&self, candidate_name: &str) -> Option<InventoryMatch> {
        let canon = canonicalize_name(candidate_name);
        let compact = compact_alnum(&canon);

        if let Some((program_name, source)) = self.name_index.get(&canon) {
            return Some(InventoryMatch::ActiveByName {
                program_name: program_name.clone(),
                source: *source,
            });
        }

        if let Some((program_name, source)) = self.install_folder_name_index.get(&canon) {
            return Some(InventoryMatch::ActiveByName {
                program_name: program_name.clone(),
                source: *source,
            });
        }

        if compact.len() >= 3 {
            if let Some((program_name, source)) = self.compact_name_index.get(&compact) {
                return Some(InventoryMatch::ActiveByName {
                    program_name: program_name.clone(),
                    source: *source,
                });
            }
        }

        let canon_pub = canonicalize_publisher(candidate_name);
        let compact_pub = compact_alnum(&canon_pub);

        if let Some(publisher_name) = self.publisher_index.get(&canon_pub) {
            return Some(InventoryMatch::ActiveByPublisher {
                publisher_name: publisher_name.clone(),
            });
        }

        if compact_pub.len() >= 3 {
            if let Some(publisher_name) = self.compact_publisher_index.get(&compact_pub) {
                return Some(InventoryMatch::ActiveByPublisher {
                    publisher_name: publisher_name.clone(),
                });
            }
        }

        // Prefix/token containment for multi-word program names (e.g. "Conan Exiles Enhanced"
        // matching "Conan Exiles", or "avidemux" matching "Avidemux 2.8 VC++")
        if canon.len() >= 4 && !is_generic_token(&canon) {
            for (indexed_name, (program_name, source)) in &self.name_index {
                if indexed_name.len() >= 4 && shares_leading_identity(&canon, indexed_name) {
                    return Some(InventoryMatch::ActiveByName {
                        program_name: program_name.clone(),
                        source: *source,
                    });
                }
            }
        }

        None
    }
}

fn index_name_variant(
    raw: &str,
    display_name: &str,
    source: InventorySource,
    name_index: &mut HashMap<String, (String, InventorySource)>,
    compact_name_index: &mut HashMap<String, (String, InventorySource)>,
) {
    let canon = canonicalize_name(raw);
    if canon.len() >= 2 && !is_generic_token(&canon) {
        name_index
            .entry(canon.clone())
            .or_insert_with(|| (display_name.to_string(), source));

        let compact = compact_alnum(&canon);
        if compact.len() >= 3 && !is_generic_token(&compact) {
            compact_name_index
                .entry(compact)
                .or_insert_with(|| (display_name.to_string(), source));
        }
    }
}

/// Reads a Windows Uninstall registry key (read-only) and extracts all installed programs.
fn read_uninstall_hive(hive: HKEY, subkey: &str, source: InventorySource) -> Vec<InstalledItem> {
    let root = RegKey::predef(hive);
    let Ok(uninstall_key) = root.open_subkey_with_flags(subkey, KEY_READ) else {
        return Vec::new();
    };

    let hive_prefix = if hive == HKEY_LOCAL_MACHINE {
        "HKLM"
    } else {
        "HKCU"
    };

    let mut results = Vec::new();

    for entry_name in uninstall_key.enum_keys().flatten() {
        let Ok(app_key) = uninstall_key.open_subkey_with_flags(&entry_name, KEY_READ) else {
            continue;
        };

        let is_system_component: u32 = app_key.get_value("SystemComponent").unwrap_or(0);
        let parent_key: Option<String> = app_key.get_value("ParentKeyName").ok();
        if is_system_component == 1 && parent_key.is_some() {
            continue;
        }

        let display_name: String = match app_key.get_value::<String, _>("DisplayName") {
            Ok(name) if !name.trim().is_empty() => name.trim().to_string(),
            _ => continue,
        };

        let publisher = app_key
            .get_value::<String, _>("Publisher")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let version = app_key
            .get_value::<String, _>("DisplayVersion")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let install_location = app_key
            .get_value::<String, _>("InstallLocation")
            .ok()
            .map(|s| expand_env_vars(s.trim().trim_matches('"')))
            .filter(|s| !s.is_empty());

        let mut inferred_paths = Vec::new();

        if let Ok(display_icon) = app_key.get_value::<String, _>("DisplayIcon") {
            if let Some(dir) = extract_dir_from_command_or_icon(&display_icon) {
                inferred_paths.push(dir);
            }
        }

        if let Ok(uninstall_str) = app_key.get_value::<String, _>("UninstallString") {
            if let Some(dir) = extract_dir_from_command_or_icon(&uninstall_str) {
                if !inferred_paths.contains(&dir) {
                    inferred_paths.push(dir);
                }
            }
        }

        results.push(InstalledItem {
            display_name,
            publisher,
            install_location,
            version,
            source,
            registry_key: format!(r"{}\{}\{}", hive_prefix, subkey, entry_name),
            inferred_paths,
        });
    }

    results
}

/// Reads installed Appx / MSIX packages directly from the Windows Registry (read-only).
fn read_appx_packages() -> Vec<InstalledItem> {
    let mut results = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let user_appx_path = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    if let Ok(packages_key) = hkcu.open_subkey_with_flags(user_appx_path, KEY_READ) {
        for pkg_full_name in packages_key.enum_keys().flatten() {
            let Ok(pkg_key) = packages_key.open_subkey_with_flags(&pkg_full_name, KEY_READ) else {
                continue;
            };

            let (pkg_name, version) = parse_appx_full_name(&pkg_full_name);
            let display_name = pkg_key
                .get_value::<String, _>("DisplayName")
                .ok()
                .filter(|s| !s.trim().is_empty() && !s.starts_with("@{"))
                .unwrap_or_else(|| pkg_name.clone());

            let install_location = pkg_key
                .get_value::<String, _>("PackageRootFolder")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let publisher = pkg_name.split('.').next().map(|s| s.to_string());

            let dedup_key = pkg_name.to_lowercase();
            if seen_names.insert(dedup_key) {
                results.push(InstalledItem {
                    display_name,
                    publisher,
                    install_location,
                    version,
                    source: InventorySource::AppxPackage,
                    registry_key: format!(r"HKCU\{}\{}", user_appx_path, pkg_full_name),
                    inferred_paths: Vec::new(),
                });
            }
        }
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let all_user_path =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";
    if let Ok(apps_key) = hklm.open_subkey_with_flags(all_user_path, KEY_READ) {
        for pkg_full_name in apps_key.enum_keys().flatten() {
            let (pkg_name, version) = parse_appx_full_name(&pkg_full_name);
            let dedup_key = pkg_name.to_lowercase();
            if !seen_names.insert(dedup_key) {
                continue;
            }

            let install_location = apps_key
                .open_subkey_with_flags(&pkg_full_name, KEY_READ)
                .ok()
                .and_then(|k| k.get_value::<String, _>("Path").ok())
                .and_then(|manifest_path| {
                    Path::new(&manifest_path)
                        .parent()
                        .map(|p| p.to_string_lossy().to_string())
                });

            let publisher = pkg_name.split('.').next().map(|s| s.to_string());

            results.push(InstalledItem {
                display_name: pkg_name,
                publisher,
                install_location,
                version,
                source: InventorySource::AppxPackage,
                registry_key: format!(r"HKLM\{}\{}", all_user_path, pkg_full_name),
                inferred_paths: Vec::new(),
            });
        }
    }

    results
}

/// Reads active (non-disabled) Windows services from
/// `HKLM\SYSTEM\CurrentControlSet\Services` (read-only).
fn read_active_services() -> Vec<InstalledItem> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let services_path = r"SYSTEM\CurrentControlSet\Services";
    let Ok(services_key) = hklm.open_subkey_with_flags(services_path, KEY_READ) else {
        return Vec::new();
    };

    let mut results = Vec::new();

    for svc_name in services_key.enum_keys().flatten() {
        let Ok(svc_key) = services_key.open_subkey_with_flags(&svc_name, KEY_READ) else {
            continue;
        };

        let start_type: u32 = match svc_key.get_value("Start") {
            Ok(v) => v,
            Err(_) => continue,
        };
        if start_type == 4 {
            continue;
        }

        let image_path: String = match svc_key.get_value::<String, _>("ImagePath") {
            Ok(p) if !p.trim().is_empty() => p,
            _ => continue,
        };

        let display_name = svc_key
            .get_value::<String, _>("DisplayName")
            .ok()
            .filter(|s| !s.trim().is_empty() && !s.starts_with('@'))
            .unwrap_or_else(|| svc_name.clone());

        let expanded = expand_service_image_path(&image_path);
        let install_dir = extract_dir_from_command_or_icon(&expanded);

        results.push(InstalledItem {
            display_name,
            publisher: None,
            install_location: install_dir,
            version: None,
            source: InventorySource::WindowsService,
            registry_key: format!(r"HKLM\{}\{}", services_path, svc_name),
            inferred_paths: Vec::new(),
        });
    }

    results
}

/// Discovers all installed Steam games across every configured Steam library
/// (all drives) by reading `libraryfolders.vdf` and verifying `appmanifest_*.acf`
/// installations exist on disk.
fn read_steam_games() -> Vec<InstalledItem> {
    let mut library_roots: Vec<PathBuf> = Vec::new();
    let mut seen_libs: HashSet<String> = HashSet::new();

    let mut add_lib = |p: PathBuf| {
        let norm = normalize_windows_path(&p.to_string_lossy());
        if p.is_dir() && seen_libs.insert(norm) {
            library_roots.push(p);
        }
    };

    // Locate primary Steam installation from Registry
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(r"Software\Valve\Steam", KEY_READ) {
        if let Ok(steam_path) = key.get_value::<String, _>("SteamPath") {
            let root = PathBuf::from(steam_path.replace('/', "\\"));
            add_lib(root.clone());

            let vdf = root.join("steamapps").join("libraryfolders.vdf");
            if let Ok(content) = fs::read_to_string(&vdf) {
                for lib_path in parse_vdf_values(&content, "path") {
                    add_lib(PathBuf::from(lib_path.replace(r"\\", r"\")));
                }
            }
        }
    }

    // Fallback: also probe X:\SteamLibrary on all mounted drives
    for drive in mounted_drive_letters() {
        let candidate = PathBuf::from(format!(r"{}:\SteamLibrary", drive));
        add_lib(candidate);
    }

    let mut results = Vec::new();

    for lib in library_roots {
        let steamapps = lib.join("steamapps");
        let Ok(entries) = fs::read_dir(&steamapps) else {
            continue;
        };

        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_lowercase();
            // Only read canonical `appmanifest_<digits>.acf` files (ignore stale backup
            // manifests like `appmanifest_1938090_0.acf` left after uninstalls/crashes).
            let is_canonical_manifest = fname
                .strip_prefix("appmanifest_")
                .and_then(|s| s.strip_suffix(".acf"))
                .is_some_and(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()));
            if !is_canonical_manifest {
                continue;
            }
            let Ok(content) = fs::read_to_string(entry.path()) else {
                continue;
            };

            let name = parse_vdf_values(&content, "name").into_iter().next();
            let installdir = parse_vdf_values(&content, "installdir").into_iter().next();

            let (Some(game_name), Some(dir_name)) = (name, installdir) else {
                continue;
            };

            let game_path = steamapps.join("common").join(&dir_name);
            if !game_path.is_dir() {
                continue;
            }

            // Collect aliases: installdir + exe stems in game root
            let mut inferred_paths = vec![format!("alias:{}", dir_name)];
            for stem in collect_shallow_exe_stems(&game_path, 2) {
                inferred_paths.push(format!("alias:{}", stem));
            }

            results.push(InstalledItem {
                display_name: game_name,
                publisher: Some("Steam".to_string()),
                install_location: Some(game_path.to_string_lossy().to_string()),
                version: None,
                source: InventorySource::SteamGame,
                registry_key: entry.path().to_string_lossy().to_string(),
                inferred_paths,
            });
        }
    }

    results
}

/// Discovers installed Epic Games titles from `%ProgramData%\Epic\EpicGamesLauncher\Data\Manifests`.
fn read_epic_games() -> Vec<InstalledItem> {
    let Ok(program_data) = std::env::var("ProgramData") else {
        return Vec::new();
    };
    let manifests_dir = PathBuf::from(program_data)
        .join("Epic")
        .join("EpicGamesLauncher")
        .join("Data")
        .join("Manifests");

    let Ok(entries) = fs::read_dir(manifests_dir) else {
        return Vec::new();
    };

    let mut results = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("item") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };

        let Some(display_name) = json.get("DisplayName").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(install_loc) = json.get("InstallLocation").and_then(|v| v.as_str()) else {
            continue;
        };

        if !Path::new(install_loc).is_dir() {
            continue;
        }

        let mut inferred_paths = Vec::new();
        if let Some(app_name) = json.get("AppName").and_then(|v| v.as_str()) {
            inferred_paths.push(format!("alias:{}", app_name));
        }

        results.push(InstalledItem {
            display_name: display_name.to_string(),
            publisher: Some("Epic Games".to_string()),
            install_location: Some(install_loc.to_string()),
            version: None,
            source: InventorySource::EpicGame,
            registry_key: path.to_string_lossy().to_string(),
            inferred_paths,
        });
    }

    results
}

/// Reads `App Paths` from HKLM and HKCU, keeping only entries whose `.exe` still exists on disk.
fn read_app_paths() -> Vec<InstalledItem> {
    let mut results = Vec::new();
    let subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";

    for (hive, label) in [(HKEY_LOCAL_MACHINE, "HKLM"), (HKEY_CURRENT_USER, "HKCU")] {
        let root = RegKey::predef(hive);
        let Ok(key) = root.open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };

        for exe_key_name in key.enum_keys().flatten() {
            let Ok(app_key) = key.open_subkey_with_flags(&exe_key_name, KEY_READ) else {
                continue;
            };
            let Ok(raw_exe) = app_key.get_value::<String, _>("") else {
                continue;
            };
            let expanded = expand_env_vars(raw_exe.trim().trim_matches('"'));
            let exe_path = Path::new(&expanded);
            if !exe_path.is_file() {
                continue;
            }

            let stem = exe_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&exe_key_name)
                .to_string();

            let install_dir = exe_path.parent().map(|p| p.to_string_lossy().to_string());

            results.push(InstalledItem {
                display_name: stem,
                publisher: None,
                install_location: install_dir,
                version: None,
                source: InventorySource::AppPath,
                registry_key: format!(r"{}\{}\{}", label, subkey, exe_key_name),
                inferred_paths: Vec::new(),
            });
        }
    }

    results
}

/// Discovers installed or portable programs across ALL mounted drives (e.g. `E:\Programas\Avidemux 2.8 VC++`,
/// `E:\Games\...`, `%LOCALAPPDATA%\Programs`, and user `PATH` entries), requiring at least one real `.exe`
/// inside each folder so dead/empty directories are never mistakenly whitelisted.
fn read_custom_drive_apps() -> Vec<InstalledItem> {
    let mut container_roots: Vec<PathBuf> = Vec::new();
    let mut seen_dirs: HashSet<String> = HashSet::new();

    let system_drive = std::env::var("SystemDrive")
        .ok()
        .and_then(|s| s.chars().next())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C');

    for drive in mounted_drive_letters() {
        for container in CUSTOM_APP_CONTAINERS {
            let p = PathBuf::from(format!(r"{}:\{}", drive, container));
            if p.is_dir() {
                container_roots.push(p);
            }
        }
        if drive != system_drive {
            for container in SECONDARY_DRIVE_ONLY_CONTAINERS {
                let p = PathBuf::from(format!(r"{}:\{}", drive, container));
                if p.is_dir() {
                    container_roots.push(p);
                }
            }
        }
    }

    // Per-user installed programs directory (%LOCALAPPDATA%\Programs)
    // and portable games/apps extracted on Desktop (%USERPROFILE%\Desktop)
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let user_programs = PathBuf::from(&local_app_data).join("Programs");
        if user_programs.is_dir() {
            container_roots.push(user_programs);
        }
    }
    if let Ok(user_profile) = std::env::var("USERPROFILE") {
        let desktop = PathBuf::from(&user_profile).join("Desktop");
        if desktop.is_dir() {
            container_roots.push(desktop);
        }
    }

    let mut results = Vec::new();

    for container in container_roots {
        let Ok(entries) = fs::read_dir(&container) else {
            continue;
        };

        for entry in entries.flatten() {
            let app_dir = entry.path();
            if !app_dir.is_dir() {
                continue;
            }
            let norm = normalize_windows_path(&app_dir.to_string_lossy());
            if !seen_dirs.insert(norm) {
                continue;
            }

            let exe_stems = collect_shallow_exe_stems(&app_dir, 2);
            if exe_stems.is_empty() {
                continue; // No executable inside — do not treat as active app!
            }

            let folder_name = entry.file_name().to_string_lossy().to_string();
            let inferred_paths = exe_stems
                .into_iter()
                .map(|stem| format!("alias:{}", stem))
                .collect();

            results.push(InstalledItem {
                display_name: folder_name,
                publisher: None,
                install_location: Some(app_dir.to_string_lossy().to_string()),
                version: None,
                source: InventorySource::CustomDriveApp,
                registry_key: app_dir.to_string_lossy().to_string(),
                inferred_paths,
            });
        }
    }

    // Per-user standalone apps installed directly inside %LOCALAPPDATA%\<AppName>\<App>.exe
    // (e.g. Sunbird\sunbird.exe, Discord, Squirrel/Electron user installs without Uninstall entries)
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        if let Ok(entries) = fs::read_dir(&local_app_data) {
            for entry in entries.flatten() {
                let app_dir = entry.path();
                if !app_dir.is_dir() {
                    continue;
                }
                let folder_name = entry.file_name().to_string_lossy().to_string();
                let lower = folder_name.to_lowercase();
                if matches!(
                    lower.as_str(),
                    "microsoft"
                        | "packages"
                        | "temp"
                        | "programs"
                        | "crashdumps"
                        | "d3dscache"
                        | "elevateddiagnostics"
                        | "squirreltemp"
                ) || lower.ends_with("-updater")
                {
                    continue;
                }

                // Require a real non-uninstaller `.exe` directly inside depth 0..=1
                let exe_stems = collect_shallow_exe_stems(&app_dir, 1);
                if exe_stems.is_empty() {
                    continue;
                }

                let norm = normalize_windows_path(&app_dir.to_string_lossy());
                if !seen_dirs.insert(norm) {
                    continue;
                }

                let inferred_paths = exe_stems
                    .into_iter()
                    .map(|stem| format!("alias:{}", stem))
                    .collect();

                results.push(InstalledItem {
                    display_name: folder_name,
                    publisher: None,
                    install_location: Some(app_dir.to_string_lossy().to_string()),
                    version: None,
                    source: InventorySource::CustomDriveApp,
                    registry_key: format!("LOCALAPPDATA:{}", app_dir.to_string_lossy()),
                    inferred_paths,
                });
            }
        }
    }

    // Top-level custom app folders directly on secondary drives (e.g., E:\Fivem\FiveM\FiveM.exe)
    for drive in mounted_drive_letters() {
        if drive == system_drive {
            continue;
        }
        let drive_root = PathBuf::from(format!(r"{}:\", drive));
        let Ok(entries) = fs::read_dir(&drive_root) else {
            continue;
        };

        for entry in entries.flatten() {
            let dir_path = entry.path();
            if !dir_path.is_dir() {
                continue;
            }
            let folder_name = entry.file_name().to_string_lossy().to_string();
            let lower = folder_name.to_lowercase();
            if lower.starts_with('$')
                || matches!(
                    lower.as_str(),
                    "system volume information"
                        | "steamlibrary"
                        | "windowsapps"
                        | "windows kits"
                        | "program files"
                        | "program files (x86)"
                        | "programas"
                        | "programs"
                        | "games"
                        | "juegos"
                        | "devtools"
                        | "tools"
                        | "respaldo"
                        | "backup"
                        | "backups"
                        | "proyectos"
                        | "work"
                        | "cursos"
                )
            {
                continue;
            }

            let norm = normalize_windows_path(&dir_path.to_string_lossy());
            if !seen_dirs.insert(norm) {
                continue;
            }

            let exe_stems = collect_shallow_exe_stems(&dir_path, 2);
            if exe_stems.is_empty() {
                continue;
            }

            let inferred_paths = exe_stems
                .into_iter()
                .map(|stem| format!("alias:{}", stem))
                .collect();

            results.push(InstalledItem {
                display_name: folder_name,
                publisher: None,
                install_location: Some(dir_path.to_string_lossy().to_string()),
                version: None,
                source: InventorySource::CustomDriveApp,
                registry_key: format!("DRIVE_ROOT:{}", dir_path.to_string_lossy()),
                inferred_paths,
            });
        }
    }

    // Also inspect non-Windows user PATH entries (e.g., E:\Programas\Zed\bin, Local\spicetify)
    if let Ok(path_var) = std::env::var("PATH") {
        for raw_entry in path_var.split(';') {
            let clean = raw_entry.trim().trim_matches('"');
            if clean.len() < 4 {
                continue;
            }
            let lower = clean.to_lowercase();
            if lower.contains(r"\windows")
                || lower.contains(r"\system32")
                || lower.contains(r"\wbem")
            {
                continue;
            }

            let dir_path = PathBuf::from(clean);
            if !dir_path.is_dir() {
                continue;
            }

            // If PATH points to ...\AppName\bin, resolve parent AppName as well
            let app_root = if dir_path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.eq_ignore_ascii_case("bin") || n.eq_ignore_ascii_case("cmd"))
                .unwrap_or(false)
            {
                dir_path.parent().unwrap_or(&dir_path).to_path_buf()
            } else {
                dir_path.clone()
            };

            let norm = normalize_windows_path(&app_root.to_string_lossy());
            if is_too_broad_path(&norm) || !seen_dirs.insert(norm) {
                continue;
            }

            let exe_stems = collect_shallow_exe_stems(&dir_path, 1);
            if exe_stems.is_empty() {
                continue;
            }

            let Some(app_name) = app_root.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            let inferred_paths = exe_stems
                .into_iter()
                .map(|stem| format!("alias:{}", stem))
                .collect();

            results.push(InstalledItem {
                display_name: app_name.to_string(),
                publisher: None,
                install_location: Some(app_root.to_string_lossy().to_string()),
                version: None,
                source: InventorySource::CustomDriveApp,
                registry_key: format!("PATH:{}", app_root.to_string_lossy()),
                inferred_paths,
            });
        }
    }

    results
}

/// Collects distinctive `.exe` file stems within `max_depth` of a directory (fast, read-only).
fn collect_shallow_exe_stems(dir: &Path, max_depth: usize) -> Vec<String> {
    let mut stems = Vec::new();
    let mut seen = HashSet::new();
    collect_exe_stems_recursive(dir, 0, max_depth, &mut seen, &mut stems);
    stems
}

fn collect_exe_stems_recursive(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    if out.len() >= 12 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        if out.len() >= 12 {
            break;
        }
        let path = entry.path();
        if path.is_file() {
            let is_exe = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("exe"))
                .unwrap_or(false);
            if is_exe {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    // Strip Unreal Engine shipping suffixes like "ClearTheSnow-Win64-Shipping" -> "ClearTheSnow"
                    let lower_stem = stem.to_lowercase();
                    let cleaned_stem = lower_stem
                        .strip_suffix("-win64-shipping")
                        .or_else(|| lower_stem.strip_suffix("-win32-shipping"))
                        .unwrap_or(stem);
                    let canon = canonicalize_name(cleaned_stem);
                    if canon.len() >= 3 && !is_generic_token(&canon) && seen.insert(canon) {
                        out.push(cleaned_stem.to_string());
                    }
                }
            }
        } else if depth < max_depth && path.is_dir() {
            collect_exe_stems_recursive(&path, depth + 1, max_depth, seen, out);
        }
    }
}

fn mounted_drive_letters() -> Vec<char> {
    ('C'..='Z')
        .filter(|c| Path::new(&format!(r"{}:\", c)).exists())
        .collect()
}

/// Minimal Valve KeyValues (VDF/ACF) line parser extracting values for `"key" "value"` pairs.
fn parse_vdf_values(content: &str, target_key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut quoted = Vec::new();
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' {
                let mut buf = String::new();
                for ch in chars.by_ref() {
                    if ch == '"' {
                        break;
                    }
                    buf.push(ch);
                }
                quoted.push(buf);
            }
        }
        if quoted.len() >= 2 && quoted[0].eq_ignore_ascii_case(target_key) {
            out.push(quoted[1].clone());
        }
    }
    out
}

/// Parses an Appx full name (`PackageName_1.2.3.4_x64__publisherHash`) into `(PackageName, Option<Version>)`.
fn parse_appx_full_name(full_name: &str) -> (String, Option<String>) {
    let mut parts = full_name.split('_');
    let name = parts.next().unwrap_or(full_name).to_string();
    let version = parts
        .next()
        .filter(|v| v.chars().any(|c| c.is_ascii_digit()))
        .map(|s| s.to_string());
    (name, version)
}

/// Normalizes a software name by lowercasing, stripping parenthetical/version metadata,
/// and collapsing punctuation into clean single spaces.
pub fn canonicalize_name(input: &str) -> String {
    let mut s = input.to_lowercase();

    while let (Some(start), Some(end)) = (s.find('('), s.find(')')) {
        if end > start {
            s.replace_range(start..=end, " ");
        } else {
            break;
        }
    }

    let cleaned: String = s
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect();

    let tokens: Vec<&str> = cleaned
        .split_whitespace()
        .filter(|tok| !is_version_or_arch_token(tok))
        .collect();

    tokens.join(" ")
}

/// Normalizes a publisher name and strips trailing legal/corporate suffixes.
pub fn canonicalize_publisher(input: &str) -> String {
    let base = canonicalize_name(input);
    let mut tokens: Vec<&str> = base.split_whitespace().collect();

    while tokens.len() > 1 {
        if let Some(last) = tokens.last() {
            if CORPORATE_SUFFIXES.contains(last) {
                tokens.pop();
                continue;
            }
        }
        break;
    }

    tokens.join(" ")
}

fn compact_alnum(input: &str) -> String {
    input.chars().filter(|c| c.is_alphanumeric()).collect()
}

fn is_version_or_arch_token(tok: &str) -> bool {
    if matches!(
        tok,
        "x64" | "x86" | "arm64" | "64bit" | "32bit" | "bit" | "vc" | "tm"
    ) {
        return true;
    }
    let trimmed = tok.strip_prefix('v').unwrap_or(tok);
    !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit())
}

fn is_generic_token(tok: &str) -> bool {
    GENERIC_TOKENS.contains(&tok)
}

fn looks_like_guid(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.len() >= 32
}

fn shares_leading_identity(a: &str, b: &str) -> bool {
    let a_tokens: Vec<&str> = a.split_whitespace().collect();
    let b_tokens: Vec<&str> = b.split_whitespace().collect();
    if a_tokens.is_empty() || b_tokens.is_empty() {
        return false;
    }

    if a_tokens.len() == 1 && a_tokens[0].len() >= 5 && !is_generic_token(a_tokens[0]) {
        return b_tokens[0] == a_tokens[0];
    }
    if b_tokens.len() == 1 && b_tokens[0].len() >= 5 && !is_generic_token(b_tokens[0]) {
        return a_tokens[0] == b_tokens[0];
    }

    if a_tokens.len() >= 2 && b_tokens.len() >= 2 {
        return a_tokens[0] == b_tokens[0] && a_tokens[1] == b_tokens[1];
    }

    false
}

/// Extracts the parent directory of an executable/icon path embedded inside
/// DisplayIcon, UninstallString, or Service ImagePath.
pub fn extract_dir_from_command_or_icon(raw: &str) -> Option<String> {
    let expanded = expand_env_vars(raw.trim());
    if expanded.is_empty() {
        return None;
    }

    let lower = expanded.to_lowercase();
    if lower.contains("msiexec") || lower.contains("rundll32") || lower.contains("svchost") {
        return None;
    }

    let candidate_exe = if let Some(rest) = expanded.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim().to_string()
    } else {
        extract_unquoted_binary_path(&expanded)
    };

    let clean_file = candidate_exe
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"');

    if clean_file.len() < 4 {
        return None;
    }

    let path = Path::new(clean_file);
    let parent = path.parent()?;
    let parent_str = parent.to_string_lossy().to_string();
    let norm_parent = normalize_windows_path(&parent_str);

    if is_too_broad_path(&norm_parent) {
        return None;
    }

    Some(parent_str)
}

fn extract_unquoted_binary_path(raw: &str) -> String {
    let lower = raw.to_lowercase();
    for ext in [".exe", ".dll", ".ico", ".sys", ".bat", ".cmd"] {
        if let Some(pos) = lower.find(ext) {
            return raw[..pos + ext.len()].trim().to_string();
        }
    }
    raw.split_whitespace().next().unwrap_or("").to_string()
}

fn expand_service_image_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        return expand_env_vars(rest);
    }
    let lower = trimmed.to_lowercase();
    if lower.starts_with(r"\systemroot\") {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        return format!(r"{}\{}", windir, &trimmed[12..]);
    }
    if lower.starts_with(r"system32\") {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        return format!(r"{}\{}", windir, trimmed);
    }
    expand_env_vars(trimmed)
}

fn expand_env_vars(input: &str) -> String {
    let mut result = input.to_string();
    for var in [
        "SystemRoot",
        "WINDIR",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "LOCALAPPDATA",
        "APPDATA",
        "USERPROFILE",
    ] {
        let token = format!("%{}%", var);
        if result.to_lowercase().contains(&token.to_lowercase()) {
            if let Ok(val) = std::env::var(var) {
                result = replace_case_insensitive(&result, &token, &val);
            }
        }
    }
    result
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let lower_haystack = haystack.to_lowercase();
    let lower_needle = needle.to_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut last = 0;

    for (idx, _) in lower_haystack.match_indices(&lower_needle) {
        out.push_str(&haystack[last..idx]);
        out.push_str(replacement);
        last = idx + needle.len();
    }
    out.push_str(&haystack[last..]);
    out
}

/// Prevents broad system directories or game library container roots (like
/// `C:\Windows\System32`, `C:\Program Files`, or `E:\SteamLibrary`) from being
/// indexed as an individual program's `InstallLocation`.
fn is_too_broad_path(norm_lower: &str) -> bool {
    if norm_lower.len() <= 3 {
        return true;
    }

    let rel = if norm_lower.len() >= 2 && norm_lower.as_bytes()[1] == b':' {
        &norm_lower[2..]
    } else {
        norm_lower
    };

    if rel.starts_with(r"\windows") {
        return true;
    }

    if rel.ends_with(r"\steam")
        || rel.ends_with(r"\steamlibrary")
        || rel.ends_with(r"\steamapps")
        || rel.ends_with(r"\steamapps\common")
        || rel.ends_with(r"\appdata")
        || rel.ends_with(r"\appdata\local")
        || rel.ends_with(r"\appdata\roaming")
        || rel.ends_with(r"\appdata\locallow")
        || rel.ends_with(r"\appdata\local\programs")
        || rel.ends_with(r"\desktop")
        || rel.ends_with(r"\documents")
    {
        return true;
    }

    matches!(
        rel,
        r"" | r"\"
            | r"\program files"
            | r"\program files (x86)"
            | r"\programdata"
            | r"\programas"
            | r"\programs"
            | r"\games"
            | r"\juegos"
            | r"\apps"
            | r"\devtools"
            | r"\tools"
            | r"\users"
    )
}

/// Extracts the primary application folder name from a normalized install path
/// (e.g., `e:\steamlibrary\steamapps\common\abinfinite` -> `abinfinite`).
fn extract_app_folder_from_path(norm_lower: &str) -> Option<String> {
    let markers = [
        r"\steamapps\common\",
        r"\program files\",
        r"\program files (x86)\",
        r"\programdata\",
        r"\appdata\local\programs\",
        r"\appdata\local\",
        r"\appdata\roaming\",
        r"\appdata\locallow\",
        r"\programas\",
        r"\programs\",
        r"\games\",
    ];

    for marker in markers {
        if let Some(pos) = norm_lower.find(marker) {
            let after = &norm_lower[pos + marker.len()..];
            if let Some(first_seg) = after.split('\\').next() {
                if !first_seg.is_empty() {
                    return Some(first_seg.to_string());
                }
            }
        }
    }

    Path::new(norm_lower)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_string())
}

fn is_path_ancestor_or_descendant(candidate: &str, installed: &str) -> bool {
    if candidate == installed {
        return true;
    }
    if let Some(rest) = candidate.strip_prefix(installed) {
        if rest.starts_with('\\') {
            return true;
        }
    }
    if let Some(rest) = installed.strip_prefix(candidate) {
        if rest.starts_with('\\') {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sample_inventory() -> ActiveInventory {
        let items = vec![
            InstalledItem {
                display_name: "OBS Studio (64-bit)".to_string(),
                publisher: Some("OBS Project".to_string()),
                install_location: Some(r"C:\Program Files\obs-studio".to_string()),
                version: Some("30.2.3".to_string()),
                source: InventorySource::HklmUninstall,
                registry_key:
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OBS Studio"
                        .to_string(),
                inferred_paths: vec![r"C:\Program Files\obs-studio\bin\64bit".to_string()],
            },
            InstalledItem {
                display_name: "Discord".to_string(),
                publisher: Some("Discord Inc.".to_string()),
                install_location: None,
                version: Some("1.0.9160".to_string()),
                source: InventorySource::HkcuUninstall,
                registry_key: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Discord"
                    .to_string(),
                inferred_paths: vec![r"C:\Users\Test\AppData\Local\Discord".to_string()],
            },
            InstalledItem {
                display_name: "Conan Exiles".to_string(),
                publisher: Some("Steam".to_string()),
                install_location: Some(
                    r"E:\SteamLibrary\steamapps\common\Conan Exiles".to_string(),
                ),
                version: None,
                source: InventorySource::SteamGame,
                registry_key: r"E:\SteamLibrary\steamapps\appmanifest_440900.acf".to_string(),
                inferred_paths: vec!["alias:Conan Exiles".to_string()],
            },
            InstalledItem {
                display_name: "Avidemux 2.8 VC++".to_string(),
                publisher: None,
                install_location: Some(r"E:\Programas\Avidemux 2.8 VC++".to_string()),
                version: None,
                source: InventorySource::CustomDriveApp,
                registry_key: r"E:\Programas\Avidemux 2.8 VC++".to_string(),
                inferred_paths: vec!["alias:avidemux".to_string()],
            },
            InstalledItem {
                display_name: "Spotify Music".to_string(),
                publisher: Some("Spotify AB".to_string()),
                install_location: Some(
                    r"C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.2.3_x64".to_string(),
                ),
                version: Some("1.2.3".to_string()),
                source: InventorySource::AppxPackage,
                registry_key: r"HKCU\AppModel\SpotifyAB.SpotifyMusic".to_string(),
                inferred_paths: Vec::new(),
            },
        ];

        ActiveInventory::from_items(items, SystemWhitelist::new(), 12)
    }

    #[test]
    fn canonicalizes_names_and_publishers() {
        assert_eq!(canonicalize_name("OBS Studio (64-bit) v30"), "obs studio");
        assert_eq!(canonicalize_name("Avidemux 2.8 VC++"), "avidemux");
        assert_eq!(canonicalize_publisher("Discord, Inc."), "discord");
        assert_eq!(canonicalize_publisher("Acme Technologies LLC"), "acme");
    }

    #[test]
    fn parses_steam_vdf_key_values() {
        let sample = r#"
        "libraryfolders"
        {
            "0"
            {
                "path"      "C:\\Program Files (x86)\\Steam"
            }
            "1"
            {
                "path"      "E:\\SteamLibrary"
            }
        }
        "#;
        let paths = parse_vdf_values(sample, "path");
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[1], r"E:\\SteamLibrary");
    }

    #[test]
    fn extracts_directories_from_uninstall_and_icon_strings() {
        assert_eq!(
            extract_dir_from_command_or_icon(r#""C:\Program Files\MyApp\app.exe",0"#),
            Some(r"C:\Program Files\MyApp".to_string())
        );
        assert_eq!(
            extract_dir_from_command_or_icon(
                r"MsiExec.exe /X{12345678-1234-1234-1234-1234567890AB}"
            ),
            None
        );
    }

    #[test]
    fn matches_steam_games_secondary_drive_apps_and_flags_true_leftovers() {
        let inv = sample_inventory();

        // System whitelist always takes precedence
        assert!(matches!(
            inv.match_candidate(
                "Microsoft",
                Some(&PathBuf::from(r"C:\ProgramData\Microsoft"))
            ),
            InventoryMatch::SystemProtected { .. }
        ));

        // Steam game path ownership catches obsolete launcher inside active Steam game
        assert!(inv
            .find_owning_program_by_path(&PathBuf::from(
                r"E:\SteamLibrary\steamapps\common\Conan Exiles\Launcher\FuncomLauncher.exe"
            ))
            .is_some());

        // Steam game name match catches "Conan Exiles Enhanced"
        assert!(matches!(
            inv.match_candidate("Conan Exiles Enhanced", None),
            InventoryMatch::ActiveByName { .. }
        ));

        // Secondary-drive app matches AppData folder on C:
        assert!(matches!(
            inv.match_candidate(
                "avidemux",
                Some(&PathBuf::from(r"C:\Users\Test\AppData\Local\avidemux"))
            ),
            InventoryMatch::ActiveByName { .. }
        ));

        // Publisher match
        assert!(matches!(
            inv.match_candidate("Spotify", None),
            InventoryMatch::ActiveByPublisher { .. }
        ));

        // Truly uninstalled software is Unmatched
        assert_eq!(
            inv.match_candidate(
                "OldRemovedGame2019",
                Some(&PathBuf::from(
                    r"C:\Users\Test\AppData\Roaming\OldRemovedGame2019"
                ))
            ),
            InventoryMatch::Unmatched
        );
    }

    #[test]
    fn live_windows_inventory_builds_without_error() {
        let live = ActiveInventory::build_live();
        assert!(live.summary.total_items > 0);
        assert!(live.summary.read_only_mode);
        assert!(matches!(
            live.match_candidate("Windows", Some(&PathBuf::from(r"C:\Windows"))),
            InventoryMatch::SystemProtected { .. }
        ));
    }
}
