use std::collections::HashSet;
use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use rayon::prelude::*;
use std::sync::Mutex;
use windows::core::HSTRING;
use windows::Management::Deployment::PackageManager;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::{RegKey, HKEY};

use crate::error::AppError;
use crate::inventory::{canonicalize_name, ActiveInventory};
use crate::knowledge_base::KnowledgeBase;
use crate::models::{
    ConfidenceLevel, FindingCategory, InstalledProgram, InventoryMatch, ProgramIconBatchEvent,
    ProgramIconTarget, ProgramIconUpdate, ProgramSizeTarget, ProgramSizeUpdateEvent, ScanFinding,
    UninstallExecutionResult, UninstallerCategory, UninstallerInventoryReport, UninstallerSource,
    WhitelistDecision,
};
use crate::native_win32;
use crate::scanner::{firewall, shortcuts};
use crate::whitelist::{normalize_windows_path, SystemWhitelist};

const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// Critical Windows Store / Appx frameworks & core system experiences that MUST NEVER be listed
/// for removal so users cannot break Windows, Store, Security, or Shell.
const PROTECTED_APPX_PREFIXES: &[&str] = &[
    "microsoft.windowsstore",
    "microsoft.storepurchaseapp",
    "microsoft.desktopappinstaller",
    "microsoft.vclibs",
    "microsoft.ui.xaml",
    "microsoft.net.native",
    "microsoft.windowsappruntime",
    "microsoftcorporationii.winappruntime",
    "microsoft.webview2",
    "microsoft.directxruntime",
    "microsoft.sechealthui",
    "microsoft.aad.brokerplugin",
    "microsoft.accountscontrol",
    "microsoft.asynctextservice",
    "microsoft.bioenrollment",
    "microsoft.creddialoghost",
    "microsoft.ecapp",
    "microsoft.lockapp",
    "microsoft.microsoftedge",
    "microsoft.win32webviewhost",
    "microsoft.gamingservices",
    "microsoft.xboxidentityprovider",
    "microsoft.xboxspeechtotextoverlay",
    "microsoft.xboxgameoverlay",
    "microsoft.xboxgamingoverlay",
    "microsoft.xbox.tcui",
    "microsoft.applicationcompatibilityenhancements",
    "microsoft.languageexperiencepack",
    "microsoft.services.store",
    "microsoft.widgetsplatformruntime",
    "microsoft.office.actionsserver",
    "microsoft.officepushnotificationutility",
    "microsoft.winget.source",
    "microsoftwindows.",
    "windows.",
    "winrar.shellextension",
    "realteksemiconductorcorp",
    "dolbylaboratories",
    "nahimic",
    "elantech",
    "synaptics",
];

/// Curated catalog of safe-to-remove preinstalled Windows Store bloatware:
/// `(package_name_prefix_lowercase, friendly_display_name, plain_english_note)`
const WINDOWS_BLOAT_CATALOG: &[(&str, &str, &str)] = &[
    (
        "clipchamp.clipchamp",
        "Microsoft Clipchamp",
        "Preinstalled web-based video editor. Safe to remove if you edit elsewhere or don't use it.",
    ),
    (
        "microsoft.bingnews",
        "Microsoft News",
        "Preinstalled Bing News feed app. Safe to remove.",
    ),
    (
        "microsoft.bingweather",
        "MSN Weather",
        "Preinstalled weather widget app. Safe to remove.",
    ),
    (
        "microsoft.bingsearch",
        "Microsoft Bing Search",
        "Preinstalled Bing web search companion. Safe to remove.",
    ),
    (
        "microsoft.bingfinance",
        "MSN Money",
        "Preinstalled finance app. Safe to remove.",
    ),
    (
        "microsoft.bingsports",
        "MSN Sports",
        "Preinstalled sports app. Safe to remove.",
    ),
    (
        "microsoft.microsoftsolitairecollection",
        "Microsoft Solitaire Collection",
        "Preinstalled ad-supported casual game bundle. Safe to remove.",
    ),
    (
        "microsoft.gethelp",
        "Microsoft Get Help",
        "Preinstalled support troubleshooting app. Safe to remove.",
    ),
    (
        "microsoft.getstarted",
        "Microsoft Tips",
        "Preinstalled Windows onboarding tips app. Safe to remove.",
    ),
    (
        "microsoft.windowsfeedbackhub",
        "Feedback Hub",
        "Microsoft telemetry/feedback reporting app. Safe to remove.",
    ),
    (
        "microsoft.windowsmaps",
        "Windows Maps",
        "Preinstalled offline/Bing maps app. Safe to remove.",
    ),
    (
        "microsoft.people",
        "Microsoft People",
        "Legacy contacts companion app. Safe to remove.",
    ),
    (
        "microsoft.yourphone",
        "Phone Link",
        "Background phone sync app. Safe to remove if you don't link your phone to Windows.",
    ),
    (
        "microsoft.todos",
        "Microsoft To Do",
        "Preinstalled task list app. Safe to remove if unused.",
    ),
    (
        "microsoft.powerautomatedesktop",
        "Power Automate Desktop",
        "Preinstalled automation suite. Safe to remove if you don't run Power Automate flows.",
    ),
    (
        "microsoft.microsoftofficehub",
        "Microsoft 365 (Office Hub)",
        "Preinstalled Office web promo launcher. Removing this does not remove installed desktop Office.",
    ),
    (
        "microsoft.zunemusic",
        "Media Player (Legacy Groove)",
        "Preinstalled Windows music app. Safe to remove if you use VLC/Spotify/other players.",
    ),
    (
        "microsoft.zunevideo",
        "Movies & TV",
        "Preinstalled Windows video store player. Safe to remove if you use VLC/MPV.",
    ),
    (
        "microsoft.549981c3f5f10",
        "Cortana (Legacy)",
        "Discontinued Cortana assistant package. Completely safe to remove.",
    ),
    (
        "microsoft.windowssoundrecorder",
        "Windows Sound Recorder",
        "Basic preinstalled voice recorder. Safe to remove if unused.",
    ),
    (
        "microsoft.windowsalarms",
        "Windows Clock",
        "Preinstalled alarms/timer app. Safe to remove if unused.",
    ),
    (
        "microsoft.windowscommunicationsapps",
        "Mail & Calendar (Legacy)",
        "Legacy Windows Mail & Calendar bundle. Safe to remove.",
    ),
    (
        "microsoft.outlookforwindows",
        "Outlook (New Web App)",
        "Preinstalled web-wrapper Outlook client. Safe to remove if you use browser email or Thunderbird.",
    ),
    (
        "microsoft.skypeapp",
        "Skype",
        "Preinstalled Skype Store app. Safe to remove.",
    ),
    (
        "microsoftcorporationii.quickassist",
        "Quick Assist",
        "Preinstalled remote desktop assistance tool. Safe to remove if unused.",
    ),
    (
        "microsoft.copilot",
        "Microsoft Copilot",
        "Preinstalled Copilot web app wrapper. Safe to remove if unused.",
    ),
    (
        "microsoft.microsoftstickynotes",
        "Sticky Notes",
        "Preinstalled desktop notes app. Safe to remove if you don't store notes in it.",
    ),
    (
        "microsoft.whiteboard",
        "Microsoft Whiteboard",
        "Preinstalled collaborative canvas app. Safe to remove if unused.",
    ),
    (
        "microsoft.mixedreality.portal",
        "Mixed Reality Portal",
        "Deprecated Windows VR portal. Safe to remove.",
    ),
    (
        "microsoft.3dbuilder",
        "3D Builder",
        "Legacy preinstalled 3D viewer/editor. Safe to remove.",
    ),
    (
        "microsoft.microsoft3dviewer",
        "3D Viewer",
        "Legacy preinstalled 3D model viewer. Safe to remove.",
    ),
];

const SAVE_AND_CONFIG_EXTENSIONS: &[&str] = &[
    "sav", "save", "savegame", "slot", "sl2", "ess", "fos", "json", "xml", "ini", "cfg", "conf",
    "yaml", "yml", "toml", "db", "sqlite", "sqlite3", "png", "jpg", "jpeg", "mp4", "mkv",
];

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

    fn label(self) -> &'static str {
        match self {
            RegHive::LocalMachine => "HKLM",
            RegHive::CurrentUser => "HKCU",
        }
    }
}

/// Lists all uninstallable Win32 programs, Steam games, Epic games, and removable
/// Windows Store / Appx packages in pure native Rust (zero PowerShell).
pub fn list_installed_programs() -> UninstallerInventoryReport {
    let started = Instant::now();

    let (win32_programs, (steam_games, (epic_games, appx_packages))) =
        rayon::join(collect_win32_programs, || {
            rayon::join(collect_steam_games, || {
                rayon::join(collect_epic_games, collect_appx_programs)
            })
        });

    // Index Steam app IDs and Epic names so Win32 duplicates (like `Steam App 12345`) merge cleanly
    let steam_ids: HashSet<String> = steam_games
        .iter()
        .filter_map(|g| g.steam_app_id.clone())
        .collect();
    let epic_names: HashSet<String> = epic_games
        .iter()
        .map(|g| canonicalize_name(&g.name))
        .collect();

    let mut programs: Vec<InstalledProgram> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    for game in steam_games {
        if seen_ids.insert(game.id.clone()) {
            programs.push(game);
        }
    }

    for game in epic_games {
        if seen_ids.insert(game.id.clone()) {
            programs.push(game);
        }
    }

    for prog in win32_programs {
        // Skip duplicate `Steam App <id>` entries already represented with exact SizeOnDisk above
        if let Some(ref sid) = prog.steam_app_id {
            if steam_ids.contains(sid) {
                continue;
            }
        }
        let canon = canonicalize_name(&prog.name);
        if !canon.is_empty() && epic_names.contains(&canon) {
            continue;
        }
        if seen_ids.insert(prog.id.clone()) {
            programs.push(prog);
        }
    }

    for pkg in appx_packages {
        if seen_ids.insert(pkg.id.clone()) {
            programs.push(pkg);
        }
    }

    // Mark programs lacking Registry `EstimatedSize` that have a safe dedicated folder so
    // the UI renders instantly (~15ms) and streams their disk sizes in the background.
    mark_measurable_programs(&mut programs);

    // Sort largest first, then alphabetically
    programs.sort_by(|a, b| {
        b.estimated_size_bytes
            .cmp(&a.estimated_size_bytes)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let apps_count = programs
        .iter()
        .filter(|p| p.category == UninstallerCategory::App)
        .count();
    let games_count = programs
        .iter()
        .filter(|p| p.category == UninstallerCategory::Game)
        .count();
    let bloat_count = programs
        .iter()
        .filter(|p| p.category == UninstallerCategory::WindowsBloat)
        .count();
    let total_size_bytes: u64 = programs.iter().map(|p| p.estimated_size_bytes).sum();

    UninstallerInventoryReport {
        loaded_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        total_programs: programs.len(),
        apps_count,
        games_count,
        bloat_count,
        total_size_bytes,
        programs,
    }
}

/// Launches the software's official uninstaller (Win32 / MSI / Steam / WinRT Appx),
/// waits cleanly for it to finish, and immediately runs a targeted forensic leftover sweep.
pub fn run_smart_uninstall(
    program: InstalledProgram,
    silent_mode: bool,
    auto_sweep: bool,
) -> Result<UninstallExecutionResult, AppError> {
    let mut exit_code: Option<i32> = None;
    let launched_uninstaller: bool;

    match program.source {
        UninstallerSource::Appx => {
            let pkg_full = program.package_full_name.as_deref().ok_or_else(|| {
                AppError::InvalidPath("Missing Appx PackageFullName.".to_string())
            })?;
            uninstall_appx_native(pkg_full)?;
            launched_uninstaller = true;
            exit_code = Some(0);
        }
        UninstallerSource::Steam => {
            let app_id = program
                .steam_app_id
                .as_deref()
                .ok_or_else(|| AppError::InvalidPath("Missing Steam App ID.".to_string()))?;
            if !app_id.chars().all(|c| c.is_ascii_digit()) {
                return Err(AppError::InvalidPath("Invalid Steam App ID.".to_string()));
            }
            let uri = format!("steam://uninstall/{app_id}");
            native_win32::open_shell_uri_native(&uri)
                .map_err(|e| AppError::Io(format!("Failed to launch Steam uninstaller: {e}")))?;
            launched_uninstaller = true;

            // Steam handles uninstall asynchronously in its UI; return immediately so user can
            // confirm in Steam and click "Scan leftovers" once Steam finishes.
            return Ok(UninstallExecutionResult {
                program_id: program.id.clone(),
                program_name: program.name.clone(),
                launched_uninstaller,
                uninstaller_exit_code: None,
                still_registered: true,
                leftovers: Vec::new(),
                total_leftover_bytes: 0,
                message: format!(
                    "Launched Steam uninstall dialog for '{}'. Complete it in Steam, then click 'Scan leftovers' to clean residual folders, saves, and firewall rules.",
                    program.name
                ),
            });
        }
        UninstallerSource::Epic => {
            // Epic Games Launcher handles removal via its launcher or direct install folder
            if let Some(ref cmd) = program.uninstall_command {
                exit_code = Some(execute_win32_uninstaller(cmd, silent_mode, &program)?);
                launched_uninstaller = true;
            } else {
                launched_uninstaller = false;
            }
        }
        UninstallerSource::Win32 => {
            let chosen_cmd = if silent_mode {
                program
                    .quiet_uninstall_command
                    .as_deref()
                    .or(program.uninstall_command.as_deref())
            } else {
                program
                    .uninstall_command
                    .as_deref()
                    .or(program.quiet_uninstall_command.as_deref())
            }
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "No uninstall command found for '{}'. Use 'Scan leftovers' instead.",
                    program.name
                ))
            })?;

            exit_code = Some(execute_win32_uninstaller(
                chosen_cmd,
                silent_mode,
                &program,
            )?);
            launched_uninstaller = true;
        }
    }

    let still_registered = is_program_still_registered(&program);
    let leftovers = if still_registered || !auto_sweep {
        Vec::new()
    } else {
        scan_program_leftovers(&program)
    };
    let total_leftover_bytes: u64 = leftovers.iter().map(|f| f.size_bytes).sum();

    let message = if still_registered {
        format!(
            "'{}' is still registered in Windows (the uninstall wizard may still be open or was canceled). Once it finishes, click 'Scan leftovers'.",
            program.name
        )
    } else if leftovers.is_empty() {
        format!(
            "'{}' was uninstalled cleanly with zero leftover files or registry keys detected.",
            program.name
        )
    } else {
        format!(
            "'{}' uninstalled. Found {} targeted leftover item(s) ready for safe cleanup.",
            program.name,
            leftovers.len()
        )
    };

    Ok(UninstallExecutionResult {
        program_id: program.id,
        program_name: program.name,
        launched_uninstaller,
        uninstaller_exit_code: exit_code,
        still_registered,
        leftovers,
        total_leftover_bytes,
        message,
    })
}

/// Runs a standalone targeted forensic leftover sweep and wraps it in `UninstallExecutionResult`.
pub fn scan_program_leftovers_result(program: &InstalledProgram) -> UninstallExecutionResult {
    let leftovers = scan_program_leftovers(program);
    let total_leftover_bytes: u64 = leftovers.iter().map(|f| f.size_bytes).sum();
    let message = if leftovers.is_empty() {
        format!(
            "No leftover folders, registry keys, firewall rules, or broken shortcuts detected for '{}'.",
            program.name
        )
    } else {
        format!(
            "Found {} residual item(s) associated with '{}' ready for review.",
            leftovers.len(),
            program.name
        )
    };
    UninstallExecutionResult {
        program_id: program.id.clone(),
        program_name: program.name.clone(),
        launched_uninstaller: false,
        uninstaller_exit_code: None,
        still_registered: false,
        leftovers,
        total_leftover_bytes,
        message,
    }
}

/// Runs a targeted, read-only Revo-style forensic leftover sweep scoped specifically to
/// `program` across its install location, AppData, ProgramData, Documents, Registry,
/// Firewall rules, and broken Start Menu shortcuts.
pub fn scan_program_leftovers(program: &InstalledProgram) -> Vec<ScanFinding> {
    let inventory = ActiveInventory::build_fast_for_uninstaller();
    let kb = KnowledgeBase::load();
    let whitelist = SystemWhitelist::new();

    let target_tokens = build_target_match_tokens(program, &kb);
    let publisher_exclusive = is_publisher_exclusive(program, &inventory);

    let mut findings: Vec<ScanFinding> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    // 1. Residual InstallLocation (if anything remained on disk)
    if let Some(ref loc) = program.install_location {
        let loc_path = PathBuf::from(loc);
        if loc_path.is_dir()
            && whitelist.check_path(&loc_path) == WhitelistDecision::Allowed
            && !is_dir_locked_or_denied(&loc_path)
        {
            let id = format!("uninst_dir:{}", normalize_windows_path(loc));
            if seen_ids.insert(id.clone()) {
                let (size_bytes, file_count, has_user_data) = measure_targeted_dir(&loc_path);
                findings.push(ScanFinding {
                    id,
                    category: FindingCategory::Folder,
                    name: loc_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&program.name)
                        .to_string(),
                    path: loc.clone(),
                    display_subtitle: Some(format!("Leftover install folder of {}", program.name)),
                    size_bytes,
                    file_count,
                    reason: format!(
                        "Residual installation directory left behind after uninstalling '{}'.",
                        program.name
                    ),
                    confidence_score: 97,
                    confidence_level: ConfidenceLevel::High,
                    source_root: "Install Folder".to_string(),
                    has_user_data,
                    last_modified: fs::metadata(&loc_path)
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .map(|t| DateTime::<Utc>::from(t).to_rfc3339()),
                    evidence: vec![
                        format!("Recorded InstallLocation for '{}': {loc}", program.name),
                        "Directory still exists on disk after uninstallation.".to_string(),
                    ],
                    identified_app: Some(program.name.clone()),
                    identified_vendor: program.publisher.clone(),
                    app_category: Some("Install Leftover".to_string()),
                    knowledge_note: Some(format!(
                        "Remaining installation files left behind by {}.",
                        program.name
                    )),
                    content_tags: Vec::new(),
                });
            }
        }
    }

    // 2. Targeted AppData / ProgramData / Documents scan (top-level + 2nd-level under publisher)
    for (root_label, root_path, is_docs) in resolve_targeted_fs_roots() {
        if !root_path.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root_path) else {
            continue;
        };

        for entry in entries.flatten() {
            let child_path = entry.path();
            if !child_path.is_dir() {
                continue;
            }
            let Some(folder_name) = entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            if whitelist.check_path(&child_path) != WhitelistDecision::Allowed {
                continue;
            }

            let matches_app = matches_target_tokens(&folder_name, &target_tokens);
            let matches_pub = program
                .publisher
                .as_deref()
                .is_some_and(|pub_name| names_match_cleanly(&folder_name, pub_name));

            if matches_app || (matches_pub && publisher_exclusive) {
                if !is_dir_locked_or_denied(&child_path)
                    && inventory.match_candidate(&folder_name, Some(&child_path))
                        == InventoryMatch::Unmatched
                {
                    push_targeted_folder_finding(
                        &child_path,
                        &folder_name,
                        root_label,
                        is_docs,
                        program,
                        &mut seen_ids,
                        &mut findings,
                    );
                }
            } else if matches_pub {
                // Shared publisher (e.g. `AppData\Roaming\Electronic Arts`): inspect 1 level deeper
                // ONLY for a child folder matching the uninstalled app itself!
                if let Ok(sub_entries) = fs::read_dir(&child_path) {
                    for sub in sub_entries.flatten() {
                        let sub_path = sub.path();
                        if !sub_path.is_dir() {
                            continue;
                        }
                        let Some(sub_name) = sub.file_name().to_str().map(|s| s.to_string()) else {
                            continue;
                        };
                        if matches_target_tokens(&sub_name, &target_tokens)
                            && whitelist.check_path(&sub_path) == WhitelistDecision::Allowed
                            && !is_dir_locked_or_denied(&sub_path)
                        {
                            push_targeted_folder_finding(
                                &sub_path,
                                &sub_name,
                                root_label,
                                is_docs,
                                program,
                                &mut seen_ids,
                                &mut findings,
                            );
                        }
                    }
                }
            }
        }
    }

    // 3. Targeted Registry leftovers (`HKCU\Software`, `HKLM\SOFTWARE`, `WOW6432Node` + orphan Uninstall key)
    scan_targeted_registry_leftovers(
        program,
        &target_tokens,
        publisher_exclusive,
        &inventory,
        &whitelist,
        &mut seen_ids,
        &mut findings,
    );

    // 4. Orphan Firewall rules referencing this program's InstallLocation or name
    let all_orphan_fw = firewall::scan_orphan_firewall_rules(&inventory);
    let loc_norm = program
        .install_location
        .as_deref()
        .map(normalize_windows_path);
    for fw in all_orphan_fw {
        let sub_norm = fw
            .display_subtitle
            .as_deref()
            .map(normalize_windows_path)
            .unwrap_or_default();
        let path_hit = loc_norm
            .as_deref()
            .is_some_and(|l| !l.is_empty() && sub_norm.contains(l));
        let name_hit = matches_target_tokens(&fw.name, &target_tokens);
        if (path_hit || name_hit) && seen_ids.insert(fw.id.clone()) {
            findings.push(fw);
        }
    }

    // 5. Broken Start Menu shortcuts pointing inside this program's removed folder or matching name
    let all_broken_lnk = shortcuts::scan_broken_shortcuts();
    for lnk in all_broken_lnk {
        let sub_norm = lnk
            .display_subtitle
            .as_deref()
            .map(normalize_windows_path)
            .unwrap_or_default();
        let path_hit = loc_norm
            .as_deref()
            .is_some_and(|l| !l.is_empty() && sub_norm.contains(l));
        let name_hit = matches_target_tokens(&lnk.name, &target_tokens);
        if (path_hit || name_hit) && seen_ids.insert(lnk.id.clone()) {
            findings.push(lnk);
        }
    }

    findings.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    findings
}

// =============================================================================
// INVENTORY COLLECTORS (Win32, Steam, Epic, Appx)
// =============================================================================

fn collect_win32_programs() -> Vec<InstalledProgram> {
    const HIVES: &[(RegHive, &str)] = &[
        (
            RegHive::LocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            RegHive::LocalMachine,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            RegHive::CurrentUser,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            RegHive::CurrentUser,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ];

    let msi_icons = load_msi_product_icons();

    HIVES
        .par_iter()
        .flat_map(|&(hive, subkey)| read_win32_uninstall_hive(hive, subkey, &msi_icons))
        .collect()
}

struct MsiProductIcons {
    by_packed_guid: std::collections::HashMap<String, String>,
    by_name: std::collections::HashMap<String, String>,
}

/// Reads Windows Installer `ProductIcon` entries (the exact source Control Panel uses for
/// MSI apps like DaVinci Resolve whose `Uninstall` key leaves `DisplayIcon` empty).
fn load_msi_product_icons() -> MsiProductIcons {
    let mut by_packed_guid = std::collections::HashMap::new();
    let mut by_name = std::collections::HashMap::new();

    let sources: &[(HKEY, &str)] = &[
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\Installer\Products"),
        (HKEY_CURRENT_USER, r"Software\Microsoft\Installer\Products"),
    ];

    for &(hkey, subkey) in sources {
        let root = RegKey::predef(hkey);
        let Ok(container) = root.open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };
        for packed_guid in container.enum_keys().flatten() {
            let Ok(prod) = container.open_subkey_with_flags(&packed_guid, KEY_READ) else {
                continue;
            };
            let Ok(icon) = prod.get_value::<String, _>("ProductIcon") else {
                continue;
            };
            let icon = icon.trim().to_string();
            if icon.is_empty() {
                continue;
            }
            by_packed_guid
                .entry(packed_guid.to_ascii_uppercase())
                .or_insert_with(|| icon.clone());
            if let Ok(prod_name) = prod.get_value::<String, _>("ProductName") {
                let norm = prod_name.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    by_name.entry(norm).or_insert(icon);
                }
            }
        }
    }

    MsiProductIcons {
        by_packed_guid,
        by_name,
    }
}

/// Converts a standard MSI GUID `{2C91392B-9434-48A4-BD9C-48A2FA07C590}` into the 32-char
/// Windows Installer packed product code `B29319C243494A84DBC9842AAF705C09`.
fn pack_msi_guid(guid: &str) -> Option<String> {
    let clean = guid.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = clean.split('-').collect();
    if parts.len() != 5
        || parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        return None;
    }
    let mut out = String::with_capacity(32);
    // First 3 groups are reversed completely
    for &g in &parts[0..3] {
        for ch in g.chars().rev() {
            out.push(ch.to_ascii_uppercase());
        }
    }
    // Last 2 groups swap each nibble pair
    for &g in &parts[3..5] {
        for pair in g.as_bytes().as_chunks::<2>().0 {
            out.push((pair[1] as char).to_ascii_uppercase());
            out.push((pair[0] as char).to_ascii_uppercase());
        }
    }
    Some(out)
}

fn read_win32_uninstall_hive(
    hive: RegHive,
    subkey: &str,
    msi_icons: &MsiProductIcons,
) -> Vec<InstalledProgram> {
    let root = RegKey::predef(hive.as_hkey());
    let Ok(container) = root.open_subkey_with_flags(subkey, KEY_READ) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for key_name in container.enum_keys().flatten() {
        let Ok(entry) = container.open_subkey_with_flags(&key_name, KEY_READ) else {
            continue;
        };

        if entry.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1
            || entry.get_value::<String, _>("ParentKeyName").is_ok()
        {
            continue;
        }
        if let Ok(rel_type) = entry.get_value::<String, _>("ReleaseType") {
            let rl = rel_type.to_lowercase();
            if rl.contains("update") || rl.contains("hotfix") || rl.contains("patch") {
                continue;
            }
        }

        let name = entry
            .get_value::<String, _>("DisplayName")
            .unwrap_or_default()
            .trim()
            .to_string();
        if name.is_empty() || name.eq_ignore_ascii_case("ghostsweep") {
            continue;
        }

        let uninstall_cmd = entry
            .get_value::<String, _>("UninstallString")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let quiet_cmd = entry
            .get_value::<String, _>("QuietUninstallString")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if uninstall_cmd.is_none() && quiet_cmd.is_none() {
            continue;
        }

        let publisher = entry
            .get_value::<String, _>("Publisher")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let version = entry
            .get_value::<String, _>("DisplayVersion")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let install_date = entry
            .get_value::<String, _>("InstallDate")
            .ok()
            .and_then(|d| format_install_date(&d));
        let install_location = entry
            .get_value::<String, _>("InstallLocation")
            .ok()
            .map(|s| {
                s.trim()
                    .trim_matches('"')
                    .replace('/', "\\")
                    .trim_end_matches('\\')
                    .to_string()
            })
            .filter(|s| !s.is_empty() && Path::new(s).is_dir())
            .or_else(|| {
                uninstall_cmd
                    .as_deref()
                    .and_then(infer_safe_install_dir_from_cmd)
            });

        let estimated_size_bytes = entry
            .get_value::<u32, _>("EstimatedSize")
            .map(|kb| u64::from(kb) * 1024)
            .unwrap_or(0);

        let is_windows_installer = entry.get_value::<u32, _>("WindowsInstaller").unwrap_or(0) == 1
            || uninstall_cmd
                .as_deref()
                .is_some_and(|c| c.to_lowercase().contains("msiexec"));

        let steam_app_id = key_name
            .strip_prefix("Steam App ")
            .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
            .map(|s| s.to_string());

        // Filter out ghost Uninstall registry entries whose program files and uninstaller
        // binary no longer exist on disk (those are leftovers handled by Scanner, not live apps).
        if steam_app_id.is_some() && install_location.is_none() {
            continue;
        }
        if !is_windows_installer && install_location.is_none() {
            let cmd_ref = uninstall_cmd.as_deref().or(quiet_cmd.as_deref());
            if let Some(raw) = cmd_ref {
                if let Ok((exe, _)) = parse_uninstall_command(raw, false) {
                    let exe_path = Path::new(&exe);
                    if exe_path.is_absolute() && !exe_path.exists() {
                        continue;
                    }
                }
            }
        }

        let category = if steam_app_id.is_some()
            || looks_like_game(&name, publisher.as_deref(), install_location.as_deref())
        {
            UninstallerCategory::Game
        } else {
            UninstallerCategory::App
        };

        let display_icon = entry
            .get_value::<String, _>("DisplayIcon")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                pack_msi_guid(&key_name)
                    .and_then(|packed| msi_icons.by_packed_guid.get(&packed).cloned())
            })
            .or_else(|| msi_icons.by_name.get(&name.to_ascii_lowercase()).cloned());

        let full_reg = format!(r"{}\{}\{}", hive.label(), subkey, key_name);
        out.push(InstalledProgram {
            id: format!("win32:{}", full_reg.to_lowercase()),
            name,
            publisher,
            version,
            install_date,
            install_location,
            estimated_size_bytes,
            needs_size_scan: false,
            source: if steam_app_id.is_some() {
                UninstallerSource::Steam
            } else {
                UninstallerSource::Win32
            },
            category,
            uninstall_command: uninstall_cmd,
            quiet_uninstall_command: quiet_cmd,
            registry_key: Some(full_reg),
            package_full_name: None,
            steam_app_id,
            is_windows_installer,
            bloat_note: None,
            icon_source: display_icon,
        });
    }

    out
}

fn collect_steam_games() -> Vec<InstalledProgram> {
    let mut libraries = Vec::new();
    let mut seen_libs = HashSet::new();

    if let Some(steam_root) = detect_steam_root() {
        let main_lib = steam_root.join("steamapps");
        if main_lib.is_dir()
            && seen_libs.insert(normalize_windows_path(&main_lib.to_string_lossy()))
        {
            libraries.push(main_lib);
        }
        let vdf = steam_root.join("steamapps").join("libraryfolders.vdf");
        if let Ok(content) = fs::read_to_string(&vdf) {
            for line in content.lines() {
                let parts: Vec<&str> = line.split('"').collect();
                if parts.len() >= 4 && parts[1].eq_ignore_ascii_case("path") {
                    let lib_path = PathBuf::from(parts[3].replace(r"\\", r"\")).join("steamapps");
                    if lib_path.is_dir()
                        && seen_libs.insert(normalize_windows_path(&lib_path.to_string_lossy()))
                    {
                        libraries.push(lib_path);
                    }
                }
            }
        }
    }

    let mut games = Vec::new();
    for lib in libraries {
        let Ok(entries) = fs::read_dir(&lib) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let fname = entry.file_name().to_string_lossy().to_lowercase();
            // Steam ONLY treats strictly `appmanifest_<digits>.acf` as a live installed game.
            // Files like `appmanifest_1938090_0.acf` or `_1.acf` are stale backup/corrupt
            // manifests left behind after uninstalls or crashes.
            let Some(file_app_id) = fname
                .strip_prefix("appmanifest_")
                .and_then(|s| s.strip_suffix(".acf"))
                .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
            else {
                continue;
            };
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            let mut app_id = String::new();
            let mut name = String::new();
            let mut install_dir = String::new();
            let mut size_on_disk: u64 = 0;
            let mut state_flags: u32 = 0;

            for line in content.lines() {
                let parts: Vec<&str> = line.split('"').collect();
                if parts.len() >= 4 {
                    match parts[1].to_lowercase().as_str() {
                        "appid" => app_id = parts[3].trim().to_string(),
                        "name" => name = parts[3].trim().to_string(),
                        "installdir" => install_dir = parts[3].trim().to_string(),
                        "sizeondisk" => size_on_disk = parts[3].trim().parse().unwrap_or(0),
                        "stateflags" => state_flags = parts[3].trim().parse().unwrap_or(0),
                        _ => {}
                    }
                }
            }

            if app_id.is_empty()
                || app_id != file_app_id
                || name.is_empty()
                || name
                    .to_lowercase()
                    .contains("steamworks common redistributables")
            {
                continue;
            }

            // Require StateFlags bit 4 (StateFullyInstalled) and a real non-empty install directory
            // on disk so ghost/uninstalled manifests never appear as installed games.
            if state_flags != 0 && (state_flags & 4) == 0 {
                continue;
            }

            let install_location = if !install_dir.is_empty() {
                let p = lib.join("common").join(&install_dir);
                let has_entries =
                    p.is_dir() && fs::read_dir(&p).ok().and_then(|mut it| it.next()).is_some();
                if has_entries {
                    Some(p.to_string_lossy().to_string())
                } else {
                    None
                }
            } else {
                None
            };

            if install_location.is_none() {
                continue;
            }

            let reg_subkey =
                format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App {app_id}");
            let reg_key = format!(r"HKLM\{reg_subkey}");
            let icon_source = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(&reg_subkey, KEY_READ)
                .ok()
                .and_then(|k| k.get_value::<String, _>("DisplayIcon").ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            games.push(InstalledProgram {
                id: format!("steam:{app_id}"),
                name,
                publisher: Some("Steam".to_string()),
                version: None,
                install_date: fs::metadata(&path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(|t| DateTime::<Utc>::from(t).format("%Y-%m-%d").to_string()),
                install_location,
                estimated_size_bytes: size_on_disk,
                needs_size_scan: false,
                source: UninstallerSource::Steam,
                category: UninstallerCategory::Game,
                uninstall_command: Some(format!("steam://uninstall/{app_id}")),
                quiet_uninstall_command: None,
                registry_key: Some(reg_key),
                package_full_name: None,
                steam_app_id: Some(app_id),
                is_windows_installer: false,
                bloat_note: None,
                icon_source,
            });
        }
    }

    games
}

fn detect_steam_root() -> Option<PathBuf> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(k) = hkcu.open_subkey_with_flags(r"Software\Valve\Steam", KEY_READ) {
        if let Ok(p) = k.get_value::<String, _>("SteamPath") {
            let pb = PathBuf::from(p.replace('/', "\\"));
            if pb.is_dir() {
                return Some(pb);
            }
        }
    }
    for candidate in [r"C:\Program Files (x86)\Steam", r"C:\Program Files\Steam"] {
        let pb = PathBuf::from(candidate);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    None
}

fn collect_epic_games() -> Vec<InstalledProgram> {
    let Ok(prog_data) = std::env::var("ProgramData") else {
        return Vec::new();
    };
    let manifests_dir = PathBuf::from(prog_data)
        .join("Epic")
        .join("EpicGamesLauncher")
        .join("Data")
        .join("Manifests");
    let Ok(entries) = fs::read_dir(manifests_dir) else {
        return Vec::new();
    };

    let mut games = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("item") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let Some(name) = val
            .get("DisplayName")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let app_name = val.get("AppName").and_then(|v| v.as_str()).unwrap_or(name);
        let Some(install_loc) = val
            .get("InstallLocation")
            .and_then(|v| v.as_str())
            .map(|s| s.replace('/', "\\"))
            .filter(|s| {
                let p = Path::new(s);
                p.is_dir() && fs::read_dir(p).ok().and_then(|mut it| it.next()).is_some()
            })
        else {
            continue;
        };
        let size = val.get("InstallSize").and_then(|v| v.as_u64()).unwrap_or(0);
        let version = val
            .get("AppVersionString")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let launch_exe = val
            .get("LaunchExecutable")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().replace('/', "\\"))
            .filter(|s| !s.is_empty())
            .map(|rel| PathBuf::from(&install_loc).join(rel))
            .filter(|p| p.is_file())
            .map(|p| p.to_string_lossy().to_string());

        games.push(InstalledProgram {
            id: format!("epic:{}", app_name.to_lowercase()),
            name: name.to_string(),
            publisher: Some("Epic Games".to_string()),
            version,
            install_date: fs::metadata(&path)
                .ok()
                .and_then(|m| m.modified().ok())
                .map(|t| DateTime::<Utc>::from(t).format("%Y-%m-%d").to_string()),
            install_location: Some(install_loc),
            estimated_size_bytes: size,
            needs_size_scan: false,
            source: UninstallerSource::Epic,
            category: UninstallerCategory::Game,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            package_full_name: None,
            steam_app_id: None,
            is_windows_installer: false,
            bloat_note: None,
            icon_source: launch_exe,
        });
    }

    games
}

#[derive(Default)]
struct AppxManifestMeta {
    display_name: Option<String>,
    publisher_display_name: Option<String>,
    is_framework: bool,
    is_resource_package: bool,
    is_sparse_shell_helper: bool,
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    let raw = rest[..end].trim();
    if raw.is_empty() {
        return None;
    }
    Some(
        raw.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'"),
    )
}

fn parse_appx_manifest_meta(pkg_root: Option<&Path>, full_name: &str) -> AppxManifestMeta {
    let manifest_from_root = pkg_root
        .map(|p| p.join("AppxManifest.xml"))
        .filter(|p| p.is_file());
    let manifest_path = manifest_from_root.or_else(|| {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        let fallback = PathBuf::from(pf)
            .join("WindowsApps")
            .join(full_name)
            .join("AppxManifest.xml");
        fallback.is_file().then_some(fallback)
    });
    let Some(path) = manifest_path else {
        return AppxManifestMeta::default();
    };
    let Ok(xml) = fs::read_to_string(&path) else {
        return AppxManifestMeta::default();
    };
    let lower = xml.to_ascii_lowercase();
    let is_framework = lower.contains("<framework>true</framework>");
    let is_resource_package = lower.contains("<resourcepackage>true</resourcepackage>");
    // Windows 11 Sparse MSIX packages registered by normal Win32 desktop apps (e.g. Zed,
    // WinRAR, Office helpers) solely to inject right-click Explorer context menus or shell
    // identity combine `AllowExternalContent=true` with `AppListEntry="none"`. They are NOT
    // standalone Windows Store apps and should not appear in the Windows Apps tab.
    let is_sparse_shell_helper =
        lower.contains("allowexternalcontent>true<") && lower.contains("applistentry=\"none\"");
    let display_name = extract_xml_tag_value(&xml, "DisplayName");
    let publisher_display_name = extract_xml_tag_value(&xml, "PublisherDisplayName");
    AppxManifestMeta {
        display_name,
        publisher_display_name,
        is_framework,
        is_resource_package,
        is_sparse_shell_helper,
    }
}

fn resolve_ms_resource_string(full_name: &str, pkg_name: &str, raw_value: &str) -> Option<String> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.starts_with("ms-resource:") && !trimmed.starts_with("@{") {
        return Some(trimmed.to_string());
    }
    if trimmed.starts_with("@{") {
        return native_win32::resolve_indirect_string_native(trimmed);
    }

    let key = trimmed
        .trim_start_matches("ms-resource:")
        .trim_start_matches('/');
    let candidates = [
        format!("@{{{full_name}?ms-resource://{pkg_name}/Resources/{key}}}"),
        format!("@{{{full_name}?ms-resource://{pkg_name}/{key}}}"),
        format!("@{{{full_name}?{trimmed}}}"),
    ];
    for spec in &candidates {
        if let Some(resolved) = native_win32::resolve_indirect_string_native(spec) {
            return Some(resolved);
        }
    }
    None
}

fn friendly_known_appx_name(pkg_lower: &str) -> Option<&'static str> {
    if pkg_lower == "microsoft.gamingapp" {
        return Some("Xbox");
    }
    if pkg_lower == "microsoft.windows.photos" {
        return Some("Photos");
    }
    if pkg_lower == "microsoft.xboxinsider" {
        return Some("Xbox Insider Hub");
    }
    if pkg_lower.starts_with("microsoft.hevcvideoextension") {
        return Some("HEVC Video Extensions");
    }
    if pkg_lower.starts_with("microsoft.rawimageextension") {
        return Some("Raw Image Extension");
    }
    if pkg_lower.starts_with("microsoft.heifimageextension") {
        return Some("HEIF Image Extensions");
    }
    if pkg_lower.starts_with("microsoft.av1videoextension") {
        return Some("AV1 Video Extension");
    }
    if pkg_lower.starts_with("microsoft.vp9videoextensions") {
        return Some("VP9 Video Extensions");
    }
    if pkg_lower.starts_with("microsoft.webpimageextension") {
        return Some("Webp Image Extensions");
    }
    if pkg_lower.starts_with("nvidiacorp.nvidiacontrolpanel") {
        return Some("NVIDIA Control Panel");
    }
    None
}

fn extract_dir_install_date(dir: &Path) -> Option<String> {
    let meta = fs::metadata(dir).ok()?;
    let time = meta.modified().or_else(|_| meta.created()).ok()?;
    let dt: DateTime<Utc> = time.into();
    Some(dt.format("%Y-%m-%d").to_string())
}

fn collect_appx_programs() -> Vec<InstalledProgram> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let subkey = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    let Ok(repo) = hkcu.open_subkey_with_flags(subkey, KEY_READ) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut seen_families = HashSet::new();

    for full_name in repo.enum_keys().flatten() {
        let lower = full_name.to_lowercase();
        let Some(pkg_name) = full_name.split('_').next() else {
            continue;
        };
        let pkg_lower = pkg_name.to_lowercase();

        // Skip Windows inbox system hosts (`_cw5n1h2txyewy`), GUID hosts, frameworks,
        // resource splits, and core OS packages that must never be removed.
        if lower.ends_with("_cw5n1h2txyewy")
            || lower.contains("_neutral_neutral_")
            || lower.contains("split.")
            || lower.contains("_~_")
            || pkg_lower == "aimgr"
            || pkg_lower.starts_with("windows.")
            || pkg_lower.starts_with("microsoftwindows.")
            || pkg_lower.contains(".net.")
            || pkg_lower.contains("framework")
            || pkg_lower.contains(".vclibs")
            || pkg_lower.contains(".ui.xaml")
            || pkg_lower.contains("windowsappruntime")
            || pkg_lower.contains("winappruntime")
            || looks_like_appx_guid(&pkg_lower)
            || PROTECTED_APPX_PREFIXES
                .iter()
                .any(|p| pkg_lower.starts_with(p))
        {
            continue;
        }

        if !seen_families.insert(pkg_lower.clone()) {
            continue;
        }

        let pkg_key = repo.open_subkey_with_flags(&full_name, KEY_READ).ok();
        let reg_display = pkg_key
            .as_ref()
            .and_then(|k| k.get_value::<String, _>("DisplayName").ok())
            .filter(|s| !s.trim().is_empty());
        let install_loc = pkg_key
            .as_ref()
            .and_then(|k| k.get_value::<String, _>("PackageRootFolder").ok())
            .filter(|s| Path::new(s).is_dir());

        let manifest = parse_appx_manifest_meta(install_loc.as_deref().map(Path::new), &full_name);

        if manifest.is_framework || manifest.is_resource_package || manifest.is_sparse_shell_helper
        {
            continue;
        }

        let version = full_name.split('_').nth(1).map(|s| s.to_string());
        let install_date = install_loc
            .as_deref()
            .and_then(|loc| extract_dir_install_date(Path::new(loc)));

        let bloat_match = WINDOWS_BLOAT_CATALOG
            .iter()
            .find(|(prefix, _, _)| pkg_lower.starts_with(prefix));

        // Resolve human-readable display name:
        // 1. Curated bloat catalog name (e.g. Microsoft Clipchamp)
        // 2. Resolved Registry DisplayName / AppxManifest <DisplayName> (via SHLoadIndirectString if ms-resource:)
        // 3. Friendly known Store app name (e.g. Photos, Xbox, NVIDIA Control Panel)
        // 4. Clean prettified package identifier
        let display_name = bloat_match
            .map(|(_, friendly, _)| (*friendly).to_string())
            .or_else(|| {
                if pkg_lower == "microsoft.xboxinsider" {
                    Some("Xbox Insider Hub".to_string())
                } else {
                    None
                }
            })
            .or_else(|| {
                manifest
                    .display_name
                    .as_deref()
                    .and_then(|v| resolve_ms_resource_string(&full_name, pkg_name, v))
            })
            .or_else(|| {
                reg_display
                    .as_deref()
                    .and_then(|v| resolve_ms_resource_string(&full_name, pkg_name, v))
            })
            .or_else(|| friendly_known_appx_name(&pkg_lower).map(str::to_string))
            .unwrap_or_else(|| prettify_appx_name(pkg_name));

        let publisher = manifest
            .publisher_display_name
            .as_deref()
            .and_then(|v| resolve_ms_resource_string(&full_name, pkg_name, v))
            .or_else(|| {
                if pkg_lower.starts_with("microsoft.") {
                    Some("Microsoft Corporation".to_string())
                } else {
                    Some("Microsoft Store".to_string())
                }
            });

        out.push(InstalledProgram {
            id: format!("appx:{lower}"),
            name: display_name,
            publisher,
            version,
            install_date,
            install_location: install_loc,
            estimated_size_bytes: 0,
            needs_size_scan: false,
            source: UninstallerSource::Appx,
            category: UninstallerCategory::WindowsBloat,
            uninstall_command: Some(full_name.clone()),
            quiet_uninstall_command: Some(full_name.clone()),
            registry_key: None,
            package_full_name: Some(full_name),
            steam_app_id: None,
            is_windows_installer: false,
            bloat_note: bloat_match.map(|(_, _, note)| (*note).to_string()),
            icon_source: None,
        });
    }

    out
}

// =============================================================================
// OFFICIAL UNINSTALLER EXECUTION (WinRT PackageManager + Win32 CreateProcess)
// =============================================================================

fn uninstall_appx_native(package_full_name: &str) -> Result<(), AppError> {
    let pm = PackageManager::new()
        .map_err(|e| AppError::Io(format!("Failed to initialize WinRT PackageManager: {e}")))?;
    let hstr = HSTRING::from(package_full_name);
    let op = pm
        .RemovePackageAsync(&hstr)
        .map_err(|e| AppError::Io(format!("Failed to start Appx removal: {e}")))?;
    let result = op
        .get()
        .map_err(|e| AppError::Io(format!("Appx removal failed: {e}")))?;
    let extended = result.ExtendedErrorCode().unwrap_or_default();
    if extended.is_err() {
        let err_text = result
            .ErrorText()
            .map(|h| h.to_string_lossy())
            .unwrap_or_default();
        return Err(AppError::Io(format!(
            "Windows Store removal failed ({:?}): {}",
            extended,
            err_text.trim()
        )));
    }
    Ok(())
}

fn execute_win32_uninstaller(
    raw_cmd: &str,
    silent_mode: bool,
    program: &InstalledProgram,
) -> Result<i32, AppError> {
    let (exe, raw_args) = parse_uninstall_command(raw_cmd, silent_mode)?;
    let expanded_exe = expand_common_env_vars(&exe);
    native_win32::run_uninstaller_and_wait_tree_native(&expanded_exe, &raw_args, || {
        is_program_still_registered(program)
    })
    .map_err(AppError::Io)
}

/// Safely splits a Windows `UninstallString` into `(executable, raw_arguments)` without
/// invoking `cmd.exe` or `powershell.exe`, and converts `msiexec /I` to `/X` (uninstall).
pub fn parse_uninstall_command(
    raw_cmd: &str,
    silent_mode: bool,
) -> Result<(String, String), AppError> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidPath(
            "Empty uninstall command.".to_string(),
        ));
    }

    let (exe, mut args) = if let Some(after_quote) = trimmed.strip_prefix('"') {
        let Some(end_quote) = after_quote.find('"') else {
            return Err(AppError::InvalidPath(
                "Malformed quoted uninstall command.".to_string(),
            ));
        };
        (
            after_quote[..end_quote].trim().to_string(),
            after_quote[end_quote + 1..].trim().to_string(),
        )
    } else {
        let lower = trimmed.to_lowercase();
        let mut split_at: Option<usize> = None;
        for ext in [".exe", ".cmd", ".bat", ".msi"] {
            if let Some(idx) = lower.find(ext) {
                let end = idx + ext.len();
                let next_char = trimmed.as_bytes().get(end).copied();
                if next_char.is_none() || next_char == Some(b' ') || next_char == Some(b'\t') {
                    split_at = Some(end);
                    break;
                }
            }
        }
        if let Some(end) = split_at {
            (
                trimmed[..end].trim().to_string(),
                trimmed[end..].trim().to_string(),
            )
        } else if let Some((first, rest)) = trimmed.split_once(char::is_whitespace) {
            (first.trim().to_string(), rest.trim().to_string())
        } else {
            (trimmed.to_string(), String::new())
        }
    };

    // Convert `MsiExec.exe /I{GUID}` -> `/X{GUID}` (true uninstall)
    let exe_lower = exe.to_lowercase();
    if exe_lower.ends_with("msiexec.exe") || exe_lower == "msiexec" {
        if args.starts_with("/I") || args.starts_with("/i") {
            args = format!("/X{}", &args[2..]);
        } else if args.contains(" /I") {
            args = args.replace(" /I", " /X");
        } else if args.contains(" /i") {
            args = args.replace(" /i", " /X");
        }
        if silent_mode && !args.to_lowercase().contains("/q") {
            args.push_str(" /qn /norestart");
        }
    }

    Ok((exe, args))
}

fn is_program_still_registered(program: &InstalledProgram) -> bool {
    if let Some(ref pkg_full) = program.package_full_name {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key_path = format!(
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages\{pkg_full}"
        );
        return hkcu.open_subkey_with_flags(&key_path, KEY_READ).is_ok();
    }

    if let Some(ref reg_key) = program.registry_key {
        let (hive, rest) = if let Some(r) = reg_key.strip_prefix(r"HKLM\") {
            (HKEY_LOCAL_MACHINE, r)
        } else if let Some(r) = reg_key.strip_prefix(r"HKCU\") {
            (HKEY_CURRENT_USER, r)
        } else {
            return false;
        };
        return RegKey::predef(hive)
            .open_subkey_with_flags(rest, KEY_READ)
            .is_ok();
    }

    false
}

// =============================================================================
// TARGETED FORENSIC LEFTOVER HELPERS
// =============================================================================

fn build_target_match_tokens(program: &InstalledProgram, kb: &KnowledgeBase) -> HashSet<String> {
    let mut tokens = HashSet::new();

    let canon_name = canonicalize_name(&program.name);
    if canon_name.len() >= 4 {
        tokens.insert(canon_name.clone());
        let compact: String = canon_name.chars().filter(|c| c.is_alphanumeric()).collect();
        if compact.len() >= 4 {
            tokens.insert(compact);
        }
    }

    if let Some(ref loc) = program.install_location {
        if let Some(leaf) = Path::new(loc).file_name().and_then(|n| n.to_str()) {
            let c = canonicalize_name(leaf);
            if c.len() >= 4 {
                tokens.insert(c.clone());
                let compact: String = c.chars().filter(|ch| ch.is_alphanumeric()).collect();
                if compact.len() >= 4 {
                    tokens.insert(compact);
                }
            }
        }
    }

    // Enrich from our 145-signature Forensic Brain if matched
    for sig in kb.list_signatures() {
        let sig_canon = canonicalize_name(&sig.app_name);
        if sig_canon == canon_name
            || sig
                .active_aliases
                .iter()
                .any(|a| canonicalize_name(a) == canon_name)
        {
            for fname in sig.folder_names {
                let c = canonicalize_name(&fname);
                if c.len() >= 4 {
                    tokens.insert(c);
                }
                let raw = fname.trim().to_lowercase();
                if raw.len() >= 4 {
                    tokens.insert(raw);
                }
            }
        }
    }

    tokens
}

fn is_publisher_exclusive(program: &InstalledProgram, inventory: &ActiveInventory) -> bool {
    let Some(ref pub_name) = program.publisher else {
        return false;
    };
    let pub_canon = canonicalize_name(pub_name);
    if pub_canon.len() < 4 {
        return false;
    }
    // Never treat generic / huge multi-app publishers as exclusive
    const SHARED_VENDORS: &[&str] = &[
        "microsoft",
        "google",
        "adobe",
        "electronic arts",
        "ubisoft",
        "valve",
        "steam",
        "epic games",
        "nvidia",
        "amd",
        "intel",
        "oracle",
        "jetbrains",
        "autodesk",
    ];
    if SHARED_VENDORS.iter().any(|v| pub_canon.contains(v)) {
        return false;
    }
    let self_canon = canonicalize_name(&program.name);
    !inventory.items.iter().any(|item| {
        canonicalize_name(&item.display_name) != self_canon
            && item
                .publisher
                .as_deref()
                .is_some_and(|p| canonicalize_name(p) == pub_canon)
    })
}

fn names_match_cleanly(folder_name: &str, target: &str) -> bool {
    let f_canon = canonicalize_name(folder_name);
    let t_canon = canonicalize_name(target);
    if f_canon.len() < 4 || t_canon.len() < 4 {
        return false;
    }
    f_canon == t_canon || f_canon.replace(' ', "") == t_canon.replace(' ', "")
}

fn matches_target_tokens(candidate: &str, tokens: &HashSet<String>) -> bool {
    let lower = candidate.trim().to_lowercase();
    if tokens.contains(&lower) {
        return true;
    }
    let canon = canonicalize_name(candidate);
    if canon.len() < 4 {
        return false;
    }
    if tokens.contains(&canon) {
        return true;
    }
    let compact: String = canon.chars().filter(|c| c.is_alphanumeric()).collect();
    compact.len() >= 4 && tokens.contains(&compact)
}

fn resolve_targeted_fs_roots() -> Vec<(&'static str, PathBuf, bool)> {
    let mut roots = Vec::new();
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
    if let Ok(prog_data) = std::env::var("ProgramData") {
        roots.push(("ProgramData", PathBuf::from(prog_data), false));
    }
    roots
}

fn push_targeted_folder_finding(
    path: &Path,
    folder_name: &str,
    root_label: &str,
    is_docs: bool,
    program: &InstalledProgram,
    seen_ids: &mut HashSet<String>,
    findings: &mut Vec<ScanFinding>,
) {
    let path_str = path.to_string_lossy().to_string();
    let id = format!("uninst_dir:{}", normalize_windows_path(&path_str));
    if !seen_ids.insert(id.clone()) {
        return;
    }
    let (size_bytes, file_count, has_user_data) = measure_targeted_dir(path);
    let is_saves = (is_docs && file_count > 0)
        || (has_user_data
            && (root_label == r"AppData\Roaming" || program.category == UninstallerCategory::Game));

    findings.push(ScanFinding {
        id,
        category: if is_saves {
            FindingCategory::Saves
        } else {
            FindingCategory::Folder
        },
        name: folder_name.to_string(),
        path: path_str,
        display_subtitle: Some(format!("Leftover from {} ({root_label})", program.name)),
        size_bytes,
        file_count,
        reason: if is_saves {
            format!(
                "User saves/configs left behind by '{}' in {root_label}. Review before deleting.",
                program.name
            )
        } else {
            format!(
                "Residual folder left behind by '{}' in {root_label}.",
                program.name
            )
        },
        confidence_score: if is_saves { 82 } else { 96 },
        confidence_level: if is_saves {
            ConfidenceLevel::Medium
        } else {
            ConfidenceLevel::High
        },
        source_root: root_label.to_string(),
        has_user_data: is_saves,
        last_modified: fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(|t| DateTime::<Utc>::from(t).to_rfc3339()),
        evidence: vec![
            format!("Matched uninstalled software '{}'", program.name),
            format!("Location: {root_label}"),
        ],
        identified_app: Some(program.name.clone()),
        identified_vendor: program.publisher.clone(),
        app_category: Some(if is_saves {
            "Saves & Configs".to_string()
        } else {
            "Post-Uninstall Leftover".to_string()
        }),
        knowledge_note: Some(format!("Data folder created by {}.", program.name)),
        content_tags: if is_saves {
            vec!["Saves / Settings".to_string()]
        } else {
            Vec::new()
        },
    });
}

fn scan_targeted_registry_leftovers(
    program: &InstalledProgram,
    tokens: &HashSet<String>,
    publisher_exclusive: bool,
    inventory: &ActiveInventory,
    whitelist: &SystemWhitelist,
    seen_ids: &mut HashSet<String>,
    findings: &mut Vec<ScanFinding>,
) {
    const ROOTS: &[(HKEY, &str, &str)] = &[
        (HKEY_CURRENT_USER, "HKCU", "Software"),
        (HKEY_LOCAL_MACHINE, "HKLM", "SOFTWARE"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node"),
    ];

    for &(hive, hive_label, base) in ROOTS {
        let root = RegKey::predef(hive);
        let Ok(soft_key) = root.open_subkey_with_flags(base, KEY_READ) else {
            continue;
        };

        for vendor in soft_key.enum_keys().flatten() {
            if whitelist.check_folder_name(&vendor) != WhitelistDecision::Allowed {
                continue;
            }
            let matches_app = matches_target_tokens(&vendor, tokens);
            let matches_pub = program
                .publisher
                .as_deref()
                .is_some_and(|p| names_match_cleanly(&vendor, p));

            if (matches_app || (matches_pub && publisher_exclusive))
                && inventory.match_candidate(&vendor, None) == InventoryMatch::Unmatched
            {
                let full_path = format!(r"{hive_label}\{base}\{vendor}");
                let id = format!("reg:{}", full_path.to_lowercase());
                if seen_ids.insert(id.clone()) {
                    findings.push(ScanFinding {
                        id,
                        category: FindingCategory::Registry,
                        name: vendor.clone(),
                        path: full_path.clone(),
                        display_subtitle: Some(format!(
                            "Registry leftover from {} ({hive_label}\\{base})",
                            program.name
                        )),
                        size_bytes: 0,
                        file_count: 1,
                        reason: format!(
                            "Residual Windows Registry key left behind by '{}'.",
                            program.name
                        ),
                        confidence_score: 96,
                        confidence_level: ConfidenceLevel::High,
                        source_root: format!(r"{hive_label}\{base}"),
                        has_user_data: false,
                        last_modified: None,
                        evidence: vec![format!("Registry key: {full_path}")],
                        identified_app: Some(program.name.clone()),
                        identified_vendor: program.publisher.clone(),
                        app_category: Some("Registry Leftover".to_string()),
                        knowledge_note: Some(format!(
                            "Configuration key left behind after uninstalling {}.",
                            program.name
                        )),
                        content_tags: Vec::new(),
                    });
                }
            } else if matches_pub {
                if let Ok(vkey) = soft_key.open_subkey_with_flags(&vendor, KEY_READ) {
                    for sub in vkey.enum_keys().flatten() {
                        if matches_target_tokens(&sub, tokens) {
                            let full_path = format!(r"{hive_label}\{base}\{vendor}\{sub}");
                            let id = format!("reg:{}", full_path.to_lowercase());
                            if seen_ids.insert(id.clone()) {
                                findings.push(ScanFinding {
                                    id,
                                    category: FindingCategory::Registry,
                                    name: format!("{vendor}\\{sub}"),
                                    path: full_path.clone(),
                                    display_subtitle: Some(format!(
                                        "Registry leftover from {}",
                                        program.name
                                    )),
                                    size_bytes: 0,
                                    file_count: 1,
                                    reason: format!(
                                        "Residual subkey left behind by '{}'.",
                                        program.name
                                    ),
                                    confidence_score: 96,
                                    confidence_level: ConfidenceLevel::High,
                                    source_root: format!(r"{hive_label}\{base}"),
                                    has_user_data: false,
                                    last_modified: None,
                                    evidence: vec![format!("Registry key: {full_path}")],
                                    identified_app: Some(program.name.clone()),
                                    identified_vendor: program.publisher.clone(),
                                    app_category: Some("Registry Leftover".to_string()),
                                    knowledge_note: None,
                                    content_tags: Vec::new(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Marks programs lacking a Registry `EstimatedSize` that point to a safe, dedicated,
/// non-shared install directory so the UI can render immediately and stream their disk
/// sizes asynchronously in the background.
fn mark_measurable_programs(programs: &mut [InstalledProgram]) {
    let mut loc_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut all_locs: Vec<String> = Vec::new();

    for p in programs.iter() {
        if let Some(ref loc) = p.install_location {
            let norm = normalize_windows_path(loc);
            if !norm.is_empty() {
                *loc_counts.entry(norm.clone()).or_insert(0) += 1;
                all_locs.push(norm);
            }
        }
    }

    for prog in programs.iter_mut() {
        if prog.estimated_size_bytes > 0 {
            prog.needs_size_scan = false;
            continue;
        }
        let Some(ref loc) = prog.install_location else {
            prog.needs_size_scan = false;
            continue;
        };
        let norm = normalize_windows_path(loc);
        if loc_counts.get(&norm).copied().unwrap_or(0) > 1 {
            prog.needs_size_scan = false;
            continue;
        }
        let path = Path::new(loc);
        if !is_safe_dedicated_install_dir(path) {
            prog.needs_size_scan = false;
            continue;
        }
        let prefix = format!(r"{norm}\");
        if all_locs
            .iter()
            .any(|other| other != &norm && other.starts_with(&prefix))
        {
            prog.needs_size_scan = false;
            continue;
        }
        prog.needs_size_scan = true;
    }
}

/// Measures on-disk folder sizes in parallel and invokes `on_update` immediately as each
/// program completes, so UI spinners resolve one by one without blocking initial render.
pub fn measure_program_sizes_streaming<F>(targets: Vec<ProgramSizeTarget>, on_update: F)
where
    F: Fn(ProgramSizeUpdateEvent) + Sync + Send,
{
    targets.into_par_iter().for_each(|target| {
        let path = Path::new(&target.install_location);
        let size_bytes = if is_safe_dedicated_install_dir(path) {
            measure_program_dir_fast(path)
        } else {
            0
        };
        on_update(ProgramSizeUpdateEvent {
            id: target.id,
            size_bytes,
        });
    });
}

fn is_safe_dedicated_install_dir(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    let norm = normalize_windows_path(&path.to_string_lossy());
    // Must be deeper than a drive root (e.g. `c:\foo` has 1 backslash, require at least `c:\foo\bar`
    // unless it's clearly not a generic container).
    let segments: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return false;
    }
    let leaf = segments.last().copied().unwrap_or_default();
    const SHARED_CONTAINERS: &[&str] = &[
        "windows",
        "system32",
        "syswow64",
        "program files",
        "program files (x86)",
        "common files",
        "programdata",
        "users",
        "appdata",
        "local",
        "roaming",
        "locallow",
        "temp",
        "desktop",
        "documents",
        "downloads",
        "games",
        "juegos",
        "programas",
        "programs",
        "tools",
        "steamlibrary",
        "steamapps",
        "common",
        "windowsapps",
        "riot games",
        "epic games",
        "microsoft",
        "bin",
    ];
    if SHARED_CONTAINERS.contains(&leaf) {
        return false;
    }
    // Never measure `C:\Users\<username>` directly
    if segments.len() == 3 && segments[1] == "users" {
        return false;
    }
    true
}

fn measure_program_dir_fast(dir: &Path) -> u64 {
    const MAX_FILES_PER_PROGRAM: usize = 60_000;
    const PER_PROGRAM_BUDGET: Duration = Duration::from_millis(2_000);
    let started = Instant::now();
    let mut size_bytes = 0u64;
    let mut files_seen = 0usize;

    for entry in WalkDir::new(dir)
        .parallelism(jwalk::Parallelism::Serial)
        .follow_links(false)
        .skip_hidden(false)
        .max_depth(10)
        .into_iter()
        .flatten()
    {
        if entry.depth() == 0 || !entry.file_type().is_file() {
            continue;
        }
        files_seen += 1;
        if files_seen > MAX_FILES_PER_PROGRAM {
            break;
        }
        if (files_seen & 255) == 0 && started.elapsed() >= PER_PROGRAM_BUDGET {
            break;
        }
        if let Ok(meta) = entry.metadata() {
            size_bytes = size_bytes.saturating_add(meta.len());
        }
    }

    size_bytes
}

// =============================================================================
// NATIVE APP & GAME ICON EXTRACTION (Win32 HICON + Steam Cache + Appx Manifest)
// =============================================================================

/// Extracts real high-DPI icons in parallel for all installed programs and streams
/// them in small batches (`8` icons per emit) so the UI renders smoothly with minimal
/// re-renders and zero startup blocking.
pub fn extract_program_icons_streaming<F>(targets: Vec<ProgramIconTarget>, on_batch: F)
where
    F: Fn(ProgramIconBatchEvent) + Sync + Send,
{
    const BATCH_SIZE: usize = 8;
    let steam_root = detect_steam_root();
    let buffer: Mutex<Vec<ProgramIconUpdate>> = Mutex::new(Vec::with_capacity(BATCH_SIZE));

    targets.into_par_iter().for_each(|target| {
        if let Some(icon_data_url) = resolve_program_icon_data_url(&target, steam_root.as_deref()) {
            let update = ProgramIconUpdate {
                id: target.id,
                icon_data_url,
            };
            let flush = {
                let Ok(mut guard) = buffer.lock() else {
                    return;
                };
                guard.push(update);
                if guard.len() >= BATCH_SIZE {
                    Some(std::mem::take(&mut *guard))
                } else {
                    None
                }
            };
            if let Some(updates) = flush {
                on_batch(ProgramIconBatchEvent { updates });
            }
        }
    });

    if let Ok(updates) = buffer.into_inner() {
        if !updates.is_empty() {
            on_batch(ProgramIconBatchEvent { updates });
        }
    }
}

fn resolve_program_icon_data_url(
    target: &ProgramIconTarget,
    steam_root: Option<&Path>,
) -> Option<String> {
    // 1. Direct DisplayIcon / LaunchExecutable path
    if let Some(ref raw_icon) = target.icon_source {
        if let Some((path_str, idx)) = parse_icon_location(raw_icon) {
            let expanded = expand_common_env_vars(&path_str);
            if let Some(url) = extract_icon_from_path(&expanded, idx) {
                return Some(url);
            }
        }
    }

    // 2. Steam librarycache icon for Steam games
    if let (Some(app_id), Some(root)) = (target.steam_app_id.as_deref(), steam_root) {
        if let Some(url) = resolve_steam_cache_icon(root, app_id) {
            return Some(url);
        }
    }

    // 3. Microsoft Store / Appx manifest PNG logo
    if target.source == UninstallerSource::Appx {
        if let Some(ref loc) = target.install_location {
            if let Some(url) = resolve_appx_manifest_logo(Path::new(loc)) {
                return Some(url);
            }
        }
    }

    // 4. Primary executable inside InstallLocation
    if let Some(ref loc) = target.install_location {
        let dir = Path::new(loc);
        if is_safe_dedicated_install_dir(dir) {
            if let Some(url) = resolve_icon_from_install_dir(dir, &target.name) {
                return Some(url);
            }
        }
    }

    // 5. Fallback: non-MSI executable from UninstallString
    if let Some(ref raw_cmd) = target.uninstall_command {
        if let Ok((exe, _)) = parse_uninstall_command(raw_cmd, false) {
            let lower = exe.to_lowercase();
            if !lower.contains("msiexec") && !lower.contains("rundll32") {
                let expanded = expand_common_env_vars(&exe);
                if let Some(url) = extract_icon_from_path(&expanded, 0) {
                    return Some(url);
                }
            }
        }
    }

    None
}

fn parse_icon_location(raw: &str) -> Option<(String, i32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Split optional trailing `,index` (e.g. `"C:\App\app.exe",0` or `C:\App\app.exe,-101`)
    let (path_part, index) = if let Some(comma) = trimmed.rfind(',') {
        let maybe_idx = trimmed[comma + 1..].trim().trim_matches('"');
        if let Ok(parsed) = maybe_idx.parse::<i32>() {
            (&trimmed[..comma], parsed)
        } else {
            (trimmed, 0)
        }
    } else {
        (trimmed, 0)
    };

    let clean_path = path_part.trim().trim_matches('"').trim();
    if clean_path.is_empty() {
        return None;
    }
    Some((clean_path.to_string(), index))
}

fn expand_common_env_vars(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let mut out = input.to_string();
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
        let token = format!("%{var}%");
        if out
            .to_ascii_lowercase()
            .contains(&token.to_ascii_lowercase())
        {
            if let Ok(val) = std::env::var(var) {
                let lower_out = out.to_ascii_lowercase();
                let lower_tok = token.to_ascii_lowercase();
                if let Some(pos) = lower_out.find(&lower_tok) {
                    out.replace_range(pos..pos + token.len(), &val);
                }
            }
        }
    }
    out
}

fn extract_icon_from_path(path_str: &str, icon_index: i32) -> Option<String> {
    let p = Path::new(path_str);
    if !p.is_file() {
        return None;
    }
    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "webp" => encode_image_file_as_data_url(p, &ext),
        // Allow `.ico`, `.exe`, `.dll`, and extensionless/custom MSI cached icon files
        // under `C:\Windows\Installer\{GUID}\*` (which are ICO/PE binaries).
        _ => {
            let (w, h, rgba) = native_win32::extract_icon_rgba_from_file(path_str, icon_index, 48)?;
            encode_rgba_to_png_data_url(w, h, &rgba)
        }
    }
}

fn encode_image_file_as_data_url(path: &Path, ext: &str) -> Option<String> {
    const MAX_ICON_FILE_BYTES: u64 = 320 * 1024;
    let meta = fs::metadata(path).ok()?;
    if meta.len() == 0 || meta.len() > MAX_ICON_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let mime = match ext {
        "png" => "image/png",
        "webp" => "image/webp",
        _ => "image/jpeg",
    };
    let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    Some(format!("data:{mime};base64,{b64}"))
}

fn encode_rgba_to_png_data_url(w: u32, h: u32, rgba: &[u8]) -> Option<String> {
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

fn resolve_steam_cache_icon(steam_root: &Path, app_id: &str) -> Option<String> {
    let cache_dir = steam_root.join("appcache").join("librarycache");
    // Classic Steam icon location: `<appId>_icon.jpg`
    let classic = cache_dir.join(format!("{app_id}_icon.jpg"));
    if classic.is_file() {
        if let Some(url) = encode_image_file_as_data_url(&classic, "jpg") {
            return Some(url);
        }
    }

    // Modern Steam librarycache layout: `librarycache\<appId>\<40-char-sha1>.jpg` (small square icon)
    let app_cache = cache_dir.join(app_id);
    if let Ok(entries) = fs::read_dir(&app_cache) {
        let mut best_sha_jpg: Option<(u64, PathBuf)> = None;
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            if !ext.eq_ignore_ascii_case("jpg") && !ext.eq_ignore_ascii_case("jpeg") {
                continue;
            }
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            // Steam's hashed square icons are 40-char hex strings and typically 1 KB..45 KB
            if stem.len() == 40 && stem.bytes().all(|b| b.is_ascii_hexdigit()) {
                if let Ok(meta) = entry.metadata() {
                    let len = meta.len();
                    if len > 200
                        && len <= 50 * 1024
                        && best_sha_jpg
                            .as_ref()
                            .is_none_or(|(best_len, _)| len < *best_len)
                    {
                        best_sha_jpg = Some((len, p));
                    }
                }
            }
        }
        if let Some((_, best_path)) = best_sha_jpg {
            if let Some(url) = encode_image_file_as_data_url(&best_path, "jpg") {
                return Some(url);
            }
        }
    }

    None
}

fn resolve_appx_manifest_logo(pkg_root: &Path) -> Option<String> {
    let manifest_path = pkg_root.join("AppxManifest.xml");
    let xml = fs::read_to_string(&manifest_path).ok()?;

    // Look for Square44x44Logo, Square150x150Logo, or <Logo>...</Logo>
    let mut rel_candidates: Vec<String> = Vec::new();
    for attr in ["Square44x44Logo=\"", "Square150x150Logo=\""] {
        if let Some(start) = xml.find(attr) {
            let rest = &xml[start + attr.len()..];
            if let Some(end) = rest.find('"') {
                let val = rest[..end].trim();
                if !val.is_empty() {
                    rel_candidates.push(val.to_string());
                }
            }
        }
    }
    if let Some(start) = xml.find("<Logo>") {
        let rest = &xml[start + "<Logo>".len()..];
        if let Some(end) = rest.find("</Logo>") {
            let val = rest[..end].trim();
            if !val.is_empty() {
                rel_candidates.push(val.to_string());
            }
        }
    }

    for rel in rel_candidates {
        let base_path = pkg_root.join(rel.replace('/', "\\"));
        if base_path.is_file() {
            let ext = base_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("png")
                .to_ascii_lowercase();
            if let Some(url) = encode_image_file_as_data_url(&base_path, &ext) {
                return Some(url);
            }
        }

        // Resolve Windows MRT scale/targetsize qualifiers (e.g. Logo.scale-200.png)
        let Some(parent) = base_path.parent() else {
            continue;
        };
        let Some(stem) = base_path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let ext = base_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("png");

        for suffix in [
            "targetsize-48",
            "targetsize-48_altform-unplated",
            "targetsize-32",
            "scale-200",
            "scale-150",
            "scale-125",
            "scale-100",
        ] {
            let candidate = parent.join(format!("{stem}.{suffix}.{ext}"));
            if candidate.is_file() {
                if let Some(url) =
                    encode_image_file_as_data_url(&candidate, &ext.to_ascii_lowercase())
                {
                    return Some(url);
                }
            }
        }

        // Fallback: first matching qualified PNG in the same assets folder
        let prefix = format!("{}.", stem.to_ascii_lowercase());
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if fname.starts_with(&prefix)
                    && fname.ends_with(".png")
                    && !fname.contains("contrast-white")
                    && !fname.contains("contrast-black")
                {
                    if let Some(url) = encode_image_file_as_data_url(&p, "png") {
                        return Some(url);
                    }
                }
            }
        }
    }

    None
}

fn resolve_icon_from_install_dir(dir: &Path, program_name: &str) -> Option<String> {
    const IGNORED_PREFIXES: &[&str] = &[
        "unins",
        "uninstall",
        "crash",
        "vc_redist",
        "vcredist",
        "dxsetup",
        "ue4prereq",
        "ueprereq",
        "easyanticheat",
        "battleye",
        "beservice",
        "setup",
        "updater",
        "update",
        "helper",
        "cef",
        "createdump",
        "unitycrashhandler",
    ];

    let name_canon = canonicalize_name(program_name);
    let name_tokens: Vec<&str> = name_canon
        .split_whitespace()
        .filter(|t| t.len() >= 3)
        .collect();

    let mut candidates: Vec<(i64, PathBuf)> = Vec::new();
    let mut visited = 0usize;

    for entry in WalkDir::new(dir)
        .parallelism(jwalk::Parallelism::Serial)
        .follow_links(false)
        .max_depth(3)
        .into_iter()
        .flatten()
    {
        visited += 1;
        if visited > 1_200 {
            break;
        }
        if entry.depth() == 0 || !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if !path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if stem.is_empty() || IGNORED_PREFIXES.iter().any(|p| stem.starts_with(p)) {
            continue;
        }

        let file_size = entry.metadata().map(|m| m.len()).unwrap_or(0) as i64;
        let mut score: i64 = (file_size / 65_536).min(500);
        // Prefer shallower executables
        score -= (entry.depth() as i64) * 60;
        // Strong boost if exe stem matches program name
        if name_tokens.iter().any(|t| stem.contains(t)) {
            score += 400;
        }
        candidates.push((score, path));
    }

    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, exe_path) in candidates.into_iter().take(3) {
        if let Some(url) = extract_icon_from_path(&exe_path.to_string_lossy(), 0) {
            return Some(url);
        }
    }

    None
}

fn measure_targeted_dir(dir: &Path) -> (u64, usize, bool) {
    let mut size_bytes = 0u64;
    let mut file_count = 0usize;
    let mut has_user_data = false;

    for entry in WalkDir::new(dir)
        .parallelism(jwalk::Parallelism::Serial)
        .follow_links(false)
        .skip_hidden(false)
        .max_depth(8)
        .into_iter()
        .flatten()
    {
        if entry.depth() == 0 || !entry.file_type().is_file() {
            continue;
        }
        file_count += 1;
        if let Ok(meta) = entry.metadata() {
            size_bytes = size_bytes.saturating_add(meta.len());
        }
        if !has_user_data {
            if let Some(ext) = entry.path().extension().and_then(|e| e.to_str()) {
                let lower = ext.to_lowercase();
                if SAVE_AND_CONFIG_EXTENSIONS.contains(&lower.as_str()) {
                    has_user_data = true;
                }
            }
        }
    }

    (size_bytes, file_count, has_user_data)
}

fn is_dir_locked_or_denied(dir: &Path) -> bool {
    fs::OpenOptions::new()
        .access_mode(DELETE_ACCESS)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .is_err()
}

fn format_install_date(raw: &str) -> Option<String> {
    let clean: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if clean.len() == 8 {
        Some(format!(
            "{}-{}-{}",
            &clean[0..4],
            &clean[4..6],
            &clean[6..8]
        ))
    } else {
        None
    }
}

fn infer_safe_install_dir_from_cmd(raw_cmd: &str) -> Option<String> {
    let (exe, _) = parse_uninstall_command(raw_cmd, false).ok()?;
    let exe_path = Path::new(&exe);
    if !exe_path.is_absolute() {
        return None;
    }
    let parent = exe_path.parent()?;
    if !parent.is_dir() {
        return None;
    }
    let wl = SystemWhitelist::new();
    if wl.check_path(parent) != WhitelistDecision::Allowed {
        return None;
    }
    Some(parent.to_string_lossy().to_string())
}

fn looks_like_game(name: &str, publisher: Option<&str>, install_loc: Option<&str>) -> bool {
    let loc_l = install_loc.unwrap_or_default().to_lowercase();
    if loc_l.contains(r"\steamapps\common\")
        || loc_l.contains(r"\epic games\")
        || loc_l.contains(r"\riot games\")
        || loc_l.contains(r"\ubisoft game launcher\games\")
        || loc_l.contains(r"\ea games\")
        || loc_l.contains(r"\xboxgames\")
        || loc_l.contains(r"\gog galaxy\games\")
    {
        return true;
    }
    let pub_l = publisher.unwrap_or_default().to_lowercase();
    let name_l = name.to_lowercase();
    const GAME_PUBLISHERS: &[&str] = &[
        "riot games",
        "electronic arts",
        "ubisoft",
        "activision",
        "blizzard",
        "rockstar games",
        "cd projekt",
        "bethesda",
        "capcom",
        "bandai namco",
        "square enix",
        "fromsoftware",
        "mojang",
    ];
    GAME_PUBLISHERS.iter().any(|p| pub_l.contains(p))
        && !name_l.contains("launcher")
        && !name_l.contains("client")
        && !name_l.contains("connect")
        && !name_l.contains("app")
        && !name_l.contains("vanguard")
        && !name_l.contains("anti-cheat")
        && !name_l.contains("anticheat")
        && !name_l.contains("sdk")
        && !name_l.contains("social club")
        && !name_l.contains("redistributable")
        && !name_l.contains("overlay")
        && !name_l.contains("service")
}

fn looks_like_appx_guid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && s.bytes()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

fn prettify_appx_name(raw_pkg: &str) -> String {
    let tail = raw_pkg.rsplit('.').next().unwrap_or(raw_pkg);
    let mut out = String::new();
    for (i, ch) in tail.chars().enumerate() {
        if i > 0 && ch.is_uppercase() {
            out.push(' ');
        }
        out.push(ch);
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_unquoted_and_msi_uninstall_commands() {
        let (exe1, args1) =
            parse_uninstall_command(r#""C:\Program Files\My App\unins000.exe" /SILENT"#, false)
                .unwrap_or_default();
        assert_eq!(exe1, r"C:\Program Files\My App\unins000.exe");
        assert_eq!(args1, "/SILENT");

        let (exe2, args2) =
            parse_uninstall_command(r"C:\Program Files (x86)\Cool Tool\uninstall.exe /S", false)
                .unwrap_or_default();
        assert_eq!(exe2, r"C:\Program Files (x86)\Cool Tool\uninstall.exe");
        assert_eq!(args2, "/S");

        let (exe3, args3) =
            parse_uninstall_command("MsiExec.exe /I{12345678-ABCD-1234-ABCD-1234567890AB}", true)
                .unwrap_or_default();
        assert_eq!(exe3, "MsiExec.exe");
        assert_eq!(
            args3,
            "/X{12345678-ABCD-1234-ABCD-1234567890AB} /qn /norestart"
        );
    }

    #[test]
    fn formats_yyyymmdd_install_dates_cleanly() {
        assert_eq!(
            format_install_date("20261128").as_deref(),
            Some("2026-11-28")
        );
        assert_eq!(format_install_date("invalid"), None);
    }

    #[test]
    fn live_inventory_respects_protections_and_counts() {
        let report = list_installed_programs();
        assert_eq!(
            report.total_programs,
            report.apps_count + report.games_count + report.bloat_count
        );
        assert!(
            report.total_programs > 0,
            "expected installed programs on Windows host"
        );
        assert!(
            !report
                .programs
                .iter()
                .any(|p| p.name.to_ascii_lowercase().contains("ghostsweep")),
            "GhostSweep must never list itself as uninstallable"
        );
        assert!(
            !report.programs.iter().any(|p| p
                .package_full_name
                .as_deref()
                .map(|s| s.to_ascii_lowercase().starts_with("microsoft.windowsstore"))
                .unwrap_or(false)),
            "Microsoft Store core Appx must stay protected"
        );
        println!(
            "[Uninstaller Live] total={} apps={} games={} bloat={} est_gb={:.2} duration_ms={}",
            report.total_programs,
            report.apps_count,
            report.games_count,
            report.bloat_count,
            report.total_size_bytes as f64 / 1_073_741_824.0,
            report.duration_ms
        );
        for b in report
            .programs
            .iter()
            .filter(|p| p.category == UninstallerCategory::WindowsBloat)
        {
            println!(
                "  [WindowsApp] {} | pub={:?} | date={:?} | scanSize={} | pkg={:?}",
                b.name, b.publisher, b.install_date, b.needs_size_scan, b.package_full_name
            );
        }
        for g in report
            .programs
            .iter()
            .filter(|p| p.category == UninstallerCategory::Game)
        {
            println!(
                "  [Game] {} ({:?}) {:.2} GB loc={:?}",
                g.name,
                g.source,
                g.estimated_size_bytes as f64 / 1_073_741_824.0,
                g.install_location
            );
        }

        // Verify live native icon extraction succeeds rapidly across real Windows apps & games
        let icon_started = Instant::now();
        let targets: Vec<ProgramIconTarget> = report
            .programs
            .iter()
            .map(|p| ProgramIconTarget {
                id: p.id.clone(),
                name: p.name.clone(),
                source: p.source,
                icon_source: p.icon_source.clone(),
                install_location: p.install_location.clone(),
                uninstall_command: p.uninstall_command.clone(),
                steam_app_id: p.steam_app_id.clone(),
            })
            .collect();
        let extracted = Mutex::new(Vec::<String>::new());
        extract_program_icons_streaming(targets, |batch| {
            if let Ok(mut list) = extracted.lock() {
                list.extend(batch.updates.into_iter().map(|u| u.id));
            }
        });
        let extracted_ids = extracted.lock().map(|l| l.clone()).unwrap_or_default();
        let has_davinci = report
            .programs
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case("DaVinci Resolve"))
            .map(|p| extracted_ids.iter().any(|id| id == &p.id));
        println!(
            "[Uninstaller Icons Live] extracted={}/{} davinci_icon={:?} duration_ms={}",
            extracted_ids.len(),
            report.total_programs,
            has_davinci,
            icon_started.elapsed().as_millis()
        );
        assert!(
            extracted_ids.len() > 10,
            "expected native Win32/Steam/Appx extractor to resolve real app icons"
        );
        if let Some(found_dv) = has_davinci {
            assert!(
                found_dv,
                "expected DaVinci Resolve MSI icon to be extracted"
            );
        }
    }
}
