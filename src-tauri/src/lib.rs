pub mod audit;
pub mod cleaner;
pub mod crashes;
pub mod dependencies;
pub mod disks;
pub mod error;
pub mod exclusions;
pub mod hardware;
pub mod inventory;
pub mod knowledge_base;
pub mod models;
pub mod native_win32;
pub mod ntfs_mft;
pub mod scanner;
pub mod startup;
pub mod storage;
pub mod uninstaller;
pub mod updater;
pub mod upscaler;
pub mod whitelist;

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager};

use crate::error::{validate_safe_existing_path, AppError};
use crate::inventory::ActiveInventory;
use crate::knowledge_base::AppSignature;
use crate::models::{
    AuditFixResult, AuditReport, CleanupReport, CleanupTarget, ComponentDependencyInfo,
    CrashReport, DiskBenchmarkReport, DiskHealthReport, DismAnalysisReport, FindingCategory,
    FolderInspection, HardwareInspectorReport, InstalledProgram, InventoryMatch, InventorySummary,
    LargeFileDeleteResult, LargeFileIconTarget, LargeFileScanReport, ProgramIconTarget,
    ProgramSizeTarget, RecycleBinInfo, ScanReport, StartupReport, StartupToggleResult,
    StorageDriveInfo, SystemPreferences, UninstallExecutionResult, UninstallerInventoryReport,
    UpdateCheckResult, UpscalerActionResult, UpscalerReport, UserExclusion, WhitelistDecision,
};
use crate::whitelist::SystemWhitelist;
use winreg::enums::HKEY_CURRENT_USER;
use winreg::RegKey;

fn resolve_language_from_locale(locale: &str) -> &'static str {
    let trimmed = locale.trim().to_ascii_lowercase();
    if trimmed == "es" || trimmed.starts_with("es-") || trimmed.starts_with("es_") {
        "es"
    } else {
        "en"
    }
}

/// Reads Windows' current App Theme (`AppsUseLightTheme`) and display language directly from HKCU.
#[tauri::command]
fn get_system_preferences() -> SystemPreferences {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    // 1. Windows App Theme: 1 = Light, 0 = Dark (default Dark if unset)
    let theme = hkcu
        .open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize")
        .ok()
        .and_then(|key| key.get_value::<u32, _>("AppsUseLightTheme").ok())
        .map(|val| if val == 1 { "light" } else { "dark" })
        .unwrap_or("dark")
        .to_string();

    // 2. Windows UI Language: PreferredUILanguages -> MuiCached -> LocaleName
    let detected_locale = hkcu
        .open_subkey("Control Panel\\Desktop")
        .ok()
        .and_then(|key| key.get_value::<Vec<String>, _>("PreferredUILanguages").ok())
        .and_then(|list| list.into_iter().find(|s| !s.trim().is_empty()))
        .or_else(|| {
            hkcu.open_subkey("Control Panel\\Desktop\\MuiCached")
                .ok()
                .and_then(|key| {
                    key.get_value::<Vec<String>, _>("MachinePreferredUILanguages")
                        .ok()
                })
                .and_then(|list| list.into_iter().find(|s| !s.trim().is_empty()))
        })
        .or_else(|| {
            hkcu.open_subkey("Control Panel\\International")
                .ok()
                .and_then(|key| key.get_value::<String, _>("LocaleName").ok())
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "en-US".to_string());

    let language = resolve_language_from_locale(&detected_locale).to_string();

    SystemPreferences { theme, language }
}

#[tauri::command]
fn health_check() -> &'static str {
    "GhostSweep forensic engine ready (read-only mode)"
}

/// Builds the live Windows active inventory in read-only mode and returns summary metrics.
#[tauri::command]
async fn get_active_inventory_summary() -> Result<InventorySummary, AppError> {
    tauri::async_runtime::spawn_blocking(|| ActiveInventory::build_live().summary)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

#[tauri::command]
fn get_brain_signature_count() -> usize {
    knowledge_base::KnowledgeBase::load().signature_count()
}

#[tauri::command]
fn list_brain_signatures() -> Vec<AppSignature> {
    knowledge_base::KnowledgeBase::load().list_signatures()
}

/// Evaluates whether a path is protected by the static OS/vendor whitelist.
#[tauri::command]
fn check_path_protection(path: String) -> WhitelistDecision {
    let wl = SystemWhitelist::new();
    wl.check_path(&PathBuf::from(path))
}

/// Evaluates a candidate folder name and optional path against the live inventory & whitelist.
#[tauri::command]
async fn evaluate_candidate(
    folder_name: String,
    full_path: Option<String>,
) -> Result<InventoryMatch, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        let inventory = ActiveInventory::build_live();
        let path_buf = full_path.map(PathBuf::from);
        inventory.match_candidate(&folder_name, path_buf.as_deref())
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Runs a complete, strictly read-only deep forensic scan and emits real-time
/// `scan-progress` events to the frontend.
#[tauri::command]
async fn run_deep_scan(app: AppHandle) -> Result<ScanReport, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        scanner::run_deep_scan(|progress| {
            let _ = app.emit("scan-progress", progress);
        })
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Inspects the files and subfolders inside a candidate folder (strictly read-only).
#[tauri::command]
async fn inspect_folder(path: String) -> Result<FolderInspection, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        scanner::inspector::inspect_folder(&PathBuf::from(path))
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Opens a folder directly in Windows Explorer, or highlights the folder/file inside
/// its parent directory when `reveal` is true (strictly read-only, path-validated).
#[tauri::command]
fn open_in_explorer(path: String, reveal: Option<bool>) -> Result<(), AppError> {
    let canonical = validate_safe_existing_path(&path)?;
    let display_path = canonical.to_string_lossy().to_string();
    let should_reveal = reveal.unwrap_or(false) || canonical.is_file();

    let mut cmd = Command::new("explorer.exe");
    if should_reveal {
        cmd.raw_arg(format!("/select,\"{}\"", display_path));
    } else {
        cmd.arg(&display_path);
    }

    cmd.spawn()
        .map_err(|e| AppError::ExplorerLaunch(e.to_string()))?;

    Ok(())
}

/// Executes safe reversible cleanup: files/folders -> Recycle Bin (`trash`),
/// registry/firewall -> mandatory `.reg` backup FIRST, then removal.
#[tauri::command]
async fn execute_safe_cleanup(targets: Vec<CleanupTarget>) -> Result<CleanupReport, AppError> {
    tauri::async_runtime::spawn_blocking(move || cleaner::execute_safe_cleanup(targets))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Lists all past cleanup sessions and their `.reg` backups (read-only).
#[tauri::command]
async fn list_cleanup_sessions() -> Result<Vec<CleanupReport>, AppError> {
    tauri::async_runtime::spawn_blocking(cleaner::list_cleanup_sessions)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Ensures and returns the root folder where GhostSweep stores `.reg` backups.
#[tauri::command]
fn get_backups_directory() -> Result<String, AppError> {
    let dir = cleaner::backups_root_dir()?;
    std::fs::create_dir_all(&dir)?;
    Ok(dir.to_string_lossy().to_string())
}

/// Runs a read-only, evidence-backed PC gaming & stability System Audit.
#[tauri::command]
async fn run_system_audit() -> Result<AuditReport, AppError> {
    tauri::async_runtime::spawn_blocking(audit::run_system_audit)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Applies a single reversible System Audit auto-fix and returns the refreshed report.
#[tauri::command]
async fn apply_audit_fix(check_id: String) -> Result<AuditFixResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || audit::apply_audit_fix(&check_id))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Applies all currently NeedsAttention + AutoFix checks in one batch.
#[tauri::command]
async fn apply_all_auto_fixes() -> Result<AuditReport, AppError> {
    tauri::async_runtime::spawn_blocking(audit::apply_all_auto_fixes)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Reverts a previously applied System Audit fix back to its exact saved prior state.
#[tauri::command]
async fn revert_audit_fix(check_id: String) -> Result<AuditFixResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || audit::revert_audit_fix(&check_id))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Opens an allowlisted official Windows Settings URI (Display, Core Isolation, Virtual Memory).
#[tauri::command]
fn open_windows_uri(uri: String) -> Result<(), AppError> {
    audit::open_windows_uri(&uri)
}

/// Runs read-only `dism /online /cleanup-image /analyzecomponentstore` on demand.
#[tauri::command]
async fn analyze_component_store() -> Result<DismAnalysisReport, AppError> {
    tauri::async_runtime::spawn_blocking(audit::analyze_component_store)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Runs `dism /online /cleanup-image /startcomponentcleanup` and refreshes WinSxS telemetry.
#[tauri::command]
async fn run_component_store_cleanup() -> Result<DismAnalysisReport, AppError> {
    tauri::async_runtime::spawn_blocking(audit::run_component_store_cleanup)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Lists all persistent user-ignored exclusions ("Ignore permanently").
#[tauri::command]
fn list_exclusions() -> Vec<UserExclusion> {
    exclusions::list_exclusions()
}

/// Adds a finding path/key to the persistent user exclusion list.
#[tauri::command]
fn add_exclusion(
    path: String,
    name: String,
    category: FindingCategory,
) -> Result<Vec<UserExclusion>, AppError> {
    exclusions::add_exclusion(path, name, category)
}

/// Removes an exclusion entry by id.
#[tauri::command]
fn remove_exclusion(id: String) -> Result<Vec<UserExclusion>, AppError> {
    exclusions::remove_exclusion(&id)
}

/// Queries the real Windows Recycle Bin total size and item count across all local drives.
#[tauri::command]
async fn get_recycle_bin_info() -> Result<RecycleBinInfo, AppError> {
    tauri::async_runtime::spawn_blocking(cleaner::get_recycle_bin_info)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Permanently empties the Windows Recycle Bin (called only after explicit user confirmation).
#[tauri::command]
async fn empty_recycle_bin() -> Result<RecycleBinInfo, AppError> {
    tauri::async_runtime::spawn_blocking(cleaner::empty_recycle_bin)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Lists all uninstallable Win32 programs, Steam/Epic games, and removable Windows Store apps.
#[tauri::command]
async fn list_installed_programs() -> Result<UninstallerInventoryReport, AppError> {
    tauri::async_runtime::spawn_blocking(uninstaller::list_installed_programs)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Runs the software's official uninstaller (Win32 / MSI / Steam / WinRT Appx) and then
/// immediately sweeps targeted forensic leftovers for that app.
#[tauri::command]
async fn run_smart_uninstall(
    program: InstalledProgram,
    silent_mode: bool,
    auto_sweep: Option<bool>,
) -> Result<UninstallExecutionResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        uninstaller::run_smart_uninstall(program, silent_mode, auto_sweep.unwrap_or(true))
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Runs a standalone targeted forensic leftover sweep for a specific program ("Scan Leftovers").
#[tauri::command]
async fn scan_program_leftovers(
    program: InstalledProgram,
) -> Result<UninstallExecutionResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        uninstaller::scan_program_leftovers_result(&program)
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Streams real on-disk sizes in parallel for programs missing Registry `EstimatedSize`,
/// emitting `"uninstaller-size-update"` for each program as soon as its folder finishes.
#[tauri::command]
async fn measure_uninstaller_sizes(
    app: AppHandle,
    targets: Vec<ProgramSizeTarget>,
) -> Result<(), AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        uninstaller::measure_program_sizes_streaming(targets, |event| {
            let _ = app.emit("uninstaller-size-update", &event);
        });
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Extracts real high-DPI Windows / Steam / Epic / Store icons in parallel and streams
/// them in small batches via `"uninstaller-icon-batch"` without blocking initial load.
#[tauri::command]
async fn load_uninstaller_icons(
    app: AppHandle,
    targets: Vec<ProgramIconTarget>,
) -> Result<(), AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        uninstaller::extract_program_icons_streaming(targets, |batch| {
            let _ = app.emit("uninstaller-icon-batch", &batch);
        });
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Analyzes installed Anti-Cheats & shared Runtimes (Visual C++, .NET, PhysX, etc.) to reveal
/// which installed games or applications depend on each component.
#[tauri::command]
async fn analyze_program_dependencies(
    programs: Vec<InstalledProgram>,
) -> Result<std::collections::HashMap<String, ComponentDependencyInfo>, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        dependencies::analyze_component_dependencies(&programs)
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Lists all mounted fixed & removable Windows drives for the Large Files scanner.
#[tauri::command]
fn list_storage_drives() -> Vec<StorageDriveInfo> {
    storage::list_storage_drives()
}

/// Runs a blazing-fast NTFS `$MFT` Large Files scan (excluding Windows OS, Program Files,
/// ProgramData, and AppData) and emits live `"storage-scan-progress"` events.
#[tauri::command]
async fn scan_large_files(
    app: AppHandle,
    target_path: String,
) -> Result<LargeFileScanReport, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        storage::scan_large_files(&target_path, |progress| {
            let _ = app.emit("storage-scan-progress", &progress);
        })
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Gracefully cancels an in-flight Large Files scan.
#[tauri::command]
fn cancel_storage_scan() {
    storage::cancel_storage_scan();
}

/// Safely moves one or more selected Large Files into the Windows Recycle Bin
/// and updates the cached list immediately.
#[tauri::command]
async fn delete_large_files(target_paths: Vec<String>) -> Result<LargeFileDeleteResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || storage::delete_large_files(&target_paths))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Resolves authentic Windows Shell file-type icons (cached per extension or per `.exe`/`.ico`)
/// for Large Files rows and inspector.
#[tauri::command]
async fn load_large_file_icons(
    targets: Vec<LargeFileIconTarget>,
) -> Result<std::collections::HashMap<String, String>, AppError> {
    tauri::async_runtime::spawn_blocking(move || storage::load_large_file_icons(&targets))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Lists all Registry Run, Startup Folder, and third-party Scheduled Task entries.
#[tauri::command]
async fn list_startup_items() -> Result<StartupReport, AppError> {
    tauri::async_runtime::spawn_blocking(startup::list_startup_items)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Reversibly enables or disables a single Startup entry or Scheduled Task.
#[tauri::command]
async fn toggle_startup_item(
    item_id: String,
    enabled: bool,
) -> Result<StartupToggleResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || startup::toggle_startup_item(&item_id, enabled))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Resolves crisp Windows app icons for Startup & Scheduled Task executables.
#[tauri::command]
async fn load_startup_icons(
    targets: Vec<LargeFileIconTarget>,
) -> Result<std::collections::HashMap<String, String>, AppError> {
    tauri::async_runtime::spawn_blocking(move || startup::load_startup_icons(&targets))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Runs the native Windows Crash & Instability Decoder (Event Log `wevtapi.dll` + Minidumps).
#[tauri::command]
async fn scan_crash_events() -> Result<CrashReport, AppError> {
    tauri::async_runtime::spawn_blocking(crashes::scan_crash_events)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Scans installed PC games for DLSS / XeSS DLLs and fetches the official verified manifest.
#[tauri::command]
async fn scan_upscaler_games(force_refresh: bool) -> Result<UpscalerReport, AppError> {
    tauri::async_runtime::spawn_blocking(move || upscaler::scan_upscaler_games(force_refresh))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// 1-click automatic update of a single game's upscaler DLL (with MD5 check + original backup).
#[tauri::command]
async fn swap_upscaler_dll(
    dll_path: String,
    target_version: Option<String>,
) -> Result<UpscalerActionResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        upscaler::swap_upscaler_dll(&dll_path, target_version.as_deref())
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// 1-click byte-exact revert of a swapped DLSS / XeSS DLL back to its original backup.
#[tauri::command]
async fn revert_upscaler_dll(dll_path: String) -> Result<UpscalerActionResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || upscaler::revert_upscaler_dll(&dll_path))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Lists all physical SSDs/HDDs with CrystalDiskInfo-class NVMe & SATA S.M.A.R.T. health telemetry.
#[tauri::command]
async fn list_disk_health() -> Result<DiskHealthReport, AppError> {
    tauri::async_runtime::spawn_blocking(disks::list_disk_health)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Runs a CrystalDiskMark-class unbuffered Direct-I/O Read & Write benchmark on the chosen drive.
#[tauri::command]
async fn run_disk_benchmark(
    app: AppHandle,
    drive_root: String,
    test_size_mib: u32,
) -> Result<DiskBenchmarkReport, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        disks::run_disk_benchmark(&drive_root, test_size_mib, |progress| {
            let _ = app.emit("disk-benchmark-progress", &progress);
        })
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Cancels an in-progress Disk Benchmark cleanly (always deleting the temporary benchmark file).
#[tauri::command]
fn cancel_disk_benchmark() {
    disks::cancel_disk_benchmark();
}

/// Runs a native Plugged-class Hardware Inspector scan (USB, PCIe, RAM slots, Displays).
#[tauri::command]
async fn inspect_hardware() -> Result<HardwareInspectorReport, AppError> {
    tauri::async_runtime::spawn_blocking(hardware::inspect_hardware)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Checks GitHub Releases (`AbyssCL1/GhostSweep`) for a newer portable version.
#[tauri::command]
async fn check_for_updates() -> Result<UpdateCheckResult, AppError> {
    tauri::async_runtime::spawn_blocking(updater::check_for_updates)
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))?
}

/// Returns the boot-prewarmed GitHub update check result (waiting up to `max_wait_ms`)
/// so the frontend can paint the update badge on its very first revealed frame.
#[tauri::command]
async fn get_startup_update_check(
    max_wait_ms: Option<u64>,
) -> Result<Option<UpdateCheckResult>, AppError> {
    let wait_ms = max_wait_ms.unwrap_or(650);
    tauri::async_runtime::spawn_blocking(move || updater::await_boot_update_check(wait_ms))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Persists whether automatic update checks should run at process boot.
#[tauri::command]
async fn set_auto_update_preference(enabled: bool) -> Result<(), AppError> {
    tauri::async_runtime::spawn_blocking(move || updater::set_auto_update_enabled(enabled))
        .await
        .map_err(|e| AppError::TaskJoin(e.to_string()))
}

/// Downloads, SHA-256 verifies, atomically swaps, and relaunches the latest portable `GhostSweep.exe`.
#[tauri::command]
async fn download_and_install_update(
    app: AppHandle,
    download_url: String,
    sha256_url: Option<String>,
    asset_name: Option<String>,
) -> Result<(), AppError> {
    let app_for_progress = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        updater::download_and_apply_portable_update(
            &download_url,
            sha256_url.as_deref(),
            asset_name.as_deref(),
            |progress| {
                let _ = app_for_progress.emit("update-download-progress", &progress);
            },
        )
    })
    .await
    .map_err(|e| AppError::TaskJoin(e.to_string()))??;

    // Give the IPC response a brief moment to settle, then exit the old instance cleanly
    let exit_handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        exit_handle.exit(0);
    });
    Ok(())
}

/// Opens the official GhostSweep GitHub Releases page in the user's default browser.
#[tauri::command]
fn open_github_url(url: String) -> Result<(), AppError> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://github.com/AbyssCL1/GhostSweep") {
        return Err(AppError::InvalidPath(
            "Only official GhostSweep GitHub URLs may be opened.".to_string(),
        ));
    }
    native_win32::open_shell_uri_native(trimmed).map_err(AppError::Io)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .setup(|app| {
            // Remove leftover `.old` / `.new` file from a prior portable self-update in background.
            std::thread::spawn(updater::cleanup_previous_update_artifact);

            // Start the native WinHTTP update check at t = 0ms (in parallel with WebView2 init)
            // so the topbar update pill is already ready on the first painted frame.
            let handle_for_update = app.handle().clone();
            updater::start_boot_update_check(move |res| {
                let _ = handle_for_update.emit("update-check-result", res);
            });

            // Failsafe: frontend reveals the hidden dark window right after first React paint.
            // If anything ever stalls webview init, reveal after 2.5s so the app is never stuck hidden.
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(2500));
                if let Some(win) = handle.get_webview_window("main") {
                    if !win.is_visible().unwrap_or(true) {
                        let _ = win.show();
                        let _ = win.set_focus();
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            health_check,
            get_active_inventory_summary,
            get_brain_signature_count,
            list_brain_signatures,
            check_path_protection,
            evaluate_candidate,
            run_deep_scan,
            inspect_folder,
            open_in_explorer,
            execute_safe_cleanup,
            list_cleanup_sessions,
            get_backups_directory,
            run_system_audit,
            apply_audit_fix,
            apply_all_auto_fixes,
            revert_audit_fix,
            open_windows_uri,
            analyze_component_store,
            run_component_store_cleanup,
            list_exclusions,
            add_exclusion,
            remove_exclusion,
            get_recycle_bin_info,
            empty_recycle_bin,
            list_installed_programs,
            run_smart_uninstall,
            scan_program_leftovers,
            measure_uninstaller_sizes,
            load_uninstaller_icons,
            analyze_program_dependencies,
            list_storage_drives,
            scan_large_files,
            cancel_storage_scan,
            delete_large_files,
            load_large_file_icons,
            list_startup_items,
            toggle_startup_item,
            load_startup_icons,
            scan_crash_events,
            scan_upscaler_games,
            swap_upscaler_dll,
            revert_upscaler_dll,
            list_disk_health,
            run_disk_benchmark,
            cancel_disk_benchmark,
            inspect_hardware,
            check_for_updates,
            get_startup_update_check,
            set_auto_update_preference,
            download_and_install_update,
            open_github_url,
            get_system_preferences
        ])
        .run(tauri::generate_context!());

    if let Err(err) = result {
        eprintln!("Failed to start GhostSweep: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_language_from_locale;

    #[test]
    fn maps_spanish_locales_to_es_and_others_to_en() {
        assert_eq!(resolve_language_from_locale("es-CL"), "es");
        assert_eq!(resolve_language_from_locale("es-ES"), "es");
        assert_eq!(resolve_language_from_locale("es_MX"), "es");
        assert_eq!(resolve_language_from_locale("ES"), "es");
        assert_eq!(resolve_language_from_locale("en-US"), "en");
        assert_eq!(resolve_language_from_locale("fr-FR"), "en");
        assert_eq!(resolve_language_from_locale(""), "en");
    }
}
