use serde::{Deserialize, Serialize};

/// Origin where an active software entry was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventorySource {
    HklmUninstall,
    HklmWow6432Uninstall,
    HkcuUninstall,
    HkcuWow6432Uninstall,
    AppxPackage,
    WindowsService,
    SteamGame,
    EpicGame,
    AppPath,
    CustomDriveApp,
}

/// Represents a single active program, Appx package, or Windows service
/// discovered during the dynamic whitelist build.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledItem {
    pub display_name: String,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub version: Option<String>,
    pub source: InventorySource,
    pub registry_key: String,
    /// Additional path hints extracted from DisplayIcon, UninstallString, or ImagePath.
    pub inferred_paths: Vec<String>,
}

/// Breakdown summary of the active Windows inventory for UI / diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InventorySummary {
    pub total_items: usize,
    pub hklm_programs: usize,
    pub wow6432_programs: usize,
    pub hkcu_programs: usize,
    pub appx_packages: usize,
    pub active_services: usize,
    pub steam_and_epic_games: usize,
    pub custom_drive_apps: usize,
    pub unique_publishers: usize,
    pub tracked_install_paths: usize,
    pub scan_duration_ms: u64,
    pub read_only_mode: bool,
}

/// Outcome of evaluating a candidate path or folder name against the strict
/// system whitelist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WhitelistDecision {
    /// Hard-protected OS root, system directory, or critical scan root.
    HardProtected { reason: String },
    /// Protected system, hardware driver, runtime, or game platform vendor.
    SystemProtected { matched_rule: String },
    /// Not covered by static system exclusions; eligible for dynamic inventory matching.
    Allowed,
}

/// Outcome of cross-referencing a candidate folder/path against both the static
/// system whitelist and the live Windows active inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "matchType", rename_all = "snake_case")]
pub enum InventoryMatch {
    /// Protected by static OS/vendor whitelist.
    SystemProtected { reason: String },
    /// Directly owned by an installed program's path or subdirectory.
    ActiveByPath {
        program_name: String,
        matched_path: String,
    },
    /// Matches an active program, Appx package, or Windows service name.
    ActiveByName {
        program_name: String,
        source: InventorySource,
    },
    /// Matches an active software publisher currently installed on the machine.
    ActiveByPublisher { publisher_name: String },
    /// No active software or system rule claims this entry (forensic leftover candidate).
    Unmatched,
}

/// Forensic artifact category detected by GhostSweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    Folder,
    Saves,
    Registry,
    Firewall,
    Temp,
}

/// Confidence tier matching the user's 3-level forensic scoring specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    /// 90-99% — Safe: broken registry/firewall paths or confirmed leftovers without user data.
    High,
    /// 60-89% — Review: unmatched vendor folders or folders with save/config files.
    Medium,
    /// <60% — Caution: generic names, cryptic GUIDs, or portable executables.
    Low,
}

impl ConfidenceLevel {
    pub fn from_score(score: u8) -> Self {
        if score >= 90 {
            ConfidenceLevel::High
        } else if score >= 60 {
            ConfidenceLevel::Medium
        } else {
            ConfidenceLevel::Low
        }
    }
}

/// A single structured forensic leftover finding returned by the scanning engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanFinding {
    pub id: String,
    pub category: FindingCategory,
    pub name: String,
    pub path: String,
    /// Optional human-friendly subtitle shown in the list row (e.g. missing `.exe` path for Firewall/Registry).
    pub display_subtitle: Option<String>,
    pub size_bytes: u64,
    pub file_count: usize,
    pub reason: String,
    pub confidence_score: u8,
    pub confidence_level: ConfidenceLevel,
    pub source_root: String,
    pub has_user_data: bool,
    pub last_modified: Option<String>,
    pub evidence: Vec<String>,
    /// Software/game identified by the Forensic Brain (if matched).
    pub identified_app: Option<String>,
    /// Publisher/vendor identified by the Forensic Brain.
    pub identified_vendor: Option<String>,
    /// Semantic category from the Brain (e.g. "Juego", "Navegador", "Temporal", "Archivo .old").
    pub app_category: Option<String>,
    /// Plain-language forensic context about what created this folder/file.
    pub knowledge_note: Option<String>,
    /// Explicit content tags detected inside user-data folders (e.g. "Ajustes", "Partidas", "Capturas / Media", "Base de datos / Mods").
    pub content_tags: Vec<String>,
}

/// Counts of findings grouped by forensic category.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryCounts {
    pub folders: usize,
    pub saves: usize,
    pub registry: usize,
    pub firewall: usize,
    pub temp: usize,
}

/// Counts of findings grouped by confidence tier.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfidenceCounts {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

/// Full forensic scan report returned as structured JSON to the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub read_only_mode: bool,
    pub brain_signatures_count: usize,
    pub inventory_summary: InventorySummary,
    pub total_findings: usize,
    pub total_reclaimable_bytes: u64,
    pub counts_by_category: CategoryCounts,
    pub counts_by_confidence: ConfidenceCounts,
    pub findings: Vec<ScanFinding>,
}

/// Real-time progress payload emitted to the frontend during a deep scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressEvent {
    pub phase: String,
    pub message: String,
    pub progress_percent: u8,
    pub findings_so_far: usize,
    pub reclaimable_bytes_so_far: u64,
}

/// A single file or subfolder entry returned by the read-only folder inspector.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectedEntry {
    pub name: String,
    pub relative_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub extension: Option<String>,
    pub is_user_data: bool,
    pub last_modified: Option<String>,
}

/// Detailed read-only preview of a candidate leftover folder for the side inspector.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderInspection {
    pub root_path: String,
    pub total_size_bytes: u64,
    pub total_files: usize,
    pub total_dirs: usize,
    pub user_data_files: usize,
    pub truncated: bool,
    pub entries: Vec<InspectedEntry>,
}

/// Request item submitted by the frontend for safe reversible cleanup.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupTarget {
    pub id: String,
    pub category: FindingCategory,
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
}

/// Per-item execution status after running a safe cleanup batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupItemStatus {
    SentToTrash,
    DeletedWithRegBackup,
    BlockedByWhitelist,
    RequiresAdmin,
    NotFound,
    Failed,
}

/// Outcome for a single item processed during a safe cleanup session.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupItemResult {
    pub id: String,
    pub name: String,
    pub path: String,
    pub category: FindingCategory,
    pub status: CleanupItemStatus,
    pub freed_bytes: u64,
    pub backup_file: Option<String>,
    pub message: String,
}

/// Summary report persisted to `%APPDATA%\GhostSweep\backups\session_*\manifest.json`
/// and returned to the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupReport {
    pub session_id: String,
    pub executed_at: String,
    pub backup_dir: String,
    pub total_requested: usize,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub requires_admin_count: usize,
    pub total_freed_bytes: u64,
    pub reg_backup_files: Vec<String>,
    pub results: Vec<CleanupItemResult>,
}

/// High-level diagnostic category for the System Audit module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    Hardware,
    Display,
    Windows,
    StorageNetwork,
}

/// Actionable health state for an individual System Audit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    NeedsAttention,
    Optional,
    Optimal,
}

/// Real-world impact category of fixing a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditImpact {
    High,
    Medium,
    Stability,
}

/// Type of remediation available for a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditActionKind {
    AutoFix,
    OpenSettings,
    OpenScanner,
    BiosGuide,
    AnalyzeDism,
    RunDismCleanup,
    None,
}

/// A single evidence-backed performance or stability audit finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditCheck {
    pub id: String,
    pub category: AuditCategory,
    pub title: String,
    pub status: AuditStatus,
    pub impact: AuditImpact,
    pub action_kind: AuditActionKind,
    pub current_value: String,
    pub recommended_value: String,
    pub summary: String,
    pub details: Vec<String>,
    pub steps: Vec<String>,
    pub requires_reboot: bool,
    pub settings_uri: Option<String>,
    pub can_revert: bool,
}

/// Full System Audit report returned by `run_system_audit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditReport {
    pub audited_at: String,
    pub duration_ms: u64,
    pub total_checks: usize,
    pub optimal_count: usize,
    pub needs_attention_count: usize,
    pub optional_count: usize,
    pub auto_fixable_count: usize,
    pub checks: Vec<AuditCheck>,
}

/// Result returned after applying or reverting a single reversible System Audit fix.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditFixResult {
    pub check_id: String,
    pub succeeded: bool,
    pub reverted: bool,
    pub requires_reboot: bool,
    pub message: String,
    pub updated_report: AuditReport,
}

/// Structured result from read-only `dism /online /cleanup-image /analyzecomponentstore`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DismAnalysisReport {
    pub actual_size: String,
    pub backups_size: String,
    pub cache_size: String,
    pub last_cleanup: String,
    pub reclaimable_packages: u32,
    pub cleanup_recommended: bool,
    pub updated_check: AuditCheck,
}

/// A user-defined persistent exclusion ("Ignore permanently") stored in `%APPDATA%\GhostSweep\exclusions.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserExclusion {
    pub id: String,
    pub path: String,
    pub name: String,
    pub category: FindingCategory,
    pub added_at: String,
}

/// Real Windows Recycle Bin telemetry queried via `SHQueryRecycleBinW`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecycleBinInfo {
    pub total_bytes: u64,
    pub item_count: u64,
}

/// Origin runtime of an installed application in Smart Uninstaller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallerSource {
    Win32,
    Steam,
    Epic,
    Appx,
}

/// High-level filter category inside Smart Uninstaller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallerCategory {
    App,
    Game,
    WindowsBloat,
}

/// A single installed program, game, or removable Windows Store package shown in Smart Uninstaller.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledProgram {
    pub id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub install_date: Option<String>,
    pub install_location: Option<String>,
    pub estimated_size_bytes: u64,
    #[serde(default)]
    pub needs_size_scan: bool,
    pub source: UninstallerSource,
    pub category: UninstallerCategory,
    pub uninstall_command: Option<String>,
    pub quiet_uninstall_command: Option<String>,
    pub registry_key: Option<String>,
    pub package_full_name: Option<String>,
    pub steam_app_id: Option<String>,
    pub is_windows_installer: bool,
    pub bloat_note: Option<String>,
    #[serde(default)]
    pub icon_source: Option<String>,
}

/// Complete Smart Uninstaller inventory returned to the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallerInventoryReport {
    pub loaded_at: String,
    pub duration_ms: u64,
    pub total_programs: usize,
    pub apps_count: usize,
    pub games_count: usize,
    pub bloat_count: usize,
    pub total_size_bytes: u64,
    pub programs: Vec<InstalledProgram>,
}

/// Result of launching an official uninstaller + targeted post-uninstall forensic leftover sweep.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallExecutionResult {
    pub program_id: String,
    pub program_name: String,
    pub launched_uninstaller: bool,
    pub uninstaller_exit_code: Option<i32>,
    pub still_registered: bool,
    pub leftovers: Vec<ScanFinding>,
    pub total_leftover_bytes: u64,
    pub message: String,
}

/// Request target for background on-disk folder size measurement in Smart Uninstaller.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramSizeTarget {
    pub id: String,
    pub install_location: String,
}

/// Streaming event emitted via `"uninstaller-size-update"` as each program folder finishes measuring.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramSizeUpdateEvent {
    pub id: String,
    pub size_bytes: u64,
}

/// Request target for background native icon extraction in Smart Uninstaller.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramIconTarget {
    pub id: String,
    pub name: String,
    pub source: UninstallerSource,
    pub icon_source: Option<String>,
    pub install_location: Option<String>,
    pub uninstall_command: Option<String>,
    pub steam_app_id: Option<String>,
}

/// Single extracted application icon as a PNG/JPEG data URL.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramIconUpdate {
    pub id: String,
    pub icon_data_url: String,
}

/// Batched icon update emitted via `"uninstaller-icon-batch"` for smooth, low-rerender streaming.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramIconBatchEvent {
    pub updates: Vec<ProgramIconUpdate>,
}

/// Native Windows theme & display language preferences read directly from HKCU.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemPreferences {
    pub theme: String,
    pub language: String,
}

/// Drive telemetry for the Storage Analyzer selector bar.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageDriveInfo {
    pub root_path: String,
    pub device_id: String,
    pub label: String,
    pub file_system: String,
    pub is_removable: bool,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub used_percent: f64,
}

/// Real-time progress event emitted on `"storage-scan-progress"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageScanProgressEvent {
    pub files_scanned: u64,
    pub dirs_scanned: u64,
    pub bytes_scanned: u64,
    pub current_path: String,
    pub elapsed_ms: u64,
}

/// Microsoft PC Manager-style semantic category for Large Files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LargeFileCategory {
    Document,
    Picture,
    Compressed,
    Video,
    Audio,
    Other,
}

/// A single non-system user-owned large file (>= 10 MB) discovered on a drive.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFileItem {
    pub id: String,
    pub name: String,
    pub path: String,
    pub parent_dir: String,
    pub size_bytes: u64,
    pub extension: Option<String>,
    pub category: LargeFileCategory,
    pub last_modified: Option<String>,
}

/// Complete result of a Large Files scan (excludes Windows OS, Program Files, AppData, etc.).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFileScanReport {
    pub scanned_at: String,
    pub drive_path: String,
    pub drive_letter: String,
    pub duration_ms: u64,
    pub min_size_bytes: u64,
    pub total_bytes: u64,
    pub total_count: usize,
    pub canceled: bool,
    pub files: Vec<LargeFileItem>,
}

/// Returned after safely sending one or more large files to the Windows Recycle Bin.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFileDeleteResult {
    pub deleted_paths: Vec<String>,
    pub failed_paths: Vec<String>,
    pub total_freed_bytes: u64,
    pub updated_files: Vec<LargeFileItem>,
    pub updated_total_bytes: u64,
    pub updated_total_count: usize,
}

/// Request entry for resolving native Windows Shell file-type icons in Large Files.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFileIconTarget {
    pub key: String,
    pub spec: String,
    pub use_file_attributes: bool,
}

/// Origin location of an auto-start entry in the Startup & Scheduled Tasks Manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupSource {
    RegistryUser,
    RegistryMachine,
    StartupFolder,
    ScheduledTask,
}

/// Estimated boot / background performance impact of a startup entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupImpact {
    High,
    Medium,
    Low,
}

/// Safety classification protecting critical Windows Security and Anti-Cheat entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupSafety {
    Safe,
    Caution,
    Protected,
}

/// A single Registry Run, Startup Folder, or third-party Scheduled Task entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub raw_name: String,
    pub publisher: Option<String>,
    pub description: String,
    pub source: StartupSource,
    pub location: String,
    pub command: String,
    pub executable_path: Option<String>,
    pub trigger_summary: Option<String>,
    pub enabled: bool,
    pub impact: StartupImpact,
    pub safety: StartupSafety,
    pub can_toggle: bool,
    pub file_exists: bool,
}

/// Complete Startup & Scheduled Tasks Manager snapshot returned to the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupReport {
    pub loaded_at: String,
    pub duration_ms: u64,
    pub total_count: usize,
    pub enabled_count: usize,
    pub disabled_count: usize,
    pub startup_apps_count: usize,
    pub scheduled_tasks_count: usize,
    pub high_impact_count: usize,
    pub items: Vec<StartupItem>,
}

/// Result returned after toggling a startup item or scheduled task cleanly.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupToggleResult {
    pub id: String,
    pub enabled: bool,
    pub message: String,
    pub updated_report: StartupReport,
}

/// High-level crash / instability category in the Crash & Instability Decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashCategory {
    Bsod,
    Whea,
    GpuTdr,
    PowerLoss,
    AppCrash,
}

/// Severity level for a decoded crash or hardware instability event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashSeverity {
    Critical,
    Warning,
    Info,
}

/// A single decoded Windows Event Log crash, BSOD, WHEA hardware fault, GPU TDR, or Minidump.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrashEvent {
    pub id: String,
    pub timestamp: String,
    pub category: CrashCategory,
    pub severity: CrashSeverity,
    pub title: String,
    pub culprit: String,
    pub stop_code: Option<String>,
    pub stop_code_name: Option<String>,
    pub provider: String,
    pub event_id: Option<u32>,
    pub occurrences: u32,
    pub summary: String,
    pub likely_causes: Vec<String>,
    pub steps: Vec<String>,
    pub technical_details: Vec<String>,
    pub related_path: Option<String>,
}

/// Metadata for a Windows crash dump file found in `C:\Windows\Minidump`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MinidumpInfo {
    pub file_name: String,
    pub path: String,
    pub size_bytes: u64,
    pub created_at: String,
}

/// Complete Crash & Instability Decoder diagnostic report returned to the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrashReport {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub window_days: u32,
    pub stability_status: String,
    pub total_events: usize,
    pub hardware_bsod_count: usize,
    pub gpu_tdr_count: usize,
    pub app_crash_count: usize,
    pub minidump_count: usize,
    pub minidumps: Vec<MinidumpInfo>,
    pub events: Vec<CrashEvent>,
}

/// Supported upscaler DLL technologies for the automatic DLSS / XeSS Swapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpscalerKind {
    Dlss,
    DlssG,
    DlssD,
    Xess,
}

/// Official signed upscaler DLL release from the public DLSS Swapper manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpscalerCatalogEntry {
    pub kind: UpscalerKind,
    pub version: String,
    pub version_number: u64,
    pub md5_hash: String,
    pub zip_md5_hash: String,
    pub download_url: String,
    pub file_size: u64,
    pub zip_file_size: u64,
    pub signed_datetime: String,
    pub is_cached_locally: bool,
}

/// A single upscaler DLL detected inside an installed PC game.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameUpscalerDll {
    pub id: String,
    pub kind: UpscalerKind,
    pub file_name: String,
    pub full_path: String,
    pub current_version: String,
    pub current_version_number: u64,
    pub latest_version: Option<String>,
    pub latest_version_number: Option<u64>,
    pub update_available: bool,
    pub is_swapped: bool,
    pub original_version: Option<String>,
    pub swapped_at: Option<String>,
    pub gpu_supported: bool,
    pub gpu_note: Option<String>,
}

/// An installed game discovered across Steam, Epic, Xbox, GOG, Ubisoft, EA, or custom folders.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpscalerGame {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub install_dir: String,
    pub anti_cheat: Option<String>,
    pub can_swap: bool,
    pub has_update: bool,
    pub has_swapped: bool,
    pub dlls: Vec<GameUpscalerDll>,
}

/// Complete DLSS / XeSS Swapper scan report including detected games and official catalog versions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpscalerReport {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub gpu_name: Option<String>,
    pub supports_dlss: bool,
    pub supports_frame_gen: bool,
    pub manifest_online: bool,
    pub games_count: usize,
    pub updatable_count: usize,
    pub swapped_count: usize,
    pub anti_cheat_count: usize,
    pub games: Vec<UpscalerGame>,
    pub catalog: Vec<UpscalerCatalogEntry>,
}

/// Returned after 1-click updating or reverting an upscaler DLL in a game.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpscalerActionResult {
    pub dll_path: String,
    pub version: String,
    pub reverted: bool,
    pub message: String,
    pub updated_report: UpscalerReport,
}

/// Overall physical drive health verdict (CrystalDiskInfo-class).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskHealthVerdict {
    Good,
    Caution,
    Critical,
    Unknown,
}

/// Single parsed ATA or NVMe S.M.A.R.T. attribute row.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartAttributeItem {
    pub id_hex: String,
    pub name: String,
    pub current: Option<u8>,
    pub worst: Option<u8>,
    pub threshold: Option<u8>,
    pub raw_value: u64,
    pub display_value: String,
    pub status: DiskHealthVerdict,
}

/// Comprehensive CrystalDiskInfo-class health & telemetry snapshot for one physical disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalDiskHealth {
    pub id: String,
    pub disk_number: u32,
    pub model: String,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub media_type: String,
    pub bus_type: String,
    pub size_bytes: u64,
    pub drive_letters: Vec<String>,
    pub verdict: DiskHealthVerdict,
    pub health_percent: Option<u8>,
    pub temperature_c: Option<i32>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    pub total_written_gb: Option<f64>,
    pub total_read_gb: Option<f64>,
    pub available_spare_pct: Option<u8>,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    pub media_errors: Option<u64>,
    pub smart_source: String,
    pub warnings: Vec<String>,
    pub attributes: Vec<SmartAttributeItem>,
}

/// Full Drive Health report returned to the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskHealthReport {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub total_disks: usize,
    pub healthy_count: usize,
    pub caution_count: usize,
    pub critical_count: usize,
    pub hottest_temp_c: Option<i32>,
    pub disks: Vec<PhysicalDiskHealth>,
}

/// Real-time progress event emitted on `"disk-benchmark-progress"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskBenchmarkProgressEvent {
    pub stage_id: String,
    pub stage_label: String,
    pub progress_percent: u8,
    pub current_mb_s: Option<f64>,
}

/// Read & Write throughput + IOPS for one CrystalDiskMark-class benchmark profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskBenchProfileResult {
    pub id: String,
    pub label: String,
    pub block_label: String,
    pub read_mb_s: f64,
    pub write_mb_s: f64,
    pub read_iops: u64,
    pub write_iops: u64,
}

/// Completed CrystalDiskMark-class unbuffered benchmark result.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskBenchmarkReport {
    pub completed_at: String,
    pub drive_root: String,
    pub drive_label: String,
    pub test_size_mib: u32,
    pub duration_ms: u64,
    pub canceled: bool,
    pub profiles: Vec<DiskBenchProfileResult>,
}

/// Link / connection status for a hardware component in the Hardware Inspector (Plugged-class).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareLinkStatus {
    Optimal,
    Bottleneck,
    Info,
}

/// Connected USB device with negotiated speed vs. device & port capability.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbHardwareDevice {
    pub id: String,
    pub name: String,
    pub manufacturer: Option<String>,
    pub device_class: Option<String>,
    pub hub_name: String,
    pub port_number: u32,
    pub vendor_id: String,
    pub product_id: String,
    pub usb_spec: String,
    pub current_speed: String,
    pub current_speed_mbps: u32,
    pub max_device_speed: String,
    pub port_supports_usb3: bool,
    pub is_hub: bool,
    pub status: HardwareLinkStatus,
    pub status_note: Option<String>,
    pub pnp_id: Option<String>,
}

/// PCIe device (GPU, NVMe, NIC, capture card, etc.) with live vs. max link speed and lane width.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PcieHardwareDevice {
    pub id: String,
    pub name: String,
    pub manufacturer: Option<String>,
    pub device_class: String,
    pub location: Option<String>,
    pub pnp_id: String,
    pub current_gen: Option<u32>,
    pub max_gen: Option<u32>,
    pub current_width: Option<u32>,
    pub max_width: Option<u32>,
    pub current_link_label: String,
    pub max_link_label: String,
    pub status: HardwareLinkStatus,
    pub status_note: Option<String>,
}

/// Physical motherboard RAM slot (populated DIMM or empty slot).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RamSlotHardware {
    pub id: String,
    pub slot_label: String,
    pub bank_label: Option<String>,
    pub populated: bool,
    pub capacity_bytes: u64,
    pub memory_type: String,
    pub configured_mt_s: Option<u32>,
    pub rated_mt_s: Option<u32>,
    pub manufacturer: Option<String>,
    pub part_number: Option<String>,
    pub voltage_mv: Option<u32>,
    pub status: HardwareLinkStatus,
    pub status_note: Option<String>,
}

/// Active display with physical connector, GPU routing, refresh rate, color depth, and HDR state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisplayHardwareDevice {
    pub id: String,
    pub name: String,
    pub gdi_name: String,
    pub primary: bool,
    pub connector: String,
    pub gpu_name: String,
    pub gpu_is_integrated: bool,
    pub width: i32,
    pub height: i32,
    pub current_hz: i32,
    pub max_hz: i32,
    pub bits_per_channel: Option<u32>,
    pub hdr_supported: bool,
    pub hdr_enabled: bool,
    pub status: HardwareLinkStatus,
    pub status_note: Option<String>,
}

/// Complete Plugged-class native Hardware Inspector report.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareInspectorReport {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub total_bottlenecks: usize,
    pub usb_count: usize,
    pub usb_bottlenecks: usize,
    pub pcie_count: usize,
    pub pcie_bottlenecks: usize,
    pub ram_total_bytes: u64,
    pub ram_populated_slots: usize,
    pub ram_total_slots: usize,
    pub ram_channel_mode: String,
    pub ram_bottlenecks: usize,
    pub display_count: usize,
    pub display_bottlenecks: usize,
    pub usb_devices: Vec<UsbHardwareDevice>,
    pub pcie_devices: Vec<PcieHardwareDevice>,
    pub ram_slots: Vec<RamSlotHardware>,
    pub displays: Vec<DisplayHardwareDevice>,
}

/// Kind of shared system/gaming component analyzed by the Uninstaller Dependency Detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedComponentKind {
    AntiCheat,
    Runtime,
}

/// An installed game or application that depends on a specific Anti-Cheat or Runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependentAppRef {
    pub program_id: String,
    pub name: String,
    pub category: UninstallerCategory,
    pub evidence: String,
}

/// Dependency relationship map for a single installed Anti-Cheat or shared Runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentDependencyInfo {
    pub program_id: String,
    pub component_kind: SharedComponentKind,
    pub component_label: String,
    pub dependents: Vec<DependentAppRef>,
    pub is_orphan: bool,
}

/// Result returned when checking GitHub Releases (`AbyssCL1/GhostSweep`) for a newer version.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub no_releases_yet: bool,
    pub release_name: String,
    pub release_notes: String,
    pub published_at: Option<String>,
    pub html_url: String,
    pub download_url: Option<String>,
    pub sha256_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_size_bytes: Option<u64>,
}

/// Live progress emitted on `"update-download-progress"` during portable self-update.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDownloadProgressEvent {
    pub stage: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: u8,
}
