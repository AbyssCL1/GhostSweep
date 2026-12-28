export type InventorySource =
  | "hklm_uninstall"
  | "hklm_wow6432_uninstall"
  | "hkcu_uninstall"
  | "hkcu_wow6432_uninstall"
  | "appx_package"
  | "windows_service"
  | "steam_game"
  | "epic_game"
  | "app_path"
  | "custom_drive_app";

export interface InventorySummary {
  totalItems: number;
  hklmPrograms: number;
  wow6432Programs: number;
  hkcuPrograms: number;
  appxPackages: number;
  activeServices: number;
  steamAndEpicGames: number;
  customDriveApps: number;
  uniquePublishers: number;
  trackedInstallPaths: number;
  scanDurationMs: number;
  readOnlyMode: boolean;
}

export type FindingCategory =
  | "folder"
  | "saves"
  | "registry"
  | "firewall"
  | "temp";

export type ConfidenceLevel = "high" | "medium" | "low";

export interface ScanFinding {
  id: string;
  category: FindingCategory;
  name: string;
  path: string;
  displaySubtitle: string | null;
  sizeBytes: number;
  fileCount: number;
  reason: string;
  confidenceScore: number;
  confidenceLevel: ConfidenceLevel;
  sourceRoot: string;
  hasUserData: boolean;
  lastModified: string | null;
  evidence: string[];
  identifiedApp: string | null;
  identifiedVendor: string | null;
  appCategory: string | null;
  knowledgeNote: string | null;
  contentTags: string[];
}

export interface CategoryCounts {
  folders: number;
  saves: number;
  registry: number;
  firewall: number;
  temp: number;
}

export interface ConfidenceCounts {
  high: number;
  medium: number;
  low: number;
}

export interface ScanReport {
  scannedAt: string;
  durationMs: number;
  readOnlyMode: boolean;
  brainSignaturesCount: number;
  inventorySummary: InventorySummary;
  totalFindings: number;
  totalReclaimableBytes: number;
  countsByCategory: CategoryCounts;
  countsByConfidence: ConfidenceCounts;
  findings: ScanFinding[];
}

export interface ScanProgressEvent {
  phase: string;
  message: string;
  progressPercent: number;
  findingsSoFar: number;
  reclaimableBytesSoFar: number;
}

export interface InspectedEntry {
  name: string;
  relativePath: string;
  isDir: boolean;
  sizeBytes: number;
  extension: string | null;
  isUserData: boolean;
  lastModified: string | null;
}

export interface FolderInspection {
  rootPath: string;
  totalSizeBytes: number;
  totalFiles: number;
  totalDirs: number;
  userDataFiles: number;
  truncated: boolean;
  entries: InspectedEntry[];
}

export interface AppSignature {
  id: string;
  appName: string;
  vendor: string;
  category: string;
  description: string;
  folderNames: string[];
  activeAliases: string[];
  containsUserSaves: boolean;
  safeWhenEmpty: boolean;
}

export interface CleanupTarget {
  id: string;
  category: FindingCategory;
  name: string;
  path: string;
  sizeBytes: number;
}

export type CleanupItemStatus =
  | "sent_to_trash"
  | "deleted_with_reg_backup"
  | "blocked_by_whitelist"
  | "requires_admin"
  | "not_found"
  | "failed";

export interface CleanupItemResult {
  id: string;
  name: string;
  path: string;
  category: FindingCategory;
  status: CleanupItemStatus;
  freedBytes: number;
  backupFile: string | null;
  message: string;
}

export interface CleanupReport {
  sessionId: string;
  executedAt: string;
  backupDir: string;
  totalRequested: number;
  succeededCount: number;
  failedCount: number;
  requiresAdminCount: number;
  totalFreedBytes: number;
  regBackupFiles: string[];
  results: CleanupItemResult[];
}

export type AuditCategory =
  | "hardware"
  | "display"
  | "windows"
  | "storage_network";

export type AuditStatus = "needs_attention" | "optional" | "optimal";

export type AuditImpact = "high" | "medium" | "stability";

export type AuditActionKind =
  | "auto_fix"
  | "open_settings"
  | "open_scanner"
  | "bios_guide"
  | "analyze_dism"
  | "run_dism_cleanup"
  | "none";

export interface AuditCheck {
  id: string;
  category: AuditCategory;
  title: string;
  status: AuditStatus;
  impact: AuditImpact;
  actionKind: AuditActionKind;
  currentValue: string;
  recommendedValue: string;
  summary: string;
  details: string[];
  steps: string[];
  requiresReboot: boolean;
  settingsUri: string | null;
  canRevert: boolean;
}

export interface AuditReport {
  auditedAt: string;
  durationMs: number;
  totalChecks: number;
  optimalCount: number;
  needsAttentionCount: number;
  optionalCount: number;
  autoFixableCount: number;
  checks: AuditCheck[];
}

export interface AuditFixResult {
  checkId: string;
  succeeded: boolean;
  reverted: boolean;
  requiresReboot: boolean;
  message: string;
  updatedReport: AuditReport;
}

export interface DismAnalysisReport {
  actualSize: string;
  backupsSize: string;
  cacheSize: string;
  lastCleanup: string;
  reclaimablePackages: number;
  cleanupRecommended: boolean;
  updatedCheck: AuditCheck;
}

export interface UserExclusion {
  id: string;
  path: string;
  name: string;
  category: FindingCategory;
  addedAt: string;
}

export interface RecycleBinInfo {
  totalBytes: number;
  itemCount: number;
}

export type UninstallerSource = "win32" | "steam" | "epic" | "appx";
export type UninstallerCategory = "app" | "game" | "windows_bloat";

export interface InstalledProgram {
  id: string;
  name: string;
  publisher: string | null;
  version: string | null;
  installDate: string | null;
  installLocation: string | null;
  estimatedSizeBytes: number;
  needsSizeScan?: boolean;
  source: UninstallerSource;
  category: UninstallerCategory;
  uninstallCommand: string | null;
  quietUninstallCommand: string | null;
  registryKey: string | null;
  packageFullName: string | null;
  steamAppId: string | null;
  isWindowsInstaller: boolean;
  bloatNote: string | null;
  iconSource?: string | null;
}

export interface UninstallerInventoryReport {
  loadedAt: string;
  durationMs: number;
  totalPrograms: number;
  appsCount: number;
  gamesCount: number;
  bloatCount: number;
  totalSizeBytes: number;
  programs: InstalledProgram[];
}

export interface UninstallExecutionResult {
  programId: string;
  programName: string;
  launchedUninstaller: boolean;
  uninstallerExitCode: number | null;
  stillRegistered: boolean;
  leftovers: ScanFinding[];
  totalLeftoverBytes: number;
  message: string;
}

export interface ProgramSizeTarget {
  id: string;
  installLocation: string;
}

export interface ProgramSizeUpdateEvent {
  id: string;
  sizeBytes: number;
}

export interface ProgramIconTarget {
  id: string;
  name: string;
  source: UninstallerSource;
  iconSource: string | null;
  installLocation: string | null;
  uninstallCommand: string | null;
  steamAppId: string | null;
}

export interface ProgramIconUpdate {
  id: string;
  iconDataUrl: string;
}

export interface ProgramIconBatchEvent {
  updates: ProgramIconUpdate[];
}

export interface SystemPreferences {
  theme: "dark" | "light";
  language: "en" | "es";
}

export interface StorageDriveInfo {
  rootPath: string;
  deviceId: string;
  label: string;
  fileSystem: string;
  isRemovable: boolean;
  totalBytes: number;
  freeBytes: number;
  usedBytes: number;
  usedPercent: number;
}

export interface StorageScanProgressEvent {
  filesScanned: number;
  dirsScanned: number;
  bytesScanned: number;
  currentPath: string;
  elapsedMs: number;
}

export type LargeFileCategory =
  | "document"
  | "picture"
  | "compressed"
  | "video"
  | "audio"
  | "other";

export interface LargeFileItem {
  id: string;
  name: string;
  path: string;
  parentDir: string;
  sizeBytes: number;
  extension: string | null;
  category: LargeFileCategory;
  lastModified: string | null;
}

export interface LargeFileScanReport {
  scannedAt: string;
  drivePath: string;
  driveLetter: string;
  durationMs: number;
  minSizeBytes: number;
  totalBytes: number;
  totalCount: number;
  canceled: boolean;
  files: LargeFileItem[];
}

export interface LargeFileDeleteResult {
  deletedPaths: string[];
  failedPaths: string[];
  totalFreedBytes: number;
  updatedFiles: LargeFileItem[];
  updatedTotalBytes: number;
  updatedTotalCount: number;
}

export interface LargeFileIconTarget {
  key: string;
  spec: string;
  useFileAttributes: boolean;
}

export type StartupSource =
  | "registry_user"
  | "registry_machine"
  | "startup_folder"
  | "scheduled_task";

export type StartupImpact = "high" | "medium" | "low";
export type StartupSafety = "safe" | "caution" | "protected";

export interface StartupItem {
  id: string;
  name: string;
  rawName: string;
  publisher: string | null;
  description: string;
  source: StartupSource;
  location: string;
  command: string;
  executablePath: string | null;
  triggerSummary: string | null;
  enabled: boolean;
  impact: StartupImpact;
  safety: StartupSafety;
  canToggle: boolean;
  fileExists: boolean;
}

export interface StartupReport {
  loadedAt: string;
  durationMs: number;
  totalCount: number;
  enabledCount: number;
  disabledCount: number;
  startupAppsCount: number;
  scheduledTasksCount: number;
  highImpactCount: number;
  items: StartupItem[];
}

export interface StartupToggleResult {
  id: string;
  enabled: boolean;
  message: string;
  updatedReport: StartupReport;
}

export type CrashCategory =
  | "bsod"
  | "whea"
  | "gpu_tdr"
  | "power_loss"
  | "app_crash";

export type CrashSeverity = "critical" | "warning" | "info";

export interface CrashEvent {
  id: string;
  timestamp: string;
  category: CrashCategory;
  severity: CrashSeverity;
  title: string;
  culprit: string;
  stopCode: string | null;
  stopCodeName: string | null;
  provider: string;
  eventId: number | null;
  occurrences: number;
  summary: string;
  likelyCauses: string[];
  steps: string[];
  technicalDetails: string[];
  relatedPath: string | null;
}

export interface MinidumpInfo {
  fileName: string;
  path: string;
  sizeBytes: number;
  createdAt: string;
}

export interface CrashReport {
  scannedAt: string;
  durationMs: number;
  windowDays: number;
  stabilityStatus: "stable" | "minor_issues" | "unstable";
  totalEvents: number;
  hardwareBsodCount: number;
  gpuTdrCount: number;
  appCrashCount: number;
  minidumpCount: number;
  minidumps: MinidumpInfo[];
  events: CrashEvent[];
}

export type UpscalerKind = "dlss" | "dlss_g" | "dlss_d" | "xess";

export interface UpscalerCatalogEntry {
  kind: UpscalerKind;
  version: string;
  versionNumber: number;
  md5Hash: string;
  zipMd5Hash: string;
  downloadUrl: string;
  fileSize: number;
  zipFileSize: number;
  signedDatetime: string;
  isCachedLocally: boolean;
}

export interface GameUpscalerDll {
  id: string;
  kind: UpscalerKind;
  fileName: string;
  fullPath: string;
  currentVersion: string;
  currentVersionNumber: number;
  latestVersion: string | null;
  latestVersionNumber: number | null;
  updateAvailable: boolean;
  isSwapped: boolean;
  originalVersion: string | null;
  swappedAt: string | null;
  gpuSupported: boolean;
  gpuNote: string | null;
}

export interface UpscalerGame {
  id: string;
  name: string;
  platform: string;
  installDir: string;
  antiCheat: string | null;
  canSwap: boolean;
  hasUpdate: boolean;
  hasSwapped: boolean;
  dlls: GameUpscalerDll[];
}

export interface UpscalerReport {
  scannedAt: string;
  durationMs: number;
  gpuName: string | null;
  supportsDlss: boolean;
  supportsFrameGen: boolean;
  manifestOnline: boolean;
  gamesCount: number;
  updatableCount: number;
  swappedCount: number;
  antiCheatCount: number;
  games: UpscalerGame[];
  catalog: UpscalerCatalogEntry[];
}

export interface UpscalerActionResult {
  dllPath: string;
  version: string;
  reverted: boolean;
  message: string;
  updatedReport: UpscalerReport;
}

export type DiskHealthVerdict = "good" | "caution" | "critical" | "unknown";

export interface SmartAttributeItem {
  idHex: string;
  name: string;
  current: number | null;
  worst: number | null;
  threshold: number | null;
  rawValue: number;
  displayValue: string;
  status: DiskHealthVerdict;
}

export interface PhysicalDiskHealth {
  id: string;
  diskNumber: number;
  model: string;
  serial: string | null;
  firmware: string | null;
  mediaType: string;
  busType: string;
  sizeBytes: number;
  driveLetters: string[];
  verdict: DiskHealthVerdict;
  healthPercent: number | null;
  temperatureC: number | null;
  powerOnHours: number | null;
  powerCycles: number | null;
  totalWrittenGb: number | null;
  totalReadGb: number | null;
  availableSparePct: number | null;
  reallocatedSectors: number | null;
  pendingSectors: number | null;
  unsafeShutdowns: number | null;
  mediaErrors: number | null;
  smartSource: string;
  warnings: string[];
  attributes: SmartAttributeItem[];
}

export interface DiskHealthReport {
  scannedAt: string;
  durationMs: number;
  totalDisks: number;
  healthyCount: number;
  cautionCount: number;
  criticalCount: number;
  hottestTempC: number | null;
  disks: PhysicalDiskHealth[];
}

export interface DiskBenchmarkProgressEvent {
  stageId: string;
  stageLabel: string;
  progressPercent: number;
  currentMbS: number | null;
}

export interface DiskBenchProfileResult {
  id: string;
  label: string;
  blockLabel: string;
  readMbS: number;
  writeMbS: number;
  readIops: number;
  writeIops: number;
}

export interface DiskBenchmarkReport {
  completedAt: string;
  driveRoot: string;
  driveLabel: string;
  testSizeMib: number;
  durationMs: number;
  canceled: boolean;
  profiles: DiskBenchProfileResult[];
}

export type HardwareLinkStatus = "optimal" | "bottleneck" | "info";

export interface UsbHardwareDevice {
  id: string;
  name: string;
  manufacturer: string | null;
  deviceClass: string | null;
  hubName: string;
  portNumber: number;
  vendorId: string;
  productId: string;
  usbSpec: string;
  currentSpeed: string;
  currentSpeedMbps: number;
  maxDeviceSpeed: string;
  portSupportsUsb3: boolean;
  isHub: boolean;
  status: HardwareLinkStatus;
  statusNote: string | null;
  pnpId: string | null;
}

export interface PcieHardwareDevice {
  id: string;
  name: string;
  manufacturer: string | null;
  deviceClass: string;
  location: string | null;
  pnpId: string;
  currentGen: number | null;
  maxGen: number | null;
  currentWidth: number | null;
  maxWidth: number | null;
  currentLinkLabel: string;
  maxLinkLabel: string;
  status: HardwareLinkStatus;
  statusNote: string | null;
}

export interface RamSlotHardware {
  id: string;
  slotLabel: string;
  bankLabel: string | null;
  populated: boolean;
  capacityBytes: number;
  memoryType: string;
  configuredMtS: number | null;
  ratedMtS: number | null;
  manufacturer: string | null;
  partNumber: string | null;
  voltageMv: number | null;
  status: HardwareLinkStatus;
  statusNote: string | null;
}

export interface DisplayHardwareDevice {
  id: string;
  name: string;
  gdiName: string;
  primary: boolean;
  connector: string;
  gpuName: string;
  gpuIsIntegrated: boolean;
  width: number;
  height: number;
  currentHz: number;
  maxHz: number;
  bitsPerChannel: number | null;
  hdrSupported: boolean;
  hdrEnabled: boolean;
  status: HardwareLinkStatus;
  statusNote: string | null;
}

export interface HardwareInspectorReport {
  scannedAt: string;
  durationMs: number;
  totalBottlenecks: number;
  usbCount: number;
  usbBottlenecks: number;
  pcieCount: number;
  pcieBottlenecks: number;
  ramTotalBytes: number;
  ramPopulatedSlots: number;
  ramTotalSlots: number;
  ramChannelMode: string;
  ramBottlenecks: number;
  displayCount: number;
  displayBottlenecks: number;
  usbDevices: UsbHardwareDevice[];
  pcieDevices: PcieHardwareDevice[];
  ramSlots: RamSlotHardware[];
  displays: DisplayHardwareDevice[];
}

export type SharedComponentKind = "anti_cheat" | "runtime";

export interface DependentAppRef {
  programId: string;
  name: string;
  category: UninstallerCategory;
  evidence: string;
}

export interface ComponentDependencyInfo {
  programId: string;
  componentKind: SharedComponentKind;
  componentLabel: string;
  dependents: DependentAppRef[];
  isOrphan: boolean;
}

export interface BatchUninstallProgress {
  currentIndex: number;
  totalCount: number;
  currentProgramName: string;
}

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string;
  updateAvailable: boolean;
  noReleasesYet: boolean;
  releaseName: string;
  releaseNotes: string;
  publishedAt: string | null;
  htmlUrl: string;
  downloadUrl: string | null;
  sha256Url: string | null;
  assetName: string | null;
  assetSizeBytes: number | null;
}

export interface UpdateDownloadProgressEvent {
  stage: "downloading" | "verifying" | "applying" | "restarting" | string;
  downloadedBytes: number;
  totalBytes: number | null;
  percent: number;
}
