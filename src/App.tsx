import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import * as ContextMenu from "@radix-ui/react-context-menu";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import * as Tooltip from "@radix-ui/react-tooltip";
import { AnimatePresence, motion } from "motion/react";
import {
  Activity,
  AlertTriangle,
  ArrowUpDown,
  Check,
  CheckSquare,
  Command,
  Copy,
  Cpu,
  Database,
  Disc3,
  Download,
  ExternalLink,
  EyeOff,
  FileClock,
  Flame,
  Folder,
  FolderOpen,
  Gauge,
  HardDrive,
  History,
  Loader2,
  PackageMinus,
  Power,
  Radar,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  Settings,
  Sparkles,
  Square,
  Trash2,
} from "lucide-react";
import { BrandMark } from "./components/BrandMark";
import { Button } from "./components/ui/Button";
import { Toaster } from "./components/ui/Toaster";
import pkg from "../package.json";
import {
  clearCachedStartupUpdate,
  readCachedStartupUpdate,
  writeCachedStartupUpdate,
} from "./lib/updateCache";

const InspectorPanel = lazy(() =>
  import("./components/InspectorPanel").then((m) => ({
    default: m.InspectorPanel,
  })),
);
const SystemAuditView = lazy(() =>
  import("./components/SystemAuditView").then((m) => ({
    default: m.SystemAuditView,
  })),
);
const UninstallerView = lazy(() =>
  import("./components/UninstallerView").then((m) => ({
    default: m.UninstallerView,
  })),
);
const StorageAnalyzerView = lazy(() =>
  import("./components/StorageAnalyzerView").then((m) => ({
    default: m.StorageAnalyzerView,
  })),
);
const StartupView = lazy(() =>
  import("./components/StartupView").then((m) => ({
    default: m.StartupView,
  })),
);
const CrashDecoderView = lazy(() =>
  import("./components/CrashDecoderView").then((m) => ({
    default: m.CrashDecoderView,
  })),
);
const UpscalerView = lazy(() =>
  import("./components/UpscalerView").then((m) => ({
    default: m.UpscalerView,
  })),
);
const DiskHealthView = lazy(() =>
  import("./components/DiskHealthView").then((m) => ({
    default: m.DiskHealthView,
  })),
);
const HardwareInspectorView = lazy(() =>
  import("./components/HardwareInspectorView").then((m) => ({
    default: m.HardwareInspectorView,
  })),
);
const SettingsModal = lazy(() =>
  import("./components/SettingsModal").then((m) => ({
    default: m.SettingsModal,
  })),
);
const UpdateModal = lazy(() =>
  import("./components/UpdateModal").then((m) => ({
    default: m.UpdateModal,
  })),
);
const CommandPalette = lazy(() =>
  import("./components/ui/CommandPalette").then((m) => ({
    default: m.CommandPalette,
  })),
);
import { cn } from "./lib/hooks";
import { localizeContentTag, localizeScanProgress, t } from "./lib/i18n";
import type { TranslationKey } from "./lib/i18n";
import {
  localizeBackendAuditMessage,
  localizeBackendFindingName,
  localizeBackendSubtitle,
} from "./lib/localizeBackend";
import { backdropVariants, EASINGS, popVariants, SPRINGS } from "./lib/motion";
import { playSound } from "./lib/sound";
import { detectBrowserSystemLanguage, useUiStore } from "./stores/uiStore";
import type { AppSection, CategoryFilter, SortMode } from "./stores/uiStore";
import type {
  AuditCheck,
  AuditFixResult,
  AuditReport,
  BatchUninstallProgress,
  CleanupReport,
  CleanupTarget,
  ComponentDependencyInfo,
  CrashEvent,
  CrashReport,
  DiskBenchmarkProgressEvent,
  DiskBenchmarkReport,
  DiskHealthReport,
  DismAnalysisReport,
  HardwareInspectorReport,
  InstalledProgram,
  InventorySummary,
  LargeFileDeleteResult,
  LargeFileIconTarget,
  LargeFileItem,
  LargeFileScanReport,
  ProgramIconBatchEvent,
  ProgramIconTarget,
  ProgramSizeTarget,
  ProgramSizeUpdateEvent,
  RecycleBinInfo,
  ScanFinding,
  ScanProgressEvent,
  ScanReport,
  StartupItem,
  StartupReport,
  StartupToggleResult,
  StorageDriveInfo,
  StorageScanProgressEvent,
  SystemPreferences,
  UninstallExecutionResult,
  UninstallerInventoryReport,
  UpdateCheckResult,
  UpdateDownloadProgressEvent,
  UpscalerActionResult,
  UpscalerReport,
  UserExclusion,
} from "./types/forensics";
import {
  extractAppErrorMessage,
  formatBytes,
  formatDuration,
  formatShortDate,
} from "./utils/format";

interface SidebarModule {
  id: AppSection;
  labelKey: TranslationKey;
  shortLabelKey: TranslationKey;
  icon: typeof Radar;
}

const SIDEBAR_MODULES: readonly SidebarModule[] = [
  {
    id: "scanner",
    labelKey: "navScanner",
    shortLabelKey: "navScanner",
    icon: Radar,
  },
  {
    id: "uninstaller",
    labelKey: "navUninstaller",
    shortLabelKey: "navUninstallerShort",
    icon: PackageMinus,
  },
  {
    id: "storage",
    labelKey: "navStorage",
    shortLabelKey: "navStorageShort",
    icon: HardDrive,
  },
  {
    id: "startup",
    labelKey: "navStartup",
    shortLabelKey: "navStartupShort",
    icon: Power,
  },
  {
    id: "crashes",
    labelKey: "navCrashes",
    shortLabelKey: "navCrashesShort",
    icon: Activity,
  },
  {
    id: "upscaler",
    labelKey: "navUpscaler",
    shortLabelKey: "navUpscalerShort",
    icon: Sparkles,
  },
  {
    id: "disks",
    labelKey: "navDisks",
    shortLabelKey: "navDisksShort",
    icon: Disc3,
  },
  {
    id: "hardware",
    labelKey: "navHardware",
    shortLabelKey: "navHardwareShort",
    icon: Cpu,
  },
  {
    id: "audit",
    labelKey: "navAudit",
    shortLabelKey: "navAuditShort",
    icon: Gauge,
  },
  {
    id: "history",
    labelKey: "navHistory",
    shortLabelKey: "navHistoryShort",
    icon: History,
  },
];

const SORT_LABEL_KEYS: Record<SortMode, TranslationKey> = {
  size: "sortLargest",
  name: "sortNameAZ",
};

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/** Dev-only browser QA fixture enabled exclusively via `?demo=1` outside Tauri. */
function buildBrowserQaDemoReport(): {
  report: ScanReport;
} {
  const findings: ScanFinding[] = Array.from({ length: 18 }, (_, i) => {
    const categories = [
      "folder",
      "saves",
      "temp",
      "registry",
      "firewall",
    ] as const;
    const cat = categories[i % categories.length]!;
    const isSaves = cat === "saves";
    return {
      id: `demo-${i}`,
      category: cat,
      name:
        cat === "folder"
          ? `chm-updater-${i}`
          : cat === "saves"
            ? `Battlefield V (${i})`
            : cat === "temp"
              ? `LOG.old (${i})`
              : cat === "registry"
                ? `BraveSoftware (${i})`
                : `Battlefield V TCP (${i})`,
      path:
        cat === "firewall"
          ? `HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules\\Demo-${i}`
          : cat === "registry"
            ? `HKCU\\Software\\BraveSoftware_${i}`
            : `C:\\Users\\Demo\\AppData\\Local\\SampleApp_${i}`,
      displaySubtitle:
        cat === "firewall"
          ? `Deleted executable: E:\\SteamLibrary\\steamapps\\common\\Battlefield V\\bfv.exe`
          : null,
      sizeBytes:
        cat === "firewall" || cat === "registry" ? 0 : (i + 1) * 18_500_000,
      fileCount: i + 3,
      reason: isSaves
        ? "Battlefield V (uninstalled): contains saved settings or game progress for user review."
        : cat === "folder"
          ? "Clone Hero Manager (uninstalled): verified leftover folder safe to delete."
          : cat === "temp"
            ? "Rotated .old log file (safe to delete)."
            : cat === "registry"
              ? "Brave Browser is no longer installed: orphan registry key safe to delete."
              : "Orphan Windows Firewall rule pointing to deleted executable.",
      confidenceScore: isSaves ? 80 : 96,
      confidenceLevel: isSaves ? "medium" : "high",
      sourceRoot:
        cat === "saves"
          ? "Documents"
          : cat === "firewall"
            ? "Windows Firewall"
            : cat === "registry"
              ? "HKCU\\Software"
              : "AppData\\Local",
      hasUserData: isSaves,
      lastModified: new Date().toISOString(),
      evidence: [
        "Verified against active installed programs and Steam/Epic libraries.",
        "Preview fixture item for visual layout verification.",
      ],
      identifiedApp: isSaves ? "Battlefield V" : "Clone Hero Manager",
      identifiedVendor: isSaves ? "EA / DICE" : "Clone Hero Community",
      appCategory: isSaves ? "Game" : "Gaming Utility",
      knowledgeNote: isSaves
        ? "Graphics settings, profiles, and leftover files from Battlefield V."
        : "Song manager and local catalog tool for Clone Hero.",
      contentTags: isSaves ? ["Settings", "Saves"] : [],
    };
  });

  return {
    report: {
      scannedAt: new Date().toISOString(),
      durationMs: 3420,
      readOnlyMode: true,
      brainSignaturesCount: 145,
      inventorySummary: {
        totalItems: 1121,
        hklmPrograms: 77,
        wow6432Programs: 120,
        hkcuPrograms: 15,
        appxPackages: 82,
        activeServices: 714,
        steamAndEpicGames: 17,
        customDriveApps: 96,
        uniquePublishers: 58,
        trackedInstallPaths: 201,
        scanDurationMs: 120,
        readOnlyMode: true,
      },
      totalFindings: findings.length,
      totalReclaimableBytes: findings.reduce((acc, f) => acc + f.sizeBytes, 0),
      countsByCategory: {
        folders: findings.filter((f) => f.category === "folder").length,
        saves: findings.filter((f) => f.category === "saves").length,
        temp: findings.filter((f) => f.category === "temp").length,
        registry: findings.filter((f) => f.category === "registry").length,
        firewall: findings.filter((f) => f.category === "firewall").length,
      },
      countsByConfidence: {
        high: findings.filter((f) => f.confidenceLevel === "high").length,
        medium: findings.filter((f) => f.confidenceLevel === "medium").length,
        low: 0,
      },
      findings,
    },
  };
}

function buildBrowserQaDemoAuditReport(): AuditReport {
  return {
    auditedAt: new Date().toISOString(),
    durationMs: 2030,
    totalChecks: 11,
    needsAttentionCount: 5,
    optionalCount: 2,
    optimalCount: 4,
    autoFixableCount: 4,
    checks: [
      {
        id: "nvidia_shader_cache",
        category: "display",
        title: "NVIDIA Shader Cache Size",
        status: "needs_attention",
        impact: "medium",
        actionKind: "auto_fix",
        currentValue: "Driver Default (~4 GB)",
        recommendedValue: "10 GB (or Unlimited)",
        summary:
          "Raising NVIDIA's global shader cache to 10 GB prevents modern DX12/UE5 games from evicting compiled shaders and stuttering.",
        details: [
          "NVAPI DRS Global Profile (Setting 0x00AC8497)",
          "Current setting: Driver Default (~4 GB)",
          "Applies via official nvapi64.dll DRS API (takes effect on next game launch).",
        ],
        steps: [
          "Reversible 1-click fix via official nvapi64.dll (sets Global Shader Cache Size to 10 GB).",
        ],
        requiresReboot: false,
        settingsUri: null,
        canRevert: false,
      },
      {
        id: "hags",
        category: "display",
        title: "Hardware-Accelerated GPU Scheduling (HAGS)",
        status: "needs_attention",
        impact: "high",
        actionKind: "auto_fix",
        currentValue: "Disabled",
        recommendedValue: "Enabled",
        summary:
          "Reduces input latency by offloading VRAM scheduling to the GPU; required for DLSS Frame Generation.",
        details: [
          "Registry: HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\HwSchMode",
          "Current DWORD: 1",
        ],
        steps: [
          "Reversible 1-click fix (takes effect after restarting Windows).",
        ],
        requiresReboot: true,
        settingsUri: null,
        canRevert: false,
      },
      {
        id: "ram_xmp",
        category: "hardware",
        title: "RAM Speed (XMP / EXPO)",
        status: "needs_attention",
        impact: "high",
        actionKind: "bios_guide",
        currentValue: "2133 MHz (DDR4)",
        recommendedValue: "3200 MHz",
        summary:
          "RAM appears to be running at default JEDEC speed; enabling XMP/EXPO improves FPS and 1% lows by 10–25%.",
        details: [
          "DIMM_A2: 8 GB @ 2133 MHz (rated 3200 MHz)",
          "DIMM_B2: 8 GB @ 2133 MHz (rated 3200 MHz)",
          "Total memory: 16 GB (DDR4)",
        ],
        steps: [
          "Restart your PC and enter UEFI BIOS (press Del or F2 during startup).",
          "Look for XMP (Intel), EXPO (AMD AM5), or DOCP (ASUS AMD).",
          "Select Profile 1, save changes, and reboot.",
        ],
        requiresReboot: true,
        settingsUri: null,
        canRevert: false,
      },
      {
        id: "power_plan",
        category: "windows",
        title: "Windows Power Plan & CPU Cap",
        status: "needs_attention",
        impact: "medium",
        actionKind: "auto_fix",
        currentValue: "Balanced",
        recommendedValue: "High Performance (100% CPU)",
        summary:
          "Switching a desktop PC from Balanced to High Performance reduces frequency ramp latency and micro-stutters.",
        details: [
          "Active plan: Balanced",
          "Maximum processor state (AC): 100%",
          "Chassis type: Desktop",
        ],
        steps: [
          "Reversible 1-click switch via powercfg (previous scheme GUID is saved).",
        ],
        requiresReboot: false,
        settingsUri: null,
        canRevert: false,
      },
      {
        id: "fast_startup",
        category: "windows",
        title: "Windows Fast Startup",
        status: "needs_attention",
        impact: "stability",
        actionKind: "auto_fix",
        currentValue: "Enabled",
        recommendedValue: "Disabled",
        summary:
          "Fast Startup hibernates the kernel across shutdowns, carrying driver bugs and memory leaks for weeks.",
        details: [
          "Registry: HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\\HiberbootEnabled",
          "HiberbootEnabled: 1",
        ],
        steps: ["Reversible 1-click fix (applies on next Shutdown)."],
        requiresReboot: false,
        settingsUri: null,
        canRevert: false,
      },
      {
        id: "vrr",
        category: "display",
        title: "Variable Refresh Rate (VRR)",
        status: "optional",
        impact: "medium",
        actionKind: "auto_fix",
        currentValue: "Disabled",
        recommendedValue: "Enabled (G-Sync / FreeSync)",
        summary:
          "Allows Windows to enable Variable Refresh Rate in games that don't natively request it.",
        details: ["VRROptimizeEnable: Not set"],
        steps: ["Recommended if your monitor supports G-Sync or FreeSync."],
        requiresReboot: false,
        settingsUri: null,
        canRevert: false,
      },
      {
        id: "dism_winsxs",
        category: "storage_network",
        title: "Windows Component Store (WinSxS)",
        status: "optional",
        impact: "medium",
        actionKind: "analyze_dism",
        currentValue: "Not analyzed",
        recommendedValue: "Analyze on demand (~20s)",
        summary:
          "Checks whether obsolete Windows Update backups in WinSxS are worth cleaning before running DISM.",
        details: [
          "Read-only check: dism /online /cleanup-image /analyzecomponentstore",
          "Run on demand so System Audit stays instant (~2s).",
        ],
        steps: [
          "Click 'Analyze WinSxS' to inspect obsolete Windows Update packages (~15–25s).",
          "DISM Cleanup will only be recommended if reclaimable packages exist.",
        ],
        requiresReboot: false,
        settingsUri: null,
        canRevert: false,
      },
      {
        id: "resizable_bar",
        category: "hardware",
        title: "Resizable BAR / Smart Access Memory",
        status: "optimal",
        impact: "high",
        actionKind: "none",
        currentValue: "Enabled (8 GB BAR)",
        recommendedValue: "Enabled",
        summary:
          "CPU has full direct access to GPU VRAM instead of legacy 256 MB chunks.",
        details: [
          "GPU: NVIDIA GeForce RTX 3070",
          "Allocated BAR1 aperture: 8192 MiB (nvidia-smi BAR1)",
        ],
        steps: [],
        requiresReboot: false,
        settingsUri: null,
        canRevert: false,
      },
      {
        id: "monitor_refresh_rate",
        category: "display",
        title: "Monitor Refresh Rate",
        status: "optimal",
        impact: "high",
        actionKind: "none",
        currentValue: "200 Hz",
        recommendedValue: "200 Hz",
        summary:
          "All active monitors are running at their maximum supported refresh rate.",
        details: [
          "Display 1 (Primary): 2560x1440 @ 200 Hz (max 200 Hz)",
          "Display 2: 2560x1440 @ 170 Hz (max 170 Hz)",
        ],
        steps: [],
        requiresReboot: false,
        settingsUri: null,
        canRevert: false,
      },
      {
        id: "nvidia_power_mode",
        category: "display",
        title: "NVIDIA Global Power Mode",
        status: "optimal",
        impact: "stability",
        actionKind: "none",
        currentValue: "Normal (Driver Default)",
        recommendedValue: "Normal",
        summary:
          "Global power management lets the GPU downclock at idle while boosting automatically under gaming load.",
        details: [
          "NVAPI DRS Global Profile (Setting 0x1057EB71)",
          "Current setting: Normal (Driver Default)",
          "Use Prefer Maximum Performance per-game only for older titles that drop GPU clocks.",
        ],
        steps: [],
        requiresReboot: false,
        settingsUri: null,
        canRevert: false,
      },
      {
        id: "startup_apps",
        category: "windows",
        title: "Startup Apps Bloat",
        status: "optimal",
        impact: "medium",
        actionKind: "none",
        currentValue: "Clean (2 active)",
        recommendedValue: "No heavy bloat at boot",
        summary:
          "No heavy game launchers or updaters are configured to auto-start with Windows.",
        details: [
          "Active startup Run entries checked: 2",
          "Uses Windows' official StartupApproved\\Run flags (identical to Task Manager).",
        ],
        steps: [],
        requiresReboot: false,
        settingsUri: null,
        canRevert: false,
      },
    ],
  };
}

function buildBrowserQaDemoUninstallerReport(): UninstallerInventoryReport {
  const programs: InstalledProgram[] = [
    {
      id: "steam:1245620",
      name: "ELDEN RING",
      publisher: "FromSoftware / Bandai Namco",
      version: "1.16",
      installDate: "2026-09-14",
      installLocation: "E:\\SteamLibrary\\steamapps\\common\\ELDEN RING",
      estimatedSizeBytes: 68_420_000_000,
      source: "steam",
      category: "game",
      uninstallCommand: "steam://uninstall/1245620",
      quietUninstallCommand: null,
      registryKey: null,
      packageFullName: null,
      steamAppId: "1245620",
      isWindowsInstaller: false,
      bloatNote: null,
    },
    {
      id: "epic:fn-live",
      name: "Fortnite",
      publisher: "Epic Games",
      version: "32.10",
      installDate: "2026-11-02",
      installLocation: "E:\\EpicGames\\Fortnite",
      estimatedSizeBytes: 54_100_000_000,
      source: "epic",
      category: "game",
      uninstallCommand: null,
      quietUninstallCommand: null,
      registryKey: null,
      packageFullName: null,
      steamAppId: null,
      isWindowsInstaller: false,
      bloatNote: null,
    },
    {
      id: "win32:valorant-demo",
      name: "VALORANT",
      publisher: "Riot Games, Inc",
      version: null,
      installDate: "2026-10-12",
      installLocation: "E:\\Games\\Riot Games\\VALORANT\\live",
      estimatedSizeBytes: 0,
      needsSizeScan: true,
      source: "win32",
      category: "game",
      uninstallCommand: "\"E:\\Games\\Riot Games\\Riot Client\\RiotClientServices.exe\" --uninstall-product=valorant",
      quietUninstallCommand: null,
      registryKey: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Riot Game valorant.live",
      packageFullName: null,
      steamAppId: null,
      isWindowsInstaller: false,
      bloatNote: null,
    },
    {
      id: "win32:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AdobePremiere",
      name: "Adobe Premiere Pro 2026",
      publisher: "Adobe Inc.",
      version: "26.1.0",
      installDate: "2026-08-21",
      installLocation: "C:\\Program Files\\Adobe\\Adobe Premiere Pro 2026",
      estimatedSizeBytes: 8_940_000_000,
      source: "win32",
      category: "app",
      uninstallCommand:
        "\"C:\\Program Files\\Adobe\\Adobe Premiere Pro 2026\\Uninstall.exe\"",
      quietUninstallCommand:
        "\"C:\\Program Files\\Adobe\\Adobe Premiere Pro 2026\\Uninstall.exe\" --silent",
      registryKey:
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AdobePremiere",
      packageFullName: null,
      steamAppId: null,
      isWindowsInstaller: false,
      bloatNote: null,
    },
    {
      id: "win32:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{7-ZIP-MSI}",
      name: "7-Zip 24.09 (x64)",
      publisher: "Igor Pavlov",
      version: "24.09",
      installDate: "2026-05-11",
      installLocation: "C:\\Program Files\\7-Zip",
      estimatedSizeBytes: 6_200_000,
      source: "win32",
      category: "app",
      uninstallCommand: "MsiExec.exe /X{23170F69-40C1-2702-2409-000001000000}",
      quietUninstallCommand:
        "MsiExec.exe /X{23170F69-40C1-2702-2409-000001000000} /qn /norestart",
      registryKey:
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{7-ZIP-MSI}",
      packageFullName: null,
      steamAppId: null,
      isWindowsInstaller: true,
      bloatNote: null,
    },
    {
      id: "win32:riot-vanguard",
      name: "Riot Vanguard",
      publisher: "Riot Games, Inc.",
      version: "1.16.4",
      installDate: "2026-10-12",
      installLocation: "C:\\Program Files\\Riot Vanguard",
      estimatedSizeBytes: 124_000_000,
      source: "win32",
      category: "app",
      uninstallCommand: "\"C:\\Program Files\\Riot Vanguard\\installer.exe\" --uninstall",
      quietUninstallCommand: null,
      registryKey: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Riot Vanguard",
      packageFullName: null,
      steamAppId: null,
      isWindowsInstaller: false,
      bloatNote: null,
    },
    {
      id: "win32:ace-anticheat",
      name: "Anti-Cheat Expert (ACE)",
      publisher: "Tencent",
      version: "3.14.2",
      installDate: "2026-08-19",
      installLocation: "C:\\Program Files\\AntiCheatExpert",
      estimatedSizeBytes: 88_400_000,
      source: "win32",
      category: "app",
      uninstallCommand: "\"C:\\Program Files\\AntiCheatExpert\\Uninstall.exe\"",
      quietUninstallCommand: null,
      registryKey: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AntiCheatExpert",
      packageFullName: null,
      steamAppId: null,
      isWindowsInstaller: false,
      bloatNote: null,
    },
    {
      id: "appx:Clipchamp.Clipchamp_3.1.10920.0_neutral__yxz26nhyzhsrt",
      name: "Microsoft Clipchamp",
      publisher: "Microsoft Corporation",
      version: "3.1.10920.0",
      installDate: null,
      installLocation:
        "C:\\Program Files\\WindowsApps\\Clipchamp.Clipchamp_3.1.10920.0_neutral__yxz26nhyzhsrt",
      estimatedSizeBytes: 184_000_000,
      source: "appx",
      category: "windows_bloat",
      uninstallCommand: null,
      quietUninstallCommand: null,
      registryKey: null,
      packageFullName:
        "Clipchamp.Clipchamp_3.1.10920.0_neutral__yxz26nhyzhsrt",
      steamAppId: null,
      isWindowsInstaller: false,
      bloatNote:
        "Preinstalled web-based video editor. Safe to remove if unused; can be reinstalled from Microsoft Store.",
    },
    {
      id: "appx:Microsoft.BingNews_4.55.62231.0_x64__8wekyb3d8bbwe",
      name: "Microsoft News",
      publisher: "Microsoft Corporation",
      version: "4.55.62231.0",
      installDate: null,
      installLocation:
        "C:\\Program Files\\WindowsApps\\Microsoft.BingNews_4.55.62231.0_x64__8wekyb3d8bbwe",
      estimatedSizeBytes: 42_500_000,
      source: "appx",
      category: "windows_bloat",
      uninstallCommand: null,
      quietUninstallCommand: null,
      registryKey: null,
      packageFullName: "Microsoft.BingNews_4.55.62231.0_x64__8wekyb3d8bbwe",
      steamAppId: null,
      isWindowsInstaller: false,
      bloatNote:
        "Preinstalled MSN News app. Safe to remove if you don't use it.",
    },
  ];

  return {
    loadedAt: new Date().toISOString(),
    durationMs: 145,
    totalPrograms: programs.length,
    appsCount: programs.filter((p) => p.category === "app").length,
    gamesCount: programs.filter((p) => p.category === "game").length,
    bloatCount: programs.filter((p) => p.category === "windows_bloat").length,
    totalSizeBytes: programs.reduce((acc, p) => acc + p.estimatedSizeBytes, 0),
    programs,
  };
}

function buildBrowserQaDemoUninstallerIcons(): Record<string, string> {
  const makeIcon = (bg: string, label: string, fg = "#ffffff") =>
    `data:image/svg+xml;utf8,${encodeURIComponent(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="${bg}"/><text x="16" y="21" text-anchor="middle" font-family="Inter,Arial,sans-serif" font-size="13" font-weight="700" fill="${fg}">${label}</text></svg>`,
    )}`;

  return {
    "steam:1245620": makeIcon("#b45309", "ER"),
    "epic:fn-live": makeIcon("#2563eb", "FN"),
    "win32:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AdobePremiere":
      makeIcon("#1e1b4b", "Pr", "#a78bfa"),
    "win32:valorant-demo": makeIcon("#dc2626", "V"),
    "appx:Clipchamp.Clipchamp_3.1.10920.0_neutral__yxz26nhyzhsrt": makeIcon(
      "#7c3aed",
      "Cc",
    ),
  };
}

function buildBrowserQaDemoSweepResult(
  program: InstalledProgram,
): UninstallExecutionResult {
  const leftovers: ScanFinding[] = [
    {
      id: `demo-sweep-folder-${program.id}`,
      category: "folder",
      name: `${program.name} Cache`,
      path: `C:\\Users\\Demo\\AppData\\Local\\${program.name.replace(/\s+/g, "")}`,
      displaySubtitle: null,
      sizeBytes: 342_000_000,
      fileCount: 418,
      reason: `Residual data folder belonging to ${program.name}.`,
      confidenceScore: 95,
      confidenceLevel: "high",
      sourceRoot: "AppData\\Local",
      hasUserData: false,
      lastModified: new Date().toISOString(),
      evidence: [
        `Post-uninstall targeted sweep for '${program.name}'`,
        "Located in AppData\\Local",
      ],
      identifiedApp: program.name,
      identifiedVendor: program.publisher,
      appCategory: "Uninstalled Program",
      knowledgeNote: null,
      contentTags: [],
    },
    {
      id: `demo-sweep-reg-${program.id}`,
      category: "registry",
      name: program.name,
      path: `HKCU\\Software\\${program.name.replace(/\s+/g, "")}`,
      displaySubtitle: null,
      sizeBytes: 0,
      fileCount: 1,
      reason: `Orphan registry key left behind by ${program.name}.`,
      confidenceScore: 96,
      confidenceLevel: "high",
      sourceRoot: "HKCU\\Software",
      hasUserData: false,
      lastModified: null,
      evidence: [
        `Post-uninstall targeted sweep for '${program.name}'`,
        "Backup .reg file will be created automatically before deletion.",
      ],
      identifiedApp: program.name,
      identifiedVendor: program.publisher,
      appCategory: "Uninstalled Program",
      knowledgeNote: null,
      contentTags: [],
    },
    {
      id: `demo-sweep-saves-${program.id}`,
      category: "saves",
      name: `${program.name} Settings & Saves`,
      path: `C:\\Users\\Demo\\Documents\\${program.name}`,
      displaySubtitle: null,
      sizeBytes: 14_800_000,
      fileCount: 12,
      reason: `Residual folder belonging to ${program.name} (contains Settings / Saves — review before cleaning).`,
      confidenceScore: 80,
      confidenceLevel: "medium",
      sourceRoot: "Documents",
      hasUserData: true,
      lastModified: new Date().toISOString(),
      evidence: [
        `Post-uninstall targeted sweep for '${program.name}'`,
        "Contains user saves or settings — unchecked by default.",
      ],
      identifiedApp: program.name,
      identifiedVendor: program.publisher,
      appCategory: "Uninstalled Program",
      knowledgeNote: null,
      contentTags: ["Settings", "Saves"],
    },
  ];

  return {
    programId: program.id,
    programName: program.name,
    launchedUninstaller: false,
    uninstallerExitCode: null,
    stillRegistered: true,
    leftovers,
    totalLeftoverBytes: leftovers.reduce((acc, l) => acc + l.sizeBytes, 0),
    message: `Targeted leftover scan completed for ${program.name}.`,
  };
}

export function App() {
  const [inventorySummary, setInventorySummary] =
    useState<InventorySummary | null>(null);
  const [cleanupSessions, setCleanupSessions] = useState<CleanupReport[]>([]);
  const [cleaning, setCleaning] = useState(false);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [auditReport, setAuditReport] = useState<AuditReport | null>(null);
  const [auditing, setAuditing] = useState(false);
  const [applyingAuditId, setApplyingAuditId] = useState<string | null>(null);
  const [applyingAllAudit, setApplyingAllAudit] = useState(false);
  const [uninstallerReport, setUninstallerReport] =
    useState<UninstallerInventoryReport | null>(null);
  const [uninstallerIcons, setUninstallerIcons] = useState<
    Record<string, string>
  >({});
  const [uninstallerDeps, setUninstallerDeps] = useState<
    Record<string, ComponentDependencyInfo>
  >({});
  const [loadingUninstaller, setLoadingUninstaller] = useState(false);
  const [uninstallingId, setUninstallingId] = useState<string | null>(null);
  const [batchUninstallProgress, setBatchUninstallProgress] =
    useState<BatchUninstallProgress | null>(null);
  const [scanningLeftoversId, setScanningLeftoversId] = useState<string | null>(
    null,
  );
  const [sweepSession, setSweepSession] = useState<{
    program: InstalledProgram;
    result: UninstallExecutionResult;
  } | null>(null);
  const [storageDrives, setStorageDrives] = useState<StorageDriveInfo[]>([]);
  const [selectedStorageDrive, setSelectedStorageDrive] = useState<string>("");
  const [storageReport, setStorageReport] =
    useState<LargeFileScanReport | null>(null);
  const [largeFileIcons, setLargeFileIcons] = useState<Record<string, string>>(
    {},
  );
  const [scanningStorage, setScanningStorage] = useState(false);
  const [storageProgress, setStorageProgress] =
    useState<StorageScanProgressEvent | null>(null);
  const [deletingStorageFiles, setDeletingStorageFiles] = useState(false);
  const [startupReport, setStartupReport] = useState<StartupReport | null>(
    null,
  );
  const [startupIcons, setStartupIcons] = useState<Record<string, string>>({});
  const [loadingStartup, setLoadingStartup] = useState(false);
  const [togglingStartupId, setTogglingStartupId] = useState<string | null>(
    null,
  );
  const [crashReport, setCrashReport] = useState<CrashReport | null>(null);
  const [loadingCrashes, setLoadingCrashes] = useState(false);
  const [upscalerReport, setUpscalerReport] = useState<UpscalerReport | null>(
    null,
  );
  const [loadingUpscaler, setLoadingUpscaler] = useState(false);
  const [busyUpscalerDll, setBusyUpscalerDll] = useState<string | null>(null);
  const [diskHealthReport, setDiskHealthReport] =
    useState<DiskHealthReport | null>(null);
  const [loadingDiskHealth, setLoadingDiskHealth] = useState(false);
  const [diskBenchmarkReport, setDiskBenchmarkReport] =
    useState<DiskBenchmarkReport | null>(null);
  const [benchmarkingDisk, setBenchmarkingDisk] = useState(false);
  const [diskBenchmarkProgress, setDiskBenchmarkProgress] =
    useState<DiskBenchmarkProgressEvent | null>(null);
  const [hardwareReport, setHardwareReport] =
    useState<HardwareInspectorReport | null>(null);
  const [loadingHardware, setLoadingHardware] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(() =>
    isTauriRuntime() && useUiStore.getState().autoCheckUpdates
      ? readCachedStartupUpdate(pkg.version)
      : null,
  );
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateProgress, setUpdateProgress] =
    useState<UpdateDownloadProgressEvent | null>(null);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgressEvent | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [isMaximized, setIsMaximized] = useState(false);
  const [exclusions, setExclusions] = useState<UserExclusion[]>([]);
  const [exclusionsOpen, setExclusionsOpen] = useState(false);
  const [recycleBin, setRecycleBin] = useState<RecycleBinInfo | null>(null);
  const [confirmEmptyBinOpen, setConfirmEmptyBinOpen] = useState(false);
  const [emptyingBin, setEmptyingBin] = useState(false);
  const [isDragSelecting, setIsDragSelecting] = useState(false);
  const dragSelectModeRef = useRef<"select" | "deselect" | null>(null);
  const suppressCheckboxClickRef = useRef(false);

  const activeSection = useUiStore((s) => s.activeSection);
  const categoryFilter = useUiStore((s) => s.categoryFilter);
  const searchQuery = useUiStore((s) => s.searchQuery);
  const sortMode = useUiStore((s) => s.sortMode);
  const activeFindingId = useUiStore((s) => s.activeFindingId);
  const selectedIds = useUiStore((s) => s.selectedIds);
  const globalSilentUninstall = useUiStore((s) => s.globalSilentUninstall);
  const autoSweepAfterUninstall = useUiStore((s) => s.autoSweepAfterUninstall);
  const autoCheckUpdates = useUiStore((s) => s.autoCheckUpdates);
  const language = useUiStore((s) => s.resolvedLanguage);
  const resolvedTheme = useUiStore((s) => s.resolvedTheme);
  const settingsOpen = useUiStore((s) => s.settingsOpen);

  const setActiveSection = useUiStore((s) => s.setActiveSection);
  const setCategoryFilter = useUiStore((s) => s.setCategoryFilter);
  const setSearchQuery = useUiStore((s) => s.setSearchQuery);
  const setSortMode = useUiStore((s) => s.setSortMode);
  const setActiveFindingId = useUiStore((s) => s.setActiveFindingId);
  const toggleSelected = useUiStore((s) => s.toggleSelected);
  const setItemSelected = useUiStore((s) => s.setItemSelected);
  const setSelectedIds = useUiStore((s) => s.setSelectedIds);
  const clearSelection = useUiStore((s) => s.clearSelection);
  const setCommandPaletteOpen = useUiStore((s) => s.setCommandPaletteOpen);
  const setSettingsOpen = useUiStore((s) => s.setSettingsOpen);
  const syncSystemPreferences = useUiStore((s) => s.syncSystemPreferences);
  const pushToast = useUiStore((s) => s.pushToast);

  const inTauri = isTauriRuntime();

  useEffect(() => {
    if (!inTauri) {
      if (
        typeof window !== "undefined" &&
        new URLSearchParams(window.location.search).get("demo") === "1"
      ) {
        const demo = buildBrowserQaDemoReport();
        setReport(demo.report);
        setInventorySummary(demo.report.inventorySummary);
        setAuditReport(buildBrowserQaDemoAuditReport());
        setUninstallerReport(buildBrowserQaDemoUninstallerReport());
        setUninstallerIcons(buildBrowserQaDemoUninstallerIcons());
        setUninstallerDeps({
          "win32:riot-vanguard": {
            programId: "win32:riot-vanguard",
            componentKind: "anti_cheat",
            componentLabel: "Riot Vanguard",
            isOrphan: false,
            dependents: [
              {
                programId: "win32:valorant-demo",
                name: "VALORANT",
                category: "game",
                evidence: "Requires Riot Vanguard kernel anti-cheat",
              },
            ],
          },
          "win32:ace-anticheat": {
            programId: "win32:ace-anticheat",
            componentKind: "anti_cheat",
            componentLabel: "Anti-Cheat Expert (ACE)",
            isOrphan: true,
            dependents: [],
          },
        });
        setStorageDrives([
          {
            rootPath: "C:\\",
            deviceId: "C:",
            label: "Windows",
            fileSystem: "NTFS",
            isRemovable: false,
            totalBytes: 500_000_000_000,
            freeBytes: 120_000_000_000,
            usedBytes: 380_000_000_000,
            usedPercent: 76.0,
          },
          {
            rootPath: "E:\\",
            deviceId: "E:",
            label: "Games",
            fileSystem: "NTFS",
            isRemovable: false,
            totalBytes: 1_000_000_000_000,
            freeBytes: 240_000_000_000,
            usedBytes: 760_000_000_000,
            usedPercent: 76.0,
          },
        ]);
        setSelectedStorageDrive("C:\\");
        const demoLargeFiles: LargeFileScanReport["files"] = [
          {
            id: "c:\\users\\abyss\\videos\\gameplay_4k_raw.mkv",
            name: "gameplay_4k_raw.mkv",
            path: "C:\\Users\\Abyss\\Videos\\gameplay_4k_raw.mkv",
            parentDir: "C:\\Users\\Abyss\\Videos",
            sizeBytes: 1_840_000_000,
            extension: "mkv",
            category: "video",
            lastModified: "2026-12-20T14:22:00Z",
          },
          {
            id: "c:\\users\\abyss\\desktop\\trashday\\sharedassets0.assets.ress",
            name: "sharedassets0.assets.resS",
            path: "C:\\Users\\Abyss\\Desktop\\TrashDay\\sharedassets0.assets.resS",
            parentDir: "C:\\Users\\Abyss\\Desktop\\TrashDay",
            sizeBytes: 597_370_000,
            extension: "ress",
            category: "other",
            lastModified: "2026-12-20T10:15:00Z",
          },
          {
            id: "c:\\users\\abyss\\desktop\\trashday\\sharedassets4.assets.ress",
            name: "sharedassets4.assets.resS",
            path: "C:\\Users\\Abyss\\Desktop\\TrashDay\\sharedassets4.assets.resS",
            parentDir: "C:\\Users\\Abyss\\Desktop\\TrashDay",
            sizeBytes: 545_990_000,
            extension: "ress",
            category: "other",
            lastModified: "2026-12-20T10:15:00Z",
          },
          {
            id: "c:\\users\\abyss\\.affinity\\common\\3\\segmentationencoder_2.6.onnx",
            name: "SegmentationEncoder_2.6.onnx",
            path: "C:\\Users\\Abyss\\.affinity\\Common\\3\\SegmentationEncoder_2.6.onnx",
            parentDir: "C:\\Users\\Abyss\\.affinity\\Common\\3",
            sizeBytes: 332_710_000,
            extension: "onnx",
            category: "other",
            lastModified: "2026-07-27T08:00:00Z",
          },
          {
            id: "c:\\users\\abyss\\java\\jvm.zip",
            name: "jvm.zip",
            path: "C:\\Users\\Abyss\\Java\\jvm.zip",
            parentDir: "C:\\Users\\Abyss\\Java",
            sizeBytes: 323_800_000,
            extension: "zip",
            category: "compressed",
            lastModified: "2026-07-03T18:30:00Z",
          },
          {
            id: "c:\\users\\abyss\\saved games\\respawn\\psocache.pso",
            name: "psoCache.pso",
            path: "C:\\Users\\Abyss\\Saved Games\\Respawn\\psoCache.pso",
            parentDir: "C:\\Users\\Abyss\\Saved Games\\Respawn",
            sizeBytes: 322_430_000,
            extension: "pso",
            category: "other",
            lastModified: "2026-11-21T20:10:00Z",
          },
          {
            id: "c:\\users\\abyss\\pictures\\poster_master.psd",
            name: "poster_master.psd",
            path: "C:\\Users\\Abyss\\Pictures\\poster_master.psd",
            parentDir: "C:\\Users\\Abyss\\Pictures",
            sizeBytes: 186_400_000,
            extension: "psd",
            category: "picture",
            lastModified: "2026-11-02T12:00:00Z",
          },
          {
            id: "c:\\users\\abyss\\music\\soundtrack_lossless.flac",
            name: "soundtrack_lossless.flac",
            path: "C:\\Users\\Abyss\\Music\\soundtrack_lossless.flac",
            parentDir: "C:\\Users\\Abyss\\Music",
            sizeBytes: 94_200_000,
            extension: "flac",
            category: "audio",
            lastModified: "2026-10-14T09:00:00Z",
          },
          {
            id: "c:\\users\\abyss\\documents\\hardware_manual_2026.pdf",
            name: "hardware_manual_2026.pdf",
            path: "C:\\Users\\Abyss\\Documents\\hardware_manual_2026.pdf",
            parentDir: "C:\\Users\\Abyss\\Documents",
            sizeBytes: 48_600_000,
            extension: "pdf",
            category: "document",
            lastModified: "2026-09-18T11:30:00Z",
          },
        ];
        setStorageReport({
          scannedAt: new Date().toISOString(),
          drivePath: "C:\\",
          driveLetter: "C:",
          durationMs: 920,
          minSizeBytes: 10 * 1024 * 1024,
          totalBytes: demoLargeFiles.reduce((acc, f) => acc + f.sizeBytes, 0),
          totalCount: demoLargeFiles.length,
          canceled: false,
          files: demoLargeFiles,
        });
        const makeFileDemoIcon = (bg: string, label: string) =>
          `data:image/svg+xml;utf8,${encodeURIComponent(
            `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M5 2h9l5 5v15H5z" fill="${bg}" rx="2"/><path d="M14 2v5h5" fill="rgba(255,255,255,0.28)"/><text x="12" y="17.5" text-anchor="middle" font-family="Inter,Arial,sans-serif" font-size="6.5" font-weight="700" fill="#fff">${label}</text></svg>`,
          )}`;
        setLargeFileIcons({
          "ext:mkv": makeFileDemoIcon("#d97706", "MKV"),
          "ext:zip": makeFileDemoIcon("#ca8a04", "ZIP"),
          "ext:psd": makeFileDemoIcon("#2563eb", "PSD"),
          "ext:flac": makeFileDemoIcon("#7c3aed", "FLAC"),
          "ext:pdf": makeFileDemoIcon("#dc2626", "PDF"),
          "ext:ress": makeFileDemoIcon("#52525b", "RES"),
          "ext:onnx": makeFileDemoIcon("#475569", "AI"),
          "ext:pso": makeFileDemoIcon("#52525b", "PSO"),
        });
        const demoStartupItems: StartupItem[] = [
          {
            id: "reg:hkcu:run:Discord",
            name: "Discord",
            rawName: "Discord",
            publisher: "Discord Inc.",
            description:
              "Starts Discord automatically at Windows boot. Disabling speeds up boot; you can still open Discord normally anytime.",
            source: "registry_user",
            location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            command:
              '"C:\\Users\\Abyss\\AppData\\Local\\Discord\\Update.exe" --processStart Discord.exe',
            executablePath:
              "C:\\Users\\Abyss\\AppData\\Local\\Discord\\Update.exe",
            triggerSummary: "At logon",
            enabled: true,
            impact: "high",
            safety: "safe",
            canToggle: true,
            fileExists: true,
          },
          {
            id: "reg:hkcu:run:Spotify",
            name: "Spotify",
            rawName: "Spotify",
            publisher: "Spotify AB",
            description:
              "Launches Spotify in the background on every boot, consuming RAM and CPU before you play music.",
            source: "registry_user",
            location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            command:
              '"C:\\Users\\Abyss\\AppData\\Roaming\\Spotify\\Spotify.exe" --autostart --minimized',
            executablePath:
              "C:\\Users\\Abyss\\AppData\\Roaming\\Spotify\\Spotify.exe",
            triggerSummary: "At logon",
            enabled: true,
            impact: "high",
            safety: "safe",
            canToggle: true,
            fileExists: true,
          },
          {
            id: "task:\\Ubisoft\\Ubisoft Connect Background Update",
            name: "Ubisoft Connect Background Update",
            rawName: "Ubisoft Connect Background Update",
            publisher: "Ubisoft",
            description:
              "Background updater or auto-start for Ubisoft Connect. Safe to disable; Ubisoft updates when opened.",
            source: "scheduled_task",
            location: "\\Ubisoft\\Ubisoft Connect Background Update",
            command:
              '"C:\\Program Files (x86)\\Ubisoft\\Ubisoft Game Launcher\\upc.exe" --background-update',
            executablePath:
              "C:\\Program Files (x86)\\Ubisoft\\Ubisoft Game Launcher\\upc.exe",
            triggerSummary: "Daily, At logon",
            enabled: true,
            impact: "high",
            safety: "safe",
            canToggle: true,
            fileExists: true,
          },
          {
            id: "task:\\NvDriverUpdateCheckDaily",
            name: "NvDriverUpdateCheckDaily",
            rawName: "NvDriverUpdateCheckDaily_{B2FE1952}",
            publisher: "NVIDIA Corporation",
            description:
              "Scheduled background task checking for NVIDIA driver or NVIDIA App updates. Safe to disable if you update drivers manually.",
            source: "scheduled_task",
            location: "\\NvDriverUpdateCheckDaily_{B2FE1952}",
            command:
              '"C:\\Program Files\\NVIDIA Corporation\\NVIDIA App\\CEF\\NVIDIA App.exe" --check-updates',
            executablePath:
              "C:\\Program Files\\NVIDIA Corporation\\NVIDIA App\\CEF\\NVIDIA App.exe",
            triggerSummary: "Daily",
            enabled: true,
            impact: "medium",
            safety: "safe",
            canToggle: true,
            fileExists: true,
          },
          {
            id: "reg:hkcu:run:LGHUB",
            name: "LGHUB",
            rawName: "LGHUB",
            publisher: "Logitech",
            description:
              "Logitech G HUB tray for mouse DPI profiles, macros, and RGB lighting. Only disable if you use onboard memory profiles.",
            source: "registry_user",
            location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            command:
              '"C:\\Program Files\\LGHUB\\system_tray\\lghub_system_tray.exe" --minimized',
            executablePath:
              "C:\\Program Files\\LGHUB\\system_tray\\lghub_system_tray.exe",
            triggerSummary: "At logon",
            enabled: true,
            impact: "low",
            safety: "caution",
            canToggle: true,
            fileExists: true,
          },
          {
            id: "reg:hklm:run:Riot Vanguard",
            name: "Riot Vanguard",
            rawName: "Riot Vanguard",
            publisher: "Riot Games",
            description:
              "Riot Vanguard kernel anti-cheat tray. Protected because disabling it prevents Valorant and League of Legends from launching.",
            source: "registry_machine",
            location: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            command: '"C:\\Program Files\\Riot Vanguard\\vgtray.exe"',
            executablePath: "C:\\Program Files\\Riot Vanguard\\vgtray.exe",
            triggerSummary: "At logon",
            enabled: true,
            impact: "low",
            safety: "protected",
            canToggle: false,
            fileExists: true,
          },
          {
            id: "task:\\Microsoft\\Office\\Office Automatic Updates 2.0",
            name: "Office Automatic Updates 2.0",
            rawName: "Office Automatic Updates 2.0",
            publisher: "Microsoft Corporation",
            description:
              "Background Microsoft Office maintenance, telemetry, or updater task. Safe to disable; Office can still be updated manually.",
            source: "scheduled_task",
            location: "\\Microsoft\\Office\\Office Automatic Updates 2.0",
            command:
              '"C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeC2RClient.exe" /frequentupdate',
            executablePath:
              "C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeC2RClient.exe",
            triggerSummary: "Daily",
            enabled: false,
            impact: "medium",
            safety: "safe",
            canToggle: true,
            fileExists: true,
          },
        ];
        setStartupReport({
          loadedAt: new Date().toISOString(),
          durationMs: 48,
          totalCount: demoStartupItems.length,
          enabledCount: demoStartupItems.filter((i) => i.enabled).length,
          disabledCount: demoStartupItems.filter((i) => !i.enabled).length,
          startupAppsCount: demoStartupItems.filter(
            (i) => i.source !== "scheduled_task",
          ).length,
          scheduledTasksCount: demoStartupItems.filter(
            (i) => i.source === "scheduled_task",
          ).length,
          highImpactCount: demoStartupItems.filter(
            (i) => i.enabled && i.impact === "high",
          ).length,
          items: demoStartupItems,
        });
        const makeStartupDemoIcon = (bg: string, label: string) =>
          `data:image/svg+xml;utf8,${encodeURIComponent(
            `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="${bg}"/><text x="16" y="21" text-anchor="middle" font-family="Inter,Arial,sans-serif" font-size="12" font-weight="700" fill="#fff">${label}</text></svg>`,
          )}`;
        setStartupIcons({
          "reg:hkcu:run:Discord": makeStartupDemoIcon("#5865f2", "Dc"),
          "reg:hkcu:run:Spotify": makeStartupDemoIcon("#1db954", "Sp"),
          "task:\\Ubisoft\\Ubisoft Connect Background Update":
            makeStartupDemoIcon("#0070ff", "Ub"),
          "task:\\NvDriverUpdateCheckDaily": makeStartupDemoIcon("#76b900", "NV"),
          "reg:hkcu:run:LGHUB": makeStartupDemoIcon("#00b8fc", "LG"),
          "reg:hklm:run:Riot Vanguard": makeStartupDemoIcon("#dc2626", "VG"),
          "task:\\Microsoft\\Office\\Office Automatic Updates 2.0":
            makeStartupDemoIcon("#ea580c", "Of"),
        });
        const demoCrashEvents: CrashEvent[] = [
          {
            id: "whea:18:70488",
            timestamp: "2026-12-23T01:16:17Z",
            category: "whea",
            severity: "critical",
            title: "WHEA Cache Hierarchy Error (APIC ID 8)",
            culprit: "CPU APIC ID 8 (Core ~4) · MCA Bank 5",
            stopCode: "0xBEA0000000000108",
            stopCodeName: "Cache Hierarchy / Bus Error",
            provider: "Microsoft-Windows-WHEA-Logger",
            eventId: 18,
            occurrences: 1,
            summary:
              "Fatal CPU Cache Hierarchy / Bus Interconnect hardware error. Almost always caused by an aggressive CPU undervolt (AMD Curve Optimizer / PBO) or unstable CPU/RAM voltage.",
            likelyCauses: [
              "AMD Ryzen Curve Optimizer / PBO negative offset too aggressive on this specific core.",
              "Insufficient CPU Vcore or unstable Infinity Fabric (FCLK) / XMP / EXPO memory.",
              "Outdated motherboard BIOS / AGESA microcode.",
            ],
            steps: [
              "If using AMD PBO / Curve Optimizer, reduce the negative offset on the affected core (e.g. -25 -> -15) or set Curve Optimizer back to Auto.",
              "Update your motherboard BIOS (latest AGESA/microcode) and Chipset drivers.",
              "Stress-test per-core stability with CoreCycler or OCCT.",
            ],
            technicalDetails: [
              "Processor APIC ID: 8",
              "MCA Bank: 5",
              "MCi_STATUS: 0xbea0000000000108",
              "WHEA ErrorType: 9",
            ],
            relatedPath: null,
          },
          {
            id: "kp41:41:70427",
            timestamp: "2026-12-23T01:16:09Z",
            category: "power_loss",
            severity: "critical",
            title: "Unexpected Reboot / Power Loss (Kernel-Power 41)",
            culprit: "Power Supply / CPU Hardware Reset",
            stopCode: "Event 41",
            stopCodeName: "BugcheckCode 0 (Abrupt Reset)",
            provider: "Microsoft-Windows-Kernel-Power",
            eventId: 41,
            occurrences: 1,
            summary:
              "Windows restarted abruptly without a clean shutdown (BugcheckCode = 0). Check if a WHEA hardware error occurred at the exact same timestamp, or if the PSU/thermals tripped.",
            likelyCauses: [
              "Instant CPU hardware reboot (check for a WHEA Event 18 right beside this timestamp).",
              "Power supply (PSU) transient over-current trip during heavy GPU load.",
            ],
            steps: [
              "Check if a WHEA Hardware Error appears within seconds of this event — if yes, fix the CPU/RAM voltage first.",
              "Monitor CPU & GPU max temperatures under load (HWiNFO64).",
            ],
            technicalDetails: [
              "BugcheckCode: 0 (no Blue Screen written)",
              "LongPowerButtonPressDetected: false",
            ],
            relatedPath: null,
          },
          {
            id: "tdr:4101:68211",
            timestamp: "2026-12-21T21:40:00Z",
            category: "gpu_tdr",
            severity: "critical",
            title: "GPU Driver Reset / TDR (nvlddmkm)",
            culprit: "nvlddmkm",
            stopCode: "Event 4101",
            stopCodeName: "Timeout Detection & Recovery",
            provider: "Display",
            eventId: 4101,
            occurrences: 1,
            summary:
              "Your graphics driver stopped responding and Windows reset the GPU (often causes a black screen flash or immediate game crash).",
            likelyCauses: [
              "Unstable GPU core/VRAM overclock or undervolt.",
              "Corrupted graphics driver installation or shader cache.",
            ],
            steps: [
              "Reset GPU clocks/undervolt to stock in MSI Afterburner or AMD Adrenalin.",
              "Do a clean GPU driver reinstall using DDU (Display Driver Uninstaller) in Safe Mode.",
            ],
            technicalDetails: ["Driver: nvlddmkm"],
            relatedPath: null,
          },
          {
            id: "app:1000:39207",
            timestamp: "2026-12-23T01:27:10Z",
            category: "app_crash",
            severity: "warning",
            title: "Topaz Video AI.exe Crashed",
            culprit: "ntdll.dll (STATUS_HEAP_CORRUPTION)",
            stopCode: "0xC0000374",
            stopCodeName: "STATUS_HEAP_CORRUPTION",
            provider: "Application Error",
            eventId: 1000,
            occurrences: 1,
            summary:
              "Memory heap corruption inside the application (usually an app bug, buggy plugin/codec, or unstable RAM).",
            likelyCauses: [
              "Faulting module 'ntdll.dll' threw STATUS_HEAP_CORRUPTION (0xC0000374).",
              "Application bug, corrupted game/app files, incompatible mod/plugin, or unstable RAM.",
            ],
            steps: [
              "Verify integrity of app/game files or reinstall the affected app.",
              "If multiple unrelated apps crash with 0xC0000005 / 0xC0000374, test RAM stability.",
            ],
            technicalDetails: [
              "Application: Topaz Video AI.exe",
              "Faulting Module: ntdll.dll",
              "Exception Code: 0xC0000374 (STATUS_HEAP_CORRUPTION)",
              "App Version: 7.1.6.0",
            ],
            relatedPath:
              "E:\\Programas\\Topaz Labs LLC\\Topaz Video AI\\Topaz Video AI.exe",
          },
          {
            id: "app:1000:39150",
            timestamp: "2026-12-22T00:18:22Z",
            category: "app_crash",
            severity: "warning",
            title: "steamwebhelper.exe Crashed",
            culprit: "libcef.dll (ACCESS_VIOLATION)",
            stopCode: "0xC0000005",
            stopCodeName: "ACCESS_VIOLATION",
            provider: "Application Error",
            eventId: 1000,
            occurrences: 3,
            summary:
              "The application tried to read or write invalid memory (bug in the app, mod conflict, or unstable RAM/GPU driver).",
            likelyCauses: [
              "Faulting module 'libcef.dll' threw ACCESS_VIOLATION (0xC0000005).",
            ],
            steps: [
              "Clear Steam web browser cache or restart Steam.",
            ],
            technicalDetails: [
              "Application: steamwebhelper.exe",
              "Faulting Module: libcef.dll",
              "Exception Code: 0xC0000005 (ACCESS_VIOLATION)",
            ],
            relatedPath: null,
          },
        ];
        setCrashReport({
          scannedAt: new Date().toISOString(),
          durationMs: 36,
          windowDays: 60,
          stabilityStatus: "unstable",
          totalEvents: demoCrashEvents.length,
          hardwareBsodCount: 2,
          gpuTdrCount: 1,
          appCrashCount: 2,
          minidumpCount: 0,
          minidumps: [],
          events: demoCrashEvents,
        });
        setUpscalerReport({
          scannedAt: new Date().toISOString(),
          durationMs: 240,
          gpuName: "NVIDIA GeForce RTX 3070",
          supportsDlss: true,
          supportsFrameGen: false,
          manifestOnline: true,
          gamesCount: 3,
          updatableCount: 1,
          swappedCount: 1,
          antiCheatCount: 1,
          catalog: [
            {
              kind: "dlss",
              version: "310.9.16.0",
              versionNumber: 87257281436057600,
              md5Hash: "C77DDAE731F54720DDEEEE06AC356C5A",
              zipMd5Hash: "CBBBCDC70DB1A635C04C038F7C69D676",
              downloadUrl:
                "https://dlss-swapper-downloads.beeradmoore.com/dlss/demo.zip",
              fileSize: 74_187_376,
              zipFileSize: 45_333_524,
              signedDatetime: "2026-09-15T09:02:54Z",
              isCachedLocally: true,
            },
            {
              kind: "dlss",
              version: "310.9.1.0",
              versionNumber: 87257281435074560,
              md5Hash: "A0DAC8AB01C00F56A1DE1BC383F4147C",
              zipMd5Hash: "9F2C3E9E0A4750E818E6CD07D85B7425",
              downloadUrl:
                "https://dlss-swapper-downloads.beeradmoore.com/dlss/demo2.zip",
              fileSize: 58_956_912,
              zipFileSize: 31_123_445,
              signedDatetime: "2026-09-02T17:45:36Z",
              isCachedLocally: false,
            },
          ],
          games: [
            {
              id: "e:\\steamlibrary\\steamapps\\common\\cyberpunk 2077",
              name: "Cyberpunk 2077",
              platform: "Steam",
              installDir: "E:\\SteamLibrary\\steamapps\\common\\Cyberpunk 2077",
              antiCheat: null,
              canSwap: true,
              hasUpdate: true,
              hasSwapped: false,
              dlls: [
                {
                  id: "e:\\steamlibrary\\steamapps\\common\\cyberpunk 2077\\bin\\x64\\nvngx_dlss.dll",
                  kind: "dlss",
                  fileName: "nvngx_dlss.dll",
                  fullPath:
                    "E:\\SteamLibrary\\steamapps\\common\\Cyberpunk 2077\\bin\\x64\\nvngx_dlss.dll",
                  currentVersion: "3.7.10.0",
                  currentVersionNumber: 844455013154816,
                  latestVersion: "310.9.16.0",
                  latestVersionNumber: 87257281436057600,
                  updateAvailable: true,
                  isSwapped: false,
                  originalVersion: null,
                  swappedAt: null,
                  gpuSupported: true,
                  gpuNote: null,
                },
                {
                  id: "e:\\steamlibrary\\steamapps\\common\\cyberpunk 2077\\bin\\x64\\nvngx_dlssg.dll",
                  kind: "dlss_g",
                  fileName: "nvngx_dlssg.dll",
                  fullPath:
                    "E:\\SteamLibrary\\steamapps\\common\\Cyberpunk 2077\\bin\\x64\\nvngx_dlssg.dll",
                  currentVersion: "3.7.10.0",
                  currentVersionNumber: 844455013154816,
                  latestVersion: "310.9.16.0",
                  latestVersionNumber: 87257281436057600,
                  updateAvailable: true,
                  isSwapped: false,
                  originalVersion: null,
                  swappedAt: null,
                  gpuSupported: false,
                  gpuNote:
                    "DLSS Frame Generation requires an RTX 40 / 50 series GPU",
                },
              ],
            },
            {
              id: "e:\\games\\modrinthapp\\profiles\\radiance",
              name: "Radiance (Modrinth)",
              platform: "Custom",
              installDir: "E:\\Games\\ModrinthApp\\profiles\\Radiance",
              antiCheat: null,
              canSwap: true,
              hasUpdate: false,
              hasSwapped: true,
              dlls: [
                {
                  id: "e:\\games\\modrinthapp\\profiles\\radiance\\radiance\\nvngx_dlss.dll",
                  kind: "dlss",
                  fileName: "nvngx_dlss.dll",
                  fullPath:
                    "E:\\Games\\ModrinthApp\\profiles\\Radiance\\radiance\\nvngx_dlss.dll",
                  currentVersion: "310.9.16.0",
                  currentVersionNumber: 87257281436057600,
                  latestVersion: "310.9.16.0",
                  latestVersionNumber: 87257281436057600,
                  updateAvailable: false,
                  isSwapped: true,
                  originalVersion: "310.6.0.0",
                  swappedAt: new Date().toISOString(),
                  gpuSupported: true,
                  gpuNote: null,
                },
              ],
            },
            {
              id: "e:\\steamlibrary\\steamapps\\common\\delta force",
              name: "Delta Force",
              platform: "Steam",
              installDir: "E:\\SteamLibrary\\steamapps\\common\\Delta Force",
              antiCheat: "Anti-Cheat Expert (ACE)",
              canSwap: false,
              hasUpdate: false,
              hasSwapped: false,
              dlls: [
                {
                  id: "e:\\steamlibrary\\steamapps\\common\\delta force\\nvngx_dlss.dll",
                  kind: "dlss",
                  fileName: "nvngx_dlss.dll",
                  fullPath:
                    "E:\\SteamLibrary\\steamapps\\common\\Delta Force\\nvngx_dlss.dll",
                  currentVersion: "3.1.1.0",
                  currentVersionNumber: 844429241253888,
                  latestVersion: "310.9.16.0",
                  latestVersionNumber: 87257281436057600,
                  updateAvailable: true,
                  isSwapped: false,
                  originalVersion: null,
                  swappedAt: null,
                  gpuSupported: true,
                  gpuNote: null,
                },
              ],
            },
          ],
        });
        setDiskHealthReport({
          scannedAt: new Date().toISOString(),
          durationMs: 92,
          totalDisks: 3,
          healthyCount: 2,
          cautionCount: 1,
          criticalCount: 0,
          hottestTempC: 46,
          disks: [
            {
              id: "disk:0",
              diskNumber: 0,
              model: "Samsung SSD 990 PRO 2TB",
              serial: "S73WNJ0W412018A",
              firmware: "4B2QJXD7",
              mediaType: "NVMe SSD",
              busType: "PCIe NVMe",
              sizeBytes: 2_000_398_934_016,
              driveLetters: ["E:"],
              verdict: "good",
              healthPercent: 99,
              temperatureC: 46,
              powerOnHours: 1420,
              powerCycles: 312,
              totalWrittenGb: 18_420,
              totalReadGb: 24_110,
              availableSparePct: 100,
              reallocatedSectors: null,
              pendingSectors: null,
              unsafeShutdowns: 4,
              mediaErrors: 0,
              smartSource: "NVMe SMART Log",
              warnings: [],
              attributes: [
                {
                  idHex: "0x01",
                  name: "Critical Warning",
                  current: null,
                  worst: null,
                  threshold: null,
                  rawValue: 0,
                  displayValue: "OK (0x00)",
                  status: "good",
                },
                {
                  idHex: "0x02",
                  name: "Composite Temperature",
                  current: null,
                  worst: null,
                  threshold: null,
                  rawValue: 46,
                  displayValue: "46 °C",
                  status: "good",
                },
                {
                  idHex: "0x03",
                  name: "Available Spare",
                  current: 100,
                  worst: null,
                  threshold: 10,
                  rawValue: 100,
                  displayValue: "100%",
                  status: "good",
                },
                {
                  idHex: "0x05",
                  name: "Percentage Used",
                  current: 99,
                  worst: null,
                  threshold: null,
                  rawValue: 1,
                  displayValue: "1% used (99% left)",
                  status: "good",
                },
                {
                  idHex: "0x07",
                  name: "Data Units Written",
                  current: null,
                  worst: null,
                  threshold: null,
                  rawValue: 35_976_562,
                  displayValue: "18.42 TB",
                  status: "good",
                },
                {
                  idHex: "0x0C",
                  name: "Power On Hours",
                  current: null,
                  worst: null,
                  threshold: null,
                  rawValue: 1420,
                  displayValue: "1,420 hrs",
                  status: "good",
                },
                {
                  idHex: "0x0E",
                  name: "Media and Data Integrity Errors",
                  current: null,
                  worst: null,
                  threshold: null,
                  rawValue: 0,
                  displayValue: "0",
                  status: "good",
                },
              ],
            },
            {
              id: "disk:1",
              diskNumber: 1,
              model: "KINGSTON SA400S37240G",
              serial: "50026B7684A19C02",
              firmware: "SBFK61E1",
              mediaType: "SATA SSD",
              busType: "SATA",
              sizeBytes: 240_057_409_536,
              driveLetters: ["C:"],
              verdict: "good",
              healthPercent: 94,
              temperatureC: 37,
              powerOnHours: 6180,
              powerCycles: 1204,
              totalWrittenGb: 11_240,
              totalReadGb: 9_820,
              availableSparePct: null,
              reallocatedSectors: 0,
              pendingSectors: 0,
              unsafeShutdowns: 11,
              mediaErrors: 0,
              smartSource: "ATA S.M.A.R.T.",
              warnings: [],
              attributes: [
                {
                  idHex: "0x09",
                  name: "Power-On Hours",
                  current: 100,
                  worst: 100,
                  threshold: 0,
                  rawValue: 6180,
                  displayValue: "6,180 hrs",
                  status: "good",
                },
                {
                  idHex: "0x0C",
                  name: "Power Cycle Count",
                  current: 100,
                  worst: 100,
                  threshold: 0,
                  rawValue: 1204,
                  displayValue: "1,204",
                  status: "good",
                },
                {
                  idHex: "0xC2",
                  name: "Temperature",
                  current: 63,
                  worst: 50,
                  threshold: 0,
                  rawValue: 37,
                  displayValue: "37 °C",
                  status: "good",
                },
                {
                  idHex: "0xE7",
                  name: "SSD Life Left",
                  current: 94,
                  worst: 94,
                  threshold: 10,
                  rawValue: 6,
                  displayValue: "94%",
                  status: "good",
                },
                {
                  idHex: "0xF1",
                  name: "Total Host Writes",
                  current: 100,
                  worst: 100,
                  threshold: 0,
                  rawValue: 11_240,
                  displayValue: "11.24 TB",
                  status: "good",
                },
              ],
            },
            {
              id: "disk:2",
              diskNumber: 2,
              model: "ST20000NT001-3LT101",
              serial: "ZVT82K91",
              firmware: "EN01",
              mediaType: "SATA HDD",
              busType: "SATA",
              sizeBytes: 20_000_588_955_648,
              driveLetters: ["D:"],
              verdict: "caution",
              healthPercent: null,
              temperatureC: 41,
              powerOnHours: 11_840,
              powerCycles: 410,
              totalWrittenGb: null,
              totalReadGb: null,
              availableSparePct: null,
              reallocatedSectors: 2,
              pendingSectors: 0,
              unsafeShutdowns: null,
              mediaErrors: 0,
              smartSource: "ATA S.M.A.R.T.",
              warnings: [
                "Reallocated sectors detected (2) — monitor closely and keep backups.",
              ],
              attributes: [
                {
                  idHex: "0x05",
                  name: "Reallocated Sectors Count",
                  current: 99,
                  worst: 99,
                  threshold: 10,
                  rawValue: 2,
                  displayValue: "2",
                  status: "caution",
                },
                {
                  idHex: "0x09",
                  name: "Power-On Hours",
                  current: 87,
                  worst: 87,
                  threshold: 0,
                  rawValue: 11_840,
                  displayValue: "11,840 hrs",
                  status: "good",
                },
                {
                  idHex: "0xC2",
                  name: "Temperature",
                  current: 41,
                  worst: 49,
                  threshold: 0,
                  rawValue: 41,
                  displayValue: "41 °C",
                  status: "good",
                },
                {
                  idHex: "0xC5",
                  name: "Current Pending Sector Count",
                  current: 100,
                  worst: 100,
                  threshold: 0,
                  rawValue: 0,
                  displayValue: "0",
                  status: "good",
                },
              ],
            },
          ],
        });
        setDiskBenchmarkReport({
          completedAt: new Date().toISOString(),
          driveRoot: "E:\\",
          driveLabel: "E: (Games)",
          testSizeMib: 512,
          durationMs: 8420,
          canceled: false,
          profiles: [
            {
              id: "seq1m_q8t1",
              label: "SEQ1M Q8T1",
              blockLabel: "1 MiB · Q8T1",
              readMbS: 7142.4,
              writeMbS: 6685.1,
              readIops: 7142,
              writeIops: 6685,
            },
            {
              id: "seq1m_q1t1",
              label: "SEQ1M Q1T1",
              blockLabel: "1 MiB · Q1T1",
              readMbS: 4820.6,
              writeMbS: 4412.8,
              readIops: 4821,
              writeIops: 4413,
            },
            {
              id: "rnd4k_q32t1",
              label: "RND4K Q32T1",
              blockLabel: "4 KiB · Q32T1",
              readMbS: 642.8,
              writeMbS: 518.4,
              readIops: 164556,
              writeIops: 132710,
            },
            {
              id: "rnd4k_q1t1",
              label: "RND4K Q1T1",
              blockLabel: "4 KiB · Q1T1",
              readMbS: 89.4,
              writeMbS: 264.2,
              readIops: 22886,
              writeIops: 67635,
            },
          ],
        });
        setHardwareReport({
          scannedAt: new Date().toISOString(),
          durationMs: 64,
          totalBottlenecks: 2,
          usbCount: 4,
          usbBottlenecks: 1,
          pcieCount: 3,
          pcieBottlenecks: 0,
          ramTotalBytes: 32 * 1024 * 1024 * 1024,
          ramPopulatedSlots: 2,
          ramTotalSlots: 4,
          ramChannelMode: "Dual-Channel",
          ramBottlenecks: 0,
          displayCount: 2,
          displayBottlenecks: 1,
          usbDevices: [
            {
              id: "usb:demo:ssd",
              name: "Samsung T7 Shield Portable SSD",
              manufacturer: "Samsung Electronics",
              deviceClass: "USB",
              hubName: "USB Root Hub (USB 3.0)",
              portNumber: 4,
              vendorId: "04E8",
              productId: "61F5",
              usbSpec: "USB 3.2",
              currentSpeed: "USB 2.0 High (480 Mbps)",
              currentSpeedMbps: 480,
              maxDeviceSpeed: "USB 3.2 Gen 2 (10+ Gbps)",
              portSupportsUsb3: true,
              isHub: false,
              status: "bottleneck",
              statusNote:
                "USB 3.x device running at USB 2.0 (480 Mbps) on a USB 3.x port — check your USB cable or adapter.",
              pnpId: "USB\\VID_04E8&PID_61F5\\DEMO",
            },
            {
              id: "usb:demo:cam",
              name: "Elgato Facecam Pro",
              manufacturer: "Corsair / Elgato",
              deviceClass: "Camera",
              hubName: "USB Root Hub (USB 3.0)",
              portNumber: 1,
              vendorId: "0FD9",
              productId: "0086",
              usbSpec: "USB 3.0",
              currentSpeed: "USB 3.0 (5 Gbps)",
              currentSpeedMbps: 5000,
              maxDeviceSpeed: "USB 3.0 (5 Gbps)",
              portSupportsUsb3: true,
              isHub: false,
              status: "optimal",
              statusNote: null,
              pnpId: "USB\\VID_0FD9&PID_0086\\DEMO",
            },
            {
              id: "usb:demo:mouse",
              name: "LIGHTSPEED Receiver",
              manufacturer: "Logitech",
              deviceClass: "HIDClass",
              hubName: "USB Root Hub (USB 3.0)",
              portNumber: 5,
              vendorId: "046D",
              productId: "C547",
              usbSpec: "USB 2.0",
              currentSpeed: "USB 1.1 Full (12 Mbps)",
              currentSpeedMbps: 12,
              maxDeviceSpeed: "USB 2.0 (480 Mbps)",
              portSupportsUsb3: true,
              isHub: false,
              status: "optimal",
              statusNote: null,
              pnpId: "USB\\VID_046D&PID_C547\\DEMO",
            },
            {
              id: "usb:demo:kb",
              name: "Gaming Keyboard",
              manufacturer: "Wooting",
              deviceClass: "HIDClass",
              hubName: "USB Root Hub (USB 3.0)",
              portNumber: 3,
              vendorId: "31E3",
              productId: "1310",
              usbSpec: "USB 2.0",
              currentSpeed: "USB 1.1 Full (12 Mbps)",
              currentSpeedMbps: 12,
              maxDeviceSpeed: "USB 2.0 (480 Mbps)",
              portSupportsUsb3: true,
              isHub: false,
              status: "optimal",
              statusNote: null,
              pnpId: "USB\\VID_31E3&PID_1310\\DEMO",
            },
          ],
          pcieDevices: [
            {
              id: "pcie:demo:gpu",
              name: "NVIDIA GeForce RTX 3070",
              manufacturer: "NVIDIA",
              deviceClass: "Display",
              location: "PCI bus 1, device 0, function 0",
              pnpId: "PCI\\VEN_10DE&DEV_2484\\0",
              currentGen: 3,
              maxGen: 4,
              currentWidth: 16,
              maxWidth: 16,
              currentLinkLabel: "Gen 3 x16",
              maxLinkLabel: "Gen 4 x16",
              status: "info",
              statusNote:
                "PCIe idle power saving active (currently Gen 3, ramps up to Gen 4 under GPU load).",
            },
            {
              id: "pcie:demo:nvme",
              name: "Samsung NVMe Controller 990 PRO",
              manufacturer: "Samsung",
              deviceClass: "SCSIAdapter",
              location: "PCI bus 2, device 0, function 0",
              pnpId: "PCI\\VEN_144D&DEV_A80C\\0",
              currentGen: 4,
              maxGen: 4,
              currentWidth: 4,
              maxWidth: 4,
              currentLinkLabel: "Gen 4 x4",
              maxLinkLabel: "Gen 4 x4",
              status: "optimal",
              statusNote: null,
            },
            {
              id: "pcie:demo:nic",
              name: "Realtek PCIe 2.5GbE Family Controller",
              manufacturer: "Realtek",
              deviceClass: "Net",
              location: "PCI bus 5, device 0, function 0",
              pnpId: "PCI\\VEN_10EC&DEV_8125\\0",
              currentGen: 2,
              maxGen: 2,
              currentWidth: 1,
              maxWidth: 1,
              currentLinkLabel: "Gen 2 x1",
              maxLinkLabel: "Gen 2 x1",
              status: "optimal",
              statusNote: null,
            },
          ],
          ramSlots: [
            {
              id: "ram:0:a2",
              slotLabel: "DIMM_A2",
              bankLabel: "CHANNEL A",
              populated: true,
              capacityBytes: 16 * 1024 * 1024 * 1024,
              memoryType: "DDR4",
              configuredMtS: 3600,
              ratedMtS: 3600,
              manufacturer: "Corsair",
              partNumber: "CMK32GX4M2D3600C18",
              voltageMv: 1350,
              status: "optimal",
              statusNote: null,
            },
            {
              id: "ram:1:b2",
              slotLabel: "DIMM_B2",
              bankLabel: "CHANNEL B",
              populated: true,
              capacityBytes: 16 * 1024 * 1024 * 1024,
              memoryType: "DDR4",
              configuredMtS: 3600,
              ratedMtS: 3600,
              manufacturer: "Corsair",
              partNumber: "CMK32GX4M2D3600C18",
              voltageMv: 1350,
              status: "optimal",
              statusNote: null,
            },
            {
              id: "ram:empty:0",
              slotLabel: "Empty Slot 1",
              bankLabel: null,
              populated: false,
              capacityBytes: 0,
              memoryType: "—",
              configuredMtS: null,
              ratedMtS: null,
              manufacturer: null,
              partNumber: null,
              voltageMv: null,
              status: "optimal",
              statusNote: null,
            },
            {
              id: "ram:empty:1",
              slotLabel: "Empty Slot 2",
              bankLabel: null,
              populated: false,
              capacityBytes: 0,
              memoryType: "—",
              configuredMtS: null,
              ratedMtS: null,
              manufacturer: null,
              partNumber: null,
              voltageMv: null,
              status: "optimal",
              statusNote: null,
            },
          ],
          displays: [
            {
              id: "display:0",
              name: "VG27AQ5A",
              gdiName: "\\\\.\\DISPLAY1",
              primary: true,
              connector: "DisplayPort",
              gpuName: "NVIDIA GeForce RTX 3070",
              gpuIsIntegrated: false,
              width: 2560,
              height: 1440,
              currentHz: 200,
              maxHz: 200,
              bitsPerChannel: 8,
              hdrSupported: true,
              hdrEnabled: false,
              status: "optimal",
              statusNote: null,
            },
            {
              id: "display:1",
              name: "VG27AQ1A",
              gdiName: "\\\\.\\DISPLAY2",
              primary: false,
              connector: "HDMI",
              gpuName: "NVIDIA GeForce RTX 3070",
              gpuIsIntegrated: false,
              width: 2560,
              height: 1440,
              currentHz: 60,
              maxHz: 170,
              bitsPerChannel: 8,
              hdrSupported: true,
              hdrEnabled: false,
              status: "bottleneck",
              statusNote:
                "Running at 60 Hz even though this monitor supports 170 Hz at 2560×1440 — change refresh rate in Windows Display Settings.",
            },
          ],
        });
        setUpdateInfo({
          currentVersion: "0.1.0",
          latestVersion: "0.2.0",
          updateAvailable: true,
          noReleasesYet: false,
          releaseName: "GhostSweep v0.2.0",
          releaseNotes:
            "- Added Drive Health (NVMe & SATA S.M.A.R.T.) + CrystalDiskMark-class Speed Benchmark\n- Added Hardware Inspector (USB bottlenecks, PCIe links, RAM slots, Displays)\n- Added Batch Multi-Uninstall & Anti-Cheat Dependency Detector\n- Added 1-click Portable GitHub Auto-Updater",
          publishedAt: new Date().toISOString(),
          htmlUrl: "https://github.com/AbyssCL1/GhostSweep/releases/tag/v0.2.0",
          downloadUrl:
            "https://github.com/AbyssCL1/GhostSweep/releases/download/v0.2.0/GhostSweep.exe",
          sha256Url:
            "https://github.com/AbyssCL1/GhostSweep/releases/download/v0.2.0/SHA256SUMS.txt",
          assetName: "GhostSweep.exe",
          assetSizeBytes: 13_900_000,
        });
        setRecycleBin({ totalBytes: 1_520_000_000, itemCount: 14 });
        setActiveFindingId(demo.report.findings[0]?.id ?? null);
      }
      return;
    }

    const appWindow = getCurrentWindow();
    // Reveal the hidden dark-painted native window after React commits its first painted frame,
    // waiting briefly (up to 650ms) for Rust's boot-prewarmed WinHTTP update check so the
    // topbar update badge is ALREADY rendered on frame 1 with zero white flash and zero pop-in.
    let cancelled = false;
    let raf1 = 0;
    let raf2 = 0;
    const revealWindow = () => {
      if (cancelled) return;
      raf1 = requestAnimationFrame(() => {
        raf2 = requestAnimationFrame(() => {
          if (cancelled) return;
          appWindow
            .show()
            .then(() => appWindow.setFocus())
            .catch(() => undefined);
        });
      });
    };

    if (useUiStore.getState().autoCheckUpdates) {
      invoke<UpdateCheckResult | null>("get_startup_update_check", {
        maxWaitMs: 650,
      })
        .then((res) => {
          if (cancelled || !res) return;
          setUpdateInfo(res);
          writeCachedStartupUpdate(res);
        })
        .catch(() => undefined)
        .finally(revealWindow);
    } else {
      revealWindow();
    }

    appWindow
      .isMaximized()
      .then(setIsMaximized)
      .catch(() => undefined);

    let unlistenResize: (() => void) | undefined;
    appWindow
      .onResized(() => {
        appWindow
          .isMaximized()
          .then(setIsMaximized)
          .catch(() => undefined);
      })
      .then((fn) => {
        unlistenResize = fn;
      })
      .catch(() => undefined);

    // Fetch mounted drives immediately (< 5 ms) without waiting for the slower software inventory
    // so Large Files' "Scan C:\" button is immediately enabled the moment the app opens.
    void invoke<StorageDriveInfo[]>("list_storage_drives")
      .then((drives) => {
        setStorageDrives(drives);
        if (drives.length > 0) {
          setSelectedStorageDrive((prev) => prev || drives[0]!.rootPath);
        }
      })
      .catch(() => undefined);

    Promise.allSettled([
      invoke<InventorySummary>("get_active_inventory_summary"),
      invoke<SystemPreferences>("get_system_preferences"),
      invoke<CleanupReport[]>("list_cleanup_sessions"),
      invoke<UserExclusion[]>("list_exclusions"),
      invoke<RecycleBinInfo>("get_recycle_bin_info"),
    ]).then(([invRes, sysPrefsRes, historyRes, exclusionsRes, binRes]) => {
      if (invRes && invRes.status === "fulfilled") {
        setInventorySummary(invRes.value);
      }
      if (sysPrefsRes && sysPrefsRes.status === "fulfilled") {
        syncSystemPreferences(sysPrefsRes.value, false);
      }
      if (historyRes && historyRes.status === "fulfilled") {
        setCleanupSessions(historyRes.value);
      }
      if (exclusionsRes && exclusionsRes.status === "fulfilled") {
        setExclusions(exclusionsRes.value);
      }
      if (binRes && binRes.status === "fulfilled") {
        setRecycleBin(binRes.value);
      }
    });

    let unlistenProgress: (() => void) | undefined;
    listen<ScanProgressEvent>("scan-progress", (event) => {
      setProgress(event.payload);
    })
      .then((fn) => {
        unlistenProgress = fn;
      })
      .catch(() => undefined);

    let unlistenUninstallerSize: (() => void) | undefined;
    listen<ProgramSizeUpdateEvent>("uninstaller-size-update", (event) => {
      const { id, sizeBytes } = event.payload;
      setUninstallerReport((prev) => {
        if (!prev) return prev;
        let changed = false;
        let delta = 0;
        const nextPrograms = prev.programs.map((p) => {
          if (p.id !== id) return p;
          changed = true;
          const nextSize = sizeBytes > 0 ? sizeBytes : p.estimatedSizeBytes;
          delta = nextSize - p.estimatedSizeBytes;
          return {
            ...p,
            estimatedSizeBytes: nextSize,
            needsSizeScan: false,
          };
        });
        if (!changed) return prev;
        return {
          ...prev,
          totalSizeBytes: Math.max(0, prev.totalSizeBytes + delta),
          programs: nextPrograms,
        };
      });
    })
      .then((fn) => {
        unlistenUninstallerSize = fn;
      })
      .catch(() => undefined);

    let unlistenUninstallerIcon: (() => void) | undefined;
    listen<ProgramIconBatchEvent>("uninstaller-icon-batch", (event) => {
      const updates = event.payload.updates;
      if (!updates || updates.length === 0) return;
      setUninstallerIcons((prev) => {
        const next = { ...prev };
        for (const u of updates) {
          next[u.id] = u.iconDataUrl;
        }
        return next;
      });
    })
      .then((fn) => {
        unlistenUninstallerIcon = fn;
      })
      .catch(() => undefined);

    let unlistenStorageProgress: (() => void) | undefined;
    listen<StorageScanProgressEvent>("storage-scan-progress", (event) => {
      setStorageProgress(event.payload);
    })
      .then((fn) => {
        unlistenStorageProgress = fn;
      })
      .catch(() => undefined);

    let unlistenDiskBenchmark: (() => void) | undefined;
    listen<DiskBenchmarkProgressEvent>("disk-benchmark-progress", (event) => {
      setDiskBenchmarkProgress(event.payload);
    })
      .then((fn) => {
        unlistenDiskBenchmark = fn;
      })
      .catch(() => undefined);

    let unlistenUpdateProgress: (() => void) | undefined;
    listen<UpdateDownloadProgressEvent>("update-download-progress", (event) => {
      setUpdateProgress(event.payload);
    })
      .then((fn) => {
        unlistenUpdateProgress = fn;
      })
      .catch(() => undefined);

    let unlistenUpdateCheck: (() => void) | undefined;
    listen<UpdateCheckResult>("update-check-result", (event) => {
      if (!useUiStore.getState().autoCheckUpdates) return;
      setUpdateInfo(event.payload);
      writeCachedStartupUpdate(event.payload);
    })
      .then((fn) => {
        unlistenUpdateCheck = fn;
      })
      .catch(() => undefined);

    return () => {
      cancelled = true;
      if (raf1) cancelAnimationFrame(raf1);
      if (raf2) cancelAnimationFrame(raf2);
      if (unlistenResize) unlistenResize();
      if (unlistenProgress) unlistenProgress();
      if (unlistenUninstallerSize) unlistenUninstallerSize();
      if (unlistenUninstallerIcon) unlistenUninstallerIcon();
      if (unlistenStorageProgress) unlistenStorageProgress();
      if (unlistenDiskBenchmark) unlistenDiskBenchmark();
      if (unlistenUpdateProgress) unlistenUpdateProgress();
      if (unlistenUpdateCheck) unlistenUpdateCheck();
    };
  }, [inTauri, setActiveFindingId, syncSystemPreferences]);

  // Keep native OS theme/language in sync live when Windows settings change (even while app stays open)
  useEffect(() => {
    if (inTauri) {
      const refreshOsPrefs = () => {
        if (document.hidden) return;
        void invoke<SystemPreferences>("get_system_preferences")
          .then((prefs) => syncSystemPreferences(prefs, true))
          .catch(() => undefined);
      };
      window.addEventListener("focus", refreshOsPrefs);
      document.addEventListener("visibilitychange", refreshOsPrefs);
      const timer = window.setInterval(refreshOsPrefs, 4000);
      return () => {
        window.removeEventListener("focus", refreshOsPrefs);
        document.removeEventListener("visibilitychange", refreshOsPrefs);
        window.clearInterval(timer);
      };
    }

    if (typeof window === "undefined") return;
    const mq = window.matchMedia?.("(prefers-color-scheme: light)");
    const onThemeChange = (e: MediaQueryListEvent) => {
      syncSystemPreferences({ theme: e.matches ? "light" : "dark" }, true);
    };
    const onLangChange = () => {
      syncSystemPreferences({ language: detectBrowserSystemLanguage() }, true);
    };
    mq?.addEventListener("change", onThemeChange);
    window.addEventListener("languagechange", onLangChange);
    return () => {
      mq?.removeEventListener("change", onThemeChange);
      window.removeEventListener("languagechange", onLangChange);
    };
  }, [inTauri, syncSystemPreferences]);

  // Sync Tauri window chrome theme (border/shadow/scrollbars) with resolved Dark/Light theme
  useEffect(() => {
    if (!inTauri) return;
    void getCurrentWindow()
      .setTheme(resolvedTheme === "light" ? "light" : "dark")
      .catch(() => undefined);
  }, [inTauri, resolvedTheme]);

  // Global Ctrl+, / Cmd+, shortcut to toggle the Discord-style Settings modal
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key === ",") {
        e.preventDefault();
        setSettingsOpen(!settingsOpen);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [settingsOpen, setSettingsOpen]);

  const handleMinimize = () => {
    if (!inTauri) return;
    playSound("tap");
    void getCurrentWindow()
      .minimize()
      .catch(() => undefined);
  };

  const handleToggleMaximize = () => {
    if (!inTauri) return;
    playSound("tap");
    void getCurrentWindow()
      .toggleMaximize()
      .catch(() => undefined);
  };

  const handleCloseWindow = () => {
    if (!inTauri) return;
    void getCurrentWindow()
      .close()
      .catch(() => undefined);
  };

  const handleOpenInExplorer = useCallback(
    async (path: string, reveal = false) => {
      if (!inTauri) {
        pushToast(t(language, "toastExplorerDesktopOnly"), "warning");
        return;
      }
      try {
        playSound("open");
        await invoke("open_in_explorer", { path, reveal });
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      }
    },
    [inTauri, language, pushToast],
  );

  const handleCopyPath = useCallback(
    async (path: string) => {
      try {
        await navigator.clipboard.writeText(path);
        playSound("copy");
        pushToast(t(language, "toastPathCopied"), "success");
      } catch {
        pushToast(t(language, "toastPathCopyFailed"), "error");
      }
    },
    [language, pushToast],
  );

  const handleRunDeepScan = useCallback(async () => {
    if (!inTauri || scanning) {
      if (!inTauri) {
        pushToast(t(language, "toastEngineDesktopOnly"), "warning");
      }
      return;
    }

    playSound("tap");
    setActiveSection("scanner");
    setScanning(true);
    setScanError(null);
    clearSelection();
    setActiveFindingId(null);
    setProgress({
      phase: "init",
      message: t(language, "scanProgressInit"),
      progressPercent: 4,
      findingsSoFar: 0,
      reclaimableBytesSoFar: 0,
    });

    try {
      const result = await invoke<ScanReport>("run_deep_scan");
      setReport(result);
      setInventorySummary(result.inventorySummary);
      if (result.findings.length > 0) {
        setActiveFindingId(result.findings[0]?.id ?? null);
      }
    } catch (err: unknown) {
      const msg = extractAppErrorMessage(err);
      setScanError(msg);
      pushToast(msg, "error");
    } finally {
      setScanning(false);
      setProgress(null);
    }
  }, [
    inTauri,
    scanning,
    language,
    setActiveSection,
    clearSelection,
    setActiveFindingId,
    pushToast,
  ]);

  const selectAllJunk = useCallback(() => {
    if (!report) return;
    const junkIds = report.findings
      .filter((f) => f.category !== "saves")
      .map((f) => f.id);
    setSelectedIds(new Set(junkIds));
  }, [report, setSelectedIds]);

  const selectAllFindings = useCallback(() => {
    if (!report) return;
    setSelectedIds(new Set(report.findings.map((f) => f.id)));
  }, [report, setSelectedIds]);

  const handleOpenBackupsRoot = useCallback(async () => {
    if (!inTauri) {
      pushToast(t(language, "toastBackupsDesktopOnly"), "warning");
      return;
    }
    try {
      const dir = await invoke<string>("get_backups_directory");
      await handleOpenInExplorer(dir, false);
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
    }
  }, [inTauri, language, handleOpenInExplorer, pushToast]);

  const runSafeCleanup = useCallback(
    async (items: ScanFinding[]) => {
      if (cleaning || items.length === 0) return;

      if (!inTauri) {
        pushToast(t(language, "toastCleanupDesktopOnly"), "warning");
        return;
      }

      setCleaning(true);

      const targets: CleanupTarget[] = items.map((item) => ({
        id: item.id,
        category: item.category,
        name: item.name,
        path: item.path,
        sizeBytes: item.sizeBytes,
      }));

      try {
        const cleanupReport = await invoke<CleanupReport>(
          "execute_safe_cleanup",
          { targets },
        );

        setCleanupSessions((prev) => [cleanupReport, ...prev]);

        const cleanedIds = new Set(
          cleanupReport.results
            .filter(
              (r) =>
                r.status === "sent_to_trash" ||
                r.status === "deleted_with_reg_backup",
            )
            .map((r) => r.id),
        );

        if (cleanedIds.size > 0) {
          setReport((prev) => {
            if (!prev) return null;
            const remaining = prev.findings.filter(
              (f) => !cleanedIds.has(f.id),
            );
            let folders = 0;
            let saves = 0;
            let temp = 0;
            let registry = 0;
            let firewall = 0;
            let high = 0;
            let medium = 0;
            let low = 0;
            let totalReclaimableBytes = 0;

            for (const f of remaining) {
              totalReclaimableBytes += f.sizeBytes;
              if (f.category === "folder") folders += 1;
              else if (f.category === "saves") saves += 1;
              else if (f.category === "temp") temp += 1;
              else if (f.category === "registry") registry += 1;
              else if (f.category === "firewall") firewall += 1;

              if (f.confidenceLevel === "high") high += 1;
              else if (f.confidenceLevel === "medium") medium += 1;
              else low += 1;
            }

            return {
              ...prev,
              totalFindings: remaining.length,
              totalReclaimableBytes,
              countsByCategory: { folders, saves, temp, registry, firewall },
              countsByConfidence: { high, medium, low },
              findings: remaining,
            };
          });

          const nextSelected = new Set(
            [...selectedIds].filter((id) => !cleanedIds.has(id)),
          );
          setSelectedIds(nextSelected);
          if (activeFindingId && cleanedIds.has(activeFindingId)) {
            setActiveFindingId(null);
          }
        }

        if (
          cleanupReport.succeededCount > 0 &&
          cleanupReport.failedCount === 0
        ) {
          const count = cleanupReport.succeededCount;
          const freed =
            cleanupReport.totalFreedBytes > 0
              ? ` · ${formatBytes(cleanupReport.totalFreedBytes)}`
              : "";
          pushToast(
            `${t(language, "toastCleanedPrefix")} ${count} ${count === 1 ? t(language, "itemSingular") : t(language, "itemPlural")}${freed}`,
            "success",
          );
        } else if (cleanupReport.requiresAdminCount > 0) {
          const adminCount = cleanupReport.requiresAdminCount;
          if (cleanupReport.succeededCount > 0) {
            pushToast(
              `${t(language, "toastCleanedPrefix")} ${cleanupReport.succeededCount}/${cleanupReport.totalRequested} · ${adminCount} ${t(language, "toastRequireAdmin")}`,
              "warning",
            );
          } else {
            pushToast(
              `${adminCount} ${adminCount === 1 ? t(language, "toastRequiresAdminSingle") : t(language, "toastRequiresAdminMulti")}`,
              "warning",
            );
          }
        } else if (cleanupReport.failedCount > 0) {
          const failed = cleanupReport.failedCount;
          pushToast(
            `${t(language, "toastCouldNotClean")} ${failed} ${failed === 1 ? t(language, "itemSingular") : t(language, "itemPlural")}`,
            "error",
          );
        }
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setCleaning(false);
        void invoke<RecycleBinInfo>("get_recycle_bin_info")
          .then(setRecycleBin)
          .catch(() => undefined);
      }
    },
    [
      cleaning,
      inTauri,
      language,
      selectedIds,
      setSelectedIds,
      activeFindingId,
      setActiveFindingId,
      pushToast,
    ],
  );

  const handleIgnoreFinding = useCallback(
    async (item: ScanFinding) => {
      playSound("tap");
      if (inTauri) {
        try {
          const updated = await invoke<UserExclusion[]>("add_exclusion", {
            path: item.path,
            name: item.name,
            category: item.category,
          });
          setExclusions(updated);
        } catch (err: unknown) {
          pushToast(extractAppErrorMessage(err), "error");
          return;
        }
      } else {
        setExclusions((prev) => [
          {
            id: `excl:${item.path.toLowerCase()}`,
            path: item.path,
            name: item.name,
            category: item.category,
            addedAt: new Date().toISOString(),
          },
          ...prev.filter((e) => e.path.toLowerCase() !== item.path.toLowerCase()),
        ]);
      }

      setReport((prev) => {
        if (!prev) return null;
        const remaining = prev.findings.filter((f) => f.id !== item.id);
        let folders = 0;
        let saves = 0;
        let temp = 0;
        let registry = 0;
        let firewall = 0;
        let high = 0;
        let medium = 0;
        let low = 0;
        let totalReclaimableBytes = 0;
        for (const f of remaining) {
          totalReclaimableBytes += f.sizeBytes;
          if (f.category === "folder") folders += 1;
          else if (f.category === "saves") saves += 1;
          else if (f.category === "temp") temp += 1;
          else if (f.category === "registry") registry += 1;
          else if (f.category === "firewall") firewall += 1;

          if (f.confidenceLevel === "high") high += 1;
          else if (f.confidenceLevel === "medium") medium += 1;
          else low += 1;
        }
        return {
          ...prev,
          totalFindings: remaining.length,
          totalReclaimableBytes,
          countsByCategory: { folders, saves, temp, registry, firewall },
          countsByConfidence: { high, medium, low },
          findings: remaining,
        };
      });

      if (selectedIds.has(item.id)) {
        const next = new Set(selectedIds);
        next.delete(item.id);
        setSelectedIds(next);
      }
      if (activeFindingId === item.id) {
        setActiveFindingId(null);
      }
      pushToast(
        `${t(language, "toastIgnoredPrefix")} "${item.name}" ${t(language, "toastIgnoredSuffix")}`,
        "info",
      );
    },
    [
      inTauri,
      language,
      selectedIds,
      setSelectedIds,
      activeFindingId,
      setActiveFindingId,
      pushToast,
    ],
  );

  const handleRemoveExclusion = useCallback(
    async (id: string) => {
      playSound("tap");
      if (inTauri) {
        try {
          const updated = await invoke<UserExclusion[]>("remove_exclusion", {
            id,
          });
          setExclusions(updated);
          if (updated.length === 0) setExclusionsOpen(false);
        } catch (err: unknown) {
          pushToast(extractAppErrorMessage(err), "error");
        }
      } else {
        setExclusions((prev) => {
          const next = prev.filter((e) => e.id !== id);
          if (next.length === 0) setExclusionsOpen(false);
          return next;
        });
      }
    },
    [inTauri, pushToast],
  );

  const handleEmptyRecycleBin = useCallback(async () => {
    if (emptyingBin) return;
    if (!inTauri) {
      setConfirmEmptyBinOpen(false);
      pushToast(t(language, "toastEmptyBinDesktopOnly"), "warning");
      return;
    }
    setEmptyingBin(true);
    try {
      const refreshed = await invoke<RecycleBinInfo>("empty_recycle_bin");
      setRecycleBin(refreshed);
      setConfirmEmptyBinOpen(false);
      playSound("success");
      pushToast(t(language, "toastBinEmptied"), "success");
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
    } finally {
      setEmptyingBin(false);
    }
  }, [emptyingBin, inTauri, language, pushToast]);

  const handleCleanSelected = useCallback(() => {
    if (!report || selectedIds.size === 0 || cleaning) return;
    const chosen = report.findings.filter((f) => selectedIds.has(f.id));
    if (chosen.length === 0) return;
    void runSafeCleanup(chosen);
  }, [report, selectedIds, cleaning, runSafeCleanup]);

  const handleRunSystemAudit = useCallback(async () => {
    if (!inTauri || auditing) {
      if (!inTauri) {
        pushToast(t(language, "toastAuditDesktopOnly"), "warning");
      }
      return;
    }

    playSound("tap");
    setActiveSection("audit");
    setAuditing(true);
    try {
      const res = await invoke<AuditReport>("run_system_audit");
      setAuditReport(res);
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
    } finally {
      setAuditing(false);
    }
  }, [inTauri, auditing, language, setActiveSection, pushToast]);

  const handleApplyAuditFix = useCallback(
    async (checkId: string) => {
      if (!inTauri) {
        pushToast(t(language, "toastApplyDesktopOnly"), "warning");
        return;
      }
      setApplyingAuditId(checkId);
      try {
        const res = await invoke<AuditFixResult>("apply_audit_fix", {
          checkId,
        });
        setAuditReport(res.updatedReport);
        pushToast(localizeBackendAuditMessage(language, res.message), "success");
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setApplyingAuditId(null);
      }
    },
    [inTauri, language, pushToast],
  );

  const handleApplyAllAuditFixes = useCallback(async () => {
    if (!inTauri) {
      pushToast(t(language, "toastApplyDesktopOnly"), "warning");
      return;
    }
    setApplyingAllAudit(true);
    try {
      const updated = await invoke<AuditReport>("apply_all_auto_fixes");
      setAuditReport(updated);
      pushToast(t(language, "toastAppliedAllFixes"), "success");
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
    } finally {
      setApplyingAllAudit(false);
    }
  }, [inTauri, language, pushToast]);

  const handleRevertAuditFix = useCallback(
    async (checkId: string) => {
      if (!inTauri) {
        pushToast(t(language, "toastRevertDesktopOnly"), "warning");
        return;
      }
      setApplyingAuditId(checkId);
      try {
        const res = await invoke<AuditFixResult>("revert_audit_fix", {
          checkId,
        });
        setAuditReport(res.updatedReport);
        pushToast(localizeBackendAuditMessage(language, res.message), "info");
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setApplyingAuditId(null);
      }
    },
    [inTauri, language, pushToast],
  );

  const handleOpenWindowsUri = useCallback(
    async (uri: string) => {
      if (!inTauri) {
        pushToast(t(language, "toastWinSettingsDesktopOnly"), "warning");
        return;
      }
      try {
        playSound("open");
        await invoke("open_windows_uri", { uri });
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      }
    },
    [inTauri, language, pushToast],
  );

  const patchAuditCheck = useCallback((updatedCheck: AuditCheck) => {
    setAuditReport((prev) => {
      if (!prev) return prev;
      const nextChecks = prev.checks.map((c) =>
        c.id === updatedCheck.id ? updatedCheck : c,
      );
      const statusRank = (s: AuditCheck["status"]) =>
        s === "needs_attention" ? 0 : s === "optional" ? 1 : 2;
      const impactRank = (i: AuditCheck["impact"]) =>
        i === "high" ? 0 : i === "medium" ? 1 : 2;
      nextChecks.sort(
        (a, b) =>
          statusRank(a.status) - statusRank(b.status) ||
          impactRank(a.impact) - impactRank(b.impact),
      );
      return {
        ...prev,
        checks: nextChecks,
        optimalCount: nextChecks.filter((c) => c.status === "optimal").length,
        needsAttentionCount: nextChecks.filter(
          (c) => c.status === "needs_attention",
        ).length,
        optionalCount: nextChecks.filter((c) => c.status === "optional").length,
        autoFixableCount: nextChecks.filter(
          (c) =>
            c.status === "needs_attention" && c.actionKind === "auto_fix",
        ).length,
      };
    });
  }, []);

  const handleAnalyzeDism = useCallback(async () => {
    if (!inTauri) {
      pushToast(t(language, "toastDismAnalyzeDesktopOnly"), "warning");
      return;
    }
    setApplyingAuditId("dism_winsxs");
    try {
      const res = await invoke<DismAnalysisReport>("analyze_component_store");
      patchAuditCheck(res.updatedCheck);
      if (res.cleanupRecommended || res.reclaimablePackages > 0) {
        pushToast(
          `${t(language, "toastWinSxsRecommended")} ${res.backupsSize} (${res.reclaimablePackages})`,
          "info",
        );
      } else {
        pushToast(t(language, "toastWinSxsClean"), "success");
      }
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
    } finally {
      setApplyingAuditId(null);
    }
  }, [inTauri, language, patchAuditCheck, pushToast]);

  const handleRunDismCleanup = useCallback(async () => {
    if (!inTauri) {
      pushToast(t(language, "toastDismCleanDesktopOnly"), "warning");
      return;
    }
    setApplyingAuditId("dism_winsxs");
    try {
      const res = await invoke<DismAnalysisReport>(
        "run_component_store_cleanup",
      );
      patchAuditCheck(res.updatedCheck);
      pushToast(
        `${t(language, "toastWinSxsCleaned")} (${res.actualSize}).`,
        "success",
      );
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
    } finally {
      setApplyingAuditId(null);
    }
  }, [inTauri, language, patchAuditCheck, pushToast]);

  const loadInstalledPrograms = useCallback(async () => {
    if (loadingUninstaller) return;
    if (!inTauri) {
      setUninstallerReport(buildBrowserQaDemoUninstallerReport());
      return;
    }
    setLoadingUninstaller(true);
    try {
      const res = await invoke<UninstallerInventoryReport>(
        "list_installed_programs",
      );
      setUninstallerReport(res);
      setLoadingUninstaller(false);

      const targets: ProgramSizeTarget[] = res.programs
        .filter((p) => p.needsSizeScan && p.installLocation)
        .map((p) => ({
          id: p.id,
          installLocation: p.installLocation!,
        }));

      if (targets.length > 0) {
        const targetIds = new Set(targets.map((t) => t.id));
        void invoke("measure_uninstaller_sizes", { targets })
          .catch(() => undefined)
          .finally(() => {
            setUninstallerReport((prev) => {
              if (!prev) return prev;
              let hadPending = false;
              const cleared = prev.programs.map((p) => {
                if (p.needsSizeScan && targetIds.has(p.id)) {
                  hadPending = true;
                  return { ...p, needsSizeScan: false };
                }
                return p;
              });
              return hadPending ? { ...prev, programs: cleared } : prev;
            });
          });
      }

      const iconTargets: ProgramIconTarget[] = res.programs.map((p) => ({
        id: p.id,
        name: p.name,
        source: p.source,
        iconSource: p.iconSource ?? null,
        installLocation: p.installLocation,
        uninstallCommand: p.uninstallCommand,
        steamAppId: p.steamAppId,
      }));
      if (iconTargets.length > 0) {
        void invoke("load_uninstaller_icons", { targets: iconTargets }).catch(
          () => undefined,
        );
      }

      // Analyze Anti-Cheat & Visual C++ / Runtime dependencies asynchronously in background
      if (res.programs.length > 0) {
        void invoke<Record<string, ComponentDependencyInfo>>(
          "analyze_program_dependencies",
          { programs: res.programs },
        )
          .then(setUninstallerDeps)
          .catch(() => undefined);
      }
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
      setLoadingUninstaller(false);
    }
  }, [inTauri, loadingUninstaller, pushToast]);

  useEffect(() => {
    if (
      activeSection === "uninstaller" &&
      !uninstallerReport &&
      !loadingUninstaller &&
      inTauri
    ) {
      void loadInstalledPrograms();
    }
  }, [
    activeSection,
    uninstallerReport,
    loadingUninstaller,
    inTauri,
    loadInstalledPrograms,
  ]);

  const handleRunSmartUninstall = useCallback(
    async (program: InstalledProgram, silentMode: boolean) => {
      if (uninstallingId || scanningLeftoversId) return;
      if (!inTauri) {
        setSweepSession({
          program,
          result: {
            ...buildBrowserQaDemoSweepResult(program),
            launchedUninstaller: true,
            uninstallerExitCode: 0,
            stillRegistered: false,
            message: `${silentMode ? "Silent" : "Demo"} uninstall finished for ${program.name} — 3 residual items found.`,
          },
        });
        return;
      }

      setUninstallingId(program.id);
      try {
        const result = await invoke<UninstallExecutionResult>(
          "run_smart_uninstall",
          { program, silentMode, autoSweep: autoSweepAfterUninstall },
        );

        if (result.stillRegistered && program.source !== "steam") {
          // User canceled or closed the official uninstaller without removing the program.
          pushToast(
            `${t(language, "toastUninstallCanceled")} ${program.name}`,
            "info",
          );
          return;
        }

        if (!result.stillRegistered) {
          // Immediately remove the uninstalled program from the list without waiting for a full refresh
          setUninstallerReport((prev) => {
            if (!prev) return prev;
            const remaining = prev.programs.filter((p) => p.id !== program.id);
            if (remaining.length === prev.programs.length) return prev;
            return {
              ...prev,
              totalPrograms: remaining.length,
              appsCount: remaining.filter((p) => p.category === "app").length,
              gamesCount: remaining.filter((p) => p.category === "game").length,
              bloatCount: remaining.filter(
                (p) => p.category === "windows_bloat",
              ).length,
              totalSizeBytes: remaining.reduce(
                (acc, p) => acc + p.estimatedSizeBytes,
                0,
              ),
              programs: remaining,
            };
          });
          if (result.leftovers.length === 0) {
            playSound("success");
            pushToast(
              `${t(language, "toastUninstalledPrefix")} ${program.name} — ${t(language, "toastUninstalledNoLeftovers")}`,
              "success",
            );
            return;
          }
        }

        setSweepSession({ program, result });
        playSound(result.stillRegistered ? "tap" : "success");
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setUninstallingId(null);
      }
    },
    [
      uninstallingId,
      scanningLeftoversId,
      inTauri,
      language,
      autoSweepAfterUninstall,
      pushToast,
    ],
  );

  const handleRunBatchUninstall = useCallback(
    async (programs: InstalledProgram[]) => {
      if (
        programs.length === 0 ||
        uninstallingId ||
        scanningLeftoversId ||
        batchUninstallProgress
      ) {
        return;
      }

      if (!inTauri) {
        const removedIds = new Set(programs.map((p) => p.id));
        const combinedLeftovers: ScanFinding[] = [];
        for (const p of programs) {
          combinedLeftovers.push(...buildBrowserQaDemoSweepResult(p).leftovers);
        }
        setUninstallerReport((prev) => {
          if (!prev) return prev;
          const remaining = prev.programs.filter((p) => !removedIds.has(p.id));
          return {
            ...prev,
            totalPrograms: remaining.length,
            appsCount: remaining.filter((p) => p.category === "app").length,
            gamesCount: remaining.filter((p) => p.category === "game").length,
            bloatCount: remaining.filter((p) => p.category === "windows_bloat")
              .length,
            totalSizeBytes: remaining.reduce(
              (acc, p) => acc + p.estimatedSizeBytes,
              0,
            ),
            programs: remaining,
          };
        });
        const summaryProgram: InstalledProgram = {
          ...programs[0]!,
          id: "batch-sweep",
          name: `${t(language, "uninstallerBatchSweepTitle")} (${programs.length})`,
        };
        setSweepSession({
          program: summaryProgram,
          result: {
            programId: "batch-sweep",
            programName: summaryProgram.name,
            launchedUninstaller: true,
            uninstallerExitCode: 0,
            stillRegistered: false,
            leftovers: combinedLeftovers,
            totalLeftoverBytes: combinedLeftovers.reduce(
              (acc, l) => acc + l.sizeBytes,
              0,
            ),
            message: `${t(language, "uninstallerBatchDoneToast")} (${programs.length}/${programs.length})`,
          },
        });
        playSound("success");
        return;
      }

      const removedIds = new Set<string>();
      const seenLeftoverPaths = new Set<string>();
      const combinedLeftovers: ScanFinding[] = [];

      try {
        for (let idx = 0; idx < programs.length; idx++) {
          const prog = programs[idx]!;
          setBatchUninstallProgress({
            currentIndex: idx + 1,
            totalCount: programs.length,
            currentProgramName: prog.name,
          });
          setUninstallingId(prog.id);

          const silentMode =
            prog.source === "appx" ||
            (globalSilentUninstall &&
              Boolean(prog.quietUninstallCommand || prog.isWindowsInstaller));

          try {
            const result = await invoke<UninstallExecutionResult>(
              "run_smart_uninstall",
              {
                program: prog,
                silentMode,
                autoSweep: autoSweepAfterUninstall,
              },
            );

            if (!result.stillRegistered) {
              removedIds.add(prog.id);
              setUninstallerReport((prev) => {
                if (!prev) return prev;
                const remaining = prev.programs.filter(
                  (p) => p.id !== prog.id,
                );
                if (remaining.length === prev.programs.length) return prev;
                return {
                  ...prev,
                  totalPrograms: remaining.length,
                  appsCount: remaining.filter((p) => p.category === "app")
                    .length,
                  gamesCount: remaining.filter((p) => p.category === "game")
                    .length,
                  bloatCount: remaining.filter(
                    (p) => p.category === "windows_bloat",
                  ).length,
                  totalSizeBytes: remaining.reduce(
                    (acc, p) => acc + p.estimatedSizeBytes,
                    0,
                  ),
                  programs: remaining,
                };
              });

              for (const item of result.leftovers) {
                const key = item.path.toLowerCase();
                if (!seenLeftoverPaths.has(key)) {
                  seenLeftoverPaths.add(key);
                  combinedLeftovers.push(item);
                }
              }
            }
          } catch (err: unknown) {
            pushToast(
              `${prog.name}: ${extractAppErrorMessage(err)}`,
              "warning",
            );
          }
        }
      } finally {
        setUninstallingId(null);
        setBatchUninstallProgress(null);
      }

      if (combinedLeftovers.length > 0) {
        const summaryProgram: InstalledProgram = {
          ...programs[0]!,
          id: "batch-sweep",
          name: `${t(language, "uninstallerBatchSweepTitle")} (${removedIds.size})`,
        };
        setSweepSession({
          program: summaryProgram,
          result: {
            programId: "batch-sweep",
            programName: summaryProgram.name,
            launchedUninstaller: true,
            uninstallerExitCode: 0,
            stillRegistered: false,
            leftovers: combinedLeftovers,
            totalLeftoverBytes: combinedLeftovers.reduce(
              (acc, l) => acc + l.sizeBytes,
              0,
            ),
            message: `${t(language, "uninstallerBatchDoneToast")} (${removedIds.size}/${programs.length})`,
          },
        });
        playSound("success");
      } else if (removedIds.size > 0) {
        playSound("success");
        pushToast(
          `${t(language, "uninstallerBatchDoneToast")} (${removedIds.size}/${programs.length})`,
          "success",
        );
      }
    },
    [
      uninstallingId,
      scanningLeftoversId,
      batchUninstallProgress,
      inTauri,
      language,
      globalSilentUninstall,
      autoSweepAfterUninstall,
      pushToast,
    ],
  );

  const handleScanProgramLeftovers = useCallback(
    async (program: InstalledProgram) => {
      if (uninstallingId || scanningLeftoversId) return;
      if (!inTauri) {
        setSweepSession({
          program,
          result: buildBrowserQaDemoSweepResult(program),
        });
        return;
      }

      setScanningLeftoversId(program.id);
      try {
        const result = await invoke<UninstallExecutionResult>(
          "scan_program_leftovers",
          { program },
        );
        if (result.leftovers.length === 0 && !sweepSession) {
          pushToast(
            `${t(language, "toastNoLeftoversFor")} ${program.name}`,
            "info",
          );
          return;
        }
        setSweepSession({ program, result });
        playSound("tap");
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setScanningLeftoversId(null);
      }
    },
    [
      uninstallingId,
      scanningLeftoversId,
      inTauri,
      language,
      sweepSession,
      pushToast,
    ],
  );

  const handleCleanSweepLeftovers = useCallback(
    async (items: ScanFinding[]) => {
      if (cleaning || items.length === 0) return;

      if (!inTauri) {
        const cleanedIds = new Set(items.map((i) => i.id));
        setSweepSession((prev) => {
          if (!prev) return null;
          const remaining = prev.result.leftovers.filter(
            (l) => !cleanedIds.has(l.id),
          );
          if (remaining.length === 0) return null;
          return {
            ...prev,
            result: {
              ...prev.result,
              leftovers: remaining,
              totalLeftoverBytes: remaining.reduce(
                (acc, l) => acc + l.sizeBytes,
                0,
              ),
            },
          };
        });
        pushToast(
          `Demo cleaned ${items.length} residual ${items.length === 1 ? "item" : "items"}.`,
          "success",
        );
        return;
      }

      setCleaning(true);
      const targets: CleanupTarget[] = items.map((item) => ({
        id: item.id,
        category: item.category,
        name: item.name,
        path: item.path,
        sizeBytes: item.sizeBytes,
      }));

      try {
        const cleanupReport = await invoke<CleanupReport>(
          "execute_safe_cleanup",
          { targets },
        );
        setCleanupSessions((prev) => [cleanupReport, ...prev]);

        const cleanedIds = new Set(
          cleanupReport.results
            .filter(
              (r) =>
                r.status === "sent_to_trash" ||
                r.status === "deleted_with_reg_backup",
            )
            .map((r) => r.id),
        );

        if (cleanedIds.size > 0) {
          setSweepSession((prev) => {
            if (!prev) return null;
            const remaining = prev.result.leftovers.filter(
              (l) => !cleanedIds.has(l.id),
            );
            if (remaining.length === 0) return null;
            return {
              ...prev,
              result: {
                ...prev.result,
                leftovers: remaining,
                totalLeftoverBytes: remaining.reduce(
                  (acc, l) => acc + l.sizeBytes,
                  0,
                ),
              },
            };
          });
        }

        if (
          cleanupReport.succeededCount > 0 &&
          cleanupReport.failedCount === 0
        ) {
          const count = cleanupReport.succeededCount;
          const freed =
            cleanupReport.totalFreedBytes > 0
              ? ` · ${formatBytes(cleanupReport.totalFreedBytes)}`
              : "";
          pushToast(
            `${t(language, "toastSweptPrefix")} ${count} ${count === 1 ? t(language, "toastLeftoverSingular") : t(language, "toastLeftoverPlural")}${freed}`,
            "success",
          );
        } else if (cleanupReport.failedCount > 0) {
          pushToast(
            `${t(language, "toastCleanedPrefix")} ${cleanupReport.succeededCount}/${cleanupReport.totalRequested} · ${cleanupReport.failedCount} ${t(language, "toastCouldNotRemove")}`,
            "warning",
          );
        }
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setCleaning(false);
        void invoke<RecycleBinInfo>("get_recycle_bin_info")
          .then(setRecycleBin)
          .catch(() => undefined);
      }
    },
    [cleaning, inTauri, language, pushToast],
  );

  const handleScanStorageDrive = useCallback(
    async (targetPath: string) => {
      if (scanningStorage || !targetPath) return;
      if (!inTauri) {
        pushToast(t(language, "storageToastDesktopOnly"), "warning");
        return;
      }

      playSound("tap");
      setSelectedStorageDrive(targetPath);
      setScanningStorage(true);
      setStorageProgress({
        filesScanned: 0,
        dirsScanned: 1,
        bytesScanned: 0,
        currentPath: targetPath,
        elapsedMs: 0,
      });

      try {
        const res = await invoke<LargeFileScanReport>("scan_large_files", {
          targetPath,
        });
        setStorageReport(res);
        if (res.canceled) {
          pushToast(t(language, "storageToastCanceled"), "info");
        } else {
          playSound("success");
        }

        // Resolve authentic Windows Shell file-type icons in the background (deduplicated per extension / .exe)
        const targetsByKey = new Map<string, LargeFileIconTarget>();
        for (const f of res.files as LargeFileItem[]) {
          const ext = f.extension?.toLowerCase() ?? "";
          if (ext === "exe" || ext === "ico" || ext === "lnk") {
            const key = `exe:${f.id}`;
            if (!targetsByKey.has(key)) {
              targetsByKey.set(key, {
                key,
                spec: f.path,
                useFileAttributes: false,
              });
            }
          } else if (ext) {
            const key = `ext:${ext}`;
            if (!targetsByKey.has(key)) {
              targetsByKey.set(key, {
                key,
                spec: `file.${ext}`,
                useFileAttributes: true,
              });
            }
          } else {
            const key = "ext:__none__";
            if (!targetsByKey.has(key)) {
              targetsByKey.set(key, {
                key,
                spec: "file",
                useFileAttributes: true,
              });
            }
          }
        }
        const targets = Array.from(targetsByKey.values());
        if (targets.length > 0) {
          void invoke<Record<string, string>>("load_large_file_icons", {
            targets,
          })
            .then((resolved) => {
              if (Object.keys(resolved).length > 0) {
                setLargeFileIcons((prev) => ({ ...prev, ...resolved }));
              }
            })
            .catch(() => undefined);
        }
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setScanningStorage(false);
        setStorageProgress(null);
      }
    },
    [scanningStorage, inTauri, language, pushToast],
  );

  const handleCancelStorageScan = useCallback(() => {
    if (!inTauri || !scanningStorage) return;
    playSound("tap");
    void invoke("cancel_storage_scan").catch(() => undefined);
  }, [inTauri, scanningStorage]);

  const loadStartupItems = useCallback(async () => {
    if (loadingStartup) return;
    if (!inTauri) return;
    setLoadingStartup(true);
    try {
      const res = await invoke<StartupReport>("list_startup_items");
      setStartupReport(res);
      const targets: LargeFileIconTarget[] = res.items
        .filter((i) => i.executablePath && i.fileExists)
        .map((i) => ({
          key: i.id,
          spec: i.executablePath!,
          useFileAttributes: false,
        }));
      if (targets.length > 0) {
        void invoke<Record<string, string>>("load_startup_icons", { targets })
          .then((resolved) => {
            if (Object.keys(resolved).length > 0) {
              setStartupIcons((prev) => ({ ...prev, ...resolved }));
            }
          })
          .catch(() => undefined);
      }
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
    } finally {
      setLoadingStartup(false);
    }
  }, [loadingStartup, inTauri, pushToast]);

  useEffect(() => {
    if (
      activeSection === "startup" &&
      !startupReport &&
      !loadingStartup &&
      inTauri
    ) {
      void loadStartupItems();
    }
  }, [
    activeSection,
    startupReport,
    loadingStartup,
    inTauri,
    loadStartupItems,
  ]);

  const handleCopyText = useCallback(
    async (text: string, label?: string) => {
      try {
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          throw new Error("Clipboard API unavailable");
        }
        playSound("copy");
        pushToast(label ?? t(language, "toastPathCopied"), "success");
      } catch {
        // Fallback for restricted contexts (e.g. non-secure preview or unfocused webview)
        try {
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          document.body.removeChild(ta);
          playSound("copy");
          pushToast(label ?? t(language, "toastPathCopied"), "success");
        } catch {
          pushToast(t(language, "toastPathCopyFailed"), "error");
        }
      }
    },
    [language, pushToast],
  );

  const loadCrashEvents = useCallback(async () => {
    if (loadingCrashes) return;
    if (!inTauri) return;
    setLoadingCrashes(true);
    try {
      const res = await invoke<CrashReport>("scan_crash_events");
      setCrashReport(res);
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
    } finally {
      setLoadingCrashes(false);
    }
  }, [loadingCrashes, inTauri, pushToast]);

  useEffect(() => {
    if (
      activeSection === "crashes" &&
      !crashReport &&
      !loadingCrashes &&
      inTauri
    ) {
      void loadCrashEvents();
    }
  }, [activeSection, crashReport, loadingCrashes, inTauri, loadCrashEvents]);

  const loadUpscalerGames = useCallback(
    async (forceRefresh = false) => {
      if (loadingUpscaler) return;
      if (!inTauri) return;
      setLoadingUpscaler(true);
      try {
        const res = await invoke<UpscalerReport>("scan_upscaler_games", {
          forceRefresh,
        });
        setUpscalerReport(res);
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setLoadingUpscaler(false);
      }
    },
    [loadingUpscaler, inTauri, pushToast],
  );

  useEffect(() => {
    if (
      activeSection === "upscaler" &&
      !upscalerReport &&
      !loadingUpscaler &&
      inTauri
    ) {
      void loadUpscalerGames(false);
    }
  }, [
    activeSection,
    upscalerReport,
    loadingUpscaler,
    inTauri,
    loadUpscalerGames,
  ]);

  const loadDiskHealth = useCallback(async () => {
    if (loadingDiskHealth) return;
    if (!inTauri) return;
    setLoadingDiskHealth(true);
    try {
      const res = await invoke<DiskHealthReport>("list_disk_health");
      setDiskHealthReport(res);
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
    } finally {
      setLoadingDiskHealth(false);
    }
  }, [loadingDiskHealth, inTauri, pushToast]);

  useEffect(() => {
    if (
      activeSection === "disks" &&
      !diskHealthReport &&
      !loadingDiskHealth &&
      inTauri
    ) {
      void loadDiskHealth();
    }
  }, [
    activeSection,
    diskHealthReport,
    loadingDiskHealth,
    inTauri,
    loadDiskHealth,
  ]);

  const handleRunDiskBenchmark = useCallback(
    async (driveRoot: string, testSizeMib: number) => {
      if (benchmarkingDisk) return;
      if (!inTauri) {
        pushToast(t(language, "benchBrowserPreview"), "info");
        return;
      }
      setBenchmarkingDisk(true);
      setDiskBenchmarkProgress({
        stageId: "prepare",
        stageLabel: "Allocating unbuffered test file...",
        progressPercent: 2,
        currentMbS: null,
      });
      try {
        const res = await invoke<DiskBenchmarkReport>("run_disk_benchmark", {
          driveRoot,
          testSizeMib,
        });
        if (res.canceled) {
          pushToast(t(language, "benchCanceledToast"), "info");
        } else {
          setDiskBenchmarkReport(res);
          playSound("success");
          pushToast(
            `${t(language, "benchCompletedToast")} (${res.driveLabel})`,
            "success",
          );
        }
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setBenchmarkingDisk(false);
        setDiskBenchmarkProgress(null);
      }
    },
    [benchmarkingDisk, inTauri, language, pushToast],
  );

  const handleCancelDiskBenchmark = useCallback(async () => {
    if (!inTauri) return;
    try {
      await invoke("cancel_disk_benchmark");
    } catch {
      // Ignore cancel race
    }
  }, [inTauri]);

  const loadHardwareReport = useCallback(async () => {
    if (loadingHardware) return;
    if (!inTauri) return;
    setLoadingHardware(true);
    try {
      const res = await invoke<HardwareInspectorReport>("inspect_hardware");
      setHardwareReport(res);
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
    } finally {
      setLoadingHardware(false);
    }
  }, [loadingHardware, inTauri, pushToast]);

  useEffect(() => {
    if (
      activeSection === "hardware" &&
      !hardwareReport &&
      !loadingHardware &&
      inTauri
    ) {
      void loadHardwareReport();
    }
  }, [
    activeSection,
    hardwareReport,
    loadingHardware,
    inTauri,
    loadHardwareReport,
  ]);

  const handleCheckForUpdates = useCallback(
    async (silent = false) => {
      if (checkingUpdate) return;
      if (!inTauri) {
        if (!silent) {
          if (updateInfo?.updateAvailable) {
            setUpdateModalOpen(true);
          } else {
            pushToast(t(language, "updateToastDesktopOnly"), "info");
          }
        }
        return;
      }

      setCheckingUpdate(true);
      try {
        const res = await invoke<UpdateCheckResult>("check_for_updates");
        setUpdateInfo(res);
        writeCachedStartupUpdate(res);
        if (res.updateAvailable) {
          if (!silent) {
            setUpdateModalOpen(true);
          }
        } else if (!silent) {
          pushToast(
            res.noReleasesYet
              ? t(language, "updateToastNoReleases")
              : `${t(language, "updateToastUpToDate")} (v${res.currentVersion})`,
            "info",
          );
        }
      } catch (err: unknown) {
        if (!silent) {
          pushToast(extractAppErrorMessage(err), "error");
        }
      } finally {
        setCheckingUpdate(false);
      }
    },
    [checkingUpdate, inTauri, updateInfo, language, pushToast],
  );

  // Sync automatic update check preference to Rust so future process boots honor it at t = 0ms
  useEffect(() => {
    if (!inTauri) return;
    if (!autoCheckUpdates) {
      clearCachedStartupUpdate();
    }
    void invoke("set_auto_update_preference", {
      enabled: autoCheckUpdates,
    }).catch(() => undefined);
  }, [inTauri, autoCheckUpdates]);

  const handleInstallUpdate = useCallback(async () => {
    if (installingUpdate || !updateInfo?.downloadUrl) return;
    if (!inTauri) {
      pushToast(t(language, "updateToastDesktopOnly"), "info");
      return;
    }

    setInstallingUpdate(true);
    setUpdateProgress({
      stage: "downloading",
      downloadedBytes: 0,
      totalBytes: updateInfo.assetSizeBytes,
      percent: 2,
    });
    try {
      await invoke("download_and_install_update", {
        downloadUrl: updateInfo.downloadUrl,
        sha256Url: updateInfo.sha256Url,
        assetName: updateInfo.assetName,
      });
    } catch (err: unknown) {
      pushToast(extractAppErrorMessage(err), "error");
      setInstallingUpdate(false);
      setUpdateProgress(null);
    }
  }, [installingUpdate, updateInfo, inTauri, language, pushToast]);

  const handleOpenGithubUrl = useCallback(
    async (url: string) => {
      if (!inTauri) {
        window.open(url, "_blank", "noopener,noreferrer");
        return;
      }
      try {
        await invoke("open_github_url", { url });
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      }
    },
    [inTauri, pushToast],
  );

  const handleSwapUpscalerDll = useCallback(
    async (dllPath: string, targetVersion?: string) => {
      if (busyUpscalerDll) return;
      if (!inTauri) {
        setUpscalerReport((prev) => {
          if (!prev) return prev;
          const nextGames = prev.games.map((g) => {
            if (!g.dlls.some((d) => d.fullPath === dllPath)) return g;
            const nextDlls = g.dlls.map((d) => {
              if (d.fullPath !== dllPath) return d;
              const nextVer = targetVersion ?? d.latestVersion ?? d.currentVersion;
              return {
                ...d,
                originalVersion: d.originalVersion ?? d.currentVersion,
                currentVersion: nextVer,
                updateAvailable: false,
                isSwapped: true,
                swappedAt: new Date().toISOString(),
              };
            });
            return {
              ...g,
              dlls: nextDlls,
              hasUpdate: g.canSwap && nextDlls.some((d) => d.updateAvailable),
              hasSwapped: nextDlls.some((d) => d.isSwapped),
            };
          });
          return {
            ...prev,
            games: nextGames,
            updatableCount: nextGames.filter((g) => g.hasUpdate).length,
            swappedCount: nextGames.filter((g) => g.hasSwapped).length,
          };
        });
        playSound("success");
        pushToast(
          `${t(language, "upscalerToastUpdated")} v${targetVersion ?? "latest"}`,
          "success",
        );
        return;
      }

      setBusyUpscalerDll(dllPath);
      try {
        const res = await invoke<UpscalerActionResult>("swap_upscaler_dll", {
          dllPath,
          targetVersion: targetVersion ?? null,
        });
        setUpscalerReport(res.updatedReport);
        playSound("success");
        pushToast(
          `${t(language, "upscalerToastUpdated")} v${res.version}`,
          "success",
        );
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setBusyUpscalerDll(null);
      }
    },
    [busyUpscalerDll, inTauri, language, pushToast],
  );

  const handleRevertUpscalerDll = useCallback(
    async (dllPath: string) => {
      if (busyUpscalerDll) return;
      if (!inTauri) {
        setUpscalerReport((prev) => {
          if (!prev) return prev;
          const nextGames = prev.games.map((g) => {
            if (!g.dlls.some((d) => d.fullPath === dllPath)) return g;
            const nextDlls = g.dlls.map((d) => {
              if (d.fullPath !== dllPath) return d;
              const orig = d.originalVersion ?? d.currentVersion;
              return {
                ...d,
                currentVersion: orig,
                originalVersion: null,
                isSwapped: false,
                swappedAt: null,
                updateAvailable:
                  Boolean(d.latestVersion) && orig !== d.latestVersion,
              };
            });
            return {
              ...g,
              dlls: nextDlls,
              hasUpdate: g.canSwap && nextDlls.some((d) => d.updateAvailable),
              hasSwapped: nextDlls.some((d) => d.isSwapped),
            };
          });
          return {
            ...prev,
            games: nextGames,
            updatableCount: nextGames.filter((g) => g.hasUpdate).length,
            swappedCount: nextGames.filter((g) => g.hasSwapped).length,
          };
        });
        playSound("success");
        pushToast(t(language, "upscalerToastReverted"), "success");
        return;
      }

      setBusyUpscalerDll(dllPath);
      try {
        const res = await invoke<UpscalerActionResult>("revert_upscaler_dll", {
          dllPath,
        });
        setUpscalerReport(res.updatedReport);
        playSound("success");
        pushToast(
          `${t(language, "upscalerToastReverted")} v${res.version}`,
          "success",
        );
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setBusyUpscalerDll(null);
      }
    },
    [busyUpscalerDll, inTauri, language, pushToast],
  );

  const handleToggleStartupItem = useCallback(
    async (item: StartupItem, nextEnabled: boolean) => {
      if (togglingStartupId || !item.canToggle) return;
      if (!inTauri) {
        setStartupReport((prev) => {
          if (!prev) return prev;
          const nextItems = prev.items.map((i) =>
            i.id === item.id ? { ...i, enabled: nextEnabled } : i,
          );
          const enabledCount = nextItems.filter((i) => i.enabled).length;
          return {
            ...prev,
            enabledCount,
            disabledCount: nextItems.length - enabledCount,
            highImpactCount: nextItems.filter(
              (i) => i.enabled && i.impact === "high",
            ).length,
            items: nextItems,
          };
        });
        playSound("select");
        pushToast(
          `${nextEnabled ? t(language, "startupToastEnabled") : t(language, "startupToastDisabled")}: ${item.name}`,
          "success",
        );
        return;
      }

      setTogglingStartupId(item.id);
      try {
        const res = await invoke<StartupToggleResult>("toggle_startup_item", {
          itemId: item.id,
          enabled: nextEnabled,
        });
        setStartupReport(res.updatedReport);
        playSound("success");
        pushToast(
          `${nextEnabled ? t(language, "startupToastEnabled") : t(language, "startupToastDisabled")}: ${item.name}`,
          "success",
        );
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
      } finally {
        setTogglingStartupId(null);
      }
    },
    [togglingStartupId, inTauri, language, pushToast],
  );

  const handleDeleteStorageFiles = useCallback(
    async (targetPaths: string[]): Promise<boolean> => {
      if (deletingStorageFiles || targetPaths.length === 0) return false;
      if (!inTauri) {
        const removeSet = new Set(targetPaths);
        setStorageReport((prev) => {
          if (!prev) return prev;
          const remaining = prev.files.filter((f) => !removeSet.has(f.path));
          return {
            ...prev,
            files: remaining,
            totalBytes: remaining.reduce((acc, f) => acc + f.sizeBytes, 0),
            totalCount: remaining.length,
          };
        });
        playSound("success");
        pushToast(
          `${t(language, "storageToastMovedCountPrefix")} ${targetPaths.length} ${targetPaths.length === 1 ? t(language, "storageToastMovedCountSingle") : t(language, "storageToastMovedCountPlural")}`,
          "success",
        );
        return true;
      }

      setDeletingStorageFiles(true);
      try {
        const res = await invoke<LargeFileDeleteResult>("delete_large_files", {
          targetPaths,
        });
        setStorageReport((prev) =>
          prev
            ? {
                ...prev,
                files: res.updatedFiles,
                totalBytes: res.updatedTotalBytes,
                totalCount: res.updatedTotalCount,
              }
            : prev,
        );
        const count = res.deletedPaths.length;
        if (count > 0) {
          playSound("success");
          const freedLabel =
            res.totalFreedBytes > 0
              ? ` · ${formatBytes(res.totalFreedBytes)}`
              : "";
          pushToast(
            `${t(language, "storageToastMovedCountPrefix")} ${count} ${count === 1 ? t(language, "storageToastMovedCountSingle") : t(language, "storageToastMovedCountPlural")}${freedLabel}`,
            "success",
          );
        }
        if (res.failedPaths.length > 0) {
          pushToast(
            `${res.failedPaths.length} ${t(language, "toastCouldNotRemove")}`,
            "warning",
          );
        }
        void invoke<StorageDriveInfo[]>("list_storage_drives")
          .then(setStorageDrives)
          .catch(() => undefined);
        void invoke<RecycleBinInfo>("get_recycle_bin_info")
          .then(setRecycleBin)
          .catch(() => undefined);
        return count > 0;
      } catch (err: unknown) {
        pushToast(extractAppErrorMessage(err), "error");
        return false;
      } finally {
        setDeletingStorageFiles(false);
      }
    },
    [deletingStorageFiles, inTauri, language, pushToast],
  );

  const currentModule =
    SIDEBAR_MODULES.find((m) => m.id === activeSection) ?? SIDEBAR_MODULES[0]!;
  const CurrentModuleIcon = currentModule.icon;

  const junkCount = report
    ? report.totalFindings - report.countsByCategory.saves
    : 0;

  const categoryTabs = useMemo(() => {
    if (!report) return [];
    return [
      { id: "all" as const, label: t(language, "catAll"), count: report.totalFindings },
      {
        id: "folder" as const,
        label: t(language, "catJunkFolders"),
        count: report.countsByCategory.folders,
      },
      {
        id: "saves" as const,
        label: t(language, "catSavesConfigs"),
        count: report.countsByCategory.saves,
      },
      {
        id: "temp" as const,
        label: t(language, "catTempJunk"),
        count: report.countsByCategory.temp,
      },
      {
        id: "registry" as const,
        label: t(language, "catRegistry"),
        count: report.countsByCategory.registry,
      },
      {
        id: "firewall" as const,
        label: t(language, "catFirewall"),
        count: report.countsByCategory.firewall,
      },
    ];
  }, [report, language]);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    const q = searchQuery.trim().toLowerCase();

    const list = report.findings.filter((f) => {
      if (categoryFilter !== "all" && f.category !== categoryFilter) {
        return false;
      }
      if (q) {
        const matchText =
          `${f.name} ${f.path} ${f.displaySubtitle ?? ""} ${f.reason} ${f.sourceRoot} ${f.identifiedApp ?? ""} ${f.identifiedVendor ?? ""}`.toLowerCase();
        if (!matchText.includes(q)) return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      if (sortMode === "name") {
        return a.name.localeCompare(b.name);
      }
      return b.sizeBytes - a.sizeBytes || a.name.localeCompare(b.name);
    });
  }, [report, categoryFilter, searchQuery, sortMode]);

  const activeFinding: ScanFinding | null = useMemo(() => {
    if (!report || !activeFindingId) return null;
    return report.findings.find((f) => f.id === activeFindingId) ?? null;
  }, [report, activeFindingId]);

  const selectedStats = useMemo(() => {
    if (!report || selectedIds.size === 0) return { count: 0, bytes: 0 };
    let bytes = 0;
    let count = 0;
    for (const f of report.findings) {
      if (selectedIds.has(f.id)) {
        count += 1;
        bytes += f.sizeBytes;
      }
    }
    return { count, bytes };
  }, [report, selectedIds]);

  // Global drag-to-select release listener
  useEffect(() => {
    const endDragSelect = () => {
      if (dragSelectModeRef.current !== null) {
        dragSelectModeRef.current = null;
        setIsDragSelecting(false);
      }
    };
    window.addEventListener("pointerup", endDragSelect);
    window.addEventListener("pointercancel", endDragSelect);
    window.addEventListener("blur", endDragSelect);
    return () => {
      window.removeEventListener("pointerup", endDragSelect);
      window.removeEventListener("pointercancel", endDragSelect);
      window.removeEventListener("blur", endDragSelect);
    };
  }, []);

  // Ctrl+A / Cmd+A selects all currently visible findings in Scanner mode
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        !(e.ctrlKey || e.metaKey) ||
        e.altKey ||
        e.shiftKey ||
        e.key.toLowerCase() !== "a"
      ) {
        return;
      }
      if (
        activeSection !== "scanner" ||
        !report ||
        filteredFindings.length === 0 ||
        exclusionsOpen ||
        confirmEmptyBinOpen ||
        settingsOpen
      ) {
        return;
      }
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable)
      ) {
        return;
      }
      e.preventDefault();
      setSelectedIds(new Set(filteredFindings.map((f) => f.id)));
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    activeSection,
    report,
    filteredFindings,
    exclusionsOpen,
    confirmEmptyBinOpen,
    settingsOpen,
    setSelectedIds,
  ]);

  return (
    <div
      className={cn(
        "grid h-dvh w-full overflow-hidden bg-sunken text-ink",
        "grid-rows-[calc(3rem+env(safe-area-inset-top))_minmax(0,1fr)_auto]",
        "md:grid-cols-[3.5rem_minmax(0,1fr)] md:grid-rows-[3rem_minmax(0,1fr)]",
      )}
    >
      {/* =====================================================================
          TOPBAR (48px) — Frameless Integrated Titlebar (AKN UI L-Frame)
         ===================================================================== */}
      <header
        data-tauri-drag-region
        onDoubleClick={handleToggleMaximize}
        className="flex min-w-0 items-center gap-3 px-3 pt-[env(safe-area-inset-top)] select-none md:col-span-2 md:pl-2 md:pr-0 md:pt-0"
      >
        <div
          data-tauri-drag-region
          className="hidden md:flex items-center gap-2 pl-1.5 pr-1 shrink-0"
        >
          <BrandMark className="size-5 text-ink pointer-events-none" />
          <span
            data-tauri-drag-region
            className="text-sm font-semibold tracking-tight text-ink"
          >
            GhostSweep
          </span>
        </div>

        <div className="hidden md:block h-5 w-px shrink-0 bg-line-strong" />

        <div
          data-tauri-drag-region
          className="flex min-w-0 items-center gap-2"
        >
          <CurrentModuleIcon className="size-4 shrink-0 text-ink" />
          <motion.h1
            key={`${currentModule.id}-${language}`}
            initial={{ opacity: 0.3, y: 3 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16, ease: EASINGS.out }}
            data-tauri-drag-region
            className="truncate text-[0.9375rem] font-semibold text-ink"
          >
            {t(language, currentModule.labelKey)}
          </motion.h1>
        </div>

        <div data-tauri-drag-region className="h-full flex-1 min-w-2" />

        <div className="flex h-full items-center gap-1">
          {updateInfo?.updateAvailable && (
            <button
              type="button"
              onClick={() => {
                playSound("open");
                setUpdateModalOpen(true);
              }}
              className="inline-flex h-7 items-center gap-1.5 rounded-md bg-success-soft px-2.5 text-xs font-medium text-success transition hover:brightness-110 cursor-pointer"
            >
              <Download className="size-3.5 shrink-0" />
              <span>
                {t(language, "updateTopbarBtn")} v{updateInfo.latestVersion}
              </span>
            </button>
          )}

          <Button
            variant="ghost"
            size="sm"
            onClick={() => setCommandPaletteOpen(true)}
            aria-label={t(language, "openCommandPaletteAria")}
            className="hidden sm:inline-flex gap-2 text-ink-muted hover:text-ink"
          >
            <Command className="size-3.5" />
            <motion.span
              key={language}
              initial={{ opacity: 0.3, y: 2 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.16, ease: EASINGS.out }}
              className="text-xs"
            >
              {t(language, "commands")}
            </motion.span>
            <kbd className="inline-flex h-5 items-center rounded-sm border border-line-strong bg-panel px-1.5 font-mono text-[11px] text-ink-muted">
              Ctrl K
            </kbd>
          </Button>

          {/* Integrated Frameless Window Controls (native crisp 10x10 pixel-aligned glyphs) */}
          <div className="hidden md:flex h-full items-center">
            <button
              type="button"
              onClick={handleMinimize}
              aria-label={t(language, "minimizeWindow")}
              className="flex h-full w-9 items-center justify-center text-ink/80 transition hover:bg-hover hover:text-ink cursor-pointer"
            >
              <svg
                width="10"
                height="10"
                viewBox="0 0 10 10"
                fill="none"
                aria-hidden="true"
              >
                <line
                  x1="0"
                  y1="5.5"
                  x2="10"
                  y2="5.5"
                  stroke="currentColor"
                  strokeWidth="1"
                  shapeRendering="crispEdges"
                />
              </svg>
            </button>
            <button
              type="button"
              onClick={handleToggleMaximize}
              aria-label={
                isMaximized
                  ? t(language, "restoreWindow")
                  : t(language, "maximizeWindow")
              }
              className="flex h-full w-9 items-center justify-center text-ink/80 transition hover:bg-hover hover:text-ink cursor-pointer"
            >
              {isMaximized ? (
                <svg
                  width="10"
                  height="10"
                  viewBox="0 0 10 10"
                  fill="none"
                  aria-hidden="true"
                >
                  <path
                    d="M2.5 2.5V0.5H9.5V7.5H7.5"
                    stroke="currentColor"
                    strokeWidth="1"
                    shapeRendering="crispEdges"
                  />
                  <rect
                    x="0.5"
                    y="2.5"
                    width="7"
                    height="7"
                    stroke="currentColor"
                    strokeWidth="1"
                    shapeRendering="crispEdges"
                  />
                </svg>
              ) : (
                <svg
                  width="10"
                  height="10"
                  viewBox="0 0 10 10"
                  fill="none"
                  aria-hidden="true"
                >
                  <rect
                    x="0.5"
                    y="0.5"
                    width="9"
                    height="9"
                    stroke="currentColor"
                    strokeWidth="1"
                    shapeRendering="crispEdges"
                  />
                </svg>
              )}
            </button>
            <button
              type="button"
              onClick={handleCloseWindow}
              aria-label={t(language, "closeApplication")}
              className="flex h-full w-9 items-center justify-center text-ink/80 transition hover:bg-close-hover hover:text-white cursor-pointer"
            >
              <svg
                width="10"
                height="10"
                viewBox="0 0 10 10"
                fill="none"
                aria-hidden="true"
              >
                <path
                  d="M0.5 0.5L9.5 9.5M9.5 0.5L0.5 9.5"
                  stroke="currentColor"
                  strokeWidth="1.05"
                />
              </svg>
            </button>
          </div>
        </div>
      </header>

      {/* =====================================================================
          SIDE RAIL (56px) — App Modules (ready for future tools)
         ===================================================================== */}
      <nav
        aria-label="GhostSweep modules"
        className="hidden md:flex flex-col items-center gap-1 pt-2 pb-3 select-none"
      >
        {SIDEBAR_MODULES.map((mod) => {
          const Icon = mod.icon;
          const active = activeSection === mod.id;
          const label = t(language, mod.labelKey);
          return (
            <Tooltip.Root key={mod.id}>
              <Tooltip.Trigger asChild>
                <button
                  type="button"
                  onClick={() => setActiveSection(mod.id)}
                  aria-label={label}
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "akn-icon-trigger relative flex size-10 items-center justify-center rounded-lg transition-[color,background-color,transform] duration-100 active:scale-[0.92] cursor-pointer",
                    active
                      ? "text-ink"
                      : "text-ink-muted hover:bg-hover/60 hover:text-ink",
                  )}
                >
                  {active && (
                    <motion.span
                      layoutId="akn-rail-module"
                      transition={SPRINGS.snappy}
                      className="absolute inset-0 rounded-lg bg-hover"
                    />
                  )}
                  <Icon className="relative z-10 size-[18px] akn-icon-pop" />
                </button>
              </Tooltip.Trigger>
              <Tooltip.Portal>
                <Tooltip.Content
                  side="right"
                  sideOffset={8}
                  className="z-50 rounded-sm border border-line bg-raised px-2 py-1 text-xs text-ink shadow-[var(--shadow-pop)] animate-pop-in"
                >
                  {label}
                </Tooltip.Content>
              </Tooltip.Portal>
            </Tooltip.Root>
          );
        })}

        <div className="mt-auto flex flex-col items-center gap-1">
          <div className="my-2 h-px w-6 bg-line-strong" />
          <Tooltip.Root>
            <Tooltip.Trigger asChild>
              <button
                type="button"
                onClick={() => setSettingsOpen(true)}
                aria-label={t(language, "navSettings")}
                aria-expanded={settingsOpen}
                className={cn(
                  "akn-icon-trigger relative flex size-10 items-center justify-center rounded-lg transition-[color,background-color,transform] duration-100 active:scale-[0.92] cursor-pointer",
                  settingsOpen
                    ? "bg-hover text-ink"
                    : "text-ink-muted hover:bg-hover/60 hover:text-ink",
                )}
              >
                <Settings className="relative z-10 size-[18px] akn-icon-pop" />
              </button>
            </Tooltip.Trigger>
            <Tooltip.Portal>
              <Tooltip.Content
                side="right"
                sideOffset={8}
                className="z-50 rounded-sm border border-line bg-raised px-2 py-1 text-xs text-ink shadow-[var(--shadow-pop)] animate-pop-in"
              >
                {t(language, "navSettings")}
              </Tooltip.Content>
            </Tooltip.Portal>
          </Tooltip.Root>
        </div>
      </nav>

      {/* =====================================================================
          MAIN CONTENT SHEET — Clean, Focused & Independently Scrollable
         ===================================================================== */}
      <main className="flex min-h-0 min-w-0 flex-col overflow-hidden border-t border-line bg-panel md:rounded-tl-xl md:border-l">
        {activeSection === "uninstaller" ? (
          <Suspense
            fallback={
              <div className="flex flex-1 items-center justify-center text-xs text-ink-muted">
                {t(language, "loadingUninstaller")}
              </div>
            }
          >
            <UninstallerView
              report={uninstallerReport}
              icons={uninstallerIcons}
              dependencies={uninstallerDeps}
              loading={loadingUninstaller}
              uninstallingId={uninstallingId}
              batchProgress={batchUninstallProgress}
              scanningLeftoversId={scanningLeftoversId}
              cleaningLeftovers={cleaning}
              sweepSession={sweepSession}
              inTauri={inTauri}
              onRefresh={() => void loadInstalledPrograms()}
              onRunSmartUninstall={(prog, silent) =>
                void handleRunSmartUninstall(prog, silent)
              }
              onRunBatchUninstall={(progs) =>
                void handleRunBatchUninstall(progs)
              }
              onScanLeftoversOnly={(prog) =>
                void handleScanProgramLeftovers(prog)
              }
              onCleanSweepLeftovers={(items) =>
                void handleCleanSweepLeftovers(items)
              }
              onCloseSweepSession={() => setSweepSession(null)}
              onOpenInExplorer={(p, r) => void handleOpenInExplorer(p, r)}
            />
          </Suspense>
        ) : activeSection === "storage" ? (
          <Suspense
            fallback={
              <div className="flex flex-1 items-center justify-center text-xs text-ink-muted">
                {t(language, "loadingStorage")}
              </div>
            }
          >
            <StorageAnalyzerView
              drives={storageDrives}
              selectedDrive={selectedStorageDrive}
              report={storageReport}
              icons={largeFileIcons}
              scanning={scanningStorage}
              progress={storageProgress}
              deleting={deletingStorageFiles}
              inTauri={inTauri}
              onScanDrive={(rootPath) => void handleScanStorageDrive(rootPath)}
              onCancelScan={handleCancelStorageScan}
              onDeleteFiles={(paths) => handleDeleteStorageFiles(paths)}
              onOpenInExplorer={(p, r) => void handleOpenInExplorer(p, r)}
              onCopyPath={(p) => void handleCopyPath(p)}
            />
          </Suspense>
        ) : activeSection === "startup" ? (
          <Suspense
            fallback={
              <div className="flex flex-1 items-center justify-center text-xs text-ink-muted">
                {t(language, "loadingStartup")}
              </div>
            }
          >
            <StartupView
              report={startupReport}
              icons={startupIcons}
              loading={loadingStartup}
              togglingId={togglingStartupId}
              inTauri={inTauri}
              onRefresh={() => void loadStartupItems()}
              onToggleItem={(item, nextEnabled) =>
                void handleToggleStartupItem(item, nextEnabled)
              }
              onOpenInExplorer={(p, r) => void handleOpenInExplorer(p, r)}
              onCopyPath={(p) => void handleCopyPath(p)}
            />
          </Suspense>
        ) : activeSection === "crashes" ? (
          <Suspense
            fallback={
              <div className="flex flex-1 items-center justify-center text-xs text-ink-muted">
                {t(language, "loadingCrashes")}
              </div>
            }
          >
            <CrashDecoderView
              report={crashReport}
              loading={loadingCrashes}
              inTauri={inTauri}
              onRefresh={() => void loadCrashEvents()}
              onOpenInExplorer={(p, r) => void handleOpenInExplorer(p, r)}
              onCopyText={(txt, lbl) => void handleCopyText(txt, lbl)}
            />
          </Suspense>
        ) : activeSection === "upscaler" ? (
          <Suspense
            fallback={
              <div className="flex flex-1 items-center justify-center text-xs text-ink-muted">
                {t(language, "loadingUpscaler")}
              </div>
            }
          >
            <UpscalerView
              report={upscalerReport}
              loading={loadingUpscaler}
              busyDllPath={busyUpscalerDll}
              inTauri={inTauri}
              onRefresh={(force) => void loadUpscalerGames(Boolean(force))}
              onSwapDll={(p, ver) => void handleSwapUpscalerDll(p, ver)}
              onRevertDll={(p) => void handleRevertUpscalerDll(p)}
              onOpenInExplorer={(p, r) => void handleOpenInExplorer(p, r)}
              onCopyPath={(p) => void handleCopyPath(p)}
            />
          </Suspense>
        ) : activeSection === "disks" ? (
          <Suspense
            fallback={
              <div className="flex flex-1 items-center justify-center text-xs text-ink-muted">
                {t(language, "loadingDisks")}
              </div>
            }
          >
            <DiskHealthView
              report={diskHealthReport}
              loading={loadingDiskHealth}
              drives={storageDrives}
              benchmarkReport={diskBenchmarkReport}
              benchmarking={benchmarkingDisk}
              benchmarkProgress={diskBenchmarkProgress}
              inTauri={inTauri}
              onRefreshHealth={() => void loadDiskHealth()}
              onRunBenchmark={(root, sizeMib) =>
                void handleRunDiskBenchmark(root, sizeMib)
              }
              onCancelBenchmark={() => void handleCancelDiskBenchmark()}
              onCopyText={(txt, lbl) => void handleCopyText(txt, lbl)}
            />
          </Suspense>
        ) : activeSection === "hardware" ? (
          <Suspense
            fallback={
              <div className="flex flex-1 items-center justify-center text-xs text-ink-muted">
                {t(language, "loadingHardware")}
              </div>
            }
          >
            <HardwareInspectorView
              report={hardwareReport}
              loading={loadingHardware}
              onRefresh={() => void loadHardwareReport()}
              onCopyText={(txt, lbl) => void handleCopyText(txt, lbl)}
            />
          </Suspense>
        ) : activeSection === "audit" ? (
          <Suspense
            fallback={
              <div className="flex flex-1 items-center justify-center text-xs text-ink-muted">
                {t(language, "loadingAudit")}
              </div>
            }
          >
            <SystemAuditView
              report={auditReport}
              auditing={auditing}
              applyingId={applyingAuditId}
              applyingAll={applyingAllAudit}
              inTauri={inTauri}
              onRunAudit={() => void handleRunSystemAudit()}
              onApplyFix={(id) => void handleApplyAuditFix(id)}
              onApplyAllFixes={() => void handleApplyAllAuditFixes()}
              onRevertFix={(id) => void handleRevertAuditFix(id)}
              onOpenSettings={(uri) => void handleOpenWindowsUri(uri)}
              onAnalyzeDism={() => void handleAnalyzeDism()}
              onRunDismCleanup={() => void handleRunDismCleanup()}
              onGoToScanner={() => setActiveSection("scanner")}
            />
          </Suspense>
        ) : activeSection === "history" ? (
          /* ================= HISTORY & BACKUPS VIEW ================= */
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden animate-view">
            <section className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
              <div>
                <h2 className="text-sm font-semibold text-ink">
                  {t(language, "historyTitle")}
                </h2>
                <p className="mt-0.5 text-xs text-ink-muted">
                  {t(language, "historyDescPrefix")}{" "}
                  <code className="font-mono">.reg</code>{" "}
                  {t(language, "historyDescSuffix")}
                </p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void handleOpenBackupsRoot()}
              >
                <FolderOpen className="size-4" />
                {t(language, "openBackupsFolder")}
              </Button>
            </section>

            <div className="min-h-0 flex-1 overflow-y-auto divide-y divide-line">
              {cleanupSessions.length === 0 ? (
                <div className="flex h-full items-center justify-center p-6">
                  <div className="flex max-w-md flex-col items-center rounded-lg border border-dashed border-line-strong bg-sunken/50 px-8 py-10 text-center">
                    <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink-muted">
                      <History className="size-5" />
                    </div>
                    <h3 className="mt-4 text-sm font-semibold text-ink">
                      {t(language, "historyEmptyTitle")}
                    </h3>
                    <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
                      {t(language, "historyEmptyDescPrefix")}{" "}
                      <code className="font-mono">.reg</code>{" "}
                      {t(language, "historyEmptyDescSuffix")}
                    </p>
                    <Button
                      variant="primary"
                      size="md"
                      className="mt-5"
                      onClick={() => setActiveSection("scanner")}
                    >
                      <Radar className="size-4" />
                      {t(language, "goToScanner")}
                    </Button>
                  </div>
                </div>
              ) : (
                cleanupSessions.map((session) => (
                  <div
                    key={session.sessionId}
                    className="flex flex-col gap-3 px-5 py-4 hover:bg-hover/40 transition sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-medium text-ink">
                          {session.sessionId}
                        </span>
                        <span className="inline-flex h-5 items-center rounded-full bg-success-soft px-2 text-xs font-medium text-success tabular-nums">
                          {session.succeededCount} {t(language, "cleanedBadge")}
                        </span>
                        {session.regBackupFiles.length > 0 && (
                          <span className="inline-flex h-5 items-center rounded-full bg-chip px-2 text-xs text-ink-soft tabular-nums">
                            {session.regBackupFiles.length}{" "}
                            {t(language, "regBackupCountLabel")}
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-ink-muted">
                        {formatShortDate(session.executedAt, language)} ·{" "}
                        {t(language, "freedLabel")}{" "}
                        <strong className="font-medium text-ink-soft tabular-nums">
                          {formatBytes(session.totalFreedBytes)}
                        </strong>
                      </div>
                    </div>

                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() =>
                        void handleOpenInExplorer(session.backupDir, false)
                      }
                    >
                      <ExternalLink className="size-3.5" />
                      {t(language, "openSessionFolder")}
                    </Button>
                  </div>
                ))
              )}
            </div>
          </div>
        ) : (
          /* ================= SCANNER MODULE VIEW ================= */
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            {/* Compact Metrics & Primary Action Strip */}
            <section className="shrink-0 border-b border-line px-4 py-3.5 md:px-5">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="grid grid-cols-2 gap-x-6 gap-y-2 sm:flex sm:items-center sm:gap-7">
                  <div>
                    <div className="text-xs text-ink-muted">
                      {t(language, "metricReclaimable")}
                    </div>
                    <div className="text-base font-semibold tabular-nums text-ink">
                      {report ? formatBytes(report.totalReclaimableBytes) : "—"}
                    </div>
                  </div>
                  <div>
                    <div className="text-xs text-ink-muted">
                      {t(language, "metricJunkItems")}
                    </div>
                    <div className="text-base font-semibold tabular-nums text-ink">
                      {report ? junkCount : "—"}
                    </div>
                  </div>
                  <div>
                    <div className="text-xs text-ink-muted">
                      {t(language, "metricSavesConfigs")}
                    </div>
                    <div className="text-base font-semibold tabular-nums text-warning">
                      {report ? report.countsByCategory.saves : "—"}
                    </div>
                  </div>
                  <div>
                    <div className="text-xs text-ink-muted">
                      {t(language, "metricProtected")}
                    </div>
                    <div className="text-base font-semibold tabular-nums text-ink">
                      {inventorySummary
                        ? inventorySummary.totalItems.toLocaleString(
                            language === "es" ? "es-ES" : "en-US",
                          )
                        : "—"}
                    </div>
                  </div>
                </div>

                {(report || scanning || (recycleBin && recycleBin.totalBytes > 0)) && (
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    {recycleBin && recycleBin.totalBytes > 0 && (
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => setConfirmEmptyBinOpen(true)}
                      >
                        <Trash2 className="size-3.5 text-ink-muted" />
                        <span>
                          {t(language, "emptyBinPrefix")} ·{" "}
                          {formatBytes(recycleBin.totalBytes)}
                        </span>
                      </Button>
                    )}
                    {report && !scanning && (
                      <span className="hidden lg:inline text-xs text-ink-muted tabular-nums mr-1">
                        {formatDuration(report.durationMs)}
                      </span>
                    )}
                    {(report || scanning) && (
                      <Button
                        variant="primary"
                        size="md"
                        onClick={handleRunDeepScan}
                        disabled={scanning}
                      >
                        {scanning ? (
                          <>
                            <RefreshCw className="size-4 animate-spin" />
                            {t(language, "scanning")}
                          </>
                        ) : (
                          <>
                            <Radar className="size-4 akn-icon-pop" />
                            {t(language, "scanAgain")}
                          </>
                        )}
                      </Button>
                    )}
                  </div>
                )}
              </div>

              {/* Progress bar shown ONLY while an active scan is running */}
              <AnimatePresence>
                {scanning && progress && (
                  <motion.div
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: "auto" }}
                    exit={{ opacity: 0, height: 0 }}
                    transition={SPRINGS.smooth}
                    className="overflow-hidden"
                  >
                    <div className="mt-3 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span className="text-ink-soft">
                          {localizeScanProgress(
                            language,
                            progress.phase,
                            progress.message,
                          )}
                        </span>
                        <span className="font-mono text-ink tabular-nums">
                          {progress.progressPercent}%
                        </span>
                      </div>
                      <div className="h-1 w-full overflow-hidden rounded-full bg-sunken">
                        <div
                          data-essential-motion
                          className="h-full w-full origin-left rounded-full bg-accent transition-transform duration-200 ease-out"
                          style={{
                            transform: `scaleX(${progress.progressPercent / 100})`,
                          }}
                        />
                      </div>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>

              {scanError && (
                <div className="mt-3 flex items-center gap-2 rounded-md bg-danger-soft px-3 py-2 text-xs text-danger">
                  <AlertTriangle className="size-4 shrink-0" />
                  <span>{scanError}</span>
                </div>
              )}
            </section>

            {/* Body: EmptyState OR Labeled Category Tabs + Scrollable Split View */}
            {!report ? (
              <div className="flex min-h-0 flex-1 items-center justify-center overflow-y-auto p-6 animate-view">
                <div className="flex max-w-md flex-col items-center rounded-lg border border-dashed border-line-strong bg-sunken/50 px-8 py-10 text-center">
                  <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink">
                    <Radar className="size-5" />
                  </div>
                  <h2 className="mt-4 text-sm font-semibold text-ink">
                    {t(language, "scannerReadyTitle")}
                  </h2>
                  <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
                    {t(language, "scannerReadyDesc")}
                  </p>
                  {!inTauri && (
                    <p className="mt-3 rounded-md bg-warning-soft px-3 py-1.5 text-xs text-warning">
                      {t(language, "browserPreviewScan")}
                    </p>
                  )}
                  <Button
                    variant="primary"
                    size="md"
                    className="mt-5"
                    onClick={handleRunDeepScan}
                    disabled={scanning}
                  >
                    <Radar className="size-4" />
                    {t(language, "scanNow")}
                  </Button>
                </div>
              </div>
            ) : (
              <>
                {/* Clearly Labeled Horizontal Category Tabs */}
                <div
                  role="tablist"
                  aria-label="Finding categories"
                  className="flex shrink-0 items-center gap-1 overflow-x-auto border-b border-line bg-sunken/50 px-4 md:px-5"
                >
                  {categoryTabs.map((tab) => {
                    const active = categoryFilter === tab.id;
                    return (
                      <button
                        key={tab.id}
                        role="tab"
                        type="button"
                        aria-selected={active}
                        onClick={() => setCategoryFilter(tab.id as CategoryFilter)}
                        className={cn(
                          "relative inline-flex h-10 shrink-0 items-center gap-2 px-3 text-xs font-medium transition cursor-pointer",
                          active
                            ? "text-ink"
                            : "text-ink-muted hover:text-ink-soft",
                        )}
                      >
                        <span>{tab.label}</span>
                        <span className="rounded-full bg-raised px-1.5 py-0.5 font-mono text-[11px] leading-none text-ink-muted tabular-nums">
                          {tab.count}
                        </span>
                        {active && (
                          <motion.span
                            layoutId="akn-category-tab"
                            transition={SPRINGS.snappy}
                            className="absolute right-2 bottom-0 left-2 h-[2px] rounded-full bg-accent"
                          />
                        )}
                      </button>
                    );
                  })}
                </div>

                {/* Clean Single Search & Action Toolbar */}
                <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-4 py-2.5 md:px-5">
                  <div className="relative min-w-[200px] flex-1">
                    <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-muted" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder={t(language, "scannerSearchPlaceholder")}
                      aria-label={t(language, "scannerFilterAria")}
                      className="h-8 w-full rounded-md border border-line-strong bg-sunken pr-3 pl-9 text-base sm:text-sm text-ink placeholder:text-ink-muted transition hover:border-white/20 focus:border-accent focus:outline-none coarse:h-10"
                    />
                  </div>

                  {/* Radix Sort Dropdown */}
                  <DropdownMenu.Root>
                    <DropdownMenu.Trigger asChild>
                      <Button
                        variant="secondary"
                        size="sm"
                        aria-label={t(language, "sortResultsAria")}
                      >
                        <ArrowUpDown className="size-3.5 text-ink-muted" />
                        <span className="hidden sm:inline">
                          {t(language, SORT_LABEL_KEYS[sortMode])}
                        </span>
                      </Button>
                    </DropdownMenu.Trigger>
                    <DropdownMenu.Portal>
                      <DropdownMenu.Content
                        align="end"
                        sideOffset={6}
                        className="z-50 min-w-44 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in"
                      >
                        {(["size", "name"] as const).map((mode) => (
                          <DropdownMenu.Item
                            key={mode}
                            onSelect={() => setSortMode(mode)}
                            className="flex h-8 items-center justify-between gap-4 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                          >
                            <span>{t(language, SORT_LABEL_KEYS[mode])}</span>
                            {sortMode === mode && (
                              <Check className="size-4 text-ink" />
                            )}
                          </DropdownMenu.Item>
                        ))}
                      </DropdownMenu.Content>
                    </DropdownMenu.Portal>
                  </DropdownMenu.Root>

                  <Button variant="secondary" size="sm" onClick={selectAllJunk}>
                    {t(language, "selectJunk")}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={selectAllFindings}
                  >
                    {t(language, "selectAll")}
                  </Button>
                  {exclusions.length > 0 && (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setExclusionsOpen(true)}
                    >
                      <EyeOff className="size-3.5 text-ink-muted" />
                      <span>
                        {t(language, "ignoredCountLabel")} ({exclusions.length})
                      </span>
                    </Button>
                  )}
                  {selectedIds.size > 0 && (
                    <Button variant="ghost" size="sm" onClick={clearSelection}>
                      {t(language, "clearLabel")} ({selectedIds.size})
                    </Button>
                  )}
                </div>

                {/* Contextual banner ONLY inside Saves & Configs */}
                {categoryFilter === "saves" && (
                  <div className="flex shrink-0 items-center gap-2 border-b border-line bg-warning-soft px-4 py-2 text-xs text-warning md:px-5">
                    <Save className="size-4 shrink-0" />
                    <span>
                      {t(language, "savesBannerPrefix")}{" "}
                      <strong>{t(language, "savesBannerHighlight")}</strong>
                      {t(language, "savesBannerSuffix")}
                    </span>
                  </div>
                )}

                {/* SIDE-BY-SIDE SCROLLABLE SPLIT VIEW FROM lg (1024px) */}
                <div className="flex min-h-0 flex-1 overflow-hidden">
                  {/* Left: Independently Scrollable Findings List */}
                  <div
                    className={cn(
                      "min-h-0 min-w-0 flex-1 overflow-y-auto divide-y divide-line pb-20",
                      isDragSelecting && "select-none",
                    )}
                  >
                    {filteredFindings.length === 0 ? (
                      <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
                        <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink-muted">
                          <Search className="size-5" />
                        </div>
                        <h3 className="mt-3 text-sm font-semibold text-ink">
                          {t(language, "noResultsTitle")}
                        </h3>
                        <p className="mt-1 text-xs text-ink-muted">
                          {t(language, "noResultsDesc")}
                        </p>
                      </div>
                    ) : (
                      filteredFindings.map((item) => {
                        const isChecked = selectedIds.has(item.id);
                        const isActive = activeFindingId === item.id;
                        const isDir =
                          item.category === "folder" ||
                          item.category === "saves";
                        const canOpenExplorer =
                          isDir || item.category === "temp";

                        return (
                          <ContextMenu.Root key={item.id}>
                            <ContextMenu.Trigger asChild>
                              <div
                                onPointerEnter={() => {
                                  const mode = dragSelectModeRef.current;
                                  if (mode) {
                                    setItemSelected(item.id, mode === "select");
                                  }
                                }}
                                onClick={() => {
                                  if (dragSelectModeRef.current) return;
                                  playSound("tick");
                                  setActiveFindingId(item.id);
                                }}
                                className={cn(
                                  "group flex items-center gap-3 px-4 py-2.5 transition-colors duration-100 cursor-pointer md:px-5",
                                  isActive
                                    ? "bg-accent-soft"
                                    : "hover:bg-hover/60",
                                )}
                              >
                                <button
                                  type="button"
                                  onPointerDown={(e) => {
                                    if (e.button !== 0) return;
                                    e.stopPropagation();
                                    e.preventDefault();
                                    const nextMode = isChecked
                                      ? "deselect"
                                      : "select";
                                    dragSelectModeRef.current = nextMode;
                                    suppressCheckboxClickRef.current = true;
                                    setIsDragSelecting(true);
                                    setItemSelected(
                                      item.id,
                                      nextMode === "select",
                                    );
                                  }}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    if (suppressCheckboxClickRef.current) {
                                      suppressCheckboxClickRef.current = false;
                                      return;
                                    }
                                    toggleSelected(item.id);
                                  }}
                                  aria-label={`Select ${item.name}`}
                                  aria-pressed={isChecked}
                                  className="shrink-0 text-ink-muted transition hover:text-ink cursor-pointer"
                                >
                                  {isChecked ? (
                                    <CheckSquare className="size-4 text-ink" />
                                  ) : (
                                    <Square className="size-4" />
                                  )}
                                </button>

                                <div className="flex size-8 shrink-0 items-center justify-center rounded-md border border-line bg-sunken text-ink-soft">
                                  {item.category === "folder" && (
                                    <Folder className="size-4" />
                                  )}
                                  {item.category === "saves" && (
                                    <Save className="size-4 text-warning" />
                                  )}
                                  {item.category === "temp" && (
                                    <FileClock className="size-4" />
                                  )}
                                  {item.category === "registry" && (
                                    <Database className="size-4" />
                                  )}
                                  {item.category === "firewall" && (
                                    <Flame className="size-4" />
                                  )}
                                </div>

                                <div className="min-w-0 flex-1">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span className="truncate text-sm font-medium text-ink">
                                      {localizeBackendFindingName(
                                        language,
                                        item.name,
                                      )}
                                    </span>
                                    {item.identifiedApp && isDir && (
                                      <span className="inline-flex h-5 max-w-[190px] items-center truncate rounded-full bg-chip px-2 text-xs text-ink-soft">
                                        <span className="truncate">
                                          {item.identifiedApp}
                                        </span>
                                      </span>
                                    )}
                                    {item.contentTags.slice(0, 2).map((tag) => (
                                      <span
                                        key={tag}
                                        className="inline-flex h-5 items-center rounded-full bg-warning-soft px-2 text-xs font-medium text-warning"
                                      >
                                        {localizeContentTag(language, tag)}
                                      </span>
                                    ))}
                                  </div>
                                  <div
                                    className="mt-0.5 truncate font-mono text-xs text-ink-muted"
                                    title={
                                      localizeBackendSubtitle(
                                        language,
                                        item.displaySubtitle,
                                      ) ?? item.path
                                    }
                                  >
                                    {localizeBackendSubtitle(
                                      language,
                                      item.displaySubtitle,
                                    ) ?? item.path}
                                  </div>
                                </div>

                                <div className="hidden sm:block w-24 shrink-0 text-right tabular-nums">
                                  {isDir || item.category === "temp" ? (
                                    item.sizeBytes > 0 ? (
                                      <span className="text-sm font-medium text-ink">
                                        {formatBytes(item.sizeBytes)}
                                      </span>
                                    ) : (
                                      <span className="text-xs text-ink-muted">
                                        {t(language, "emptySizeLabel")}
                                      </span>
                                    )
                                  ) : (
                                    <span className="text-xs text-ink-muted">
                                      {item.category === "firewall"
                                        ? t(language, "firewallRuleSize")
                                        : t(language, "registryKeySize")}
                                    </span>
                                  )}
                                </div>
                              </div>
                            </ContextMenu.Trigger>

                            <ContextMenu.Portal>
                              <ContextMenu.Content className="z-50 min-w-56 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in">
                                <div className="truncate border-b border-line px-2.5 py-1.5 text-xs font-medium text-ink-muted mb-1">
                                  {localizeBackendFindingName(
                                    language,
                                    item.name,
                                  )}
                                </div>

                                {canOpenExplorer && (
                                  <>
                                    <ContextMenu.Item
                                      onSelect={() =>
                                        void handleOpenInExplorer(
                                          item.path,
                                          item.category === "temp",
                                        )
                                      }
                                      className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                                    >
                                      <span>
                                        {isDir
                                          ? t(language, "ctxOpenFolderExplorer")
                                          : t(language, "ctxRevealFileExplorer")}
                                      </span>
                                      <FolderOpen className="size-4 text-ink-muted" />
                                    </ContextMenu.Item>
                                    {isDir && (
                                      <ContextMenu.Item
                                        onSelect={() =>
                                          void handleOpenInExplorer(
                                            item.path,
                                            true,
                                          )
                                        }
                                        className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                                      >
                                        <span>
                                          {t(language, "ctxRevealParent")}
                                        </span>
                                        <ExternalLink className="size-4 text-ink-muted" />
                                      </ContextMenu.Item>
                                    )}
                                    <ContextMenu.Separator className="my-1 h-px bg-line" />
                                  </>
                                )}

                                <ContextMenu.Item
                                  onSelect={() => setActiveFindingId(item.id)}
                                  className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                                >
                                  <span>
                                    {isDir
                                      ? t(language, "ctxInspectFolder")
                                      : t(language, "ctxInspectEvidence")}
                                  </span>
                                  <Search className="size-4 text-ink-muted" />
                                </ContextMenu.Item>

                                <ContextMenu.Item
                                  onSelect={() => void handleCopyPath(item.path)}
                                  className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                                >
                                  <span>
                                    {canOpenExplorer
                                      ? t(language, "ctxCopyFullPath")
                                      : t(language, "ctxCopyRegistryPath")}
                                  </span>
                                  <Copy className="size-4 text-ink-muted" />
                                </ContextMenu.Item>

                                <ContextMenu.Separator className="my-1 h-px bg-line" />

                                <ContextMenu.Item
                                  onSelect={() => toggleSelected(item.id)}
                                  className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                                >
                                  <span>
                                    {isChecked
                                      ? t(language, "ctxRemoveSelection")
                                      : t(language, "ctxSelectForCleanup")}
                                  </span>
                                  {isChecked ? (
                                    <CheckSquare className="size-4 text-ink" />
                                  ) : (
                                    <Square className="size-4 text-ink-muted" />
                                  )}
                                </ContextMenu.Item>

                                <ContextMenu.Item
                                  onSelect={() => void handleIgnoreFinding(item)}
                                  className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                                >
                                  <span>
                                    {t(language, "ctxIgnorePermanently")}
                                  </span>
                                  <EyeOff className="size-4 text-ink-muted" />
                                </ContextMenu.Item>

                                <ContextMenu.Item
                                  disabled={cleaning}
                                  onSelect={() => void runSafeCleanup([item])}
                                  className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-danger outline-none transition hover:bg-danger-soft focus:bg-danger-soft cursor-pointer coarse:h-11"
                                >
                                  <span>{t(language, "ctxCleanThisItem")}</span>
                                  <Trash2 className="size-4 text-danger" />
                                </ContextMenu.Item>
                              </ContextMenu.Content>
                            </ContextMenu.Portal>
                          </ContextMenu.Root>
                        );
                      })
                    )}
                  </div>

                  {/* Right: Desktop Side Inspector (>= 1024px / lg, independently scrollable!) */}
                  <div className="hidden lg:flex h-full min-h-0 w-[360px] shrink-0 border-l border-line overflow-hidden">
                    <Suspense fallback={null}>
                      <InspectorPanel
                        finding={activeFinding}
                        isSelected={
                          activeFinding
                            ? selectedIds.has(activeFinding.id)
                            : false
                        }
                        onToggleSelect={toggleSelected}
                        onOpenInExplorer={(p, r) =>
                          void handleOpenInExplorer(p, r)
                        }
                        onClose={() => setActiveFindingId(null)}
                      />
                    </Suspense>
                  </div>
                </div>
              </>
            )}
          </div>
        )}
      </main>

      {/* Narrow / Mobile Slide-Over Inspector (< 1024px) */}
      <AnimatePresence>
        {activeSection === "scanner" && activeFinding && (
          <div className="lg:hidden fixed inset-0 z-40 flex justify-end">
            <motion.div
              variants={backdropVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              onClick={() => setActiveFindingId(null)}
              className="fixed inset-0 bg-overlay"
            />
            <motion.div
              initial={{ x: "100%" }}
              animate={{ x: 0 }}
              exit={{ x: "100%" }}
              transition={SPRINGS.smooth}
              className="relative z-10 h-full w-[min(25rem,100vw)] border-l border-line bg-panel shadow-[var(--shadow-pop)]"
            >
              <Suspense fallback={null}>
                <InspectorPanel
                  finding={activeFinding}
                  isSelected={selectedIds.has(activeFinding.id)}
                  onToggleSelect={toggleSelected}
                  onOpenInExplorer={(p, r) => void handleOpenInExplorer(p, r)}
                  onClose={() => setActiveFindingId(null)}
                />
              </Suspense>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* =====================================================================
          MOBILE BOTTOM BAR (< 768px) — App Modules
         ===================================================================== */}
      <nav
        aria-label="Mobile navigation"
        className="flex overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden border-t border-line bg-sunken pb-[env(safe-area-inset-bottom)] md:hidden"
      >
        {SIDEBAR_MODULES.map((mod) => {
          const Icon = mod.icon;
          const active = activeSection === mod.id && !settingsOpen;
          return (
            <button
              key={mod.id}
              type="button"
              onClick={() => {
                if (settingsOpen) setSettingsOpen(false);
                setActiveSection(mod.id);
              }}
              aria-current={active ? "page" : undefined}
              className={cn(
                "flex h-14 min-w-[58px] flex-1 shrink-0 flex-col items-center justify-center gap-1 transition active:scale-[0.94] cursor-pointer",
                active ? "text-ink" : "text-ink-muted",
              )}
            >
              <Icon className="size-5" />
              <span className="text-[11px] font-medium leading-none">
                {t(language, mod.shortLabelKey)}
              </span>
            </button>
          );
        })}
        <button
          type="button"
          onClick={() => setSettingsOpen(true)}
          aria-expanded={settingsOpen}
          className={cn(
            "flex h-14 min-w-[58px] flex-1 shrink-0 flex-col items-center justify-center gap-1 transition active:scale-[0.94] cursor-pointer",
            settingsOpen ? "text-ink" : "text-ink-muted",
          )}
        >
          <Settings className="size-5" />
          <span className="text-[11px] font-medium leading-none">
            {t(language, "navSettings")}
          </span>
        </button>
      </nav>

      {/* Floating Selection Dock */}
      <AnimatePresence>
        {selectedStats.count > 0 && activeSection === "scanner" && (
          <motion.div
            variants={popVariants}
            initial="initial"
            animate="animate"
            exit="exit"
            className="fixed bottom-16 left-1/2 z-30 flex w-[calc(100%-2rem)] max-w-xl -translate-x-1/2 items-center justify-between gap-4 rounded-lg border border-line-strong bg-raised px-4 py-2.5 shadow-[var(--shadow-pop)] md:bottom-5"
          >
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-xs">
              <span className="font-medium text-ink tabular-nums">
                {selectedStats.count}{" "}
                {selectedStats.count === 1
                  ? t(language, "itemSingular")
                  : t(language, "itemPlural")}{" "}
                {t(language, "selectedSuffix")}
              </span>
              {selectedStats.bytes > 0 && (
                <span className="text-ink-muted tabular-nums">
                  · {formatBytes(selectedStats.bytes)}
                </span>
              )}
            </div>

            <Button
              variant="danger"
              size="sm"
              disabled={cleaning}
              onClick={handleCleanSelected}
            >
              {cleaning ? (
                <>
                  <Loader2 className="size-3.5 animate-spin" />
                  <span>{t(language, "cleaning")}</span>
                </>
              ) : (
                <>
                  <Trash2 className="size-3.5 akn-icon-pop" />
                  <span>{t(language, "cleanSelected")}</span>
                </>
              )}
            </Button>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Persistent Exclusions Manager Modal */}
      <AnimatePresence>
        {exclusionsOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
            <motion.div
              variants={backdropVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              onClick={() => setExclusionsOpen(false)}
              className="fixed inset-0 bg-overlay"
            />
            <motion.div
              variants={popVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              role="dialog"
              aria-modal="true"
              aria-label={t(language, "ignoredModalTitle")}
              className="relative z-10 flex max-h-[75vh] w-full max-w-lg flex-col overflow-hidden rounded-lg border border-line-strong bg-panel shadow-[var(--shadow-pop)]"
            >
              <div className="flex items-center justify-between border-b border-line px-4 py-3">
                <div className="flex items-center gap-2">
                  <EyeOff className="size-4 text-ink-muted" />
                  <h2 className="text-sm font-semibold text-ink">
                    {t(language, "ignoredModalTitle")} ({exclusions.length})
                  </h2>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setExclusionsOpen(false)}
                >
                  {t(language, "close")}
                </Button>
              </div>
              <div className="flex-1 overflow-y-auto divide-y divide-line p-2">
                {exclusions.map((ex) => (
                  <div
                    key={ex.id}
                    className="flex items-center justify-between gap-3 rounded-md px-2.5 py-2 hover:bg-hover/40"
                  >
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-ink">
                        {ex.name}
                      </div>
                      <div className="truncate font-mono text-[11px] text-ink-muted">
                        {ex.path}
                      </div>
                    </div>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => void handleRemoveExclusion(ex.id)}
                      className="shrink-0"
                    >
                      <RotateCcw className="size-3.5" />
                      <span>{t(language, "restore")}</span>
                    </Button>
                  </div>
                ))}
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Explicit Confirmation Modal for Permanent Empty Recycle Bin */}
      <AnimatePresence>
        {confirmEmptyBinOpen && recycleBin && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
            <motion.div
              variants={backdropVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              onClick={() => !emptyingBin && setConfirmEmptyBinOpen(false)}
              className="fixed inset-0 bg-overlay"
            />
            <motion.div
              variants={popVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              role="dialog"
              aria-modal="true"
              aria-label={t(language, "emptyBinModalTitle")}
              className="relative z-10 w-full max-w-sm overflow-hidden rounded-lg border border-line-strong bg-panel p-5 shadow-[var(--shadow-pop)]"
            >
              <div className="flex items-start gap-3">
                <div className="flex size-9 shrink-0 items-center justify-center rounded-md bg-danger-soft text-danger">
                  <Trash2 className="size-4" />
                </div>
                <div className="min-w-0">
                  <h2 className="text-sm font-semibold text-ink">
                    {t(language, "emptyBinModalTitle")}
                  </h2>
                  <p className="mt-1 text-xs leading-relaxed text-ink-muted">
                    {t(language, "emptyBinModalPrefix")}{" "}
                    <strong className="text-ink tabular-nums">
                      {recycleBin.itemCount.toLocaleString(
                        language === "es" ? "es-ES" : "en-US",
                      )}{" "}
                      {recycleBin.itemCount === 1
                        ? t(language, "itemSingular")
                        : t(language, "itemPlural")}{" "}
                      ({formatBytes(recycleBin.totalBytes)})
                    </strong>{" "}
                    {t(language, "emptyBinModalSuffix")}
                  </p>
                </div>
              </div>
              <div className="mt-4 flex items-center justify-end gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={emptyingBin}
                  onClick={() => setConfirmEmptyBinOpen(false)}
                >
                  {t(language, "cancel")}
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  disabled={emptyingBin}
                  onClick={() => void handleEmptyRecycleBin()}
                >
                  {emptyingBin ? (
                    <>
                      <Loader2 className="size-3.5 animate-spin" />
                      <span>{t(language, "emptying")}</span>
                    </>
                  ) : (
                    <span>{t(language, "emptyPermanently")}</span>
                  )}
                </Button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      <Suspense fallback={null}>
        <SettingsModal
          exclusions={exclusions}
          updateInfo={updateInfo}
          checkingUpdate={checkingUpdate}
          onCheckUpdates={() => void handleCheckForUpdates(false)}
          onOpenUpdateModal={() => setUpdateModalOpen(true)}
          onOpenGithubUrl={(url) => void handleOpenGithubUrl(url)}
          onRemoveExclusion={(id) => void handleRemoveExclusion(id)}
          onOpenBackupsRoot={() => void handleOpenBackupsRoot()}
        />
      </Suspense>
      <Suspense fallback={null}>
        <UpdateModal
          open={updateModalOpen}
          updateInfo={updateInfo}
          installing={installingUpdate}
          progress={updateProgress}
          onOpenChange={setUpdateModalOpen}
          onInstallUpdate={() => void handleInstallUpdate()}
          onOpenGithub={(url) => void handleOpenGithubUrl(url)}
        />
      </Suspense>
      <Suspense fallback={null}>
        <CommandPalette
          onRunScan={() => void handleRunDeepScan()}
          onRunAudit={() => void handleRunSystemAudit()}
          onCheckUpdates={() => void handleCheckForUpdates(false)}
          onSelectAllJunk={selectAllJunk}
          hasReport={report !== null}
        />
      </Suspense>
      <Toaster />
    </div>
  );
}

export default App;
