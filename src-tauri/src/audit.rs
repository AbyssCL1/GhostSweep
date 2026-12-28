use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_BINARY,
};
use winreg::{RegKey, RegValue, HKEY};
use wmi::{COMLibrary, Variant, WMIConnection};

use crate::error::AppError;
use crate::models::{
    AuditActionKind, AuditCategory, AuditCheck, AuditFixResult, AuditImpact, AuditReport,
    AuditStatus, DismAnalysisReport,
};
use crate::native_win32;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const BALANCED_SCHEME_GUID: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
const NVDRS_SHADER_CACHE_SIZE_ID: u32 = 0x00AC_8497;
const NVDRS_POWER_MODE_ID: u32 = 0x1057_EB71;
const NVDRS_SHADER_CACHE_10GB_MB: u32 = 0x0000_2800; // 10,240 MB (10 GB)
const NVDRS_POWER_PREFER_MAX_PERF: u32 = 1;

/// Persisted reversible rollback entries stored in `%APPDATA%\GhostSweep\audit_rollback.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RollbackStore {
    entries: BTreeMap<String, RollbackRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum RollbackRecord {
    DwordReg {
        hive: String,
        subkey: String,
        value_name: String,
        previous: Option<u32>,
    },
    StringReg {
        hive: String,
        subkey: String,
        value_name: String,
        previous: Option<String>,
    },
    MouseAccel {
        speed: Option<String>,
        threshold1: Option<String>,
        threshold2: Option<String>,
    },
    GameDvr {
        app_capture: Option<u32>,
        historical_capture: Option<u32>,
    },
    ForcedHpet {
        was_enabled: bool,
    },
    PowerPlan {
        previous_guid: String,
    },
    Trim {
        previous_disable_delete_notify: u32,
    },
    NicEee {
        adapter_name: String,
        #[serde(default)]
        class_subkey: String,
        keyword: String,
        previous_value: String,
    },
    NvidiaDrsDword {
        setting_id: u32,
        /// `None` means the setting was at Driver Default (restore via `NvAPI_DRS_RestoreProfileDefaultSetting`).
        previous: Option<u32>,
    },
    StartupApps {
        items: Vec<StartupAppRollback>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StartupAppRollback {
    hive: String,
    approved_subkey: String,
    value_name: String,
    previous_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HardwareSnapshot {
    #[serde(default, deserialize_with = "deserialize_one_or_many")]
    displays: Vec<DisplayInfo>,
    #[serde(default, deserialize_with = "deserialize_one_or_many")]
    ram: Vec<RamStickInfo>,
    #[serde(default, deserialize_with = "deserialize_one_or_many")]
    gpus: Vec<GpuInfo>,
    #[serde(default, deserialize_with = "deserialize_one_or_many")]
    drives: Vec<DriveInfo>,
    #[serde(default, deserialize_with = "deserialize_one_or_many")]
    nics: Vec<NicInfo>,
    #[serde(default, deserialize_with = "deserialize_one_or_many")]
    pagefiles: Vec<PagefileInfo>,
    #[serde(default)]
    os_build: Option<String>,
    #[serde(default)]
    last_boot: Option<String>,
    #[serde(default)]
    pc_system_type: Option<u32>,
    #[serde(default)]
    auto_pagefile: Option<bool>,
    #[serde(default)]
    vbs_status: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_one_or_many")]
    security_running: Vec<u32>,
    #[serde(default)]
    nvidia_drs: Option<NvidiaDrsInfo>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvidiaDrsInfo {
    #[serde(default)]
    available: bool,
    /// `None` = Driver Default (not overridden in Base Profile).
    /// `Some(mb)` = explicit DWORD value in MB (`0` = Disabled, `10240` = 10 GB, `0xFFFFFFFF` = Unlimited).
    #[serde(default)]
    shader_cache_size: Option<u32>,
    /// `None` = Driver Default (Normal).
    /// `Some(val)` = explicit DWORD (`1` = Prefer Maximum Performance, `5` = Normal, `0` = Adaptive).
    #[serde(default)]
    power_management_mode: Option<u32>,
}

/// Accepts JSON `null`, empty `{}` (PowerShell 5.1 empty array quirk), a single `T`,
/// or `[T, ...]` so PowerShell JSON quirks can never break deserialization.
fn deserialize_one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Object(ref map) if map.is_empty() => Ok(Vec::new()),
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<Vec<T>, _>>()
            .map_err(serde::de::Error::custom),
        other => serde_json::from_value(other)
            .map(|item| vec![item])
            .map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DisplayInfo {
    primary: bool,
    width: i32,
    height: i32,
    current_hz: i32,
    max_hz: i32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RamStickInfo {
    #[serde(default)]
    locator: Option<String>,
    #[serde(default)]
    bank: Option<String>,
    #[serde(default)]
    speed: Option<u32>,
    #[serde(default)]
    configured_speed: Option<u32>,
    #[serde(default)]
    memory_type: Option<u32>,
    #[serde(default)]
    capacity_gb: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GpuInfo {
    name: String,
    #[serde(default)]
    driver_version: Option<String>,
    #[serde(default)]
    driver_date: Option<String>,
    #[serde(default)]
    current_width: Option<u32>,
    #[serde(default)]
    max_width: Option<u32>,
    #[serde(default)]
    current_gen: Option<u32>,
    #[serde(default)]
    max_gen: Option<u32>,
    #[serde(default)]
    bar_max_mib: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveInfo {
    device_id: String,
    size_gb: f64,
    free_gb: f64,
    free_pct: f64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NicInfo {
    name: String,
    #[serde(default)]
    desc: Option<String>,
    #[serde(default)]
    pnp_device_id: Option<String>,
    #[serde(default)]
    speed_mbps: Option<u64>,
    #[serde(default)]
    link_speed: Option<String>,
    #[serde(default)]
    media: Option<String>,
    #[serde(default)]
    eee_keyword: Option<String>,
    #[serde(default)]
    eee_value: Option<String>,
    #[serde(default)]
    eee_display: Option<String>,
    #[serde(default)]
    reg_class_subkey: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PagefileInfo {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    allocated_base_size: Option<u32>,
}

#[derive(Debug, Default)]
struct PowerInfo {
    active_guid: String,
    active_name: String,
    cpu_max_pct: Option<u32>,
}

#[derive(Debug, Default)]
struct RebarInfo {
    bar1_total_mib: Option<u64>,
    source: &'static str,
}

/// Runs a complete, read-only, evidence-backed PC performance & stability audit.
pub fn run_system_audit() -> AuditReport {
    let start = Instant::now();
    let rollback = load_rollback_store();

    // Run independent probes in parallel for fast turnaround (~1.5 - 2.5s total)
    let ((hw, power), (rebar, (trim_disabled, hpet_forced))) = rayon::join(
        || rayon::join(probe_hardware_snapshot, probe_power_info),
        || {
            rayon::join(probe_rebar_info, || {
                rayon::join(probe_ntfs_trim_disabled, probe_forced_hpet)
            })
        },
    );

    let mut checks = vec![
        // 1. Hardware & BIOS
        eval_ram_xmp(&hw),
        eval_ram_channel(&hw),
        eval_resizable_bar(&hw, &rebar),
        eval_gpu_pcie_link(&hw),
        // 2. Display & GPU
        eval_monitor_refresh_rate(&hw),
        eval_hags(&rollback),
        eval_windowed_game_opt(&hw, &rollback),
        eval_vrr(&rollback),
        eval_game_dvr(&rollback),
        eval_gpu_driver_age(&hw),
        // 3. Windows & CPU
        eval_power_plan(&hw, &power, &rollback),
        eval_game_mode(&rollback),
        eval_vbs_hvci(&hw),
        eval_forced_hpet(hpet_forced, &rollback),
        eval_fast_startup(&hw, &rollback),
        eval_pagefile(&hw),
        eval_mouse_acceleration(&rollback),
        eval_startup_apps(&rollback),
        // 4. Storage & Network
        eval_ssd_free_space(&hw),
        eval_ssd_trim(trim_disabled, &rollback),
        eval_dism_winsxs_placeholder(),
        eval_ethernet_link_speed(&hw),
        eval_nic_power_saving(&hw, &rollback),
    ];

    // NVIDIA DRS global profile checks (only shown when an NVIDIA GPU + nvapi64.dll is active)
    if let Some(drs) = hw.nvidia_drs.as_ref().filter(|d| d.available) {
        checks.push(eval_nvidia_shader_cache(drs, &rollback));
        checks.push(eval_nvidia_power_mode(drs, &rollback));
    }

    // Sort: NeedsAttention first (High -> Medium -> Stability), then Optional, then Optimal
    checks.sort_by_key(|c| {
        let status_rank = match c.status {
            AuditStatus::NeedsAttention => 0u8,
            AuditStatus::Optional => 1u8,
            AuditStatus::Optimal => 2u8,
        };
        let impact_rank = match c.impact {
            AuditImpact::High => 0u8,
            AuditImpact::Medium => 1u8,
            AuditImpact::Stability => 2u8,
        };
        (status_rank, impact_rank)
    });

    let optimal_count = checks
        .iter()
        .filter(|c| c.status == AuditStatus::Optimal)
        .count();
    let needs_attention_count = checks
        .iter()
        .filter(|c| c.status == AuditStatus::NeedsAttention)
        .count();
    let optional_count = checks
        .iter()
        .filter(|c| c.status == AuditStatus::Optional)
        .count();
    let auto_fixable_count = checks
        .iter()
        .filter(|c| {
            c.status == AuditStatus::NeedsAttention && c.action_kind == AuditActionKind::AutoFix
        })
        .count();

    AuditReport {
        audited_at: Utc::now().to_rfc3339(),
        duration_ms: start.elapsed().as_millis() as u64,
        total_checks: checks.len(),
        optimal_count,
        needs_attention_count,
        optional_count,
        auto_fixable_count,
        checks,
    }
}

/// Applies a single reversible auto-fix, persisting the previous value first.
pub fn apply_audit_fix(check_id: &str) -> Result<AuditFixResult, AppError> {
    let mut store = load_rollback_store();
    let (requires_reboot, message) = apply_single_fix_internal(check_id, &mut store)?;
    save_rollback_store(&store)?;

    let updated_report = run_system_audit();
    Ok(AuditFixResult {
        check_id: check_id.to_string(),
        succeeded: true,
        reverted: false,
        requires_reboot,
        message,
        updated_report,
    })
}

/// Applies all currently `NeedsAttention` + `AutoFix` checks in one batch.
pub fn apply_all_auto_fixes() -> Result<AuditReport, AppError> {
    let current = run_system_audit();
    let mut store = load_rollback_store();

    for check in &current.checks {
        if check.status == AuditStatus::NeedsAttention
            && check.action_kind == AuditActionKind::AutoFix
        {
            let _ = apply_single_fix_internal(&check.id, &mut store);
        }
    }

    save_rollback_store(&store)?;
    Ok(run_system_audit())
}

/// Reverts a previously applied auto-fix back to its exact saved prior state.
pub fn revert_audit_fix(check_id: &str) -> Result<AuditFixResult, AppError> {
    let mut store = load_rollback_store();
    let Some(record) = store.entries.get(check_id).cloned() else {
        return Err(AppError::NotFound(format!(
            "No saved rollback state found for '{check_id}'."
        )));
    };

    let requires_reboot = matches!(check_id, "hags" | "fast_startup" | "forced_hpet");
    restore_rollback_record(&record)?;
    store.entries.remove(check_id);
    save_rollback_store(&store)?;

    let updated_report = run_system_audit();
    Ok(AuditFixResult {
        check_id: check_id.to_string(),
        succeeded: true,
        reverted: true,
        requires_reboot,
        message: "Reverted to previous Windows configuration.".to_string(),
        updated_report,
    })
}

/// Runs read-only `dism.exe /online /cleanup-image /analyzecomponentstore /English`
/// redirecting output to temp files (preventing `DismHost.exe`/`TiWorker.exe` inherited-pipe
/// EOF deadlocks) with a strict 90-second timeout.
pub fn analyze_component_store() -> Result<DismAnalysisReport, AppError> {
    let dism_exe = resolve_system32_exe("dism.exe");
    let out = run_hidden_command_with_timeout(
        &dism_exe,
        &[
            "/online",
            "/cleanup-image",
            "/analyzecomponentstore",
            "/English",
        ],
        Duration::from_secs(90),
    )?;
    Ok(parse_dism_analysis_output(&out))
}

/// Runs `dism.exe /online /cleanup-image /startcomponentcleanup /English` (10-minute cap)
/// to reclaim obsolete Windows Update packages from WinSxS, then re-analyzes telemetry.
pub fn run_component_store_cleanup() -> Result<DismAnalysisReport, AppError> {
    let dism_exe = resolve_system32_exe("dism.exe");
    run_hidden_command_with_timeout(
        &dism_exe,
        &[
            "/online",
            "/cleanup-image",
            "/startcomponentcleanup",
            "/English",
        ],
        Duration::from_secs(600),
    )?;
    analyze_component_store()
}

fn resolve_system32_exe(exe_name: &str) -> String {
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        let full = PathBuf::from(sys_root).join("System32").join(exe_name);
        if full.exists() {
            return full.to_string_lossy().to_string();
        }
    }
    exe_name.to_string()
}

/// Opens a strictly allowlisted official Windows Settings URI or system applet
/// directly via Win32 `ShellExecuteW` (zero `cmd.exe` / `powershell.exe`).
pub fn open_windows_uri(uri: &str) -> Result<(), AppError> {
    match uri {
        "ms-settings:display-advanced"
        | "ms-settings:display"
        | "ms-settings:network-ethernet"
        | "windowsdefender://coreisolation"
        | "SystemPropertiesPerformance.exe" => native_win32::open_shell_uri_native(uri)
            .map_err(|e| AppError::Io(format!("Failed to open Windows Settings: {e}"))),
        _ => Err(AppError::InvalidPath(
            "Requested system URI is not in the allowlist.".to_string(),
        )),
    }
}

// =============================================================================
// INDIVIDUAL CHECK EVALUATORS (20 Evidence-Backed Checks)
// =============================================================================

fn eval_ram_xmp(hw: &HardwareSnapshot) -> AuditCheck {
    if hw.ram.is_empty() {
        return AuditCheck {
            id: "ram_xmp".to_string(),
            category: AuditCategory::Hardware,
            title: "RAM Speed (XMP / EXPO)".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::High,
            action_kind: AuditActionKind::None,
            current_value: "Unavailable".to_string(),
            recommended_value: "Rated profile".to_string(),
            summary: "SMBIOS did not expose RAM clock telemetry on this system.".to_string(),
            details: vec!["Win32_PhysicalMemory returned no speed telemetry.".to_string()],
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        };
    }

    let is_ddr5 = hw.ram.iter().any(|r| r.memory_type == Some(34));
    let is_ddr4 = hw.ram.iter().any(|r| r.memory_type == Some(26));
    let mem_gen = if is_ddr5 {
        "DDR5"
    } else if is_ddr4 {
        "DDR4"
    } else {
        "RAM"
    };

    let min_configured = hw
        .ram
        .iter()
        .filter_map(|r| r.configured_speed.or(r.speed))
        .min()
        .unwrap_or(0);
    let max_rated = hw
        .ram
        .iter()
        .filter_map(|r| r.speed.or(r.configured_speed))
        .max()
        .unwrap_or(min_configured);

    let total_gb: f64 = hw.ram.iter().filter_map(|r| r.capacity_gb).sum();
    let mut details: Vec<String> = hw
        .ram
        .iter()
        .map(|r| {
            let slot = r.locator.as_deref().or(r.bank.as_deref()).unwrap_or("DIMM");
            let cap = r.capacity_gb.unwrap_or(0.0);
            let cfg = r.configured_speed.unwrap_or(0);
            let spd = r.speed.unwrap_or(cfg);
            format!("{slot}: {cap:.0} GB @ {cfg} MHz (rated {spd} MHz)")
        })
        .collect();
    details.push(format!("Total memory: {:.0} GB ({})", total_gb, mem_gen));

    let below_rated = max_rated > 0 && min_configured > 0 && min_configured + 100 < max_rated;
    let jedec_ddr4 = is_ddr4 && min_configured > 0 && min_configured <= 2400;
    let jedec_ddr5 = is_ddr5 && min_configured > 0 && min_configured <= 4800;

    if below_rated || jedec_ddr4 || jedec_ddr5 {
        let recommended = if below_rated {
            format!("{max_rated} MHz")
        } else if is_ddr5 {
            "5600–6000+ MHz (EXPO/XMP)".to_string()
        } else {
            "3200–3600 MHz (XMP/DOCP)".to_string()
        };
        AuditCheck {
            id: "ram_xmp".to_string(),
            category: AuditCategory::Hardware,
            title: "RAM Speed (XMP / EXPO)".to_string(),
            status: AuditStatus::NeedsAttention,
            impact: AuditImpact::High,
            action_kind: AuditActionKind::BiosGuide,
            current_value: format!("{min_configured} MHz ({mem_gen})"),
            recommended_value: recommended,
            summary:
                "RAM appears to be running at default JEDEC speed; enabling XMP/EXPO improves FPS and 1% lows by 10–25%."
                    .to_string(),
            details,
            steps: vec![
                "Restart your PC and enter UEFI BIOS (press Del or F2 during startup)."
                    .to_string(),
                "Look for XMP (Intel), EXPO (AMD AM5), or DOCP (ASUS AMD).".to_string(),
                "Select Profile 1, save changes, and reboot.".to_string(),
            ],
            requires_reboot: true,
            settings_uri: None,
            can_revert: false,
        }
    } else {
        AuditCheck {
            id: "ram_xmp".to_string(),
            category: AuditCategory::Hardware,
            title: "RAM Speed (XMP / EXPO)".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::High,
            action_kind: AuditActionKind::None,
            current_value: format!("{min_configured} MHz ({mem_gen})"),
            recommended_value: format!("{min_configured} MHz"),
            summary: "Memory is running above base JEDEC speed at its configured profile."
                .to_string(),
            details,
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    }
}

fn eval_ram_channel(hw: &HardwareSnapshot) -> AuditCheck {
    let stick_count = hw.ram.len();
    let mut channels: HashSet<String> = HashSet::new();
    let mut slots = Vec::new();

    for r in &hw.ram {
        let loc = r
            .locator
            .as_deref()
            .or(r.bank.as_deref())
            .unwrap_or("Unknown");
        slots.push(loc.to_string());
        let upper = loc.to_uppercase();
        if upper.contains("A1") || upper.contains("A2") || upper.contains("CHANNELA") {
            channels.insert("A".to_string());
        } else if upper.contains("B1") || upper.contains("B2") || upper.contains("CHANNELB") {
            channels.insert("B".to_string());
        } else if upper.contains("C1") || upper.contains("C2") || upper.contains("CHANNELC") {
            channels.insert("C".to_string());
        } else if upper.contains("D1") || upper.contains("D2") || upper.contains("CHANNELD") {
            channels.insert("D".to_string());
        }
    }

    let same_channel_pair = stick_count == 2 && channels.len() == 1;
    let single_stick = stick_count == 1;

    if single_stick || same_channel_pair {
        AuditCheck {
            id: "ram_channel".to_string(),
            category: AuditCategory::Hardware,
            title: "RAM Dual-Channel".to_string(),
            status: AuditStatus::NeedsAttention,
            impact: AuditImpact::High,
            action_kind: AuditActionKind::BiosGuide,
            current_value: if single_stick {
                "Single-Channel (1 stick)".to_string()
            } else {
                format!("Single-Channel ({})", slots.join(" + "))
            },
            recommended_value: "Dual-Channel (A2 + B2)".to_string(),
            summary:
                "Single-channel memory cuts bandwidth in half and significantly lowers CPU-bound frame rates."
                    .to_string(),
            details: vec![
                format!("Detected DIMMs: {}", stick_count),
                format!("Populated slots: {}", slots.join(", ")),
            ],
            steps: if same_channel_pair {
                vec![
                    "Power off and unplug the PC.".to_string(),
                    "Move RAM sticks into matching dual-channel slots (usually A2 and B2 — 2nd and 4th slot from the CPU)."
                        .to_string(),
                ]
            } else {
                vec![
                    "Adding a second matching RAM stick enables Dual-Channel bandwidth."
                        .to_string(),
                ]
            },
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    } else {
        AuditCheck {
            id: "ram_channel".to_string(),
            category: AuditCategory::Hardware,
            title: "RAM Dual-Channel".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::High,
            action_kind: AuditActionKind::None,
            current_value: format!("Multi-Channel ({} sticks)", stick_count),
            recommended_value: "Dual-Channel".to_string(),
            summary: "Multiple DIMMs are properly populated across memory channels.".to_string(),
            details: vec![format!("Populated slots: {}", slots.join(", "))],
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    }
}

fn eval_resizable_bar(hw: &HardwareSnapshot, rebar: &RebarInfo) -> AuditCheck {
    let primary_gpu = select_primary_discrete_gpu(&hw.gpus);
    let gpu_name = primary_gpu
        .map(|g| g.name.clone())
        .unwrap_or_else(|| "Unknown GPU".to_string());

    // Prefer universal Windows PnP `Large Memory Range` (works identically on AMD SAM,
    // NVIDIA ReBAR, and Intel Arc), falling back to `nvidia-smi` / Display class registry.
    let (detected_mib, detected_source) = match primary_gpu.and_then(|g| g.bar_max_mib) {
        Some(mib) => (Some(mib), "Windows PnP PCIe BAR"),
        None => (rebar.bar1_total_mib, rebar.source),
    };

    if let Some(bar1_mib) = detected_mib {
        let enabled = bar1_mib > 512;
        if enabled {
            AuditCheck {
                id: "resizable_bar".to_string(),
                category: AuditCategory::Hardware,
                title: "Resizable BAR / Smart Access Memory".to_string(),
                status: AuditStatus::Optimal,
                impact: AuditImpact::High,
                action_kind: AuditActionKind::None,
                current_value: format!("Enabled ({:.0} GB BAR)", bar1_mib as f64 / 1024.0),
                recommended_value: "Enabled".to_string(),
                summary: "CPU has full direct access to GPU VRAM instead of legacy 256 MB chunks."
                    .to_string(),
                details: vec![
                    format!("GPU: {gpu_name}"),
                    format!("Allocated BAR aperture: {bar1_mib} MiB ({detected_source})"),
                ],
                steps: Vec::new(),
                requires_reboot: false,
                settings_uri: None,
                can_revert: false,
            }
        } else {
            AuditCheck {
                id: "resizable_bar".to_string(),
                category: AuditCategory::Hardware,
                title: "Resizable BAR / Smart Access Memory".to_string(),
                status: AuditStatus::NeedsAttention,
                impact: AuditImpact::High,
                action_kind: AuditActionKind::BiosGuide,
                current_value: format!("Disabled ({bar1_mib} MiB BAR)"),
                recommended_value: "Enabled".to_string(),
                summary:
                    "Enabling Resizable BAR / SAM gives +5% to +15% FPS in modern DirectX 12 and Vulkan games."
                        .to_string(),
                details: vec![
                    format!("GPU: {gpu_name}"),
                    format!("Current BAR1 aperture: {bar1_mib} MiB (legacy 256 MiB window)"),
                ],
                steps: vec![
                    "Enter UEFI BIOS during startup (Del / F2).".to_string(),
                    "Ensure CSM (Compatibility Support Module) is Disabled (UEFI / GPT mode)."
                        .to_string(),
                    "Enable 'Above 4G Decoding' and 'Re-Size BAR Support' (or 'Smart Access Memory')."
                        .to_string(),
                    "Save BIOS settings and reboot.".to_string(),
                ],
                requires_reboot: true,
                settings_uri: None,
                can_revert: false,
            }
        }
    } else {
        AuditCheck {
            id: "resizable_bar".to_string(),
            category: AuditCategory::Hardware,
            title: "Resizable BAR / Smart Access Memory".to_string(),
            status: AuditStatus::Optional,
            impact: AuditImpact::High,
            action_kind: AuditActionKind::BiosGuide,
            current_value: "Not detected".to_string(),
            recommended_value: "Enabled (if supported)".to_string(),
            summary:
                "Could not verify BAR1 aperture directly on this GPU driver; verify in GPU Control Panel or GPU-Z."
                    .to_string(),
            details: vec![format!("GPU: {gpu_name}")],
            steps: vec![
                "Check AMD Adrenalin (Smart Access Memory) or Intel Arc Control.".to_string(),
                "Enable 'Above 4G Decoding' and 'Re-Size BAR Support' in UEFI BIOS if disabled."
                    .to_string(),
            ],
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    }
}

fn eval_gpu_pcie_link(hw: &HardwareSnapshot) -> AuditCheck {
    let Some(gpu) = select_primary_discrete_gpu(&hw.gpus) else {
        return AuditCheck {
            id: "gpu_pcie_link".to_string(),
            category: AuditCategory::Hardware,
            title: "GPU PCIe Link Width".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::Medium,
            action_kind: AuditActionKind::None,
            current_value: "Integrated GPU".to_string(),
            recommended_value: "N/A".to_string(),
            summary: "No discrete PCIe graphics card detected.".to_string(),
            details: Vec::new(),
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        };
    };

    let cur_w = gpu.current_width.unwrap_or(0);
    let max_w = gpu.max_width.unwrap_or(0);
    let cur_g = gpu.current_gen.unwrap_or(0);
    let max_g = gpu.max_gen.unwrap_or(0);

    let details = vec![
        format!("GPU: {}", gpu.name),
        format!("Link width: x{cur_w} (card supports x{max_w})"),
        format!("PCIe generation: Gen {cur_g} (card supports Gen {max_g})"),
    ];

    if cur_w > 0 && max_w > 0 && cur_w < max_w {
        AuditCheck {
            id: "gpu_pcie_link".to_string(),
            category: AuditCategory::Hardware,
            title: "GPU PCIe Link Width".to_string(),
            status: AuditStatus::NeedsAttention,
            impact: AuditImpact::Medium,
            action_kind: AuditActionKind::BiosGuide,
            current_value: format!("PCIe x{cur_w}"),
            recommended_value: format!("PCIe x{max_w}"),
            summary:
                "GPU is running on fewer PCIe lanes than it supports, reducing bandwidth between CPU and VRAM."
                    .to_string(),
            details,
            steps: vec![
                "Make sure the GPU is installed in the top PCIe x16 slot closest to the CPU."
                    .to_string(),
                "Check if a secondary M.2 NVMe slot shares lanes with the primary PCIe x16 slot."
                    .to_string(),
                "Reseat the graphics card firmly if it is already in the top slot.".to_string(),
            ],
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    } else {
        AuditCheck {
            id: "gpu_pcie_link".to_string(),
            category: AuditCategory::Hardware,
            title: "GPU PCIe Link Width".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::Medium,
            action_kind: AuditActionKind::None,
            current_value: if cur_w > 0 {
                format!("PCIe x{cur_w} (Gen {cur_g})")
            } else {
                "Optimal".to_string()
            },
            recommended_value: if max_w > 0 {
                format!("PCIe x{max_w}")
            } else {
                "Full width".to_string()
            },
            summary: "Graphics card is running at its full PCIe lane width.".to_string(),
            details,
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    }
}

fn eval_monitor_refresh_rate(hw: &HardwareSnapshot) -> AuditCheck {
    let mut underclocked = Vec::new();
    let mut details = Vec::new();

    for (idx, d) in hw.displays.iter().enumerate() {
        let tag = if d.primary {
            format!("Display {} (Primary)", idx + 1)
        } else {
            format!("Display {}", idx + 1)
        };
        details.push(format!(
            "{tag}: {}x{} @ {} Hz (max {} Hz)",
            d.width, d.height, d.current_hz, d.max_hz
        ));
        if d.max_hz > d.current_hz && (d.max_hz - d.current_hz) >= 10 {
            underclocked.push((tag, d.current_hz, d.max_hz));
        }
    }

    if let Some((tag, cur, max)) = underclocked.first() {
        AuditCheck {
            id: "monitor_refresh_rate".to_string(),
            category: AuditCategory::Display,
            title: "Monitor Refresh Rate".to_string(),
            status: AuditStatus::NeedsAttention,
            impact: AuditImpact::High,
            action_kind: AuditActionKind::OpenSettings,
            current_value: format!("{cur} Hz"),
            recommended_value: format!("{max} Hz"),
            summary: format!(
                "{tag} is running below its maximum supported refresh rate ({cur} Hz instead of {max} Hz)."
            ),
            details,
            steps: vec![
                "Click 'Open Windows Settings' below to jump directly to Advanced Display."
                    .to_string(),
                format!("Select {max} Hz under 'Choose a refresh rate' and click Keep changes."),
            ],
            requires_reboot: false,
            settings_uri: Some("ms-settings:display-advanced".to_string()),
            can_revert: false,
        }
    } else {
        let best_cur = hw
            .displays
            .iter()
            .find(|d| d.primary)
            .or_else(|| hw.displays.first())
            .map(|d| format!("{} Hz", d.current_hz))
            .unwrap_or_else(|| "Optimal".to_string());
        AuditCheck {
            id: "monitor_refresh_rate".to_string(),
            category: AuditCategory::Display,
            title: "Monitor Refresh Rate".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::High,
            action_kind: AuditActionKind::None,
            current_value: best_cur.clone(),
            recommended_value: best_cur,
            summary: "All active monitors are running at their maximum supported refresh rate."
                .to_string(),
            details,
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    }
}

fn eval_hags(rollback: &RollbackStore) -> AuditCheck {
    let val = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        "HwSchMode",
    );
    let enabled = val == Some(2);
    let can_revert = rollback.entries.contains_key("hags");

    AuditCheck {
        id: "hags".to_string(),
        category: AuditCategory::Display,
        title: "Hardware-Accelerated GPU Scheduling (HAGS)".to_string(),
        status: if enabled {
            AuditStatus::Optimal
        } else {
            AuditStatus::Optional
        },
        impact: AuditImpact::Medium,
        action_kind: if enabled {
            AuditActionKind::None
        } else {
            AuditActionKind::AutoFix
        },
        current_value: if enabled {
            "Enabled".to_string()
        } else {
            "Disabled".to_string()
        },
        recommended_value: "Optional (ON for Frame Gen)".to_string(),
        summary:
            "Negligible direct average FPS difference, but required for DLSS/FSR Frame Generation. Enable if you use Frame Gen."
                .to_string(),
        details: vec![
            r"Registry: HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\HwSchMode"
                .to_string(),
            format!(
                "Current DWORD: {}",
                val.map_or("Not set".to_string(), |v| v.to_string())
            ),
        ],
        steps: vec!["Reversible 1-click fix (takes effect after restarting Windows).".to_string()],
        requires_reboot: true,
        settings_uri: None,
        can_revert,
    }
}

fn eval_windowed_game_opt(hw: &HardwareSnapshot, rollback: &RollbackStore) -> AuditCheck {
    let build: u32 = hw
        .os_build
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let raw = read_hkcu_string(
        r"Software\Microsoft\DirectX\UserGpuPreferences",
        "DirectXUserGlobalSettings",
    )
    .unwrap_or_default();
    let kvs = parse_semicolon_kv(&raw);
    let explicit = kvs.get("SwapEffectUpgradeEnable").map(String::as_str);
    // On Windows 11 22H2+ (build >= 22621), Flip Model upgrade is enabled unless explicitly set to 0
    let enabled = match explicit {
        Some("1") => true,
        Some("0") => false,
        _ => build >= 22621,
    };
    let can_revert = rollback.entries.contains_key("windowed_game_opt");

    AuditCheck {
        id: "windowed_game_opt".to_string(),
        category: AuditCategory::Display,
        title: "Optimizations for Windowed Games".to_string(),
        status: if enabled {
            AuditStatus::Optimal
        } else {
            AuditStatus::NeedsAttention
        },
        impact: AuditImpact::High,
        action_kind: if enabled {
            AuditActionKind::None
        } else {
            AuditActionKind::AutoFix
        },
        current_value: if enabled {
            "Enabled".to_string()
        } else {
            "Disabled".to_string()
        },
        recommended_value: "Enabled".to_string(),
        summary:
            "Upgrades DX10/DX11 windowed games to Flip Model so borderless fullscreen matches exclusive fullscreen latency."
                .to_string(),
        details: vec![
            format!("Windows build: {}", if build > 0 { build.to_string() } else { "Unknown".to_string() }),
            format!(
                "SwapEffectUpgradeEnable: {}",
                explicit.unwrap_or("System default")
            ),
        ],
        steps: vec!["Reversible 1-click DirectX presentation upgrade.".to_string()],
        requires_reboot: false,
        settings_uri: None,
        can_revert,
    }
}

fn eval_vrr(rollback: &RollbackStore) -> AuditCheck {
    let raw = read_hkcu_string(
        r"Software\Microsoft\DirectX\UserGpuPreferences",
        "DirectXUserGlobalSettings",
    )
    .unwrap_or_default();
    let kvs = parse_semicolon_kv(&raw);
    let enabled = kvs.get("VRROptimizeEnable").map(String::as_str) == Some("1");
    let can_revert = rollback.entries.contains_key("vrr");

    AuditCheck {
        id: "vrr".to_string(),
        category: AuditCategory::Display,
        title: "Variable Refresh Rate (VRR)".to_string(),
        status: if enabled {
            AuditStatus::Optimal
        } else {
            AuditStatus::Optional
        },
        impact: AuditImpact::Medium,
        action_kind: if enabled {
            AuditActionKind::None
        } else {
            AuditActionKind::AutoFix
        },
        current_value: if enabled {
            "Enabled".to_string()
        } else {
            "Disabled".to_string()
        },
        recommended_value: "Enabled (G-Sync / FreeSync)".to_string(),
        summary:
            "Allows Windows to enable Variable Refresh Rate in games that don't natively request it."
                .to_string(),
        details: vec![
            r"Registry: HKCU\Software\Microsoft\DirectX\UserGpuPreferences".to_string(),
            format!(
                "VRROptimizeEnable: {}",
                kvs.get("VRROptimizeEnable")
                    .map(String::as_str)
                    .unwrap_or("Not set")
            ),
        ],
        steps: vec!["Recommended if your monitor supports G-Sync or FreeSync.".to_string()],
        requires_reboot: false,
        settings_uri: None,
        can_revert,
    }
}

fn eval_game_dvr(rollback: &RollbackStore) -> AuditCheck {
    let app_cap = read_hkcu_dword(
        r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
        "AppCaptureEnabled",
    )
    .unwrap_or(0);
    let hist_cap = read_hkcu_dword(
        r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
        "HistoricalCaptureEnabled",
    )
    .unwrap_or(0);
    let recording_on = app_cap == 1 || hist_cap == 1;
    let can_revert = rollback.entries.contains_key("game_dvr");

    AuditCheck {
        id: "game_dvr".to_string(),
        category: AuditCategory::Display,
        title: "Background Game Recording (Game DVR)".to_string(),
        status: if recording_on {
            AuditStatus::NeedsAttention
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::Medium,
        action_kind: if recording_on {
            AuditActionKind::AutoFix
        } else {
            AuditActionKind::None
        },
        current_value: if recording_on {
            "Recording active".to_string()
        } else {
            "Disabled".to_string()
        },
        recommended_value: "Disabled".to_string(),
        summary:
            "Continuous background DVR recording uses GPU video encoder and VRAM while gaming."
                .to_string(),
        details: vec![
            format!("AppCaptureEnabled: {app_cap}"),
            format!("HistoricalCaptureEnabled: {hist_cap}"),
        ],
        steps: vec![
            "Disables background recording while keeping Game Bar / Ryzen X3D scheduling intact."
                .to_string(),
        ],
        requires_reboot: false,
        settings_uri: None,
        can_revert,
    }
}

fn format_nvidia_shader_cache(val: Option<u32>) -> String {
    match val {
        None => "Driver Default (~4 GB)".to_string(),
        Some(0) => "Disabled".to_string(),
        Some(u32::MAX) => "Unlimited".to_string(),
        Some(mb) if mb >= 1024 && mb % 1024 == 0 => format!("{} GB", mb / 1024),
        Some(mb) if mb >= 1024 => format!("{:.1} GB", f64::from(mb) / 1024.0),
        Some(mb) => format!("{mb} MB"),
    }
}

fn format_nvidia_power_mode(val: Option<u32>) -> String {
    match val {
        None => "Normal (Driver Default)".to_string(),
        Some(0) => "Adaptive".to_string(),
        Some(1) => "Prefer Maximum Performance".to_string(),
        Some(2) => "Driver Controlled".to_string(),
        Some(3) => "Prefer Consistent Performance".to_string(),
        Some(5) => "Normal".to_string(),
        Some(other) => format!("Custom (0x{other:X})"),
    }
}

fn eval_nvidia_shader_cache(drs: &NvidiaDrsInfo, rollback: &RollbackStore) -> AuditCheck {
    let val = drs.shader_cache_size;
    let current_label = format_nvidia_shader_cache(val);
    let can_revert = rollback.entries.contains_key("nvidia_shader_cache");

    let is_disabled = val == Some(0);
    let is_optimal = matches!(val, Some(u32::MAX))
        || matches!(val, Some(mb) if mb >= NVDRS_SHADER_CACHE_10GB_MB);

    AuditCheck {
        id: "nvidia_shader_cache".to_string(),
        category: AuditCategory::Display,
        title: "NVIDIA Shader Cache Size".to_string(),
        status: if is_optimal {
            AuditStatus::Optimal
        } else {
            AuditStatus::NeedsAttention
        },
        impact: if is_disabled {
            AuditImpact::High
        } else {
            AuditImpact::Medium
        },
        action_kind: if is_optimal {
            AuditActionKind::None
        } else {
            AuditActionKind::AutoFix
        },
        current_value: current_label.clone(),
        recommended_value: "10 GB (or Unlimited)".to_string(),
        summary: if is_disabled {
            "Shader cache is disabled, forcing games to recompile shaders constantly and causing severe stutters."
                .to_string()
        } else if is_optimal {
            "Generous shader cache headroom keeps compiled DX12/UE5 game shaders on disk without constant recompilation stutter."
                .to_string()
        } else {
            "Raising NVIDIA's global shader cache to 10 GB prevents modern DX12/UE5 games from evicting compiled shaders and stuttering."
                .to_string()
        },
        details: vec![
            format!("NVAPI DRS Global Profile (Setting {NVDRS_SHADER_CACHE_SIZE_ID:#010X})"),
            format!("Current setting: {current_label}"),
            "Applies via official nvapi64.dll DRS API (takes effect on next game launch)."
                .to_string(),
        ],
        steps: if is_optimal {
            Vec::new()
        } else {
            vec![
                "Reversible 1-click fix via official nvapi64.dll (sets Global Shader Cache Size to 10 GB)."
                    .to_string(),
            ]
        },
        requires_reboot: false,
        settings_uri: None,
        can_revert,
    }
}

fn eval_nvidia_power_mode(drs: &NvidiaDrsInfo, rollback: &RollbackStore) -> AuditCheck {
    let val = drs.power_management_mode;
    let current_label = format_nvidia_power_mode(val);
    let can_revert = rollback.entries.contains_key("nvidia_power_mode");
    let forced_max_globally = val == Some(NVDRS_POWER_PREFER_MAX_PERF);

    AuditCheck {
        id: "nvidia_power_mode".to_string(),
        category: AuditCategory::Display,
        title: "NVIDIA Global Power Mode".to_string(),
        status: if forced_max_globally {
            AuditStatus::NeedsAttention
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::Stability,
        action_kind: if forced_max_globally {
            AuditActionKind::AutoFix
        } else {
            AuditActionKind::None
        },
        current_value: current_label.clone(),
        recommended_value: "Normal (Per-game override if needed)".to_string(),
        summary: if forced_max_globally {
            "Forcing Prefer Maximum Performance globally wastes 30–50W and raises idle GPU temps with no FPS gain in modern games."
                .to_string()
        } else {
            "Global power management lets the GPU downclock at idle while boosting automatically under gaming load."
                .to_string()
        },
        details: vec![
            format!("NVAPI DRS Global Profile (Setting {NVDRS_POWER_MODE_ID:#010X})"),
            format!("Current setting: {current_label}"),
            "Use Prefer Maximum Performance per-game only for older titles that drop GPU clocks."
                .to_string(),
        ],
        steps: if forced_max_globally {
            vec![
                "Reversible 1-click fix via official nvapi64.dll (restores Global Power Management Mode to Normal)."
                    .to_string(),
            ]
        } else {
            Vec::new()
        },
        requires_reboot: false,
        settings_uri: None,
        can_revert,
    }
}

fn eval_gpu_driver_age(hw: &HardwareSnapshot) -> AuditCheck {
    let Some(gpu) = select_primary_discrete_gpu(&hw.gpus).or_else(|| hw.gpus.first()) else {
        return AuditCheck {
            id: "gpu_driver_age".to_string(),
            category: AuditCategory::Display,
            title: "GPU Driver Age".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::Medium,
            action_kind: AuditActionKind::None,
            current_value: "Unknown".to_string(),
            recommended_value: "Up to date".to_string(),
            summary: "No PCI display driver date reported.".to_string(),
            details: Vec::new(),
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        };
    };

    let version = gpu.driver_version.as_deref().unwrap_or("Unknown");
    let date_str = gpu.driver_date.as_deref().unwrap_or("Unknown");
    let age_days = gpu
        .driver_date
        .as_deref()
        .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
        .map(|d| (Utc::now().date_naive() - d).num_days().max(0));

    let outdated = age_days.is_some_and(|days| days > 150);

    AuditCheck {
        id: "gpu_driver_age".to_string(),
        category: AuditCategory::Display,
        title: "GPU Driver Age".to_string(),
        status: if outdated {
            AuditStatus::NeedsAttention
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::Medium,
        action_kind: if outdated {
            AuditActionKind::BiosGuide
        } else {
            AuditActionKind::None
        },
        current_value: match age_days {
            Some(d) if d > 30 => format!("{} mo old ({date_str})", d / 30),
            Some(d) => format!("{d}d old ({date_str})"),
            None => date_str.to_string(),
        },
        recommended_value: "< 5 months old".to_string(),
        summary: if outdated {
            "Graphics driver is more than 5 months old; updating improves shader compilation and game stability."
                .to_string()
        } else {
            "Graphics driver is recent and up to date.".to_string()
        },
        details: vec![
            format!("GPU: {}", gpu.name),
            format!("Driver version: {version}"),
            format!("Release date: {date_str}"),
        ],
        steps: if outdated {
            vec!["Update via NVIDIA App, AMD Adrenalin, or Intel Graphics Software.".to_string()]
        } else {
            Vec::new()
        },
        requires_reboot: false,
        settings_uri: None,
        can_revert: false,
    }
}

fn eval_power_plan(
    hw: &HardwareSnapshot,
    power: &PowerInfo,
    rollback: &RollbackStore,
) -> AuditCheck {
    let is_desktop = hw.pc_system_type.unwrap_or(1) == 1;
    let lower_name = power.active_name.to_lowercase();
    let cpu_capped = power.cpu_max_pct.is_some_and(|p| p < 100);
    let is_power_saver = lower_name.contains("power saver") || lower_name.contains("economizador");
    let can_revert = rollback.entries.contains_key("power_plan");

    // Benchmarks (FrameSync Labs) confirm zero real FPS difference between Balanced and
    // High/Ultimate Performance on modern CPUs — only alert on Power Saver or CPU cap < 100%.
    let needs_fix = cpu_capped || is_power_saver;

    let mut details = vec![
        format!("Active plan: {}", power.active_name),
        format!("Scheme GUID: {}", power.active_guid),
    ];
    if let Some(pct) = power.cpu_max_pct {
        details.push(format!("Maximum processor state (AC): {pct}%"));
    }
    details.push(format!(
        "Chassis type: {}",
        if is_desktop {
            "Desktop"
        } else {
            "Laptop / Mobile"
        }
    ));

    AuditCheck {
        id: "power_plan".to_string(),
        category: AuditCategory::Windows,
        title: "Windows Power Plan & CPU Cap".to_string(),
        status: if needs_fix {
            AuditStatus::NeedsAttention
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::Medium,
        action_kind: if needs_fix {
            AuditActionKind::AutoFix
        } else {
            AuditActionKind::None
        },
        current_value: if cpu_capped {
            format!(
                "{} (CPU capped at {}%)",
                power.active_name,
                power.cpu_max_pct.unwrap_or(0)
            )
        } else {
            format!(
                "{} ({}% CPU)",
                power.active_name,
                power.cpu_max_pct.unwrap_or(100)
            )
        },
        recommended_value: "Balanced / High Perf (100% CPU)".to_string(),
        summary: if cpu_capped {
            "Maximum processor state is capped below 100%, directly throttling CPU boost clocks."
                .to_string()
        } else if is_power_saver {
            "Power Saver aggressively throttles CPU frequencies and causes frame-time spikes."
                .to_string()
        } else {
            "Balanced and High Performance deliver identical gaming FPS on modern CPUs; boost is uncapped at 100%."
                .to_string()
        },
        details,
        steps: if needs_fix {
            vec![
                "Reversible 1-click fix switching to Balanced with uncapped 100% CPU boost (previous scheme GUID is saved)."
                    .to_string(),
            ]
        } else {
            Vec::new()
        },
        requires_reboot: false,
        settings_uri: None,
        can_revert,
    }
}

fn eval_game_mode(rollback: &RollbackStore) -> AuditCheck {
    let val = read_hkcu_dword(r"Software\Microsoft\GameBar", "AutoGameModeEnabled");
    // Missing defaults to enabled on Windows 11
    let enabled = val != Some(0);
    let can_revert = rollback.entries.contains_key("game_mode");

    AuditCheck {
        id: "game_mode".to_string(),
        category: AuditCategory::Windows,
        title: "Windows Game Mode".to_string(),
        status: if enabled {
            AuditStatus::Optimal
        } else {
            AuditStatus::NeedsAttention
        },
        impact: AuditImpact::Medium,
        action_kind: if enabled {
            AuditActionKind::None
        } else {
            AuditActionKind::AutoFix
        },
        current_value: if enabled {
            "Enabled".to_string()
        } else {
            "Disabled".to_string()
        },
        recommended_value: "Enabled".to_string(),
        summary:
            "Prevents Windows Update interruptions during gameplay and enables 3D V-Cache core scheduling on Ryzen X3D CPUs."
                .to_string(),
        details: vec![
            r"Registry: HKCU\Software\Microsoft\GameBar\AutoGameModeEnabled".to_string(),
            format!(
                "Current value: {}",
                val.map_or("Default (Enabled)".to_string(), |v| v.to_string())
            ),
        ],
        steps: vec!["Reversible 1-click fix.".to_string()],
        requires_reboot: false,
        settings_uri: None,
        can_revert,
    }
}

fn eval_vbs_hvci(hw: &HardwareSnapshot) -> AuditCheck {
    let vbs_running = hw.vbs_status == Some(2);
    let hvci_running = hw.security_running.contains(&2);
    let reg_hvci = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    );
    let active = vbs_running || hvci_running;

    AuditCheck {
        id: "vbs_hvci".to_string(),
        category: AuditCategory::Windows,
        title: "Memory Integrity (VBS / HVCI)".to_string(),
        status: if active {
            AuditStatus::Optional
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::High,
        action_kind: if active {
            AuditActionKind::OpenSettings
        } else {
            AuditActionKind::None
        },
        current_value: if active {
            "Active (VBS/HVCI)".to_string()
        } else {
            "Disabled".to_string()
        },
        recommended_value: "Off for max FPS (security tradeoff)".to_string(),
        summary: if active {
            "VBS / Memory Integrity adds 3–15% CPU overhead in games; turning it off recovers FPS at a slight kernel-security tradeoff."
                .to_string()
        } else {
            "VBS / Memory Integrity virtualization overhead is not active.".to_string()
        },
        details: vec![
            format!(
                "VBS status: {}",
                match hw.vbs_status {
                    Some(0) => "Not enabled",
                    Some(1) => "Enabled (not running)",
                    Some(2) => "Running",
                    _ => "Unavailable",
                }
            ),
            format!(
                "HVCI registry flag: {}",
                reg_hvci.map_or("Not set".to_string(), |v| v.to_string())
            ),
        ],
        steps: if active {
            vec![
                "Click 'Open Windows Settings' to open Core Isolation in Windows Security."
                    .to_string(),
                "Toggle 'Memory integrity' Off if you prioritize maximum gaming FPS, then restart."
                    .to_string(),
            ]
        } else {
            Vec::new()
        },
        requires_reboot: active,
        settings_uri: if active {
            Some("windowsdefender://coreisolation".to_string())
        } else {
            None
        },
        can_revert: false,
    }
}

fn eval_forced_hpet(hpet_forced: bool, rollback: &RollbackStore) -> AuditCheck {
    let can_revert = rollback.entries.contains_key("forced_hpet");

    AuditCheck {
        id: "forced_hpet".to_string(),
        category: AuditCategory::Windows,
        title: "System Clock (Forced HPET)".to_string(),
        status: if hpet_forced {
            AuditStatus::NeedsAttention
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::High,
        action_kind: if hpet_forced {
            AuditActionKind::AutoFix
        } else {
            AuditActionKind::None
        },
        current_value: if hpet_forced {
            "Forced HPET (useplatformclock=Yes)".to_string()
        } else {
            "Default (TSC)".to_string()
        },
        recommended_value: "Default (TSC)".to_string(),
        summary: if hpet_forced {
            "Forcing HPET via bcdedit (useplatformclock=Yes) degrades gaming performance and increases timer latency on modern CPUs."
                .to_string()
        } else {
            "Windows uses the modern TSC hardware clock by default (do not touch HPET in Device Manager)."
                .to_string()
        },
        details: vec![format!(
            "bcdedit useplatformclock: {}",
            if hpet_forced {
                "Yes (Forced)"
            } else {
                "Not set (Default TSC)"
            }
        )],
        steps: if hpet_forced {
            vec![
                "Reversible 1-click fix runs `bcdedit /deletevalue useplatformclock` (restart required)."
                    .to_string(),
            ]
        } else {
            Vec::new()
        },
        requires_reboot: hpet_forced,
        settings_uri: None,
        can_revert,
    }
}

fn eval_fast_startup(hw: &HardwareSnapshot, rollback: &RollbackStore) -> AuditCheck {
    let hiberboot = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
        "HiberbootEnabled",
    )
    .unwrap_or(0);
    let enabled = hiberboot == 1;
    let can_revert = rollback.entries.contains_key("fast_startup");

    let uptime_days = hw
        .last_boot
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| (Utc::now() - dt.with_timezone(&Utc)).num_days().max(0));

    let mut details = vec![
        r"Registry: HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled"
            .to_string(),
        format!("HiberbootEnabled: {hiberboot}"),
    ];
    if let Some(days) = uptime_days {
        details.push(format!("Current kernel uptime: {days} day(s)"));
    }

    AuditCheck {
        id: "fast_startup".to_string(),
        category: AuditCategory::Windows,
        title: "Windows Fast Startup".to_string(),
        status: if enabled {
            AuditStatus::NeedsAttention
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::Stability,
        action_kind: if enabled {
            AuditActionKind::AutoFix
        } else {
            AuditActionKind::None
        },
        current_value: if enabled {
            match uptime_days {
                Some(d) if d >= 3 => format!("Enabled ({d}d uptime)"),
                _ => "Enabled".to_string(),
            }
        } else {
            "Disabled (Clean cold boot)".to_string()
        },
        recommended_value: "Disabled".to_string(),
        summary:
            "Fast Startup hibernates the kernel across shutdowns, carrying driver bugs and memory leaks for weeks. Disabling ensures clean boots on SSDs."
                .to_string(),
        details,
        steps: vec!["Reversible 1-click fix (applies on next Shutdown).".to_string()],
        requires_reboot: false,
        settings_uri: None,
        can_revert,
    }
}

fn eval_pagefile(hw: &HardwareSnapshot) -> AuditCheck {
    let total_mb: u32 = hw
        .pagefiles
        .iter()
        .filter_map(|p| p.allocated_base_size)
        .sum();
    let auto_managed = hw.auto_pagefile.unwrap_or(false);
    let disabled_or_tiny = hw.pagefiles.is_empty() || (!auto_managed && total_mb < 2048);

    let mut details: Vec<String> = hw
        .pagefiles
        .iter()
        .map(|p| {
            format!(
                "{}: {:.1} GB allocated",
                p.name.as_deref().unwrap_or("pagefile.sys"),
                f64::from(p.allocated_base_size.unwrap_or(0)) / 1024.0
            )
        })
        .collect();
    if details.is_empty() {
        details.push("No active pagefile.sys found.".to_string());
    }
    details.push(format!(
        "System managed: {}",
        if auto_managed { "Yes" } else { "Custom" }
    ));

    AuditCheck {
        id: "pagefile".to_string(),
        category: AuditCategory::Windows,
        title: "Virtual Memory (Pagefile)".to_string(),
        status: if disabled_or_tiny {
            AuditStatus::NeedsAttention
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::Stability,
        action_kind: if disabled_or_tiny {
            AuditActionKind::OpenSettings
        } else {
            AuditActionKind::None
        },
        current_value: if hw.pagefiles.is_empty() {
            "Disabled".to_string()
        } else {
            format!("{:.1} GB", f64::from(total_mb) / 1024.0)
        },
        recommended_value: "System Managed (>= 2 GB)".to_string(),
        summary: if disabled_or_tiny {
            "Disabling or starving the Windows Pagefile causes random crashes and out-of-memory errors in modern games."
                .to_string()
        } else {
            "Healthy virtual memory allocation prevents commit-charge crashes in modern games."
                .to_string()
        },
        details,
        steps: if disabled_or_tiny {
            vec![
                "Open Performance Options -> Advanced -> Virtual Memory -> Change.".to_string(),
                "Enable 'Automatically manage paging file size for all drives' and reboot."
                    .to_string(),
            ]
        } else {
            Vec::new()
        },
        requires_reboot: disabled_or_tiny,
        settings_uri: if disabled_or_tiny {
            Some("SystemPropertiesPerformance.exe".to_string())
        } else {
            None
        },
        can_revert: false,
    }
}

fn eval_mouse_acceleration(rollback: &RollbackStore) -> AuditCheck {
    let live_mouse = native_win32::query_mouse_params_native();
    let reg_speed = read_hkcu_string(r"Control Panel\Mouse", "MouseSpeed").unwrap_or_default();
    let enabled = match &live_mouse {
        Some(m) => m.accel_enabled,
        None => reg_speed.trim() == "1",
    };
    let can_revert = rollback.entries.contains_key("mouse_acceleration");

    AuditCheck {
        id: "mouse_acceleration".to_string(),
        category: AuditCategory::Windows,
        title: "Mouse Acceleration (Enhance Pointer Precision)".to_string(),
        status: if enabled {
            AuditStatus::NeedsAttention
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::Medium,
        action_kind: if enabled {
            AuditActionKind::AutoFix
        } else {
            AuditActionKind::None
        },
        current_value: if enabled {
            "Enabled".to_string()
        } else {
            "Disabled (1:1 Raw)".to_string()
        },
        recommended_value: "Disabled".to_string(),
        summary:
            "Ensures consistent 1:1 mouse movement on desktop and in games without Raw Input (osu!, League of Legends, Minecraft Java)."
                .to_string(),
        details: vec![
            format!(
                "Live Windows SPI_GETMOUSE: {}",
                live_mouse.as_ref().map_or("Unavailable".to_string(), |m| format!(
                    "accel={} (thresholds {}/{})",
                    if m.accel_enabled { "ON" } else { "OFF" },
                    m.threshold1,
                    m.threshold2
                ))
            ),
            format!(
                r"Registry HKCU\Control Panel\Mouse\MouseSpeed: {}",
                if reg_speed.is_empty() {
                    "Not set"
                } else {
                    reg_speed.trim()
                }
            ),
        ],
        steps: vec!["Reversible 1-click fix (applies immediately).".to_string()],
        requires_reboot: false,
        settings_uri: None,
        can_revert,
    }
}

#[derive(Debug, Clone)]
struct StartupAppEntry {
    hive_label: &'static str,
    approved_subkey: &'static str,
    value_name: String,
    command: String,
    is_bloat: bool,
}

fn is_non_essential_startup_bloat(value_name: &str, command: &str) -> bool {
    let name_l = value_name.to_lowercase();
    let cmd_l = command.to_lowercase();
    let combined = format!("{name_l} {cmd_l}");

    // Strict protection: never flag security, OS, audio, GPU, or peripheral drivers
    const PROTECTED_STARTUP: &[&str] = &[
        "securityhealth",
        "windowsdefender",
        "vanguard",
        "vgtray",
        "realtek",
        "nvidia",
        "amd",
        "radeon",
        "intel",
        "lghub",
        "logitech",
        "razer",
        "corsair",
        "icue",
        "steelseries",
        "wallpaper",
        "onedrive",
        "bitdefender",
        "kaspersky",
        "malwarebytes",
    ];
    if PROTECTED_STARTUP.iter().any(|p| combined.contains(p)) {
        return false;
    }

    const BLOAT_PATTERNS: &[&str] = &[
        "epicgameslauncher",
        "epic games",
        "eadm",
        "ealaucher",
        "ealauncher",
        "ea desktop",
        "origin.exe",
        "ubisoft connect",
        "upc.exe",
        "battle.net",
        "riotclient",
        "riotclientservices",
        "galaxyclient",
        "gog galaxy",
        "overwolf",
        "spotify",
        "adobegcinvoker",
        "adobe creative cloud",
        "creative cloud",
        "adobeaamupdater",
        "adobearm",
        "ccxprocess",
        "skype",
        "ms-teams",
        "microsoft teams",
        "opera browser assistant",
        "opera.exe",
        "medal.exe",
        "twitch.exe",
        "ccleaner",
        "ituneshelper",
    ];
    BLOAT_PATTERNS.iter().any(|pat| combined.contains(pat))
}

fn is_startup_entry_enabled(hive: HKEY, approved_subkey: &str, value_name: &str) -> bool {
    let root = RegKey::predef(hive);
    let Ok(key) = root.open_subkey_with_flags(approved_subkey, KEY_READ) else {
        return true;
    };
    let Ok(val) = key.get_raw_value(value_name) else {
        return true;
    };
    match val.bytes.first().copied() {
        Some(b) => b == 0x02 || b == 0x06,
        None => true,
    }
}

fn collect_enabled_startup_apps() -> Vec<StartupAppEntry> {
    const SOURCES: &[(HKEY, &str, &str, &str)] = &[
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        ),
    ];

    let mut enabled = Vec::new();
    for &(hive, hive_label, run_subkey, approved_subkey) in SOURCES {
        let root = RegKey::predef(hive);
        let Ok(run_key) = root.open_subkey_with_flags(run_subkey, KEY_READ) else {
            continue;
        };
        for (name, reg_val) in run_key.enum_values().flatten() {
            if !is_startup_entry_enabled(hive, approved_subkey, &name) {
                continue;
            }
            let cmd = String::from_utf8_lossy(&reg_val.bytes)
                .trim_matches('\0')
                .to_string();
            let is_bloat = is_non_essential_startup_bloat(&name, &cmd);
            enabled.push(StartupAppEntry {
                hive_label,
                approved_subkey,
                value_name: name,
                command: cmd,
                is_bloat,
            });
        }
    }
    enabled
}

fn eval_startup_apps(rollback: &RollbackStore) -> AuditCheck {
    let enabled = collect_enabled_startup_apps();
    let bloat: Vec<&StartupAppEntry> = enabled.iter().filter(|e| e.is_bloat).collect();
    let can_revert = rollback.entries.contains_key("startup_apps");

    let mut details: Vec<String> = if bloat.is_empty() {
        vec![format!(
            "Active startup Run entries checked: {}",
            enabled.len()
        )]
    } else {
        bloat
            .iter()
            .map(|e| format!("[{}] {} ({})", e.hive_label, e.value_name, e.command))
            .collect()
    };
    details.push(
        "Uses Windows' official StartupApproved\u{005c}Run flags (identical to Task Manager)."
            .to_string(),
    );

    if !bloat.is_empty() {
        AuditCheck {
            id: "startup_apps".to_string(),
            category: AuditCategory::Windows,
            title: "Startup Apps Bloat".to_string(),
            status: AuditStatus::NeedsAttention,
            impact: AuditImpact::Medium,
            action_kind: AuditActionKind::AutoFix,
            current_value: format!("{} bloat app(s) enabled", bloat.len()),
            recommended_value: "Disabled at boot".to_string(),
            summary:
                "Heavy launchers and background updaters launch with Windows, slowing boot and consuming idle RAM/CPU while gaming."
                    .to_string(),
            details,
            steps: vec![
                "Reversible 1-click fix disables only non-essential launchers/updaters via Task Manager's StartupApproved flag."
                    .to_string(),
            ],
            requires_reboot: false,
            settings_uri: None,
            can_revert,
        }
    } else {
        AuditCheck {
            id: "startup_apps".to_string(),
            category: AuditCategory::Windows,
            title: "Startup Apps Bloat".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::Medium,
            action_kind: AuditActionKind::None,
            current_value: format!("Clean ({} active)", enabled.len()),
            recommended_value: "No heavy bloat at boot".to_string(),
            summary:
                "No heavy game launchers or updaters are configured to auto-start with Windows."
                    .to_string(),
            details,
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert,
        }
    }
}

fn eval_ssd_free_space(hw: &HardwareSnapshot) -> AuditCheck {
    let low_drives: Vec<&DriveInfo> = hw
        .drives
        .iter()
        .filter(|d| d.size_gb >= 64.0 && d.free_pct < 15.0)
        .collect();

    let details: Vec<String> = hw
        .drives
        .iter()
        .map(|d| {
            format!(
                "{} ({:.1} GB free / {:.0} GB — {:.1}% free)",
                d.device_id, d.free_gb, d.size_gb, d.free_pct
            )
        })
        .collect();

    if let Some(worst) = low_drives.first() {
        AuditCheck {
            id: "ssd_free_space".to_string(),
            category: AuditCategory::StorageNetwork,
            title: "Drive Free Space (< 15%)".to_string(),
            status: AuditStatus::NeedsAttention,
            impact: AuditImpact::High,
            action_kind: AuditActionKind::OpenScanner,
            current_value: format!("{} {:.1}% free ({:.1} GB)", worst.device_id, worst.free_pct, worst.free_gb),
            recommended_value: ">= 15% free".to_string(),
            summary:
                "SSDs lose SLC write cache and suffer loading stutters when free space drops below 15%."
                    .to_string(),
            details,
            steps: vec![
                "Keep at least 15% free space on your OS and game SSDs.".to_string(),
                "Use GhostSweep Scanner to remove leftovers or empty the Windows Recycle Bin."
                    .to_string(),
            ],
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    } else {
        let sys_drive = hw
            .drives
            .iter()
            .find(|d| d.device_id.eq_ignore_ascii_case("C:"))
            .or_else(|| hw.drives.first());
        AuditCheck {
            id: "ssd_free_space".to_string(),
            category: AuditCategory::StorageNetwork,
            title: "Drive Free Space".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::High,
            action_kind: AuditActionKind::None,
            current_value: sys_drive
                .map(|d| format!("{} {:.1}% free", d.device_id, d.free_pct))
                .unwrap_or_else(|| "Healthy".to_string()),
            recommended_value: ">= 15% free".to_string(),
            summary: "All local drives have healthy free headroom for SSD SLC caching.".to_string(),
            details,
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    }
}

fn eval_ssd_trim(trim_disabled: Option<u32>, rollback: &RollbackStore) -> AuditCheck {
    let disabled = trim_disabled == Some(1);
    let can_revert = rollback.entries.contains_key("ssd_trim");

    AuditCheck {
        id: "ssd_trim".to_string(),
        category: AuditCategory::StorageNetwork,
        title: "SSD TRIM Support".to_string(),
        status: if disabled {
            AuditStatus::NeedsAttention
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::Medium,
        action_kind: if disabled {
            AuditActionKind::AutoFix
        } else {
            AuditActionKind::None
        },
        current_value: if disabled {
            "Disabled".to_string()
        } else {
            "Enabled".to_string()
        },
        recommended_value: "Enabled".to_string(),
        summary:
            "TRIM lets Windows notify SSDs about deleted blocks, preventing progressive write slowdowns."
                .to_string(),
        details: vec![format!(
            "NTFS DisableDeleteNotify: {}",
            trim_disabled.map_or("0 (Enabled)".to_string(), |v| v.to_string())
        )],
        steps: vec!["Reversible 1-click fix via fsutil.".to_string()],
        requires_reboot: false,
        settings_uri: None,
        can_revert,
    }
}

fn eval_dism_winsxs_placeholder() -> AuditCheck {
    AuditCheck {
        id: "dism_winsxs".to_string(),
        category: AuditCategory::StorageNetwork,
        title: "Windows Component Store (WinSxS)".to_string(),
        status: AuditStatus::Optional,
        impact: AuditImpact::Medium,
        action_kind: AuditActionKind::AnalyzeDism,
        current_value: "Not analyzed".to_string(),
        recommended_value: "Analyze on demand (~20s)".to_string(),
        summary:
            "Checks whether obsolete Windows Update backups in WinSxS are worth cleaning before running DISM."
                .to_string(),
        details: vec![
            "Read-only check: dism /online /cleanup-image /analyzecomponentstore".to_string(),
            "Run on demand so System Audit stays instant (~2s).".to_string(),
        ],
        steps: vec![
            "Click 'Analyze WinSxS' to inspect obsolete Windows Update packages (~15–25s)."
                .to_string(),
            "DISM Cleanup will only be recommended if reclaimable packages exist.".to_string(),
        ],
        requires_reboot: false,
        settings_uri: None,
        can_revert: false,
    }
}

fn parse_dism_analysis_output(raw: &str) -> DismAnalysisReport {
    let mut actual_size = "Unknown".to_string();
    let mut backups_size = "0 B".to_string();
    let mut cache_size = "0 B".to_string();
    let mut last_cleanup = "Never / Unknown".to_string();
    let mut reclaimable_packages: u32 = 0;
    let mut cleanup_recommended = false;

    for line in raw.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let key = lhs.trim().to_lowercase();
        let val = rhs.trim();
        if val.is_empty() {
            continue;
        }

        if key.contains("actual size") || key.contains("real del almac") {
            actual_size = val.to_string();
        } else if key.contains("backups and disabled") || key.contains("copias de seguridad") {
            backups_size = val.to_string();
        } else if key.contains("cache and temporary") || key.contains("datos temporales") {
            cache_size = val.to_string();
        } else if key.contains("last cleanup") || key.contains("ltima limpieza") {
            last_cleanup = val.to_string();
        } else if key.contains("reclaimable packages") || key.contains("paquetes recuperables") {
            let digits: String = val.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u32>() {
                reclaimable_packages = n;
            }
        } else if key.contains("cleanup recommended") || key.contains("recomienda limpiar") {
            let v = val.to_lowercase();
            cleanup_recommended = v.starts_with("yes")
                || v.starts_with("true")
                || (v.starts_with('s') && !v.starts_with("no"));
        }
    }

    let worth_cleaning = cleanup_recommended || reclaimable_packages > 0;
    let details = vec![
        format!("Actual WinSxS size: {actual_size}"),
        format!("Backups & disabled features: {backups_size}"),
        format!("Cache & temporary data: {cache_size}"),
        format!("Reclaimable packages: {reclaimable_packages}"),
        format!("Last cleanup: {last_cleanup}"),
        format!(
            "Microsoft recommendation: {}",
            if cleanup_recommended { "Yes" } else { "No" }
        ),
    ];

    let updated_check = if worth_cleaning {
        AuditCheck {
            id: "dism_winsxs".to_string(),
            category: AuditCategory::StorageNetwork,
            title: "Windows Component Store (WinSxS)".to_string(),
            status: AuditStatus::NeedsAttention,
            impact: AuditImpact::Medium,
            action_kind: AuditActionKind::RunDismCleanup,
            current_value: format!(
                "{backups_size} backups ({reclaimable_packages} pkg)"
            ),
            recommended_value: "Clean via DISM".to_string(),
            summary:
                "Obsolete Windows Update packages were found in WinSxS. Running official DISM cleanup safely reclaims disk space on C:."
                    .to_string(),
            details,
            steps: vec![
                "Click 'Run DISM Cleanup' to execute `dism /online /cleanup-image /startcomponentcleanup`."
                    .to_string(),
                "Takes 1–5 minutes in the background; safe and officially supported by Microsoft."
                    .to_string(),
            ],
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    } else {
        AuditCheck {
            id: "dism_winsxs".to_string(),
            category: AuditCategory::StorageNetwork,
            title: "Windows Component Store (WinSxS)".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::Medium,
            action_kind: AuditActionKind::None,
            current_value: format!("Clean ({actual_size}, 0 pkg)"),
            recommended_value: "No cleanup needed".to_string(),
            summary:
                "No obsolete Windows Update packages need cleanup right now — skipping DISM saves time."
                    .to_string(),
            details,
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        }
    };

    DismAnalysisReport {
        actual_size,
        backups_size,
        cache_size,
        last_cleanup,
        reclaimable_packages,
        cleanup_recommended,
        updated_check,
    }
}

fn is_virtual_or_non_physical_nic(
    name: &str,
    desc: Option<&str>,
    pnp_device_id: Option<&str>,
) -> bool {
    if let Some(pnp) = pnp_device_id {
        let pnp_upper = pnp.trim().to_ascii_uppercase();
        if pnp_upper.starts_with("ROOT\\")
            || pnp_upper.starts_with("SWD\\")
            || pnp_upper.starts_with("BTH\\")
            || pnp_upper.starts_with("BTHENUM\\")
            || pnp_upper.starts_with("COMPOSITEBUS\\")
            || pnp_upper.starts_with("UMB\\")
        {
            return true;
        }
    }

    let combined = format!(
        "{} {}",
        name.to_ascii_lowercase(),
        desc.unwrap_or_default().to_ascii_lowercase()
    );
    const VIRTUAL_TOKENS: &[&str] = &[
        "virtual",
        "vpn",
        "zerotier",
        "radmin",
        "hamachi",
        "tailscale",
        "wireguard",
        "wintun",
        "tap-windows",
        "tap0901",
        "openvpn",
        "hyper-v",
        "vethernet",
        "vmware",
        "virtualbox",
        "vbox",
        "bluetooth",
        "wan miniport",
        "loopback",
        "npcap",
        "wsl",
        "nordlynx",
        "mullvad",
        "cloudflare",
        "warp",
        "docker",
        "tunnel",
        "teredo",
        "isatap",
    ];
    VIRTUAL_TOKENS.iter().any(|tok| combined.contains(tok))
}

fn format_nic_link_speed(speed_mbps: u64) -> String {
    if speed_mbps >= 1000 && speed_mbps.is_multiple_of(1000) {
        format!("{} Gbps", speed_mbps / 1000)
    } else if speed_mbps >= 1000 && speed_mbps.is_multiple_of(100) {
        format!("{}.{} Gbps", speed_mbps / 1000, (speed_mbps % 1000) / 100)
    } else {
        format!("{speed_mbps} Mbps")
    }
}

fn eval_ethernet_link_speed(hw: &HardwareSnapshot) -> AuditCheck {
    // Pick the fastest active *physical* wired Ethernet NIC, ignoring VPN/VM/Bluetooth virtual
    // adapters (ZeroTier, Radmin VPN, Hamachi, OpenVPN TAP, Hyper-V, etc.) which report 100 Mbps
    // and `Ethernet 802.3` in WMI.
    let eth = hw
        .nics
        .iter()
        .filter(|n| {
            !is_virtual_or_non_physical_nic(&n.name, n.desc.as_deref(), n.pnp_device_id.as_deref())
        })
        .filter(|n| {
            let media = n.media.as_deref().unwrap_or("").to_lowercase();
            let name = n.name.to_lowercase();
            let desc = n.desc.as_deref().unwrap_or("").to_lowercase();
            let is_wifi = media.contains("802.11")
                || desc.contains("wi-fi")
                || desc.contains("wifi")
                || desc.contains("wireless")
                || name.contains("wi-fi");
            !is_wifi
                && (media.contains("802.3")
                    || name.contains("ethernet")
                    || desc.contains("ethernet")
                    || desc.contains("gbe"))
        })
        .max_by_key(|n| n.speed_mbps.unwrap_or(0));

    let Some(nic) = eth else {
        return AuditCheck {
            id: "ethernet_link_speed".to_string(),
            category: AuditCategory::StorageNetwork,
            title: "Ethernet Link Speed".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::Medium,
            action_kind: AuditActionKind::None,
            current_value: "Wi-Fi / No Ethernet".to_string(),
            recommended_value: "1 Gbps+".to_string(),
            summary: "No active wired Ethernet adapter detected.".to_string(),
            details: hw
                .nics
                .iter()
                .map(|n| {
                    format!(
                        "{}: {}",
                        n.name,
                        n.link_speed.as_deref().unwrap_or("Active")
                    )
                })
                .collect(),
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert: false,
        };
    };

    let speed_mbps = nic.speed_mbps.unwrap_or(0);
    let capped = speed_mbps > 0 && speed_mbps <= 100;
    let label = nic
        .link_speed
        .clone()
        .unwrap_or_else(|| format_nic_link_speed(speed_mbps));

    AuditCheck {
        id: "ethernet_link_speed".to_string(),
        category: AuditCategory::StorageNetwork,
        title: "Ethernet Link Speed".to_string(),
        status: if capped {
            AuditStatus::NeedsAttention
        } else {
            AuditStatus::Optimal
        },
        impact: AuditImpact::Medium,
        action_kind: if capped {
            AuditActionKind::OpenSettings
        } else {
            AuditActionKind::None
        },
        current_value: label.clone(),
        recommended_value: "1 Gbps or higher".to_string(),
        summary: if capped {
            "Ethernet link negotiated at 100 Mbps instead of Gigabit, usually caused by Windows Speed & Duplex being manually capped, a Cat5 cable, or a 100 Mbps router port."
                .to_string()
        } else {
            "Wired Ethernet connection is running at Gigabit speed or higher.".to_string()
        },
        details: vec![
            format!("Adapter: {}", nic.desc.as_deref().unwrap_or(&nic.name)),
            format!("Negotiated speed: {label}"),
        ],
        steps: if capped {
            vec![
                "Check Windows Settings -> Network & internet -> Ethernet (and Device Manager -> Network adapter -> Advanced -> Speed & Duplex = Auto Negotiation).".to_string(),
                "Verify the Ethernet cable is Cat5e or Cat6 and plugged into a 1 Gbps router/switch port.".to_string(),
            ]
        } else {
            Vec::new()
        },
        requires_reboot: false,
        settings_uri: if capped {
            Some("ms-settings:network-ethernet".to_string())
        } else {
            None
        },
        can_revert: false,
    }
}

fn eval_nic_power_saving(hw: &HardwareSnapshot, rollback: &RollbackStore) -> AuditCheck {
    let active_eee_nic = hw.nics.iter().find(|n| {
        n.eee_keyword.is_some()
            && n.eee_value
                .as_deref()
                .is_some_and(|v| v.trim() != "0" && !v.eq_ignore_ascii_case("disabled"))
    });
    let can_revert = rollback.entries.contains_key("nic_power_saving");

    if let Some(nic) = active_eee_nic {
        AuditCheck {
            id: "nic_power_saving".to_string(),
            category: AuditCategory::StorageNetwork,
            title: "Network Power Saving (EEE)".to_string(),
            status: AuditStatus::NeedsAttention,
            impact: AuditImpact::Stability,
            action_kind: AuditActionKind::AutoFix,
            current_value: nic
                .eee_display
                .clone()
                .unwrap_or_else(|| "Enabled".to_string()),
            recommended_value: "Disabled".to_string(),
            summary:
                "Energy-Efficient Ethernet (EEE) can cause random micro-disconnects and latency spikes in online games."
                    .to_string(),
            details: vec![
                format!("Adapter: {}", nic.name),
                format!(
                    "Property: {} = {}",
                    nic.eee_keyword.as_deref().unwrap_or("*EEE"),
                    nic.eee_display.as_deref().unwrap_or("Enabled")
                ),
            ],
            steps: vec!["Reversible 1-click adapter property update.".to_string()],
            requires_reboot: false,
            settings_uri: None,
            can_revert,
        }
    } else {
        AuditCheck {
            id: "nic_power_saving".to_string(),
            category: AuditCategory::StorageNetwork,
            title: "Network Power Saving (EEE)".to_string(),
            status: AuditStatus::Optimal,
            impact: AuditImpact::Stability,
            action_kind: AuditActionKind::None,
            current_value: "Disabled / Not active".to_string(),
            recommended_value: "Disabled".to_string(),
            summary: "Network adapter is not throttling links via Energy-Efficient Ethernet."
                .to_string(),
            details: hw
                .nics
                .iter()
                .map(|n| format!("Adapter: {}", n.desc.as_deref().unwrap_or(&n.name)))
                .collect(),
            steps: Vec::new(),
            requires_reboot: false,
            settings_uri: None,
            can_revert,
        }
    }
}

// =============================================================================
// REVERSIBLE AUTO-FIX & ROLLBACK ENGINE
// =============================================================================

fn apply_single_fix_internal(
    check_id: &str,
    store: &mut RollbackStore,
) -> Result<(bool, String), AppError> {
    match check_id {
        "hags" => {
            let subkey = r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers";
            if !store.entries.contains_key("hags") {
                let prev = read_hklm_dword(subkey, "HwSchMode");
                store.entries.insert(
                    "hags".to_string(),
                    RollbackRecord::DwordReg {
                        hive: "HKLM".to_string(),
                        subkey: subkey.to_string(),
                        value_name: "HwSchMode".to_string(),
                        previous: prev,
                    },
                );
            }
            write_hklm_dword(subkey, "HwSchMode", 2)?;
            Ok((
                true,
                "Hardware-Accelerated GPU Scheduling enabled (restart required).".to_string(),
            ))
        }
        "windowed_game_opt" => {
            let subkey = r"Software\Microsoft\DirectX\UserGpuPreferences";
            let prev = read_hkcu_string(subkey, "DirectXUserGlobalSettings");
            if !store.entries.contains_key("windowed_game_opt") {
                store.entries.insert(
                    "windowed_game_opt".to_string(),
                    RollbackRecord::StringReg {
                        hive: "HKCU".to_string(),
                        subkey: subkey.to_string(),
                        value_name: "DirectXUserGlobalSettings".to_string(),
                        previous: prev.clone(),
                    },
                );
            }
            let updated = upsert_semicolon_kv(
                prev.as_deref().unwrap_or(""),
                "SwapEffectUpgradeEnable",
                "1",
            );
            write_hkcu_string(subkey, "DirectXUserGlobalSettings", &updated)?;
            Ok((
                false,
                "Optimizations for Windowed Games enabled.".to_string(),
            ))
        }
        "vrr" => {
            let subkey = r"Software\Microsoft\DirectX\UserGpuPreferences";
            let prev = read_hkcu_string(subkey, "DirectXUserGlobalSettings");
            if !store.entries.contains_key("vrr") {
                store.entries.insert(
                    "vrr".to_string(),
                    RollbackRecord::StringReg {
                        hive: "HKCU".to_string(),
                        subkey: subkey.to_string(),
                        value_name: "DirectXUserGlobalSettings".to_string(),
                        previous: prev.clone(),
                    },
                );
            }
            let updated =
                upsert_semicolon_kv(prev.as_deref().unwrap_or(""), "VRROptimizeEnable", "1");
            write_hkcu_string(subkey, "DirectXUserGlobalSettings", &updated)?;
            Ok((false, "Variable Refresh Rate (VRR) enabled.".to_string()))
        }
        "game_dvr" => {
            let dvr_subkey = r"Software\Microsoft\Windows\CurrentVersion\GameDVR";
            if !store.entries.contains_key("game_dvr") {
                store.entries.insert(
                    "game_dvr".to_string(),
                    RollbackRecord::GameDvr {
                        app_capture: read_hkcu_dword(dvr_subkey, "AppCaptureEnabled"),
                        historical_capture: read_hkcu_dword(dvr_subkey, "HistoricalCaptureEnabled"),
                    },
                );
            }
            // Only disable background DVR recording — keep Xbox Game Bar intact for Ryzen X3D scheduling
            write_hkcu_dword(dvr_subkey, "AppCaptureEnabled", 0)?;
            write_hkcu_dword(dvr_subkey, "HistoricalCaptureEnabled", 0)?;
            Ok((
                false,
                "Background Game DVR recording disabled (Game Bar preserved).".to_string(),
            ))
        }
        "forced_hpet" => {
            if !store.entries.contains_key("forced_hpet") {
                store.entries.insert(
                    "forced_hpet".to_string(),
                    RollbackRecord::ForcedHpet { was_enabled: true },
                );
            }
            run_hidden_command("bcdedit.exe", &["/deletevalue", "useplatformclock"])?;
            Ok((
                true,
                "Removed forced HPET boot override (restart required).".to_string(),
            ))
        }
        "game_mode" => {
            let subkey = r"Software\Microsoft\GameBar";
            if !store.entries.contains_key("game_mode") {
                store.entries.insert(
                    "game_mode".to_string(),
                    RollbackRecord::DwordReg {
                        hive: "HKCU".to_string(),
                        subkey: subkey.to_string(),
                        value_name: "AutoGameModeEnabled".to_string(),
                        previous: read_hkcu_dword(subkey, "AutoGameModeEnabled"),
                    },
                );
            }
            write_hkcu_dword(subkey, "AutoGameModeEnabled", 1)?;
            Ok((false, "Windows Game Mode enabled.".to_string()))
        }
        "power_plan" => {
            let current_power = probe_power_info();
            if !store.entries.contains_key("power_plan") && !current_power.active_guid.is_empty() {
                store.entries.insert(
                    "power_plan".to_string(),
                    RollbackRecord::PowerPlan {
                        previous_guid: current_power.active_guid,
                    },
                );
            }
            // Switch off Power Saver to standard Balanced and ensure CPU maximum state is 100%
            let _ = run_hidden_command("powercfg.exe", &["/setactive", BALANCED_SCHEME_GUID]);
            let _ = run_hidden_command(
                "powercfg.exe",
                &[
                    "/setacvalueindex",
                    "SCHEME_CURRENT",
                    "SUB_PROCESSOR",
                    "PROCTHROTTLEMAX",
                    "100",
                ],
            );
            let _ = run_hidden_command("powercfg.exe", &["/setactive", "SCHEME_CURRENT"]);
            Ok((
                false,
                "Power Plan restored to Balanced with uncapped 100% CPU state.".to_string(),
            ))
        }
        "fast_startup" => {
            let subkey = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power";
            if !store.entries.contains_key("fast_startup") {
                store.entries.insert(
                    "fast_startup".to_string(),
                    RollbackRecord::DwordReg {
                        hive: "HKLM".to_string(),
                        subkey: subkey.to_string(),
                        value_name: "HiberbootEnabled".to_string(),
                        previous: read_hklm_dword(subkey, "HiberbootEnabled"),
                    },
                );
            }
            write_hklm_dword(subkey, "HiberbootEnabled", 0)?;
            Ok((
                false,
                "Fast Startup disabled (applies on next Shutdown).".to_string(),
            ))
        }
        "mouse_acceleration" => {
            let subkey = r"Control Panel\Mouse";
            if !store.entries.contains_key("mouse_acceleration") {
                store.entries.insert(
                    "mouse_acceleration".to_string(),
                    RollbackRecord::MouseAccel {
                        speed: read_hkcu_string(subkey, "MouseSpeed"),
                        threshold1: read_hkcu_string(subkey, "MouseThreshold1"),
                        threshold2: read_hkcu_string(subkey, "MouseThreshold2"),
                    },
                );
            }
            write_hkcu_string(subkey, "MouseSpeed", "0")?;
            write_hkcu_string(subkey, "MouseThreshold1", "0")?;
            write_hkcu_string(subkey, "MouseThreshold2", "0")?;
            apply_mouse_params_live(0, 0, 0);
            Ok((
                false,
                "Mouse acceleration disabled immediately (1:1 raw input).".to_string(),
            ))
        }
        "ssd_trim" => {
            let prev = probe_ntfs_trim_disabled().unwrap_or(1);
            if !store.entries.contains_key("ssd_trim") {
                store.entries.insert(
                    "ssd_trim".to_string(),
                    RollbackRecord::Trim {
                        previous_disable_delete_notify: prev,
                    },
                );
            }
            run_hidden_command(
                "fsutil.exe",
                &["behavior", "set", "DisableDeleteNotify", "0"],
            )?;
            Ok((false, "NTFS SSD TRIM enabled.".to_string()))
        }
        "nic_power_saving" => {
            let hw = probe_hardware_snapshot();
            let Some(nic) = hw
                .nics
                .iter()
                .find(|n| n.eee_keyword.is_some() && n.reg_class_subkey.is_some())
            else {
                return Err(AppError::NotFound(
                    "No active adapter with EEE property found.".to_string(),
                ));
            };
            let keyword = nic
                .eee_keyword
                .clone()
                .unwrap_or_else(|| "*EEE".to_string());
            let prev_val = nic.eee_value.clone().unwrap_or_else(|| "1".to_string());
            let class_subkey = nic.reg_class_subkey.clone().unwrap_or_default();
            if !store.entries.contains_key("nic_power_saving") {
                store.entries.insert(
                    "nic_power_saving".to_string(),
                    RollbackRecord::NicEee {
                        adapter_name: nic.name.clone(),
                        class_subkey: class_subkey.clone(),
                        keyword: keyword.clone(),
                        previous_value: prev_val,
                    },
                );
            }
            write_hklm_string(&class_subkey, &keyword, "0")?;
            Ok((
                true,
                format!(
                    "Energy-Efficient Ethernet disabled on '{}' (applies on next reconnect or reboot).",
                    nic.name
                ),
            ))
        }
        "nvidia_shader_cache" => {
            let prev = nvapi_drs_get_dword(NVDRS_SHADER_CACHE_SIZE_ID)?;
            if !store.entries.contains_key("nvidia_shader_cache") {
                store.entries.insert(
                    "nvidia_shader_cache".to_string(),
                    RollbackRecord::NvidiaDrsDword {
                        setting_id: NVDRS_SHADER_CACHE_SIZE_ID,
                        previous: prev,
                    },
                );
            }
            nvapi_drs_set_dword(NVDRS_SHADER_CACHE_SIZE_ID, Some(NVDRS_SHADER_CACHE_10GB_MB))?;
            Ok((
                false,
                "NVIDIA Global Shader Cache Size set to 10 GB via NVAPI DRS.".to_string(),
            ))
        }
        "nvidia_power_mode" => {
            let prev = nvapi_drs_get_dword(NVDRS_POWER_MODE_ID)?;
            if !store.entries.contains_key("nvidia_power_mode") {
                store.entries.insert(
                    "nvidia_power_mode".to_string(),
                    RollbackRecord::NvidiaDrsDword {
                        setting_id: NVDRS_POWER_MODE_ID,
                        previous: prev,
                    },
                );
            }
            nvapi_drs_set_dword(NVDRS_POWER_MODE_ID, None)?;
            Ok((
                false,
                "NVIDIA Global Power Management Mode restored to Normal (Driver Default)."
                    .to_string(),
            ))
        }
        "startup_apps" => {
            let bloat: Vec<StartupAppEntry> = collect_enabled_startup_apps()
                .into_iter()
                .filter(|e| e.is_bloat)
                .collect();
            if bloat.is_empty() {
                return Ok((
                    false,
                    "No heavy startup bloat apps were enabled.".to_string(),
                ));
            }

            let mut saved_items = Vec::new();
            let disabled_flag = RegValue {
                bytes: vec![0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                vtype: REG_BINARY,
            };

            for item in &bloat {
                let hive = if item.hive_label == "HKLM" {
                    HKEY_LOCAL_MACHINE
                } else {
                    HKEY_CURRENT_USER
                };
                let root = RegKey::predef(hive);
                let prev_bytes = root
                    .open_subkey_with_flags(item.approved_subkey, KEY_READ)
                    .ok()
                    .and_then(|k| k.get_raw_value(&item.value_name).ok())
                    .map(|v| v.bytes);
                saved_items.push(StartupAppRollback {
                    hive: item.hive_label.to_string(),
                    approved_subkey: item.approved_subkey.to_string(),
                    value_name: item.value_name.clone(),
                    previous_bytes: prev_bytes,
                });

                let (appr_key, _) =
                    root.create_subkey_with_flags(item.approved_subkey, KEY_WRITE)?;
                appr_key.set_raw_value(&item.value_name, &disabled_flag)?;
            }

            if !store.entries.contains_key("startup_apps") {
                store.entries.insert(
                    "startup_apps".to_string(),
                    RollbackRecord::StartupApps { items: saved_items },
                );
            }

            Ok((
                false,
                format!(
                    "Disabled {} non-essential startup app(s) via Windows StartupApproved.",
                    bloat.len()
                ),
            ))
        }
        _ => Err(AppError::InvalidPath(format!(
            "Check '{check_id}' does not support automated fixing."
        ))),
    }
}

fn restore_rollback_record(record: &RollbackRecord) -> Result<(), AppError> {
    match record {
        RollbackRecord::DwordReg {
            hive,
            subkey,
            value_name,
            previous,
        } => {
            if hive == "HKLM" {
                match previous {
                    Some(v) => write_hklm_dword(subkey, value_name, *v)?,
                    None => delete_reg_value(HKEY_LOCAL_MACHINE, subkey, value_name)?,
                }
            } else {
                match previous {
                    Some(v) => write_hkcu_dword(subkey, value_name, *v)?,
                    None => delete_reg_value(HKEY_CURRENT_USER, subkey, value_name)?,
                }
            }
            Ok(())
        }
        RollbackRecord::StringReg {
            hive,
            subkey,
            value_name,
            previous,
        } => {
            if hive == "HKLM" {
                match previous {
                    Some(v) => write_hklm_string(subkey, value_name, v)?,
                    None => delete_reg_value(HKEY_LOCAL_MACHINE, subkey, value_name)?,
                }
            } else {
                match previous {
                    Some(v) => write_hkcu_string(subkey, value_name, v)?,
                    None => delete_reg_value(HKEY_CURRENT_USER, subkey, value_name)?,
                }
            }
            Ok(())
        }
        RollbackRecord::MouseAccel {
            speed,
            threshold1,
            threshold2,
        } => {
            let subkey = r"Control Panel\Mouse";
            let s = speed.as_deref().unwrap_or("1");
            let t1 = threshold1.as_deref().unwrap_or("6");
            let t2 = threshold2.as_deref().unwrap_or("10");
            write_hkcu_string(subkey, "MouseSpeed", s)?;
            write_hkcu_string(subkey, "MouseThreshold1", t1)?;
            write_hkcu_string(subkey, "MouseThreshold2", t2)?;
            apply_mouse_params_live(
                t1.parse().unwrap_or(6),
                t2.parse().unwrap_or(10),
                s.parse().unwrap_or(1),
            );
            Ok(())
        }
        RollbackRecord::GameDvr {
            app_capture,
            historical_capture,
        } => {
            let dvr_subkey = r"Software\Microsoft\Windows\CurrentVersion\GameDVR";
            if let Some(v) = app_capture {
                write_hkcu_dword(dvr_subkey, "AppCaptureEnabled", *v)?;
            }
            if let Some(v) = historical_capture {
                write_hkcu_dword(dvr_subkey, "HistoricalCaptureEnabled", *v)?;
            }
            Ok(())
        }
        RollbackRecord::ForcedHpet { was_enabled } => {
            if *was_enabled {
                run_hidden_command("bcdedit.exe", &["/set", "useplatformclock", "true"])?;
            }
            Ok(())
        }
        RollbackRecord::PowerPlan { previous_guid } => {
            run_hidden_command("powercfg.exe", &["/setactive", previous_guid])?;
            Ok(())
        }
        RollbackRecord::Trim {
            previous_disable_delete_notify,
        } => {
            let arg = previous_disable_delete_notify.to_string();
            run_hidden_command(
                "fsutil.exe",
                &["behavior", "set", "DisableDeleteNotify", &arg],
            )?;
            Ok(())
        }
        RollbackRecord::NicEee {
            adapter_name,
            class_subkey,
            keyword,
            previous_value,
        } => {
            let resolved_subkey = if !class_subkey.is_empty() {
                class_subkey.clone()
            } else {
                find_nic_class_subkey_by_name(adapter_name).ok_or_else(|| {
                    AppError::NotFound(format!(
                        "Could not locate registry class key for adapter '{adapter_name}'."
                    ))
                })?
            };
            write_hklm_string(&resolved_subkey, keyword, previous_value)?;
            Ok(())
        }
        RollbackRecord::NvidiaDrsDword {
            setting_id,
            previous,
        } => nvapi_drs_set_dword(*setting_id, *previous),
        RollbackRecord::StartupApps { items } => {
            for item in items {
                let hive = if item.hive == "HKLM" {
                    HKEY_LOCAL_MACHINE
                } else {
                    HKEY_CURRENT_USER
                };
                match &item.previous_bytes {
                    Some(bytes) => {
                        let root = RegKey::predef(hive);
                        let (key, _) =
                            root.create_subkey_with_flags(&item.approved_subkey, KEY_WRITE)?;
                        key.set_raw_value(
                            &item.value_name,
                            &RegValue {
                                bytes: bytes.clone(),
                                vtype: REG_BINARY,
                            },
                        )?;
                    }
                    None => {
                        delete_reg_value(hive, &item.approved_subkey, &item.value_name)?;
                    }
                }
            }
            Ok(())
        }
    }
}

// =============================================================================
// 100% NATIVE RUST HARDWARE / OS PROBES (Zero PowerShell, Zero Temp DLLs)
// =============================================================================

const NIC_CLASS_ROOT: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

fn probe_hardware_snapshot() -> HardwareSnapshot {
    let displays: Vec<DisplayInfo> = native_win32::enumerate_displays()
        .into_iter()
        .map(|d| DisplayInfo {
            primary: d.primary,
            width: d.width,
            height: d.height,
            current_hz: d.current_hz,
            max_hz: d.max_hz,
        })
        .collect();

    let drives: Vec<DriveInfo> = native_win32::enumerate_fixed_drives()
        .into_iter()
        .map(|d| DriveInfo {
            device_id: d.device_id,
            size_gb: d.size_gb,
            free_gb: d.free_gb,
            free_pct: d.free_pct,
        })
        .collect();

    let nv = native_win32::nvapi_probe_drs(NVDRS_SHADER_CACHE_SIZE_ID, NVDRS_POWER_MODE_ID);
    let nvidia_drs = Some(NvidiaDrsInfo {
        available: nv.available,
        shader_cache_size: nv.shader_cache_size,
        power_management_mode: nv.power_management_mode,
    });

    let os_build = read_hklm_string(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    );
    let uptime_ms = native_win32::system_uptime_ms() as i64;
    let last_boot = Some((Utc::now() - ChronoDuration::milliseconds(uptime_ms)).to_rfc3339());

    let mut snap = HardwareSnapshot {
        displays,
        drives,
        os_build,
        last_boot,
        nvidia_drs,
        ..HardwareSnapshot::default()
    };

    let Ok(com) = COMLibrary::new().or_else(|_| COMLibrary::without_security()) else {
        return snap;
    };

    if let Ok(wmi_con) = WMIConnection::new(com) {
        // 1. RAM modules (Win32_PhysicalMemory)
        if let Ok(rows) = wmi_con.raw_query::<HashMap<String, Variant>>(
            "SELECT DeviceLocator, BankLabel, Speed, ConfiguredClockSpeed, SMBIOSMemoryType, Capacity FROM Win32_PhysicalMemory",
        ) {
            for row in rows {
                let cap_bytes = wmi_u64(&row, "Capacity");
                let cap_gb = cap_bytes
                    .map(|b| (((b as f64 / (1024.0 * 1024.0 * 1024.0)) * 10.0).round()) / 10.0);
                snap.ram.push(RamStickInfo {
                    locator: wmi_string(&row, "DeviceLocator"),
                    bank: wmi_string(&row, "BankLabel"),
                    speed: wmi_u32(&row, "Speed"),
                    configured_speed: wmi_u32(&row, "ConfiguredClockSpeed"),
                    memory_type: wmi_u32(&row, "SMBIOSMemoryType"),
                    capacity_gb: cap_gb,
                });
            }
        }

        // 2. PCI GPUs (Win32_VideoController) + native cfgmgr32 PCIe link width/gen
        if let Ok(rows) = wmi_con.raw_query::<HashMap<String, Variant>>(
            "SELECT Name, DriverVersion, DriverDate, PNPDeviceID FROM Win32_VideoController",
        ) {
            for row in rows {
                let pnp_id = wmi_string(&row, "PNPDeviceID").unwrap_or_default();
                if !pnp_id.to_uppercase().starts_with("PCI\\") {
                    continue;
                }
                let pci = native_win32::query_pci_link_info(&pnp_id);
                let bar_max_mib = native_win32::query_gpu_max_bar_mib(&pnp_id);
                let driver_date = wmi_string(&row, "DriverDate").and_then(|s| parse_wmi_date(&s));
                snap.gpus.push(GpuInfo {
                    name: wmi_string(&row, "Name").unwrap_or_else(|| "Unknown GPU".to_string()),
                    driver_version: wmi_string(&row, "DriverVersion"),
                    driver_date,
                    current_width: pci.current_width,
                    max_width: pci.max_width,
                    current_gen: pci.current_gen,
                    max_gen: pci.max_gen,
                    bar_max_mib,
                });
            }
        }

        // 3. ComputerSystem (chassis type & automatic pagefile flag)
        if let Ok(rows) = wmi_con.raw_query::<HashMap<String, Variant>>(
            "SELECT PCSystemType, AutomaticManagedPagefile FROM Win32_ComputerSystem",
        ) {
            if let Some(row) = rows.first() {
                snap.pc_system_type = wmi_u32(row, "PCSystemType");
                snap.auto_pagefile = wmi_bool(row, "AutomaticManagedPagefile");
            }
        }

        // 4. Pagefile usage
        if let Ok(rows) = wmi_con.raw_query::<HashMap<String, Variant>>(
            "SELECT Name, AllocatedBaseSize FROM Win32_PageFileUsage",
        ) {
            for row in rows {
                snap.pagefiles.push(PagefileInfo {
                    name: wmi_string(&row, "Name"),
                    allocated_base_size: wmi_u32(&row, "AllocatedBaseSize"),
                });
            }
        }

        // 5. Active physical NICs + native Registry EEE inspection
        let nic_eee_map = load_nic_class_eee_map();
        if let Ok(rows) = wmi_con.raw_query::<HashMap<String, Variant>>(
            "SELECT Name, NetConnectionID, Description, Speed, GUID, AdapterType, PNPDeviceID FROM Win32_NetworkAdapter WHERE PhysicalAdapter = TRUE AND NetConnectionStatus = 2",
        ) {
            for row in rows {
                let name = wmi_string(&row, "NetConnectionID")
                    .or_else(|| wmi_string(&row, "Name"))
                    .unwrap_or_else(|| "Network Adapter".to_string());
                let desc = wmi_string(&row, "Description");
                let pnp_device_id = wmi_string(&row, "PNPDeviceID");

                // Skip virtual / VPN / VM / Bluetooth adapters (e.g. ZeroTier, Radmin VPN,
                // Hamachi, OpenVPN TAP, Hyper-V vEthernet) which WMI marks PhysicalAdapter=TRUE.
                if is_virtual_or_non_physical_nic(
                    &name,
                    desc.as_deref(),
                    pnp_device_id.as_deref(),
                ) {
                    continue;
                }

                let speed_bps = wmi_u64(&row, "Speed");
                let speed_mbps = speed_bps.map(|b| (b + 500_000) / 1_000_000);
                let link_speed = speed_mbps.map(format_nic_link_speed);
                let guid_lower = wmi_string(&row, "GUID")
                    .map(|g| g.trim().to_lowercase())
                    .unwrap_or_default();
                let eee_entry = nic_eee_map.get(&guid_lower);

                let media = wmi_string(&row, "AdapterType").map(|at| {
                    if desc
                        .as_deref()
                        .unwrap_or_default()
                        .to_lowercase()
                        .contains("wi-fi")
                        || desc
                            .as_deref()
                            .unwrap_or_default()
                            .to_lowercase()
                            .contains("wireless")
                    {
                        "Native 802.11".to_string()
                    } else {
                        at
                    }
                });

                snap.nics.push(NicInfo {
                    name,
                    desc,
                    pnp_device_id,
                    speed_mbps,
                    link_speed,
                    media,
                    eee_keyword: eee_entry.map(|e| e.keyword.clone()),
                    eee_value: eee_entry.map(|e| e.value.clone()),
                    eee_display: eee_entry.map(|e| {
                        if e.value == "0" {
                            "Disabled".to_string()
                        } else {
                            "Enabled".to_string()
                        }
                    }),
                    reg_class_subkey: eee_entry.map(|e| e.class_subkey.clone()),
                });
            }
        }
    }

    // 6. DeviceGuard / VBS / HVCI (`root\Microsoft\Windows\DeviceGuard`)
    if let Ok(dg_con) =
        WMIConnection::with_namespace_path(r"root\Microsoft\Windows\DeviceGuard", com)
    {
        if let Ok(rows) = dg_con.raw_query::<HashMap<String, Variant>>(
            "SELECT VirtualizationBasedSecurityStatus, SecurityServicesRunning FROM Win32_DeviceGuard",
        ) {
            if let Some(row) = rows.first() {
                snap.vbs_status = wmi_u32(row, "VirtualizationBasedSecurityStatus");
                snap.security_running = wmi_u32_vec(row, "SecurityServicesRunning");
            }
        }
    }

    snap
}

struct NicEeeRegEntry {
    class_subkey: String,
    keyword: String,
    value: String,
}

fn load_nic_class_eee_map() -> HashMap<String, NicEeeRegEntry> {
    const EEE_KEYS: &[&str] = &[
        "*EEE",
        "EEE",
        "EEELinkAdvertisement",
        "EnableGreenEthernet",
        "PowerSavingMode",
    ];
    let mut map = HashMap::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(root) = hklm.open_subkey_with_flags(NIC_CLASS_ROOT, KEY_READ) else {
        return map;
    };
    for sub in root.enum_keys().flatten() {
        if sub.len() != 4 || !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(key) = root.open_subkey_with_flags(&sub, KEY_READ) else {
            continue;
        };
        let Ok(guid) = key.get_value::<String, _>("NetCfgInstanceId") else {
            continue;
        };
        for &kw in EEE_KEYS {
            if let Ok(val) = key.get_value::<String, _>(kw) {
                map.insert(
                    guid.trim().to_lowercase(),
                    NicEeeRegEntry {
                        class_subkey: format!(r"{NIC_CLASS_ROOT}\{sub}"),
                        keyword: kw.to_string(),
                        value: val.trim().to_string(),
                    },
                );
                break;
            }
        }
    }
    map
}

fn find_nic_class_subkey_by_name(adapter_name: &str) -> Option<String> {
    let target = adapter_name.trim().to_lowercase();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let root = hklm.open_subkey_with_flags(NIC_CLASS_ROOT, KEY_READ).ok()?;
    for sub in root.enum_keys().flatten() {
        if sub.len() != 4 || !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(key) = root.open_subkey_with_flags(&sub, KEY_READ) {
            if let Ok(desc) = key.get_value::<String, _>("DriverDesc") {
                if desc.trim().to_lowercase() == target {
                    return Some(format!(r"{NIC_CLASS_ROOT}\{sub}"));
                }
            }
        }
    }
    None
}

fn parse_wmi_date(cim_date: &str) -> Option<String> {
    let trimmed = cim_date.trim();
    if trimmed.len() >= 8 && trimmed.as_bytes()[..8].iter().all(u8::is_ascii_digit) {
        Some(format!(
            "{}-{}-{}",
            &trimmed[0..4],
            &trimmed[4..6],
            &trimmed[6..8]
        ))
    } else {
        None
    }
}

fn wmi_string(row: &HashMap<String, Variant>, key: &str) -> Option<String> {
    match row.get(key)? {
        Variant::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    }
}

fn wmi_u32(row: &HashMap<String, Variant>, key: &str) -> Option<u32> {
    match row.get(key)? {
        Variant::UI1(v) => Some(u32::from(*v)),
        Variant::UI2(v) => Some(u32::from(*v)),
        Variant::UI4(v) => Some(*v),
        Variant::I2(v) if *v >= 0 => Some(*v as u32),
        Variant::I4(v) if *v >= 0 => Some(*v as u32),
        Variant::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn wmi_u64(row: &HashMap<String, Variant>, key: &str) -> Option<u64> {
    match row.get(key)? {
        Variant::UI1(v) => Some(u64::from(*v)),
        Variant::UI2(v) => Some(u64::from(*v)),
        Variant::UI4(v) => Some(u64::from(*v)),
        Variant::UI8(v) => Some(*v),
        Variant::I4(v) if *v >= 0 => Some(*v as u64),
        Variant::I8(v) if *v >= 0 => Some(*v as u64),
        Variant::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn wmi_bool(row: &HashMap<String, Variant>, key: &str) -> Option<bool> {
    match row.get(key)? {
        Variant::Bool(b) => Some(*b),
        _ => None,
    }
}

fn wmi_u32_vec(row: &HashMap<String, Variant>, key: &str) -> Vec<u32> {
    match row.get(key) {
        Some(Variant::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                Variant::UI1(v) => Some(u32::from(*v)),
                Variant::UI2(v) => Some(u32::from(*v)),
                Variant::UI4(v) => Some(*v),
                Variant::I4(v) if *v >= 0 => Some(*v as u32),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey_with_flags(subkey, KEY_READ).ok()?;
    key.get_value::<String, _>(value_name).ok()
}

fn probe_power_info() -> PowerInfo {
    let native = native_win32::query_active_power_plan_native();
    if !native.active_guid.is_empty() {
        return PowerInfo {
            active_guid: native.active_guid,
            active_name: native.active_name,
            cpu_max_pct: native.cpu_max_pct,
        };
    }

    // Fallback to `powercfg` ONLY if native powrprof.dll fails; parse ONLY the
    // second-to-last `0x` line (Current AC Power Setting Index) so localized Spanish/other
    // labels like "Configuración mínima posible: 0x00000000" can NEVER match!
    let mut info = PowerInfo {
        active_guid: String::new(),
        active_name: "Unknown".to_string(),
        cpu_max_pct: None,
    };

    if let Ok(out) = run_hidden_command("powercfg.exe", &["/getactivescheme"]) {
        if let Some(guid) = extract_guid(&out) {
            info.active_guid = guid;
        }
        if let (Some(l), Some(r)) = (out.find('('), out.rfind(')')) {
            if r > l + 1 {
                info.active_name = out[l + 1..r].trim().to_string();
            }
        }
    }

    if let Ok(out) = run_hidden_command(
        "powercfg.exe",
        &[
            "/query",
            "SCHEME_CURRENT",
            "SUB_PROCESSOR",
            "PROCTHROTTLEMAX",
        ],
    ) {
        let hex_values: Vec<u32> = out
            .lines()
            .filter_map(|line| {
                let rhs = line.split("0x").nth(1)?;
                let clean: String = rhs.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                u32::from_str_radix(&clean, 16).ok()
            })
            .collect();
        // powercfg always ends with [..., Current AC Index, Current DC Index]
        if hex_values.len() >= 2 {
            info.cpu_max_pct = Some(hex_values[hex_values.len() - 2]);
        }
    }

    info
}

fn probe_rebar_info() -> RebarInfo {
    // 1. NVIDIA GPUs: `nvidia-smi -q` reports exact BAR1 aperture size (e.g. 256 MiB vs 8192 MiB)
    if let Ok(out) = run_hidden_command("nvidia-smi.exe", &["-q"]) {
        let mut in_bar1 = false;
        for line in out.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("BAR1 Memory Usage") {
                in_bar1 = true;
                continue;
            }
            if in_bar1 && trimmed.starts_with("Total") {
                if let Some(rhs) = trimmed.split(':').nth(1) {
                    let digits: String = rhs.chars().filter(|c| c.is_ascii_digit()).collect();
                    if let Ok(mib) = digits.parse::<u64>() {
                        return RebarInfo {
                            bar1_total_mib: Some(mib),
                            source: "nvidia-smi BAR1",
                        };
                    }
                }
                break;
            }
        }
    }

    // 2. AMD / Intel fallback via Display class driver registry keys
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let class_root =
        r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    if let Ok(root_key) = hklm.open_subkey_with_flags(class_root, KEY_READ) {
        for sub in root_key.enum_keys().flatten() {
            if sub.len() != 4 || !sub.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(gpu_key) = root_key.open_subkey_with_flags(&sub, KEY_READ) {
                let rebar_mode: Option<u32> = gpu_key
                    .get_value("KMD_RebarControlSupport")
                    .ok()
                    .or_else(|| gpu_key.get_value("EnableLargeBar").ok());
                if let Some(flag) = rebar_mode {
                    return RebarInfo {
                        bar1_total_mib: Some(if flag != 0 { 8192 } else { 256 }),
                        source: "Display driver registry",
                    };
                }
            }
        }
    }

    RebarInfo::default()
}

fn probe_ntfs_trim_disabled() -> Option<u32> {
    let out =
        run_hidden_command("fsutil.exe", &["behavior", "query", "DisableDeleteNotify"]).ok()?;
    for line in out.lines() {
        let lower = line.to_lowercase();
        if lower.contains("ntfs") || lower.contains("disabledeletenotify") {
            if let Some(rhs) = line.split('=').nth(1) {
                let first_tok = rhs.split_whitespace().next()?;
                if let Ok(val) = first_tok.parse::<u32>() {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn probe_forced_hpet() -> bool {
    let Ok(out) = run_hidden_command("bcdedit.exe", &["/enum", "{current}"]) else {
        return false;
    };
    parse_bcdedit_useplatformclock(&out)
}

fn parse_bcdedit_useplatformclock(output: &str) -> bool {
    for line in output.lines() {
        let lower = line.to_lowercase();
        if lower.contains("useplatformclock") {
            let val = lower.split_whitespace().nth(1).unwrap_or_default();
            return matches!(val, "yes" | "true" | "sí" | "si" | "1");
        }
    }
    false
}

fn apply_mouse_params_live(t1: i32, t2: i32, speed: i32) {
    let _ = native_win32::apply_mouse_params_native(t1, t2, speed);
}

fn nvapi_drs_get_dword(setting_id: u32) -> Result<Option<u32>, AppError> {
    native_win32::nvapi_get_dword_native(setting_id).map_err(AppError::Io)
}

fn nvapi_drs_set_dword(setting_id: u32, value: Option<u32>) -> Result<(), AppError> {
    native_win32::nvapi_set_dword_native(setting_id, value).map_err(AppError::Io)
}

// =============================================================================
// HELPERS & ROLLBACK PERSISTENCE
// =============================================================================

fn select_primary_discrete_gpu(gpus: &[GpuInfo]) -> Option<&GpuInfo> {
    gpus.iter()
        .find(|g| {
            let n = g.name.to_lowercase();
            n.contains("nvidia")
                || n.contains("geforce")
                || n.contains("rtx")
                || n.contains("gtx")
                || n.contains("radeon rx")
                || n.contains("intel arc")
        })
        .or_else(|| gpus.first())
}

fn rollback_store_path() -> Result<PathBuf, AppError> {
    let appdata = std::env::var("APPDATA")
        .map_err(|_| AppError::Io("APPDATA environment variable was not found.".to_string()))?;
    Ok(PathBuf::from(appdata)
        .join("GhostSweep")
        .join("audit_rollback.json"))
}

fn load_rollback_store() -> RollbackStore {
    let Ok(path) = rollback_store_path() else {
        return RollbackStore::default();
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return RollbackStore::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_rollback_store(store: &RollbackStore) -> Result<(), AppError> {
    let path = rollback_store_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(store)
        .map_err(|e| AppError::Io(format!("Failed to serialize rollback store: {e}")))?;
    fs::write(path, json)?;
    Ok(())
}

fn run_hidden_command(program: &str, args: &[&str]) -> Result<String, AppError> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| AppError::Io(format!("Failed to execute {program}: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("Unknown error")
                .trim()
                .to_string()
        };
        return Err(AppError::Io(format!(
            "{program} exited with error: {detail}"
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn run_hidden_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, AppError> {
    // Redirect stdout/stderr to temporary files instead of anonymous pipes:
    // Windows `dism.exe` spawns long-lived child hosts (`DismHost.exe` / `TiWorker.exe`)
    // that inherit pipe write handles and block `read_to_end()` indefinitely even after `dism.exe` exits.
    let stamp = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let pid = std::process::id();
    let tmp_dir = std::env::temp_dir();
    let stdout_path = tmp_dir.join(format!("gs_cmd_out_{pid}_{stamp}.log"));
    let stderr_path = tmp_dir.join(format!("gs_cmd_err_{pid}_{stamp}.log"));

    let stdout_file = fs::File::create(&stdout_path)?;
    let stderr_file = fs::File::create(&stderr_path)?;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| {
            let _ = fs::remove_file(&stdout_path);
            let _ = fs::remove_file(&stderr_path);
            AppError::Io(format!("Failed to launch {program}: {e}"))
        })?;

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = fs::remove_file(&stdout_path);
                    let _ = fs::remove_file(&stderr_path);
                    return Err(AppError::Io(format!(
                        "{program} timed out after {}s (Windows Update / TrustedInstaller may be busy in the background — try again shortly or after a reboot).",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(120));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = fs::remove_file(&stdout_path);
                let _ = fs::remove_file(&stderr_path);
                return Err(AppError::Io(format!("Failed waiting for {program}: {e}")));
            }
        }
    };

    let stdout_bytes = fs::read(&stdout_path).unwrap_or_default();
    let stderr_bytes = fs::read(&stderr_path).unwrap_or_default();
    let _ = fs::remove_file(&stdout_path);
    let _ = fs::remove_file(&stderr_path);

    let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).to_string();

    if !status.success() {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("Unknown error")
                .trim()
                .to_string()
        };
        return Err(AppError::Io(format!(
            "{program} exited with error: {detail}"
        )));
    }

    Ok(stdout)
}

fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey_with_flags(subkey, KEY_READ).ok()?;
    key.get_value::<u32, _>(value_name).ok()
}

fn read_hkcu_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey_with_flags(subkey, KEY_READ).ok()?;
    key.get_value::<u32, _>(value_name).ok()
}

fn read_hkcu_string(subkey: &str, value_name: &str) -> Option<String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey_with_flags(subkey, KEY_READ).ok()?;
    key.get_value::<String, _>(value_name).ok()
}

fn write_hklm_dword(subkey: &str, value_name: &str, val: u32) -> Result<(), AppError> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (key, _) = hklm.create_subkey_with_flags(subkey, KEY_WRITE)?;
    key.set_value(value_name, &val)?;
    Ok(())
}

fn write_hkcu_dword(subkey: &str, value_name: &str, val: u32) -> Result<(), AppError> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey_with_flags(subkey, KEY_WRITE)?;
    key.set_value(value_name, &val)?;
    Ok(())
}

fn write_hklm_string(subkey: &str, value_name: &str, val: &str) -> Result<(), AppError> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (key, _) = hklm.create_subkey_with_flags(subkey, KEY_WRITE)?;
    key.set_value(value_name, &val)?;
    Ok(())
}

fn write_hkcu_string(subkey: &str, value_name: &str, val: &str) -> Result<(), AppError> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey_with_flags(subkey, KEY_WRITE)?;
    key.set_value(value_name, &val)?;
    Ok(())
}

fn delete_reg_value(hive: winreg::HKEY, subkey: &str, value_name: &str) -> Result<(), AppError> {
    let root = RegKey::predef(hive);
    if let Ok(key) = root.open_subkey_with_flags(subkey, KEY_SET_VALUE) {
        let _ = key.delete_value(value_name);
    }
    Ok(())
}

pub fn parse_semicolon_kv(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for part in raw.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

pub fn upsert_semicolon_kv(raw: &str, target_key: &str, target_val: &str) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut replaced = false;

    for part in raw.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            if key.eq_ignore_ascii_case(target_key) {
                pairs.push((target_key.to_string(), target_val.to_string()));
                replaced = true;
            } else {
                pairs.push((key.to_string(), v.trim().to_string()));
            }
        }
    }

    if !replaced {
        pairs.push((target_key.to_string(), target_val.to_string()));
    }

    let mut out = String::new();
    for (k, v) in pairs {
        out.push_str(&k);
        out.push('=');
        out.push_str(&v);
        out.push(';');
    }
    out
}

fn extract_guid(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '-');
        if clean.len() == 36 && clean.chars().filter(|&c| c == '-').count() == 4 {
            return Some(clean.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_existing_directx_global_settings_when_upserting() {
        let existing = "VRROptimizeEnable=1;AutoHDREnable=0;";
        let updated = upsert_semicolon_kv(existing, "SwapEffectUpgradeEnable", "1");
        let parsed = parse_semicolon_kv(&updated);
        assert_eq!(
            parsed.get("VRROptimizeEnable").map(String::as_str),
            Some("1")
        );
        assert_eq!(parsed.get("AutoHDREnable").map(String::as_str), Some("0"));
        assert_eq!(
            parsed.get("SwapEffectUpgradeEnable").map(String::as_str),
            Some("1")
        );

        let overwritten = upsert_semicolon_kv(&updated, "VRROptimizeEnable", "0");
        let parsed2 = parse_semicolon_kv(&overwritten);
        assert_eq!(
            parsed2.get("VRROptimizeEnable").map(String::as_str),
            Some("0")
        );
        assert_eq!(
            parsed2.get("SwapEffectUpgradeEnable").map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn extracts_power_scheme_guid_cleanly() {
        let sample = "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)";
        assert_eq!(
            extract_guid(sample).as_deref(),
            Some("381b4222-f694-41f0-9685-ff5bb260df2e")
        );
    }

    #[test]
    fn parses_english_and_spanish_dism_analyzecomponentstore_outputs() {
        let en_yes = r"
Windows Explorer Reported Size of Component Store : 7.40 GB
Actual Size of Component Store : 7.12 GB
    Shared with Windows : 5.20 GB
    Backups and Disabled Features : 1.85 GB
    Cache and Temporary Data : 72.10 MB
Date of Last Cleanup : 2026-06-10
Number of Reclaimable Packages : 3
Component Store Cleanup Recommended : Yes
";
        let res_yes = parse_dism_analysis_output(en_yes);
        assert!(res_yes.cleanup_recommended);
        assert_eq!(res_yes.reclaimable_packages, 3);
        assert_eq!(res_yes.actual_size, "7.12 GB");
        assert_eq!(res_yes.backups_size, "1.85 GB");
        assert_eq!(res_yes.updated_check.status, AuditStatus::NeedsAttention);
        assert_eq!(
            res_yes.updated_check.action_kind,
            AuditActionKind::RunDismCleanup
        );

        let es_no = r"
Tamaño real del almacén de componentes : 6.10 GB
    Copias de seguridad y características deshabilitadas : 120.00 MB
    Caché y datos temporales : 5.00 MB
Fecha de última limpieza : 2026-12-01
Número de paquetes recuperables : 0
Se recomienda limpiar el almacén de componentes : No
";
        let res_no = parse_dism_analysis_output(es_no);
        assert!(!res_no.cleanup_recommended);
        assert_eq!(res_no.reclaimable_packages, 0);
        assert_eq!(res_no.updated_check.status, AuditStatus::Optimal);
        assert_eq!(res_no.updated_check.action_kind, AuditActionKind::None);
    }

    #[test]
    fn detects_forced_hpet_bcdedit_entries() {
        let forced = "identifier              {current}\nuseplatformclock        Yes\n";
        let forced_es = "identificador           {current}\nuseplatformclock        Sí\n";
        let default_tsc = "identifier              {current}\nbootmenupolicy          Standard\n";
        let explicitly_no = "useplatformclock        No\n";
        assert!(parse_bcdedit_useplatformclock(forced));
        assert!(parse_bcdedit_useplatformclock(forced_es));
        assert!(!parse_bcdedit_useplatformclock(default_tsc));
        assert!(!parse_bcdedit_useplatformclock(explicitly_no));
    }

    #[test]
    fn evaluates_nvidia_shader_cache_size_states() {
        let rb = RollbackStore::default();

        let default_drs = NvidiaDrsInfo {
            available: true,
            shader_cache_size: None,
            power_management_mode: None,
        };
        let chk_def = eval_nvidia_shader_cache(&default_drs, &rb);
        assert_eq!(chk_def.status, AuditStatus::NeedsAttention);
        assert_eq!(chk_def.action_kind, AuditActionKind::AutoFix);
        assert_eq!(chk_def.current_value, "Driver Default (~4 GB)");

        let disabled_drs = NvidiaDrsInfo {
            available: true,
            shader_cache_size: Some(0),
            power_management_mode: None,
        };
        let chk_dis = eval_nvidia_shader_cache(&disabled_drs, &rb);
        assert_eq!(chk_dis.status, AuditStatus::NeedsAttention);
        assert_eq!(chk_dis.impact, AuditImpact::High);
        assert_eq!(chk_dis.current_value, "Disabled");

        let ten_gb_drs = NvidiaDrsInfo {
            available: true,
            shader_cache_size: Some(NVDRS_SHADER_CACHE_10GB_MB),
            power_management_mode: None,
        };
        let chk_10 = eval_nvidia_shader_cache(&ten_gb_drs, &rb);
        assert_eq!(chk_10.status, AuditStatus::Optimal);
        assert_eq!(chk_10.action_kind, AuditActionKind::None);
        assert_eq!(chk_10.current_value, "10 GB");

        let unlimited_drs = NvidiaDrsInfo {
            available: true,
            shader_cache_size: Some(u32::MAX),
            power_management_mode: None,
        };
        let chk_unl = eval_nvidia_shader_cache(&unlimited_drs, &rb);
        assert_eq!(chk_unl.status, AuditStatus::Optimal);
        assert_eq!(chk_unl.current_value, "Unlimited");
    }

    #[test]
    fn classifies_startup_bloat_while_protecting_security_and_drivers() {
        assert!(is_non_essential_startup_bloat(
            "EADM",
            r#""C:\Program Files\Electronic Arts\EA Desktop\EALauncher.exe" -silentOs"#
        ));
        assert!(is_non_essential_startup_bloat(
            "EpicGamesLauncher",
            r#""C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe""#
        ));
        assert!(is_non_essential_startup_bloat(
            "Spotify",
            r#""C:\Users\User\AppData\Roaming\Spotify\Spotify.exe" --autostart"#
        ));
        assert!(!is_non_essential_startup_bloat(
            "SecurityHealth",
            r"C:\WINDOWS\system32\SecurityHealthSystray.exe"
        ));
        assert!(!is_non_essential_startup_bloat(
            "Riot Vanguard",
            r#""C:\Program Files\Riot Vanguard\vgtray.exe""#
        ));
        assert!(!is_non_essential_startup_bloat(
            "LGHUB",
            r#""C:\Program Files\LGHUB\system_tray\lghub_system_tray.exe""#
        ));
    }

    #[test]
    fn evaluates_nvidia_global_power_mode_states() {
        let rb = RollbackStore::default();

        let default_drs = NvidiaDrsInfo {
            available: true,
            shader_cache_size: None,
            power_management_mode: None,
        };
        let chk_def = eval_nvidia_power_mode(&default_drs, &rb);
        assert_eq!(chk_def.status, AuditStatus::Optimal);
        assert_eq!(chk_def.current_value, "Normal (Driver Default)");

        let max_perf_drs = NvidiaDrsInfo {
            available: true,
            shader_cache_size: None,
            power_management_mode: Some(NVDRS_POWER_PREFER_MAX_PERF),
        };
        let chk_max = eval_nvidia_power_mode(&max_perf_drs, &rb);
        assert_eq!(chk_max.status, AuditStatus::NeedsAttention);
        assert_eq!(chk_max.action_kind, AuditActionKind::AutoFix);
        assert_eq!(chk_max.current_value, "Prefer Maximum Performance");
    }

    #[test]
    fn ignores_virtual_vpn_nics_and_selects_real_gigabit_ethernet() {
        let mut hw = HardwareSnapshot::default();
        // Virtual VPN adapter (ZeroTier / Radmin / Hamachi) appears FIRST at 100 Mbps
        hw.nics.push(NicInfo {
            name: "ZeroTier One [856127940cb35e9d]".to_string(),
            desc: Some("ZeroTier Virtual Port".to_string()),
            pnp_device_id: Some(r"ROOT\NET\0000".to_string()),
            speed_mbps: Some(100),
            link_speed: Some("100 Mbps".to_string()),
            media: Some("Ethernet 802.3".to_string()),
            ..Default::default()
        });
        // Real PCIe Ethernet adapter appears SECOND at 1 Gbps
        hw.nics.push(NicInfo {
            name: "Ethernet".to_string(),
            desc: Some("Realtek PCIe GbE Family Controller".to_string()),
            pnp_device_id: Some(r"PCI\VEN_10EC&DEV_8168\0001".to_string()),
            speed_mbps: Some(1000),
            link_speed: Some("1 Gbps".to_string()),
            media: Some("Ethernet 802.3".to_string()),
            ..Default::default()
        });

        let check = eval_ethernet_link_speed(&hw);
        assert_eq!(check.status, AuditStatus::Optimal);
        assert_eq!(check.current_value, "1 Gbps");
        assert_eq!(format_nic_link_speed(2500), "2.5 Gbps");

        // When a real physical NIC IS capped at 100 Mbps, guide to Windows Ethernet Settings (not BIOS!)
        let mut capped_hw = HardwareSnapshot::default();
        capped_hw.nics.push(NicInfo {
            name: "Ethernet".to_string(),
            desc: Some("Realtek PCIe GbE Family Controller".to_string()),
            pnp_device_id: Some(r"PCI\VEN_10EC&DEV_8168\0001".to_string()),
            speed_mbps: Some(100),
            link_speed: Some("100 Mbps".to_string()),
            media: Some("Ethernet 802.3".to_string()),
            ..Default::default()
        });
        let capped_check = eval_ethernet_link_speed(&capped_hw);
        assert_eq!(capped_check.status, AuditStatus::NeedsAttention);
        assert_eq!(capped_check.action_kind, AuditActionKind::OpenSettings);
        assert_eq!(
            capped_check.settings_uri.as_deref(),
            Some("ms-settings:network-ethernet")
        );
    }

    #[test]
    fn rejects_disallowed_windows_uris() {
        assert!(open_windows_uri("cmd.exe").is_err());
        assert!(open_windows_uri("https://evil.example").is_err());
    }

    #[test]
    fn parses_powershell_empty_object_and_scalar_arrays_cleanly() {
        let json = r#"{
            "displays": {"primary": true, "width": 2560, "height": 1440, "currentHz": 144, "maxHz": 144},
            "ram": {},
            "gpus": null,
            "drives": [{"deviceId": "C:", "sizeGb": 500.0, "freeGb": 120.0, "freePct": 24.0}],
            "nics": {},
            "pagefiles": {"name": "C:\\pagefile.sys", "allocatedBaseSize": 8192},
            "osBuild": "26100",
            "pcSystemType": 1,
            "autoPagefile": true,
            "vbsStatus": 0,
            "securityRunning": {}
        }"#;
        let parsed: Result<HardwareSnapshot, _> = serde_json::from_str(json);
        assert!(parsed.is_ok());
        if let Ok(hw) = parsed {
            assert_eq!(hw.displays.len(), 1);
            assert_eq!(hw.ram.len(), 0);
            assert_eq!(hw.gpus.len(), 0);
            assert_eq!(hw.drives.len(), 1);
            assert_eq!(hw.pagefiles.len(), 1);
            assert_eq!(hw.security_running.len(), 0);
        }
    }
}
