//! Native Rust Crash & Instability Decoder.
//!
//! Reads Windows Event Logs (`System` and `Application`) in read-only mode via native
//! `wevtapi.dll` (`EvtQuery`/`EvtNext`/`EvtRender`) plus `C:\Windows\Minidump\*.dmp`
//! metadata, and translates BSOD BugChecks, WHEA CPU/RAM hardware faults, GPU Driver
//! TDR resets, Kernel-Power 41 hard reboots, and Game/App crashes into clear human
//! diagnoses and actionable troubleshooting steps.
//!
//! 100% pure safe Rust (`#[deny(unsafe_code)]`), zero PowerShell, zero external tools.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use chrono::{DateTime, Duration, Utc};

use crate::models::{CrashCategory, CrashEvent, CrashReport, CrashSeverity, MinidumpInfo};
use crate::native_win32::query_event_log_xml_native;

const SYSTEM_WINDOW_DAYS: i64 = 60;
const APP_WINDOW_DAYS: i64 = 30;
const MAX_SYSTEM_EVENTS: usize = 120;
const MAX_APP_EVENTS: usize = 120;

/// Lightweight parsed representation of a Windows Event Log XML record.
#[derive(Debug, Default)]
struct ParsedEventXml {
    provider: String,
    event_id: u32,
    record_id: String,
    timestamp: String,
    named_data: HashMap<String, String>,
    positional_data: Vec<String>,
}

fn unescape_xml(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn extract_attr(xml: &str, tag_prefix: &str, attr_name: &str) -> Option<String> {
    let tag_start = xml.find(tag_prefix)?;
    let rest = &xml[tag_start..];
    let tag_end = rest.find('>')?;
    let tag_slice = &rest[..tag_end];

    for quote in ['\'', '"'] {
        let needle = format!("{attr_name}={quote}");
        if let Some(pos) = tag_slice.find(&needle) {
            let after = &tag_slice[pos + needle.len()..];
            if let Some(end) = after.find(quote) {
                return Some(unescape_xml(&after[..end]));
            }
        }
    }
    None
}

fn extract_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let after_open = &xml[start + open.len()..];
    let gt = after_open.find('>')?;
    let body = &after_open[gt + 1..];
    let close = format!("</{tag}>");
    let end = body.find(&close)?;
    Some(unescape_xml(body[..end].trim()))
}

fn parse_event_xml(xml: &str) -> Option<ParsedEventXml> {
    let provider = extract_attr(xml, "<Provider", "Name")?;
    let event_id: u32 = extract_tag_text(xml, "EventID")?.parse().ok()?;
    let record_id = extract_tag_text(xml, "EventRecordID").unwrap_or_default();
    let timestamp =
        extract_attr(xml, "<TimeCreated", "SystemTime").unwrap_or_else(|| Utc::now().to_rfc3339());

    let mut named_data = HashMap::new();
    let mut positional_data = Vec::new();

    if let Some(ed_start) = xml.find("<EventData") {
        let ed_slice = &xml[ed_start..];
        let ed_end = ed_slice.find("</EventData>").unwrap_or(ed_slice.len());
        let mut cursor = &ed_slice[..ed_end];

        while let Some(d_start) = cursor.find("<Data") {
            let after = &cursor[d_start..];
            let Some(gt) = after.find('>') else {
                break;
            };
            let header = &after[..gt];
            // Self-closing `<Data .../>`
            if header.ends_with('/') {
                cursor = &after[gt + 1..];
                continue;
            }
            let body_rest = &after[gt + 1..];
            let Some(close_pos) = body_rest.find("</Data>") else {
                break;
            };
            let val = unescape_xml(body_rest[..close_pos].trim());

            // Skip giant hex RawData blobs (2 KB+ CPER dumps) to keep memory minimal
            let name_attr = extract_attr(&format!("{header}>"), "<Data", "Name");
            if let Some(name) = name_attr {
                if name != "RawData" {
                    named_data.insert(name, val.clone());
                }
            }
            if val.len() <= 512 {
                positional_data.push(val);
            }

            cursor = &body_rest[close_pos + "</Data>".len()..];
        }
    }

    Some(ParsedEventXml {
        provider,
        event_id,
        record_id,
        timestamp,
        named_data,
        positional_data,
    })
}

fn parse_timestamp_utc(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn normalize_hex_code(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    if trimmed.is_empty() {
        return raw.trim().to_string();
    }
    if let Ok(n) = u32::from_str_radix(trimmed, 16) {
        format!("0x{n:08X}")
    } else if let Ok(n) = raw.trim().parse::<u32>() {
        format!("0x{n:08X}")
    } else {
        format!("0x{}", trimmed.to_ascii_uppercase())
    }
}

/// Decodes the most important Windows BSOD BugCheck codes into human names, causes & fixes.
pub fn decode_bugcheck_code(
    code_hex: &str,
) -> (
    &'static str,
    &'static str,
    Vec<&'static str>,
    Vec<&'static str>,
) {
    let norm = normalize_hex_code(code_hex);
    match norm.as_str() {
        "0x00000116" => (
            "VIDEO_TDR_FAILURE",
            "The GPU driver failed to reset in time and crashed Windows (Blue Screen).",
            vec![
                "Unstable GPU overclock or undervolt.",
                "Corrupted NVIDIA/AMD/Intel display driver.",
                "Overheating GPU, loose PCIe power cable, or failing VRAM.",
            ],
            vec![
                "Reset any GPU overclock/undervolt (MSI Afterburner / Adrenalin) to stock.",
                "Perform a clean GPU driver reinstall using DDU (Display Driver Uninstaller).",
                "Check GPU temperatures and PCIe power cables.",
            ],
        ),
        "0x00000124" => (
            "WHEA_UNCORRECTABLE_ERROR",
            "Fatal CPU, cache, memory controller, or PCIe hardware error triggered a Blue Screen.",
            vec![
                "Too aggressive AMD Curve Optimizer / PBO undervolt or Intel Vcore undervolt.",
                "Unstable RAM XMP/EXPO profile or Infinity Fabric (FCLK) clock.",
                "Outdated motherboard BIOS / AGESA or overheating CPU.",
            ],
            vec![
                "Reduce negative Curve Optimizer / undervolt offsets or restore CPU voltage to Auto.",
                "Update motherboard BIOS and chipset drivers.",
                "Test RAM stability with MemTest86 / TestMem5 and CPU with OCCT.",
            ],
        ),
        "0x0000001A" => (
            "MEMORY_MANAGEMENT",
            "Severe memory management error — almost always linked to unstable RAM or bad storage paging.",
            vec![
                "Unstable RAM XMP/EXPO timings or faulty RAM stick.",
                "Corrupted Windows system files or failing SSD.",
            ],
            vec![
                "Run Windows Memory Diagnostic or TestMem5 / MemTest86 to test each RAM stick.",
                "Verify RAM sticks are in the motherboard's recommended A2/B2 slots and BIOS is updated.",
                "Run `sfc /scannow` from an elevated terminal to repair system files.",
            ],
        ),
        "0x00000133" => (
            "DPC_WATCHDOG_VIOLATION",
            "A kernel driver hung at high priority for too long and froze Windows.",
            vec![
                "Outdated NVMe SSD firmware, Wi-Fi/Ethernet driver, or GPU driver.",
                "Conflict between RGB/monitoring utilities or kernel anti-cheat.",
            ],
            vec![
                "Update GPU, network, chipset, and NVMe SSD firmware/drivers.",
                "Check if the crash happens right after opening RGB or hardware monitoring software.",
            ],
        ),
        "0x00000050" => (
            "PAGE_FAULT_IN_NONPAGED_AREA",
            "A driver or kernel process referenced invalid memory.",
            vec![
                "Unstable RAM / XMP profile or faulty memory module.",
                "Buggy third-party kernel driver (anti-cheat, antivirus, or GPU driver).",
            ],
            vec![
                "Test RAM stability (disable XMP temporarily to see if crashes stop).",
                "Update GPU, chipset, and anti-cheat drivers.",
            ],
        ),
        "0x0000003B" => (
            "SYSTEM_SERVICE_EXCEPTION",
            "An unhandled exception occurred while transitioning from user code to a Windows kernel driver.",
            vec![
                "Corrupted GPU or audio driver.",
                "Overlay/capture hook or outdated kernel anti-cheat.",
            ],
            vec![
                "Clean-reinstall GPU drivers with DDU and update Windows.",
                "Disable game overlays temporarily to isolate the culprit.",
            ],
        ),
        "0x000000D1" => (
            "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
            "A kernel-mode driver attempted to access pageable memory at too high an IRQL.",
            vec![
                "Faulty network (Realtek/Intel/Killer), audio, USB, or anti-cheat driver.",
                "Unstable RAM timings corrupting driver memory.",
            ],
            vec![
                "Update motherboard LAN/Wi-Fi, chipset, and audio drivers.",
                "Verify RAM stability if multiple different drivers crash.",
            ],
        ),
        "0x0000000A" => (
            "IRQL_NOT_LESS_OR_EQUAL",
            "Windows kernel or a driver accessed an invalid memory address at high interrupt level.",
            vec![
                "Unstable RAM overclock / XMP or CPU undervolt.",
                "Incompatible or outdated hardware driver.",
            ],
            vec![
                "Test RAM stability and ensure motherboard BIOS is up to date.",
                "Update chipset, GPU, and network drivers.",
            ],
        ),
        "0x00000101" => (
            "CLOCK_WATCHDOG_TIMEOUT",
            "A CPU core stopped responding to clock interrupts — classic CPU voltage instability.",
            vec![
                "Insufficient CPU core voltage (Vcore) or aggressive undervolt / overclock.",
                "Outdated BIOS microcode.",
            ],
            vec![
                "Increase CPU voltage slightly or revert CPU overclock / undervolt to stock.",
                "Update motherboard BIOS to the latest microcode/AGESA release.",
            ],
        ),
        "0x0000009F" => (
            "DRIVER_POWER_STATE_FAILURE",
            "A driver failed to complete a sleep, wake, or power transition in time.",
            vec![
                "Outdated GPU, USB hub, Bluetooth, or NVMe power-management driver.",
                "Windows Fast Startup leaving a driver in a broken power state.",
            ],
            vec![
                "Disable Windows Fast Startup (can be toggled in GhostSweep System Audit).",
                "Update GPU, chipset, and USB/Bluetooth drivers.",
            ],
        ),
        "0x00000139" => (
            "KERNEL_SECURITY_CHECK_FAILURE",
            "Windows kernel detected corruption of a critical security data structure.",
            vec![
                "Unstable RAM or corrupted Windows system files.",
                "Outdated kernel driver or anti-cheat conflict.",
            ],
            vec![
                "Test RAM stability and update kernel drivers / anti-cheat.",
                "Run `sfc /scannow` to verify Windows system integrity.",
            ],
        ),
        "0x000000EF" => (
            "CRITICAL_PROCESS_DIED",
            "A critical Windows OS process terminated unexpectedly.",
            vec![
                "SSD disconnect / NVMe dropout or corrupted system files.",
                "Aggressive registry/service tweaks or failing boot drive.",
            ],
            vec![
                "Check SSD health (SMART) and reseat the M.2/SATA drive if it repeats.",
                "Run `sfc /scannow` and `dism /online /cleanup-image /restorehealth`.",
            ],
        ),
        "0x0000010E" | "0x00000119" => (
            "VIDEO_MEMORY_OR_SCHEDULER_ERROR",
            "Windows DirectX graphics kernel detected a fatal video memory or GPU scheduler fault.",
            vec![
                "Corrupted GPU driver or unstable VRAM overclock.",
                "Faulty GPU memory or power delivery.",
            ],
            vec![
                "Clean-reinstall GPU drivers using DDU.",
                "Remove any GPU/VRAM overclock and monitor VRAM temperatures.",
            ],
        ),
        "0x00000154" | "0x0000007A" => (
            "UNEXPECTED_STORE_EXCEPTION",
            "Windows could not read memory pages back from the SSD/pagefile.",
            vec![
                "NVMe/SATA SSD overheating, loose cable, or failing storage controller.",
                "Outdated SSD firmware.",
            ],
            vec![
                "Check SSD temperature and SMART health immediately.",
                "Update SSD firmware and reseat the M.2 or SATA connection.",
            ],
        ),
        _ => (
            "BUGCHECK_BSOD",
            "Windows encountered a fatal kernel stop error (Blue Screen) and restarted to protect your data.",
            vec![
                "Incompatible or corrupted hardware driver (GPU, chipset, network, or anti-cheat).",
                "CPU/RAM overclock or undervolt instability.",
            ],
            vec![
                "Update GPU, chipset, and motherboard BIOS drivers.",
                "If it repeats, test RAM stability and reset CPU/GPU overclocks to stock.",
            ],
        ),
    }
}

/// Decodes common Windows NTSTATUS / DirectX exception codes from Application Error (Event 1000).
pub fn decode_exception_code(code_hex: &str) -> (&'static str, &'static str) {
    let norm = normalize_hex_code(code_hex);
    match norm.as_str() {
        "0xC0000005" => (
            "ACCESS_VIOLATION",
            "The application tried to read or write invalid memory (bug in the app, mod conflict, or unstable RAM/GPU driver).",
        ),
        "0xC0000374" => (
            "STATUS_HEAP_CORRUPTION",
            "Memory heap corruption inside the application (usually an app bug, buggy plugin/codec, or unstable RAM).",
        ),
        "0xC0000409" => (
            "STACK_BUFFER_OVERRUN",
            "Fast-fail security crash triggered by stack corruption or a failed internal assertion.",
        ),
        "0xC00000FD" => (
            "STACK_OVERFLOW",
            "The application ran out of call-stack memory (infinite recursion or corrupted game/app files).",
        ),
        "0x887A0006" => (
            "DXGI_ERROR_DEVICE_HUNG",
            "DirectX GPU hang — the graphics card stopped responding while rendering this app/game.",
        ),
        "0x887A0005" => (
            "DXGI_ERROR_DEVICE_REMOVED",
            "The GPU driver reset or disconnected while this game/app was running.",
        ),
        "0xE0434352" => (
            "CLR_DOTNET_EXCEPTION",
            "Unhandled .NET application exception (missing dependency, corrupted config, or app bug).",
        ),
        "0xC000001D" => (
            "ILLEGAL_INSTRUCTION",
            "The CPU encountered an invalid instruction (corrupted executable or missing AVX/CPU feature).",
        ),
        "0xC0000094" => (
            "INTEGER_DIVIDE_BY_ZERO",
            "The application attempted to divide by zero (software bug).",
        ),
        "0x80000003" => (
            "STATUS_BREAKPOINT",
            "The application hit a fatal internal assertion / crash breakpoint (often out-of-memory or renderer assert).",
        ),
        _ => (
            "APPLICATION_EXCEPTION",
            "The application terminated unexpectedly due to an unhandled runtime error.",
        ),
    }
}

fn decode_whea_event(ev: &ParsedEventXml) -> CrashEvent {
    let apic_id = ev.named_data.get("ApicId").cloned();
    let mca_bank = ev.named_data.get("MCABank").cloned();
    let mci_stat = ev.named_data.get("MciStat").cloned();
    let error_type = ev.named_data.get("ErrorType").cloned();

    let is_cache_hierarchy = error_type.as_deref() == Some("9")
        || mci_stat
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().ends_with("0108"));

    let core_hint = apic_id
        .as_deref()
        .and_then(|s| s.parse::<u32>().ok())
        .map(|id| format!("APIC ID {id} (Core ~{})", id / 2));

    let is_fatal = ev.event_id == 18 || ev.event_id == 46;
    let title = if is_cache_hierarchy {
        match &apic_id {
            Some(id) => format!("WHEA Cache Hierarchy Error (APIC ID {id})"),
            None => "WHEA Cache Hierarchy Error".to_string(),
        }
    } else if ev.event_id == 19 {
        match &apic_id {
            Some(id) => format!("WHEA Corrected Hardware Error (APIC ID {id})"),
            None => "WHEA Corrected Hardware Error".to_string(),
        }
    } else {
        format!("WHEA Hardware Fault (Event {})", ev.event_id)
    };

    let culprit = match (&core_hint, &mca_bank) {
        (Some(core), Some(bank)) => format!("CPU {core} · MCA Bank {bank}"),
        (Some(core), None) => format!("CPU {core}"),
        _ => "CPU / Memory / PCIe Hardware".to_string(),
    };

    let mut tech = Vec::new();
    if let Some(ref id) = apic_id {
        tech.push(format!("Processor APIC ID: {id}"));
    }
    if let Some(ref bank) = mca_bank {
        tech.push(format!("MCA Bank: {bank}"));
    }
    if let Some(ref stat) = mci_stat {
        tech.push(format!("MCi_STATUS: {stat}"));
    }
    if let Some(ref et) = error_type {
        tech.push(format!("WHEA ErrorType: {et}"));
    }

    let (summary, causes, steps) = if is_cache_hierarchy {
        (
            "Fatal CPU Cache Hierarchy / Bus Interconnect hardware error. Almost always caused by an aggressive CPU undervolt (AMD Curve Optimizer / PBO) or unstable CPU/RAM voltage."
                .to_string(),
            vec![
                "AMD Ryzen Curve Optimizer / PBO negative offset too aggressive on this specific core."
                    .to_string(),
                "Insufficient CPU Vcore or unstable Infinity Fabric (FCLK) / XMP / EXPO memory."
                    .to_string(),
                "Outdated motherboard BIOS / AGESA microcode.".to_string(),
            ],
            vec![
                "If using AMD PBO / Curve Optimizer, reduce the negative offset on the affected core (e.g. -25 -> -15) or set Curve Optimizer back to Auto."
                    .to_string(),
                "Update your motherboard BIOS (latest AGESA/microcode) and Chipset drivers."
                    .to_string(),
                "Stress-test per-core stability with CoreCycler or OCCT.".to_string(),
            ],
        )
    } else if ev.event_id == 19 {
        (
            "Corrected hardware error logged by WHEA (often unstable RAM/FCLK or PCIe link retraining before it turns into a full crash)."
                .to_string(),
            vec![
                "Slightly unstable RAM XMP/EXPO or Infinity Fabric (FCLK) clock.".to_string(),
                "Marginal PCIe Gen4/Gen5 signal integrity (riser cable or GPU slot).".to_string(),
            ],
            vec![
                "Verify RAM stability and BIOS version.".to_string(),
                "If using a GPU vertical riser cable, try setting PCIe slot to Gen4 in BIOS."
                    .to_string(),
            ],
        )
    } else {
        (
            "Hardware error reported directly by the CPU/motherboard via Windows WHEA-Logger."
                .to_string(),
            vec![
                "Unstable CPU undervolt/overclock or RAM XMP/EXPO.".to_string(),
                "Overheating hardware or outdated BIOS.".to_string(),
            ],
            vec![
                "Restore BIOS CPU/RAM voltage tweaks to stock to confirm stability.".to_string(),
                "Update motherboard BIOS and chipset drivers.".to_string(),
            ],
        )
    };

    CrashEvent {
        id: format!("whea:{}:{}", ev.event_id, ev.record_id),
        timestamp: ev.timestamp.clone(),
        category: CrashCategory::Whea,
        severity: if is_fatal {
            CrashSeverity::Critical
        } else {
            CrashSeverity::Warning
        },
        title,
        culprit,
        stop_code: mci_stat,
        stop_code_name: Some(if is_cache_hierarchy {
            "Cache Hierarchy / Bus Error".to_string()
        } else {
            format!("WHEA Event {}", ev.event_id)
        }),
        provider: ev.provider.clone(),
        event_id: Some(ev.event_id),
        occurrences: 1,
        summary,
        likely_causes: causes,
        steps,
        technical_details: tech,
        related_path: None,
    }
}

fn decode_gpu_tdr_event(ev: &ParsedEventXml) -> CrashEvent {
    let driver_name = if ev.provider.eq_ignore_ascii_case("Display") {
        ev.positional_data
            .first()
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "GPU Display Driver".to_string())
    } else {
        ev.provider.clone()
    };

    let mut tech = vec![format!("Driver: {driver_name}")];
    if let Some(extra) = ev.positional_data.get(1).filter(|s| !s.is_empty()) {
        tech.push(format!("Detail: {extra}"));
    }

    CrashEvent {
        id: format!("tdr:{}:{}", ev.event_id, ev.record_id),
        timestamp: ev.timestamp.clone(),
        category: CrashCategory::GpuTdr,
        severity: CrashSeverity::Critical,
        title: format!("GPU Driver Reset / TDR ({driver_name})"),
        culprit: driver_name,
        stop_code: Some(format!("Event {}", ev.event_id)),
        stop_code_name: Some("Timeout Detection & Recovery".to_string()),
        provider: ev.provider.clone(),
        event_id: Some(ev.event_id),
        occurrences: 1,
        summary: "Your graphics driver stopped responding and Windows reset the GPU (often causes a black screen flash or immediate game crash)."
            .to_string(),
        likely_causes: vec![
            "Unstable GPU core/VRAM overclock or undervolt.".to_string(),
            "Corrupted graphics driver installation or shader cache.".to_string(),
            "GPU power transient spike, loose PCIe cable, or overheating.".to_string(),
        ],
        steps: vec![
            "Reset GPU clocks/undervolt to stock in MSI Afterburner or AMD Adrenalin.".to_string(),
            "Do a clean GPU driver reinstall using DDU (Display Driver Uninstaller) in Safe Mode."
                .to_string(),
            "Verify GPU power cables are using separate PCIe rails from your PSU.".to_string(),
        ],
        technical_details: tech,
        related_path: None,
    }
}

fn decode_bsod_event(ev: &ParsedEventXml) -> CrashEvent {
    let raw_param = ev
        .named_data
        .get("param1")
        .or_else(|| ev.positional_data.first())
        .cloned()
        .unwrap_or_default();
    let code_token = raw_param.split_whitespace().next().unwrap_or("0x00000000");
    let stop_hex = normalize_hex_code(code_token);
    let dump_path = ev
        .named_data
        .get("param2")
        .or_else(|| ev.positional_data.get(1))
        .cloned()
        .filter(|s| s.to_ascii_lowercase().ends_with(".dmp"));

    let (code_name, summary, causes, steps) = decode_bugcheck_code(&stop_hex);

    let mut tech = vec![format!("BugCheck: {raw_param}")];
    if let Some(ref dp) = dump_path {
        tech.push(format!("Crash Dump: {dp}"));
    }

    CrashEvent {
        id: format!("bsod:{}:{}", ev.event_id, ev.record_id),
        timestamp: ev.timestamp.clone(),
        category: CrashCategory::Bsod,
        severity: CrashSeverity::Critical,
        title: format!("BSOD: {code_name}"),
        culprit: format!("Windows Kernel ({stop_hex})"),
        stop_code: Some(stop_hex),
        stop_code_name: Some(code_name.to_string()),
        provider: ev.provider.clone(),
        event_id: Some(ev.event_id),
        occurrences: 1,
        summary: summary.to_string(),
        likely_causes: causes.into_iter().map(String::from).collect(),
        steps: steps.into_iter().map(String::from).collect(),
        technical_details: tech,
        related_path: dump_path,
    }
}

fn decode_kernel_power_event(ev: &ParsedEventXml) -> CrashEvent {
    let bc_raw = ev
        .named_data
        .get("BugcheckCode")
        .cloned()
        .unwrap_or_else(|| "0".to_string());
    let bc_num: u32 = bc_raw.parse().unwrap_or(0);
    let long_power_btn = ev
        .named_data
        .get("LongPowerButtonPressDetected")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    if bc_num != 0 {
        let stop_hex = format!("0x{bc_num:08X}");
        let (code_name, summary, causes, steps) = decode_bugcheck_code(&stop_hex);
        return CrashEvent {
            id: format!("kp41:{}:{}", ev.event_id, ev.record_id),
            timestamp: ev.timestamp.clone(),
            category: CrashCategory::Bsod,
            severity: CrashSeverity::Critical,
            title: format!("BSOD Reboot: {code_name}"),
            culprit: format!("Kernel-Power 41 ({stop_hex})"),
            stop_code: Some(stop_hex),
            stop_code_name: Some(code_name.to_string()),
            provider: ev.provider.clone(),
            event_id: Some(ev.event_id),
            occurrences: 1,
            summary: summary.to_string(),
            likely_causes: causes.into_iter().map(String::from).collect(),
            steps: steps.into_iter().map(String::from).collect(),
            technical_details: vec![format!(
                "Kernel-Power BugcheckCode: {bc_num} (0x{bc_num:X})"
            )],
            related_path: None,
        };
    }

    let (title, summary, severity) = if long_power_btn {
        (
            "Forced Shutdown (Power Button Held)".to_string(),
            "The PC was powered off manually by holding the physical power button (often after a full freeze)."
                .to_string(),
            CrashSeverity::Warning,
        )
    } else {
        (
            "Unexpected Reboot / Power Loss (Kernel-Power 41)".to_string(),
            "Windows restarted abruptly without a clean shutdown (BugcheckCode = 0). Check if a WHEA hardware error occurred at the exact same timestamp, or if the PSU/thermals tripped."
                .to_string(),
            CrashSeverity::Critical,
        )
    };

    CrashEvent {
        id: format!("kp41:{}:{}", ev.event_id, ev.record_id),
        timestamp: ev.timestamp.clone(),
        category: CrashCategory::PowerLoss,
        severity,
        title,
        culprit: "Power Supply / CPU Hardware Reset".to_string(),
        stop_code: Some("Event 41".to_string()),
        stop_code_name: Some("BugcheckCode 0 (Abrupt Reset)".to_string()),
        provider: ev.provider.clone(),
        event_id: Some(ev.event_id),
        occurrences: 1,
        summary,
        likely_causes: vec![
            "Instant CPU hardware reboot (check for a WHEA Event 18 right beside this timestamp)."
                .to_string(),
            "Power supply (PSU) transient over-current trip during heavy GPU load.".to_string(),
            "Thermal shutdown, wall power outage, or manual reset button.".to_string(),
        ],
        steps: vec![
            "Check if a WHEA Hardware Error appears within seconds of this event — if yes, fix the CPU/RAM voltage first."
                .to_string(),
            "Monitor CPU & GPU max temperatures under load (HWiNFO64).".to_string(),
            "Verify PSU wattage headroom and 24-pin / CPU / GPU power connectors.".to_string(),
        ],
        technical_details: vec![
            "BugcheckCode: 0 (no Blue Screen written)".to_string(),
            format!("LongPowerButtonPressDetected: {long_power_btn}"),
        ],
        related_path: None,
    }
}

fn decode_app_crash_event(ev: &ParsedEventXml) -> Option<CrashEvent> {
    if ev.event_id == 1002 {
        // Application Hang
        let app_name = ev
            .named_data
            .get("AppName")
            .or_else(|| ev.positional_data.first())
            .cloned()
            .filter(|s| !s.is_empty())?;
        let app_path = ev
            .named_data
            .get("AppPath")
            .or_else(|| ev.positional_data.get(5))
            .cloned()
            .filter(|s| !s.is_empty());

        return Some(CrashEvent {
            id: format!("hang:{}:{}", ev.event_id, ev.record_id),
            timestamp: ev.timestamp.clone(),
            category: CrashCategory::AppCrash,
            severity: CrashSeverity::Warning,
            title: format!("{app_name} Stopped Responding"),
            culprit: app_name.clone(),
            stop_code: Some("Event 1002".to_string()),
            stop_code_name: Some("Application Hang".to_string()),
            provider: ev.provider.clone(),
            event_id: Some(ev.event_id),
            occurrences: 1,
            summary: format!(
                "{app_name} froze and stopped responding to Windows (deadlock, GPU stall, or blocked I/O)."
            ),
            likely_causes: vec![
                "Game/app engine deadlock or overlay conflict (Discord/RTSS/NVIDIA overlay)."
                    .to_string(),
                "Slow/stalling disk read or corrupted app cache.".to_string(),
            ],
            steps: vec![
                "Verify integrity of game/app files and update to the latest patch.".to_string(),
                "Test disabling third-party overlays if hangs repeat.".to_string(),
            ],
            technical_details: vec![format!("Hung Application: {app_name}")],
            related_path: app_path,
        });
    }

    // Event 1000: Application Error
    let app_name = ev
        .named_data
        .get("AppName")
        .or_else(|| ev.positional_data.first())
        .cloned()
        .filter(|s| !s.is_empty())?;
    let module_name = ev
        .named_data
        .get("ModuleName")
        .or_else(|| ev.positional_data.get(3))
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    let exc_raw = ev
        .named_data
        .get("ExceptionCode")
        .or_else(|| ev.positional_data.get(6))
        .cloned()
        .unwrap_or_else(|| "0x00000000".to_string());
    let app_path = ev
        .named_data
        .get("AppPath")
        .or_else(|| ev.positional_data.get(10))
        .cloned()
        .filter(|s| !s.is_empty());
    let app_ver = ev
        .named_data
        .get("AppVersion")
        .or_else(|| ev.positional_data.get(1))
        .cloned();

    let stop_hex = normalize_hex_code(&exc_raw);
    let (exc_name, exc_summary) = decode_exception_code(&stop_hex);
    let mod_lower = module_name.to_ascii_lowercase();

    let is_gpu_module = mod_lower.contains("nvwgf2um")
        || mod_lower.contains("nvgpucomp")
        || mod_lower.contains("nvd3dum")
        || mod_lower.contains("aticfx")
        || mod_lower.contains("amdxc")
        || mod_lower.contains("d3d11")
        || mod_lower.contains("d3d12")
        || mod_lower.contains("dxgi")
        || mod_lower.contains("vulkan");

    let (category, severity, causes, steps) = if is_gpu_module
        || stop_hex == "0x887A0006"
        || stop_hex == "0x887A0005"
    {
        (
            CrashCategory::GpuTdr,
            CrashSeverity::Warning,
            vec![
                format!(
                    "Graphics/DirectX module '{module_name}' faulted while running {app_name}."
                ),
                "Unstable GPU overclock/undervolt, outdated driver, or overlay hook conflict."
                    .to_string(),
            ],
            vec![
                "Update or clean-reinstall GPU drivers (DDU) and clear shader cache.".to_string(),
                "Reset GPU overclock/undervolt and test without overlays.".to_string(),
            ],
        )
    } else {
        (
            CrashCategory::AppCrash,
            CrashSeverity::Warning,
            vec![
                format!("Faulting module '{module_name}' threw {exc_name} ({stop_hex})."),
                "Application bug, corrupted game/app files, incompatible mod/plugin, or unstable RAM."
                    .to_string(),
            ],
            vec![
                "Verify integrity of app/game files or reinstall the affected app.".to_string(),
                "If multiple unrelated apps crash with 0xC0000005 / 0xC0000374, test RAM stability."
                    .to_string(),
            ],
        )
    };

    let mut tech = vec![
        format!("Application: {app_name}"),
        format!("Faulting Module: {module_name}"),
        format!("Exception Code: {stop_hex} ({exc_name})"),
    ];
    if let Some(ver) = app_ver.filter(|v| !v.is_empty()) {
        tech.push(format!("App Version: {ver}"));
    }

    Some(CrashEvent {
        id: format!("app:{}:{}", ev.event_id, ev.record_id),
        timestamp: ev.timestamp.clone(),
        category,
        severity,
        title: format!("{app_name} Crashed"),
        culprit: format!("{module_name} ({exc_name})"),
        stop_code: Some(stop_hex),
        stop_code_name: Some(exc_name.to_string()),
        provider: ev.provider.clone(),
        event_id: Some(ev.event_id),
        occurrences: 1,
        summary: exc_summary.to_string(),
        likely_causes: causes,
        steps,
        technical_details: tech,
        related_path: app_path,
    })
}

fn scan_minidumps() -> Vec<MinidumpInfo> {
    let dir = PathBuf::from(r"C:\Windows\Minidump");
    let Ok(read_dir) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut dumps = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.to_ascii_lowercase().ends_with(".dmp") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let created_at = meta
            .modified()
            .ok()
            .map(DateTime::<Utc>::from)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        dumps.push(MinidumpInfo {
            file_name: name,
            path: path.to_string_lossy().to_string(),
            size_bytes: meta.len(),
            created_at,
        });
    }
    dumps.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    dumps
}

/// Groups burst duplicate crashes (same category + title + culprit within 90 seconds)
/// so multi-process crashes (e.g. `steamwebhelper.exe` x3) appear as one clean entry.
fn deduplicate_burst_events(events: Vec<CrashEvent>) -> Vec<CrashEvent> {
    let mut out: Vec<CrashEvent> = Vec::with_capacity(events.len());
    for ev in events {
        let ev_ts = parse_timestamp_utc(&ev.timestamp);
        let merged = out.iter_mut().find(|existing| {
            if existing.category != ev.category
                || existing.title != ev.title
                || existing.culprit != ev.culprit
            {
                return false;
            }
            match (parse_timestamp_utc(&existing.timestamp), ev_ts) {
                (Some(a), Some(b)) => (a - b).num_seconds().abs() <= 90,
                _ => false,
            }
        });
        if let Some(existing) = merged {
            existing.occurrences = existing.occurrences.saturating_add(ev.occurrences);
        } else {
            out.push(ev);
        }
    }
    out
}

/// Runs the native Windows Crash & Instability Decoder across System & Application Event Logs
/// plus `C:\Windows\Minidump`.
pub fn scan_crash_events() -> CrashReport {
    let started = Instant::now();
    let now = Utc::now();
    let sys_cutoff = now - Duration::days(SYSTEM_WINDOW_DAYS);
    let app_cutoff = now - Duration::days(APP_WINDOW_DAYS);

    let system_xpath = "*[System[\
        (Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (EventID=18 or EventID=19 or EventID=20 or EventID=46 or EventID=47)) \
        or (Provider[@Name='Display'] and EventID=4101) \
        or (Provider[@Name='nvlddmkm'] and (EventID=13 or EventID=14 or EventID=153)) \
        or ((Provider[@Name='amdkmdag'] or Provider[@Name='amdwddmg']) and Level=2) \
        or ((Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] or Provider[@Name='BugCheck']) and EventID=1001) \
        or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41)\
    ]]";

    let app_xpath = "*[System[\
        (Provider[@Name='Application Error'] and EventID=1000) \
        or (Provider[@Name='Application Hang'] and EventID=1002)\
    ]]";

    let mut events: Vec<CrashEvent> = Vec::with_capacity(64);

    // 1. System log (BSOD, WHEA, GPU TDR, Kernel-Power 41)
    for xml in query_event_log_xml_native("System", system_xpath, MAX_SYSTEM_EVENTS) {
        let Some(parsed) = parse_event_xml(&xml) else {
            continue;
        };
        if let Some(ts) = parse_timestamp_utc(&parsed.timestamp) {
            if ts < sys_cutoff {
                continue;
            }
        }
        let decoded = match parsed.provider.as_str() {
            "Microsoft-Windows-WHEA-Logger" => decode_whea_event(&parsed),
            "Display" | "nvlddmkm" | "amdkmdag" | "amdwddmg" => decode_gpu_tdr_event(&parsed),
            "Microsoft-Windows-WER-SystemErrorReporting" | "BugCheck" => decode_bsod_event(&parsed),
            "Microsoft-Windows-Kernel-Power" => decode_kernel_power_event(&parsed),
            _ => continue,
        };
        events.push(decoded);
    }

    // 2. Application log (App/Game crashes & hangs)
    for xml in query_event_log_xml_native("Application", app_xpath, MAX_APP_EVENTS) {
        let Some(parsed) = parse_event_xml(&xml) else {
            continue;
        };
        if let Some(ts) = parse_timestamp_utc(&parsed.timestamp) {
            if ts < app_cutoff {
                continue;
            }
        }
        if let Some(decoded) = decode_app_crash_event(&parsed) {
            events.push(decoded);
        }
    }

    // 3. Minidump folder metadata (attach any unlinked `.dmp` files as BSOD entries)
    let minidumps = scan_minidumps();
    for dump in &minidumps {
        let already_linked = events.iter().any(|e| {
            e.related_path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&dump.path))
        });
        if !already_linked {
            events.push(CrashEvent {
                id: format!("dmp:{}", dump.file_name),
                timestamp: dump.created_at.clone(),
                category: CrashCategory::Bsod,
                severity: CrashSeverity::Critical,
                title: format!("Windows Minidump ({})", dump.file_name),
                culprit: dump.file_name.clone(),
                stop_code: None,
                stop_code_name: Some("Kernel Crash Dump".to_string()),
                provider: "Minidump".to_string(),
                event_id: None,
                occurrences: 1,
                summary: "A Blue Screen crash dump file was saved in C:\\Windows\\Minidump."
                    .to_string(),
                likely_causes: vec![
                    "Kernel driver failure or CPU/RAM hardware instability.".to_string(),
                ],
                steps: vec![
                    "Open the dump location in Explorer or inspect it with WinDbg (`!analyze -v`) for the exact faulting `.sys` driver."
                        .to_string(),
                ],
                technical_details: vec![
                    format!("File: {}", dump.file_name),
                    format!("Size: {} KB", dump.size_bytes / 1024),
                ],
                related_path: Some(dump.path.clone()),
            });
        }
    }

    // Sort newest first & deduplicate burst duplicates
    events.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    events = deduplicate_burst_events(events);

    let hardware_bsod_count = events
        .iter()
        .filter(|e| {
            matches!(
                e.category,
                CrashCategory::Bsod | CrashCategory::Whea | CrashCategory::PowerLoss
            )
        })
        .count();
    let gpu_tdr_count = events
        .iter()
        .filter(|e| e.category == CrashCategory::GpuTdr)
        .count();
    let app_crash_count = events
        .iter()
        .filter(|e| e.category == CrashCategory::AppCrash)
        .count();

    let stability_status = if hardware_bsod_count > 0 || gpu_tdr_count >= 2 {
        "unstable".to_string()
    } else if gpu_tdr_count > 0 || app_crash_count >= 3 {
        "minor_issues".to_string()
    } else {
        "stable".to_string()
    };

    CrashReport {
        scanned_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        window_days: SYSTEM_WINDOW_DAYS as u32,
        stability_status,
        total_events: events.len(),
        hardware_bsod_count,
        gpu_tdr_count,
        app_crash_count,
        minidump_count: minidumps.len(),
        minidumps,
        events,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_real_whea_event_18_cache_hierarchy_xml() {
        let xml = r"<Event><System><Provider Name='Microsoft-Windows-WHEA-Logger'/><EventID>18</EventID><TimeCreated SystemTime='2026-12-23T01:16:17Z'/><EventRecordID>70488</EventRecordID></System><EventData><Data Name='ErrorSource'>3</Data><Data Name='ApicId'>8</Data><Data Name='MCABank'>5</Data><Data Name='MciStat'>0xbea0000000000108</Data><Data Name='ErrorType'>9</Data></EventData></Event>";
        let parsed = parse_event_xml(xml);
        assert!(parsed.is_some());
        if let Some(p) = parsed {
            let ev = decode_whea_event(&p);
            assert_eq!(ev.category, CrashCategory::Whea);
            assert_eq!(ev.severity, CrashSeverity::Critical);
            assert!(ev.title.contains("APIC ID 8"));
            assert!(ev.culprit.contains("MCA Bank 5"));
        }
    }

    #[test]
    fn decodes_application_error_1000_heap_corruption_and_gpu_dll() {
        let xml = r"<Event><System><Provider Name='Application Error'/><EventID>1000</EventID><TimeCreated SystemTime='2026-12-23T01:27:10Z'/><EventRecordID>39207</EventRecordID></System><EventData><Data Name='AppName'>Topaz Video AI.exe</Data><Data Name='AppVersion'>7.1.6.0</Data><Data Name='ModuleName'>ntdll.dll</Data><Data Name='ExceptionCode'>c0000374</Data><Data Name='AppPath'>E:\Programas\Topaz\Topaz Video AI.exe</Data></EventData></Event>";
        let parsed = parse_event_xml(xml);
        assert!(parsed.is_some());
        if let Some(p) = parsed {
            let ev = decode_app_crash_event(&p);
            assert!(ev.is_some());
            if let Some(c) = ev {
                assert_eq!(c.category, CrashCategory::AppCrash);
                assert_eq!(c.stop_code.as_deref(), Some("0xC0000374"));
                assert_eq!(c.stop_code_name.as_deref(), Some("STATUS_HEAP_CORRUPTION"));
            }
        }

        let gpu_xml = r"<Event><System><Provider Name='Application Error'/><EventID>1000</EventID><TimeCreated SystemTime='2026-12-23T02:00:00Z'/><EventRecordID>39208</EventRecordID></System><EventData><Data Name='AppName'>Game.exe</Data><Data Name='ModuleName'>nvwgf2umx.dll</Data><Data Name='ExceptionCode'>887a0006</Data></EventData></Event>";
        if let Some(p) = parse_event_xml(gpu_xml) {
            if let Some(c) = decode_app_crash_event(&p) {
                assert_eq!(c.category, CrashCategory::GpuTdr);
                assert_eq!(c.stop_code_name.as_deref(), Some("DXGI_ERROR_DEVICE_HUNG"));
            }
        }
    }

    #[test]
    fn decodes_bsod_bugchecks_and_deduplicates_burst_crashes() {
        let (name116, _, _, _) = decode_bugcheck_code("0x00000116");
        assert_eq!(name116, "VIDEO_TDR_FAILURE");
        let (name124, _, _, _) = decode_bugcheck_code("0x124");
        assert_eq!(name124, "WHEA_UNCORRECTABLE_ERROR");

        let e1 = CrashEvent {
            id: "a1".to_string(),
            timestamp: "2026-12-22T00:18:22Z".to_string(),
            category: CrashCategory::AppCrash,
            severity: CrashSeverity::Warning,
            title: "steamwebhelper.exe Crashed".to_string(),
            culprit: "libcef.dll (ACCESS_VIOLATION)".to_string(),
            stop_code: Some("0xC0000005".to_string()),
            stop_code_name: Some("ACCESS_VIOLATION".to_string()),
            provider: "Application Error".to_string(),
            event_id: Some(1000),
            occurrences: 1,
            summary: String::new(),
            likely_causes: Vec::new(),
            steps: Vec::new(),
            technical_details: Vec::new(),
            related_path: None,
        };
        let mut e2 = e1.clone();
        e2.id = "a2".to_string();
        e2.timestamp = "2026-12-22T00:18:24Z".to_string();

        let deduped = deduplicate_burst_events(vec![e1, e2]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].occurrences, 2);
    }

    #[test]
    fn live_windows_crash_decoder_runs_cleanly() {
        let report = scan_crash_events();
        assert!(report.window_days == 60);
    }
}
