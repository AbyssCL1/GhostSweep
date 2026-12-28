//! Native Rust Startup & Scheduled Tasks Manager.
//!
//! Enumerates Windows Registry `Run` entries (HKCU / HKLM / WOW6432Node), User & Common
//! Startup folders (`.lnk` / `.exe`), and hidden third-party Windows Scheduled Tasks via
//! official COM Task Scheduler 2.0 — with 100% reversible toggling (`StartupApproved` binary
//! flags identical to Task Manager, and `IRegisteredTask::SetEnabled` for Scheduled Tasks).
//!
//! 100% pure safe Rust (`#[deny(unsafe_code)]`), zero `powershell.exe`, zero `schtasks.exe`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use chrono::Utc;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_BINARY};
use winreg::{RegKey, RegValue, HKEY};

use crate::error::AppError;
use crate::knowledge_base::KnowledgeBase;
use crate::models::{
    LargeFileIconTarget, StartupImpact, StartupItem, StartupReport, StartupSafety, StartupSource,
    StartupToggleResult,
};
use crate::native_win32::{
    enumerate_scheduled_tasks_native, extract_shell_file_icon_rgba,
    set_scheduled_task_enabled_native,
};
use crate::scanner::shortcuts::parse_lnk_local_target;

const RUN_SOURCES: &[(HKEY, &str, &str, &str, StartupSource)] = &[
    (
        HKEY_CURRENT_USER,
        "hkcu:run",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        StartupSource::RegistryUser,
    ),
    (
        HKEY_LOCAL_MACHINE,
        "hklm:run",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        StartupSource::RegistryMachine,
    ),
    (
        HKEY_LOCAL_MACHINE,
        "hklm:run32",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        StartupSource::RegistryMachine,
    ),
];

fn run_subkey_without_hive(location: &str) -> &str {
    location
        .strip_prefix("HKCU\\")
        .or_else(|| location.strip_prefix("HKLM\\"))
        .unwrap_or(location)
}

/// Reads Windows Task Manager's official `StartupApproved` binary flag.
/// Byte 0 even (`0x02`, `0x06`, etc.) or missing entry => Enabled; odd (`0x03`, `0x01`, `0x07`) => Disabled.
fn is_startup_approved_enabled(hive: HKEY, approved_subkey: &str, value_name: &str) -> bool {
    let root = RegKey::predef(hive);
    let Ok(key) = root.open_subkey_with_flags(approved_subkey, KEY_READ) else {
        return true;
    };
    let Ok(raw) = key.get_raw_value(value_name) else {
        return true;
    };
    let Some(&first_byte) = raw.bytes.first() else {
        return true;
    };
    (first_byte & 0x01) == 0
}

/// Writes the official 12-byte Windows `StartupApproved` `REG_BINARY` value (100% reversible
/// and stays completely in sync with Windows Task Manager).
fn write_startup_approved_flag(
    hive: HKEY,
    approved_subkey: &str,
    value_name: &str,
    enabled: bool,
) -> Result<(), AppError> {
    let root = RegKey::predef(hive);
    let (key, _) = root
        .create_subkey_with_flags(approved_subkey, KEY_READ | KEY_WRITE)
        .map_err(|e| AppError::Io(format!("Could not open StartupApproved key: {e}")))?;

    let mut bytes = [0u8; 12];
    if enabled {
        bytes[0] = 0x02;
    } else {
        bytes[0] = 0x03;
        // Write current Windows FILETIME (100ns ticks since 1601-01-01) in bytes 4..12
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let filetime = (unix_secs.saturating_add(11_644_473_600)).saturating_mul(10_000_000);
        bytes[4..12].copy_from_slice(&filetime.to_le_bytes());
    }

    let reg_val = RegValue {
        bytes: bytes.to_vec(),
        vtype: REG_BINARY,
    };
    key.set_raw_value(value_name, &reg_val)
        .map_err(|e| AppError::Io(format!("Could not write StartupApproved flag: {e}")))?;
    Ok(())
}

/// Expands common `%ENV%` tokens in Windows command strings without invoking any shell.
fn expand_env_vars(raw: &str) -> String {
    let mut out = raw.to_string();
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
                // Case-insensitive replace
                let mut rebuilt = String::with_capacity(out.len());
                let lower_out = out.to_ascii_lowercase();
                let lower_tok = token.to_ascii_lowercase();
                let mut pos = 0;
                while let Some(rel) = lower_out[pos..].find(&lower_tok) {
                    rebuilt.push_str(&out[pos..pos + rel]);
                    rebuilt.push_str(&val);
                    pos += rel + token.len();
                }
                rebuilt.push_str(&out[pos..]);
                out = rebuilt;
            }
        }
    }
    out
}

/// Extracts the concrete `.exe` (or target binary) path from a Windows command line string.
pub fn extract_executable_path(command: &str) -> Option<String> {
    let expanded = expand_env_vars(command.trim());
    let s = expanded.trim();
    if s.is_empty() {
        return None;
    }

    let candidate = if let Some(rest) = s.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim().to_string()
    } else {
        // Unquoted path: try cutting right after `.exe` / `.bat` / `.cmd` / `.msc` / `.dll`
        let lower = s.to_ascii_lowercase();
        let mut found = None;
        for ext in [".exe", ".bat", ".cmd", ".vbs", ".ps1", ".msc"] {
            if let Some(idx) = lower.find(ext) {
                found = Some(s[..idx + ext.len()].trim().to_string());
                break;
            }
        }
        found.unwrap_or_else(|| s.split_whitespace().next().unwrap_or("").to_string())
    };

    if candidate.is_empty() {
        None
    } else {
        Some(candidate)
    }
}

/// Strips ugly GUIDs (`_{B2FE1952-...}`) and Windows user SIDs (`S-1-5-21-...`) from raw task names.
pub fn clean_startup_display_name(raw_name: &str) -> String {
    let mut name = raw_name.trim().to_string();

    // Strip `_{GUID}` or `{GUID}` suffixes
    if let Some(idx) = name.find("_{") {
        name.truncate(idx);
    } else if let Some(idx) = name.find('{') {
        if idx > 2 {
            name.truncate(idx);
        }
    }

    // Strip ` S-1-5-21-...` SID suffixes
    if let Some(idx) = name.find(" S-1-5-") {
        name.truncate(idx);
    } else if let Some(idx) = name.find("_S-1-5-") {
        name.truncate(idx);
    }

    // Strip trailing hash tokens like ` F0DC299D809B9700` (16-char hex)
    let parts: Vec<&str> = name.split_whitespace().collect();
    if parts.len() >= 2 {
        if let Some(&last) = parts.last() {
            if last.len() >= 12 && last.chars().all(|c| c.is_ascii_hexdigit()) {
                name = parts[..parts.len() - 1].join(" ");
            }
        }
    }

    let cleaned = name.trim().trim_end_matches(['_', '-']).trim().to_string();
    if cleaned.is_empty() {
        raw_name.trim().to_string()
    } else {
        cleaned
    }
}

/// Classifies safety, impact, publisher, and human description for any startup entry or task.
pub fn classify_startup_entry(
    clean_name: &str,
    raw_name: &str,
    command: &str,
    source: StartupSource,
    task_author: Option<&str>,
    task_desc: Option<&str>,
    kb: &KnowledgeBase,
) -> (StartupSafety, StartupImpact, Option<String>, String) {
    let combined = format!(
        "{} {} {}",
        clean_name.to_ascii_lowercase(),
        raw_name.to_ascii_lowercase(),
        command.to_ascii_lowercase()
    );

    // 1. Strictly protected OS security, anti-cheat, and core hardware drivers
    const PROTECTED_TOKENS: &[&str] = &[
        "securityhealth",
        "windowsdefender",
        "msmpeng",
        "vgtray",
        "riot vanguard",
        "vgc.exe",
        "faceit",
        "easyanticheat",
        "battleye",
        "rtkaud",
        "realtek",
        "ravcpl",
        "igfxtray",
        "nvbackend",
        "amddvr",
    ];
    if PROTECTED_TOKENS.iter().any(|tok| combined.contains(tok)) {
        let (pub_name, desc) = if combined.contains("securityhealth")
            || combined.contains("defender")
        {
            (
                Some("Microsoft Corporation".to_string()),
                "Windows Security system tray & real-time protection monitor. Protected to keep your PC secure."
                    .to_string(),
            )
        } else if combined.contains("vanguard") || combined.contains("vgtray") {
            (
                Some("Riot Games".to_string()),
                "Riot Vanguard kernel anti-cheat tray. Protected because disabling it prevents Valorant and League of Legends from launching."
                    .to_string(),
            )
        } else {
            (
                task_author.map(|s| s.to_string()),
                "Core hardware driver or anti-cheat component. Protected to prevent system or game instability."
                    .to_string(),
            )
        };
        return (StartupSafety::Protected, StartupImpact::Low, pub_name, desc);
    }

    // 2. Heavy game launchers, Electron apps & cloud suites (High impact, Safe to disable)
    const HIGH_IMPACT_MAP: &[(&str, &str, &str)] = &[
        (
            "discord",
            "Discord Inc.",
            "Starts Discord automatically at Windows boot. Disabling speeds up boot; you can still open Discord normally anytime.",
        ),
        (
            "spotify",
            "Spotify AB",
            "Launches Spotify in the background on every boot, consuming RAM and CPU before you play music.",
        ),
        (
            "eadm",
            "Electronic Arts",
            "Launches EA App / EA Desktop silently on startup. Safe to disable until you play an EA game.",
        ),
        (
            "ealauncher",
            "Electronic Arts",
            "Launches EA App / EA Desktop silently on startup. Safe to disable until you play an EA game.",
        ),
        (
            "riotclient",
            "Riot Games",
            "Starts Riot Client in background mode at boot. Safe to disable (Vanguard stays unaffected).",
        ),
        (
            "steam",
            "Valve Corporation",
            "Launches Steam automatically at boot. Safe to disable if you prefer opening Steam manually.",
        ),
        (
            "epicgameslauncher",
            "Epic Games",
            "Starts Epic Games Launcher automatically at boot. Safe to disable to save startup RAM.",
        ),
        (
            "ubisoft",
            "Ubisoft",
            "Background updater or auto-start for Ubisoft Connect. Safe to disable; Ubisoft updates when opened.",
        ),
        (
            "battle.net",
            "Blizzard Entertainment",
            "Starts Battle.net Agent at Windows boot. Safe to disable.",
        ),
        (
            "teams",
            "Microsoft Corporation",
            "Launches Microsoft Teams at startup, consuming significant RAM in the background.",
        ),
        (
            "adobe",
            "Adobe Inc.",
            "Heavy Adobe background updater / Creative Cloud helper. Safe to disable at boot.",
        ),
        (
            "onedrive",
            "Microsoft Corporation",
            "Starts Microsoft OneDrive sync engine at boot. Safe to disable if you do not sync cloud files.",
        ),
        (
            "medal",
            "Medal B.V.",
            "Starts Medal clip recorder automatically at boot. Safe to disable if you don't always record.",
        ),
        (
            "overwolf",
            "Overwolf",
            "Launches Overwolf overlay framework on startup. Safe to disable to reduce background RAM usage.",
        ),
    ];
    for &(token, publisher, desc) in HIGH_IMPACT_MAP {
        if combined.contains(token) {
            return (
                StartupSafety::Safe,
                StartupImpact::High,
                Some(publisher.to_string()),
                desc.to_string(),
            );
        }
    }

    // 3. Peripheral / productivity helpers (Caution — user may rely on mouse DPI / launcher hotkeys)
    const CAUTION_MAP: &[(&str, &str, &str)] = &[
        (
            "lghub",
            "Logitech",
            "Logitech G HUB tray for mouse DPI profiles, macros, and RGB lighting. Only disable if you use onboard memory profiles.",
        ),
        (
            "razer",
            "Razer Inc.",
            "Razer Synapse peripheral manager for DPI and macros. Only disable if you use onboard profiles.",
        ),
        (
            "icue",
            "Corsair",
            "Corsair iCUE peripheral & fan/RGB controller. Disable only if your hardware uses saved onboard profiles.",
        ),
        (
            "steelseries",
            "SteelSeries",
            "SteelSeries GG peripheral & audio EQ manager. Disable only if you don't use Sonar or custom profiles.",
        ),
        (
            "raycast",
            "Raycast Technologies",
            "Starts Raycast command launcher at login so your global hotkey works immediately.",
        ),
        (
            "powertoys",
            "Microsoft Corporation",
            "Starts Microsoft PowerToys utilities at login.",
        ),
        (
            "wallpaper",
            "Wallpaper Engine",
            "Starts animated desktop wallpapers at login.",
        ),
    ];
    for &(token, publisher, desc) in CAUTION_MAP {
        if combined.contains(token) {
            return (
                StartupSafety::Caution,
                StartupImpact::Low,
                Some(publisher.to_string()),
                desc.to_string(),
            );
        }
    }

    // 4. Hidden background updaters / telemetry / browser agents (Medium impact, Safe to disable)
    if combined.contains("office") {
        return (
            StartupSafety::Safe,
            StartupImpact::Medium,
            Some("Microsoft Corporation".to_string()),
            "Background Microsoft Office maintenance, telemetry, or updater task. Safe to disable; Office can still be updated manually."
                .to_string(),
        );
    }
    if combined.contains("nvdriverupdate") || combined.contains("nvidia app selfupdate") {
        return (
            StartupSafety::Safe,
            StartupImpact::Medium,
            Some("NVIDIA Corporation".to_string()),
            "Scheduled background task checking for NVIDIA driver or NVIDIA App updates. Safe to disable if you update drivers manually."
                .to_string(),
        );
    }
    if combined.contains("edgeupdate")
        || combined.contains("googleupdate")
        || combined.contains("chrome")
        || combined.contains("mozilla")
        || combined.contains("zen ")
        || combined.contains("brave")
        || combined.contains("opera")
    {
        let pub_name = if combined.contains("zen ") || combined.contains("mozilla") {
            Some("Mozilla / Zen".to_string())
        } else if combined.contains("google") || combined.contains("chrome") {
            Some("Google LLC".to_string())
        } else if combined.contains("edge") {
            Some("Microsoft Corporation".to_string())
        } else {
            task_author.map(|s| s.to_string())
        };
        return (
            StartupSafety::Safe,
            StartupImpact::Medium,
            pub_name,
            "Hidden browser background updater or default-browser check task. Safe to disable; browsers still update when you open them."
                .to_string(),
        );
    }

    // 5. Try matching our embedded Knowledge Base for publisher/description enrichment
    let kb_publisher = kb
        .lookup_folder(clean_name)
        .or_else(|| kb.lookup_folder(raw_name))
        .map(|sig| sig.vendor.clone());

    let publisher = kb_publisher
        .or_else(|| task_author.map(|s| s.to_string()))
        .or_else(|| infer_publisher_from_path(command));

    let is_updater = combined.contains("update")
        || combined.contains("helper")
        || combined.contains("agent")
        || combined.contains("telemetry")
        || combined.contains("monitor")
        || combined.contains("sync");

    let impact = if is_updater || source == StartupSource::ScheduledTask {
        StartupImpact::Medium
    } else {
        StartupImpact::Low
    };

    let description = task_desc
        .filter(|d| !d.trim().is_empty())
        .map(|d| d.trim().to_string())
        .unwrap_or_else(|| match source {
            StartupSource::ScheduledTask => {
                "Hidden background scheduled task outside Windows Task Manager. Safe to disable reversibly if not needed."
                    .to_string()
            }
            StartupSource::StartupFolder => {
                "Shortcut placed in the Windows Startup folder that runs automatically at sign-in."
                    .to_string()
            }
            StartupSource::RegistryUser | StartupSource::RegistryMachine => {
                "Application configured in Windows Registry Run to launch automatically at boot."
                    .to_string()
            }
        });

    (StartupSafety::Safe, impact, publisher, description)
}

fn infer_publisher_from_path(command: &str) -> Option<String> {
    let exe = extract_executable_path(command)?;
    let p = Path::new(&exe);
    let components: Vec<String> = p
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(|s| s.to_string()))
        .collect();
    for (i, comp) in components.iter().enumerate() {
        let lower = comp.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "program files" | "program files (x86)" | "local" | "roaming"
        ) {
            if let Some(next) = components.get(i + 1) {
                if !next.eq_ignore_ascii_case("programs")
                    && !next.eq_ignore_ascii_case("common files")
                {
                    return Some(next.clone());
                }
            }
        }
    }
    None
}

/// Scans all Registry Run keys, Startup Folders, and third-party Windows Scheduled Tasks.
pub fn list_startup_items() -> StartupReport {
    let started = Instant::now();
    let kb = KnowledgeBase::load();
    let mut items: Vec<StartupItem> = Vec::with_capacity(48);

    // 1. Windows Registry Run keys (HKCU, HKLM, HKLM WOW6432Node)
    for &(hive, id_prefix, location, approved_subkey, source) in RUN_SOURCES {
        let root = RegKey::predef(hive);
        let subkey = run_subkey_without_hive(location);
        let Ok(run_key) = root.open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };
        for (raw_name, reg_val) in run_key.enum_values().flatten() {
            let command = decode_reg_string(&reg_val);
            if command.trim().is_empty() {
                continue;
            }
            let enabled = is_startup_approved_enabled(hive, approved_subkey, &raw_name);
            let clean_name = clean_startup_display_name(&raw_name);
            let executable_path = extract_executable_path(&command);
            let file_exists = executable_path
                .as_deref()
                .is_some_and(|p| Path::new(p).exists());
            let (safety, impact, publisher, description) =
                classify_startup_entry(&clean_name, &raw_name, &command, source, None, None, &kb);
            items.push(StartupItem {
                id: format!("reg:{id_prefix}:{raw_name}"),
                name: clean_name,
                raw_name,
                publisher,
                description,
                source,
                location: location.to_string(),
                command,
                executable_path,
                trigger_summary: Some("At logon".to_string()),
                enabled,
                impact,
                safety,
                can_toggle: safety != StartupSafety::Protected,
                file_exists,
            });
        }
    }

    // 2. Startup Folders (Current User + All Users)
    let mut folder_specs: Vec<(HKEY, &str, PathBuf, &str)> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        folder_specs.push((
            HKEY_CURRENT_USER,
            "user",
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        ));
    }
    if let Ok(progdata) = std::env::var("ProgramData") {
        folder_specs.push((
            HKEY_LOCAL_MACHINE,
            "common",
            PathBuf::from(progdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        ));
    }

    for (hive, scope, dir_path, approved_subkey) in folder_specs {
        let Ok(read_dir) = fs::read_dir(&dir_path) else {
            continue;
        };
        let loc_str = dir_path.to_string_lossy().to_string();
        for entry in read_dir.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let file_name = entry.file_name().to_string_lossy().to_string();
            let lower = file_name.to_ascii_lowercase();
            if lower == "desktop.ini" || lower == "thumbs.db" {
                continue;
            }

            let resolved_target = if lower.ends_with(".lnk") {
                fs::read(&path)
                    .ok()
                    .and_then(|bytes| parse_lnk_local_target(&bytes))
            } else {
                Some(path.to_string_lossy().to_string())
            };

            let command = resolved_target
                .clone()
                .unwrap_or_else(|| path.to_string_lossy().to_string());
            let clean_base = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&file_name);
            let clean_name = clean_startup_display_name(clean_base);
            let enabled = is_startup_approved_enabled(hive, approved_subkey, &file_name);
            let executable_path = extract_executable_path(&command).or(resolved_target);
            let file_exists = executable_path
                .as_deref()
                .map(|p| Path::new(p).exists())
                .unwrap_or(true);
            let (safety, impact, publisher, description) = classify_startup_entry(
                &clean_name,
                &file_name,
                &command,
                StartupSource::StartupFolder,
                None,
                None,
                &kb,
            );

            items.push(StartupItem {
                id: format!("folder:{scope}:{file_name}"),
                name: clean_name,
                raw_name: file_name,
                publisher,
                description,
                source: StartupSource::StartupFolder,
                location: loc_str.clone(),
                command,
                executable_path,
                trigger_summary: Some("At logon".to_string()),
                enabled,
                impact,
                safety,
                can_toggle: safety != StartupSafety::Protected,
                file_exists,
            });
        }
    }

    // 3. Hidden third-party Scheduled Tasks via official COM Task Scheduler 2.0
    for task in enumerate_scheduled_tasks_native() {
        let full_cmd = match &task.arguments {
            Some(args) => format!("{} {args}", task.command),
            None => task.command.clone(),
        };
        let clean_name = clean_startup_display_name(&task.task_name);
        let executable_path = extract_executable_path(&task.command);
        let file_exists = executable_path
            .as_deref()
            .is_some_and(|p| Path::new(p).exists());
        let trigger_summary = if task.triggers.is_empty() {
            Some("Scheduled".to_string())
        } else {
            Some(task.triggers.join(", "))
        };
        let (safety, impact, publisher, description) = classify_startup_entry(
            &clean_name,
            &task.task_name,
            &full_cmd,
            StartupSource::ScheduledTask,
            task.author.as_deref(),
            task.description.as_deref(),
            &kb,
        );

        items.push(StartupItem {
            id: format!("task:{}", task.task_path),
            name: clean_name,
            raw_name: task.task_name,
            publisher,
            description,
            source: StartupSource::ScheduledTask,
            location: task.task_path,
            command: full_cmd,
            executable_path,
            trigger_summary,
            enabled: task.enabled,
            impact,
            safety,
            can_toggle: safety != StartupSafety::Protected,
            file_exists,
        });
    }

    // Sort: Enabled first, then High -> Medium -> Low impact, then Startup Apps before Scheduled Tasks, then Name
    items.sort_by(|a, b| {
        let enabled_ord = b.enabled.cmp(&a.enabled);
        let impact_rank = |i: StartupImpact| match i {
            StartupImpact::High => 0u8,
            StartupImpact::Medium => 1u8,
            StartupImpact::Low => 2u8,
        };
        let source_rank = |s: StartupSource| match s {
            StartupSource::RegistryUser | StartupSource::RegistryMachine => 0u8,
            StartupSource::StartupFolder => 1u8,
            StartupSource::ScheduledTask => 2u8,
        };
        enabled_ord
            .then_with(|| impact_rank(a.impact).cmp(&impact_rank(b.impact)))
            .then_with(|| source_rank(a.source).cmp(&source_rank(b.source)))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let total_count = items.len();
    let enabled_count = items.iter().filter(|i| i.enabled).count();
    let disabled_count = total_count.saturating_sub(enabled_count);
    let scheduled_tasks_count = items
        .iter()
        .filter(|i| i.source == StartupSource::ScheduledTask)
        .count();
    let startup_apps_count = total_count.saturating_sub(scheduled_tasks_count);
    let high_impact_count = items
        .iter()
        .filter(|i| i.enabled && i.impact == StartupImpact::High)
        .count();

    StartupReport {
        loaded_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        total_count,
        enabled_count,
        disabled_count,
        startup_apps_count,
        scheduled_tasks_count,
        high_impact_count,
        items,
    }
}

/// Decodes a Windows registry string (`REG_SZ` / `REG_EXPAND_SZ`, UTF-16LE or UTF-8) safely.
fn decode_reg_string(val: &RegValue) -> String {
    if val.bytes.len() >= 2 && val.bytes.len().is_multiple_of(2) {
        let u16s: Vec<u16> = val
            .bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect();
        let trimmed: Vec<u16> = u16s.into_iter().take_while(|&c| c != 0).collect();
        if !trimmed.is_empty() {
            return String::from_utf16_lossy(&trimmed).trim().to_string();
        }
    }
    String::from_utf8_lossy(&val.bytes)
        .trim_matches('\0')
        .trim()
        .to_string()
}

/// Reversibly enables or disables a single Startup entry (via `StartupApproved` or COM `ITaskService`).
/// Refuses any `Protected` item on the backend as defense-in-depth.
pub fn toggle_startup_item(item_id: &str, enabled: bool) -> Result<StartupToggleResult, AppError> {
    let current = list_startup_items();
    let Some(item) = current.items.iter().find(|i| i.id == item_id) else {
        return Err(AppError::InvalidPath(format!(
            "Startup entry not found: {item_id}"
        )));
    };

    if !item.can_toggle || item.safety == StartupSafety::Protected {
        return Err(AppError::ProtectedSystemPath(format!(
            "'{}' is protected to keep Windows Security or anti-cheat working.",
            item.name
        )));
    }

    if let Some(rest) = item_id.strip_prefix("reg:") {
        if let Some(val_name) = rest.strip_prefix("hkcu:run:") {
            write_startup_approved_flag(
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                val_name,
                enabled,
            )?;
        } else if let Some(val_name) = rest.strip_prefix("hklm:run:") {
            write_startup_approved_flag(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                val_name,
                enabled,
            )?;
        } else if let Some(val_name) = rest.strip_prefix("hklm:run32:") {
            write_startup_approved_flag(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
                val_name,
                enabled,
            )?;
        } else {
            return Err(AppError::InvalidPath(format!(
                "Unsupported registry startup ID: {item_id}"
            )));
        }
    } else if let Some(rest) = item_id.strip_prefix("folder:") {
        if let Some(file_name) = rest.strip_prefix("user:") {
            write_startup_approved_flag(
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                file_name,
                enabled,
            )?;
        } else if let Some(file_name) = rest.strip_prefix("common:") {
            write_startup_approved_flag(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                file_name,
                enabled,
            )?;
        } else {
            return Err(AppError::InvalidPath(format!(
                "Unsupported startup folder ID: {item_id}"
            )));
        }
    } else if let Some(task_path) = item_id.strip_prefix("task:") {
        set_scheduled_task_enabled_native(task_path, enabled).map_err(AppError::Io)?;
    } else {
        return Err(AppError::InvalidPath(format!(
            "Unrecognized startup item ID: {item_id}"
        )));
    }

    let updated_report = list_startup_items();
    let verb = if enabled { "Enabled" } else { "Disabled" };
    Ok(StartupToggleResult {
        id: item_id.to_string(),
        enabled,
        message: format!("{verb} '{}'", item.name),
        updated_report,
    })
}

fn encode_rgba_png_data_url(w: u32, h: u32, rgba: &[u8]) -> Option<String> {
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

/// Resolves crisp Windows executable icons for Startup & Scheduled Task items.
pub fn load_startup_icons(targets: &[LargeFileIconTarget]) -> HashMap<String, String> {
    let mut out = HashMap::with_capacity(targets.len());
    for target in targets {
        if out.contains_key(&target.key) {
            continue;
        }
        if !target.use_file_attributes && target.spec.contains("..") {
            continue;
        }
        if let Some((w, h, rgba)) =
            extract_shell_file_icon_rgba(&target.spec, target.use_file_attributes)
        {
            if let Some(url) = encode_rgba_png_data_url(w, h, &rgba) {
                out.insert(target.key.clone(), url);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_guids_sids_and_hex_hashes_from_task_names() {
        assert_eq!(
            clean_startup_display_name(
                "NvDriverUpdateCheckDaily_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}"
            ),
            "NvDriverUpdateCheckDaily"
        );
        assert_eq!(
            clean_startup_display_name(
                "Zen Background Update S-1-5-21-4293562478-1779848410-2776951909-1000"
            ),
            "Zen Background Update"
        );
        assert_eq!(
            clean_startup_display_name("Zen Default Browser Agent F0DC299D809B9700"),
            "Zen Default Browser Agent"
        );
    }

    #[test]
    fn extracts_quoted_and_unquoted_executable_paths() {
        assert_eq!(
            extract_executable_path(r#""C:\Program Files\Riot Vanguard\vgtray.exe" --silent"#),
            Some(r"C:\Program Files\Riot Vanguard\vgtray.exe".to_string())
        );
        assert_eq!(
            extract_executable_path(
                r"E:\Games\Riot Games\Riot Client\RiotClientServices.exe --launch-background-mode"
            ),
            Some(r"E:\Games\Riot Games\Riot Client\RiotClientServices.exe".to_string())
        );
    }

    #[test]
    fn protects_security_and_anticheat_while_flagging_heavy_launchers() {
        let kb = KnowledgeBase::load();

        let (safety_vg, _, _, _) = classify_startup_entry(
            "Riot Vanguard",
            "Riot Vanguard",
            r#""C:\Program Files\Riot Vanguard\vgtray.exe""#,
            StartupSource::RegistryMachine,
            None,
            None,
            &kb,
        );
        assert_eq!(safety_vg, StartupSafety::Protected);

        let (safety_sec, _, _, _) = classify_startup_entry(
            "SecurityHealth",
            "SecurityHealth",
            r"C:\Windows\System32\SecurityHealthSystray.exe",
            StartupSource::RegistryMachine,
            None,
            None,
            &kb,
        );
        assert_eq!(safety_sec, StartupSafety::Protected);

        let (safety_disc, impact_disc, _, _) = classify_startup_entry(
            "Discord",
            "Discord",
            r#""C:\Users\Abyss\AppData\Local\Discord\Update.exe" --processStart Discord.exe"#,
            StartupSource::RegistryUser,
            None,
            None,
            &kb,
        );
        assert_eq!(safety_disc, StartupSafety::Safe);
        assert_eq!(impact_disc, StartupImpact::High);

        let (safety_lg, _, _, _) = classify_startup_entry(
            "LGHUB",
            "LGHUB",
            r#""C:\Program Files\LGHUB\system_tray\lghub_system_tray.exe""#,
            StartupSource::RegistryUser,
            None,
            None,
            &kb,
        );
        assert_eq!(safety_lg, StartupSafety::Caution);
    }

    #[test]
    fn live_windows_startup_inventory_loads_cleanly() {
        let report = list_startup_items();
        // Should load cleanly without panic and never include protected OS internal task
        assert!(report.items.iter().all(|i| !i
            .location
            .to_ascii_lowercase()
            .starts_with(r"\microsoft\windows\")));
    }
}
