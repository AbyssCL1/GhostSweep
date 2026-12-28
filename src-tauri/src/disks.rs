//! CrystalDiskInfo-class Physical Drive Health (NVMe + SATA S.M.A.R.T.) &
//! CrystalDiskMark-class Unbuffered Direct-I/O Disk Benchmark Engine.
//!
//! 100% pure safe Rust (`#[deny(unsafe_code)]`), zero external tools (`diskspd.exe`),
//! zero PowerShell, zero panics.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use wmi::{COMLibrary, Variant, WMIConnection};

use crate::error::AppError;
use crate::models::{
    DiskBenchProfileResult, DiskBenchmarkProgressEvent, DiskBenchmarkReport, DiskHealthReport,
    DiskHealthVerdict, PhysicalDiskHealth, SmartAttributeItem,
};
use crate::native_win32::{
    enumerate_storage_drives_native, read_ata_smart_attributes_native, read_nvme_smart_log_native,
    NativeAtaSmartEntry, NativeDirectBenchFile, NativeNvmeSmartLog,
};

static BENCH_CANCEL_FLAG: AtomicBool = AtomicBool::new(false);

pub fn cancel_disk_benchmark() {
    BENCH_CANCEL_FLAG.store(true, Ordering::SeqCst);
}

fn wmi_string(row: &HashMap<String, Variant>, key: &str) -> Option<String> {
    match row.get(key) {
        Some(Variant::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    }
}

fn wmi_u64(row: &HashMap<String, Variant>, key: &str) -> Option<u64> {
    match row.get(key) {
        Some(Variant::UI8(v)) => Some(*v),
        Some(Variant::UI4(v)) => Some(u64::from(*v)),
        Some(Variant::UI2(v)) => Some(u64::from(*v)),
        Some(Variant::UI1(v)) => Some(u64::from(*v)),
        Some(Variant::I8(v)) if *v >= 0 => Some(*v as u64),
        Some(Variant::I4(v)) if *v >= 0 => Some(*v as u64),
        Some(Variant::I2(v)) if *v >= 0 => Some(*v as u64),
        Some(Variant::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn media_type_label(code: u64, bus_code: u64) -> String {
    match code {
        3 => "HDD".to_string(),
        4 => {
            if bus_code == 17 {
                "NVMe SSD".to_string()
            } else {
                "SSD".to_string()
            }
        }
        5 => "SCM".to_string(),
        _ => {
            if bus_code == 17 {
                "NVMe SSD".to_string()
            } else {
                "Disk".to_string()
            }
        }
    }
}

fn bus_type_label(code: u64) -> String {
    match code {
        1 => "SCSI".to_string(),
        2 => "ATAPI".to_string(),
        3 => "ATA".to_string(),
        7 => "USB".to_string(),
        8 => "RAID".to_string(),
        10 => "SAS".to_string(),
        11 => "SATA".to_string(),
        12 => "SD".to_string(),
        17 => "NVMe PCIe".to_string(),
        _ => "Storage".to_string(),
    }
}

fn ata_attribute_name(id: u8) -> &'static str {
    match id {
        0x01 => "Read Error Rate",
        0x05 => "Reallocated Sectors Count",
        0x07 => "Seek Error Rate",
        0x09 => "Power-On Hours",
        0x0A => "Spin Retry Count",
        0x0C => "Power Cycle Count",
        0xA7 => "SSD Protect Mode",
        0xA8 => "SATA PHY Error Count",
        0xA9 => "Remaining Life (%)",
        0xAA => "Available Reserved Space",
        0xAB => "Program Fail Count",
        0xAC => "Erase Fail Count",
        0xAD => "Average Block-Erase Count",
        0xAE => "Unexpected Power Loss Count",
        0xB1 => "Wear Range Delta",
        0xB5 => "Program Fail Count",
        0xB6 => "Erase Fail Count",
        0xB7 => "Runtime Bad Block",
        0xB8 => "End-to-End Error",
        0xBB => "Reported Uncorrectable Errors",
        0xBC => "Command Timeout",
        0xBE => "Airflow Temperature",
        0xBF => "G-Sense Error Rate",
        0xC0 => "Power-Off Retract Count",
        0xC1 => "Load/Unload Cycle Count",
        0xC2 => "Temperature",
        0xC3 => "Hardware ECC Recovered",
        0xC4 => "Reallocation Event Count",
        0xC5 => "Current Pending Sector Count",
        0xC6 => "Offline Uncorrectable Sector Count",
        0xC7 => "UltraDMA CRC Error Count",
        0xCA => "Percent Lifetime Remaining",
        0xE6 => "Drive Life Protection Status",
        0xE7 => "SSD Life Left",
        0xE8 => "Available Reserved Space",
        0xE9 => "Media Wearout Indicator",
        0xF0 => "Head Flying Hours",
        0xF1 => "Total Host Writes",
        0xF2 => "Total Host Reads",
        0xF9 => "Total NAND Writes",
        _ => "Vendor SMART Attribute",
    }
}

/// Converts a raw NVMe SMART Log Page (`0x02`) into CrystalDiskInfo-class health telemetry.
pub fn decode_nvme_smart_log(log: &NativeNvmeSmartLog, disk: &mut PhysicalDiskHealth) {
    disk.smart_source = "NVMe SMART Log".to_string();
    disk.temperature_c = Some(log.temperature_c);
    disk.available_spare_pct = Some(log.available_spare_pct);
    let health_pct = 100u8.saturating_sub(log.percentage_used.min(100));
    disk.health_percent = Some(health_pct);
    disk.power_on_hours = u64::try_from(log.power_on_hours).ok();
    disk.power_cycles = u64::try_from(log.power_cycles).ok();
    disk.unsafe_shutdowns = u64::try_from(log.unsafe_shutdowns).ok();
    disk.media_errors = u64::try_from(log.media_errors).ok();

    // NVMe Data Units: 1 unit = 1000 * 512 bytes = 512,000 bytes
    let read_gb = (log.data_units_read as f64) * 512_000.0 / 1_000_000_000.0;
    let written_gb = (log.data_units_written as f64) * 512_000.0 / 1_000_000_000.0;
    disk.total_read_gb = Some((read_gb * 10.0).round() / 10.0);
    disk.total_written_gb = Some((written_gb * 10.0).round() / 10.0);

    let mut verdict = DiskHealthVerdict::Good;
    if log.critical_warning != 0 || log.media_errors > 0 || health_pct <= 10 {
        verdict = DiskHealthVerdict::Critical;
    } else if log.available_spare_pct <= log.available_spare_threshold
        || health_pct <= 25
        || log.temperature_c >= 65
    {
        verdict = DiskHealthVerdict::Caution;
    }

    if log.critical_warning != 0 {
        disk.warnings.push(format!(
            "NVMe Critical Warning flag active (0x{:02X}) — back up data immediately.",
            log.critical_warning
        ));
    }
    if log.media_errors > 0 {
        disk.warnings.push(format!(
            "NVMe Media and Data Integrity Errors detected ({}).",
            log.media_errors
        ));
    }
    if health_pct <= 25 {
        disk.warnings.push(format!(
            "SSD remaining life is low ({health_pct}% remaining)."
        ));
    }
    if log.temperature_c >= 65 {
        disk.warnings.push(format!(
            "High NVMe operating temperature ({} °C) — check M.2 heatsink or airflow.",
            log.temperature_c
        ));
    }

    disk.verdict = verdict;
    disk.attributes = vec![
        SmartAttributeItem {
            id_hex: "01".to_string(),
            name: "Critical Warning".to_string(),
            current: None,
            worst: None,
            threshold: None,
            raw_value: u64::from(log.critical_warning),
            display_value: format!("0x{:02X}", log.critical_warning),
            status: if log.critical_warning == 0 {
                DiskHealthVerdict::Good
            } else {
                DiskHealthVerdict::Critical
            },
        },
        SmartAttributeItem {
            id_hex: "02".to_string(),
            name: "Composite Temperature".to_string(),
            current: None,
            worst: None,
            threshold: None,
            raw_value: log.temperature_c.max(0) as u64,
            display_value: format!("{} °C", log.temperature_c),
            status: if log.temperature_c >= 75 {
                DiskHealthVerdict::Critical
            } else if log.temperature_c >= 65 {
                DiskHealthVerdict::Caution
            } else {
                DiskHealthVerdict::Good
            },
        },
        SmartAttributeItem {
            id_hex: "03".to_string(),
            name: "Available Spare".to_string(),
            current: Some(log.available_spare_pct),
            worst: None,
            threshold: Some(log.available_spare_threshold),
            raw_value: u64::from(log.available_spare_pct),
            display_value: format!("{}%", log.available_spare_pct),
            status: if log.available_spare_pct <= log.available_spare_threshold {
                DiskHealthVerdict::Caution
            } else {
                DiskHealthVerdict::Good
            },
        },
        SmartAttributeItem {
            id_hex: "05".to_string(),
            name: "Percentage Used (Wear)".to_string(),
            current: Some(health_pct),
            worst: None,
            threshold: None,
            raw_value: u64::from(log.percentage_used),
            display_value: format!("{}% used ({health_pct}% left)", log.percentage_used),
            status: if health_pct <= 10 {
                DiskHealthVerdict::Critical
            } else if health_pct <= 25 {
                DiskHealthVerdict::Caution
            } else {
                DiskHealthVerdict::Good
            },
        },
        SmartAttributeItem {
            id_hex: "06".to_string(),
            name: "Data Units Read".to_string(),
            current: None,
            worst: None,
            threshold: None,
            raw_value: u64::try_from(log.data_units_read).unwrap_or(u64::MAX),
            display_value: format_gb_tb(read_gb),
            status: DiskHealthVerdict::Good,
        },
        SmartAttributeItem {
            id_hex: "07".to_string(),
            name: "Data Units Written (TBW)".to_string(),
            current: None,
            worst: None,
            threshold: None,
            raw_value: u64::try_from(log.data_units_written).unwrap_or(u64::MAX),
            display_value: format_gb_tb(written_gb),
            status: DiskHealthVerdict::Good,
        },
        SmartAttributeItem {
            id_hex: "0C".to_string(),
            name: "Power Cycles".to_string(),
            current: None,
            worst: None,
            threshold: None,
            raw_value: u64::try_from(log.power_cycles).unwrap_or(u64::MAX),
            display_value: format!("{}", log.power_cycles),
            status: DiskHealthVerdict::Good,
        },
        SmartAttributeItem {
            id_hex: "0D".to_string(),
            name: "Power-On Hours".to_string(),
            current: None,
            worst: None,
            threshold: None,
            raw_value: u64::try_from(log.power_on_hours).unwrap_or(u64::MAX),
            display_value: format!("{} hrs", log.power_on_hours),
            status: DiskHealthVerdict::Good,
        },
        SmartAttributeItem {
            id_hex: "0E".to_string(),
            name: "Unsafe Shutdowns".to_string(),
            current: None,
            worst: None,
            threshold: None,
            raw_value: u64::try_from(log.unsafe_shutdowns).unwrap_or(u64::MAX),
            display_value: format!("{}", log.unsafe_shutdowns),
            status: DiskHealthVerdict::Good,
        },
        SmartAttributeItem {
            id_hex: "0F".to_string(),
            name: "Media & Data Integrity Errors".to_string(),
            current: None,
            worst: None,
            threshold: None,
            raw_value: u64::try_from(log.media_errors).unwrap_or(u64::MAX),
            display_value: format!("{}", log.media_errors),
            status: if log.media_errors == 0 {
                DiskHealthVerdict::Good
            } else {
                DiskHealthVerdict::Critical
            },
        },
    ];
}

/// Converts raw SATA ATA S.M.A.R.T. attributes into CrystalDiskInfo-class health telemetry.
pub fn decode_ata_smart_attributes(
    entries: &[NativeAtaSmartEntry],
    is_ssd: bool,
    disk: &mut PhysicalDiskHealth,
) {
    disk.smart_source = "ATA S.M.A.R.T.".to_string();
    let mut verdict = DiskHealthVerdict::Good;
    let mut attrs = Vec::with_capacity(entries.len());

    for &e in entries {
        let low16 = e.raw_value & 0xFFFF;
        let low8 = (e.raw_value & 0xFF) as i32;
        let mut row_status = DiskHealthVerdict::Good;
        let mut display = format!("{}", e.raw_value);

        match e.id {
            0x05 => {
                // Reallocated Sectors Count
                let count = low16;
                disk.reallocated_sectors = Some(count);
                display = format!("{count}");
                if count > 0 {
                    row_status = if count >= 20 {
                        DiskHealthVerdict::Critical
                    } else {
                        DiskHealthVerdict::Caution
                    };
                    disk.warnings.push(format!(
                        "Reallocated sectors detected ({count}) — monitor closely and keep backups."
                    ));
                }
            }
            0x09 => {
                // Power-On Hours (lower 32 bits; some drives pack minutes in upper bytes)
                let hours = e.raw_value & 0xFFFF_FFFF;
                disk.power_on_hours = Some(hours);
                display = format!("{hours} hrs");
            }
            0x0C => {
                let cycles = e.raw_value & 0xFFFF_FFFF;
                disk.power_cycles = Some(cycles);
                display = format!("{cycles}");
            }
            0xC2 | 0xBE => {
                // Temperature Celsius is stored in byte 0 of raw value
                if (1..=100).contains(&low8) {
                    if disk.temperature_c.is_none() || e.id == 0xC2 {
                        disk.temperature_c = Some(low8);
                    }
                    display = format!("{low8} °C");
                    if low8 >= 60 {
                        row_status = DiskHealthVerdict::Caution;
                        if e.id == 0xC2 {
                            disk.warnings.push(format!(
                                "Drive temperature is elevated ({low8} °C) — check case airflow."
                            ));
                        }
                    }
                }
            }
            0xC5 => {
                let count = low16;
                disk.pending_sectors = Some(count);
                display = format!("{count}");
                if count > 0 {
                    row_status = DiskHealthVerdict::Caution;
                    disk.warnings.push(format!(
                        "Current Pending Sectors detected ({count}) — unstable sectors waiting to be remapped."
                    ));
                }
            }
            0xC6 => {
                let count = low16;
                disk.media_errors = Some(disk.media_errors.unwrap_or(0).saturating_add(count));
                display = format!("{count}");
                if count > 0 {
                    row_status = DiskHealthVerdict::Critical;
                    disk.warnings.push(format!(
                        "Offline Uncorrectable Sectors detected ({count}) — drive failure risk."
                    ));
                }
            }
            0xC7 => {
                let crc = e.raw_value & 0xFFFF_FFFF;
                display = format!("{crc}");
                if crc > 0 {
                    row_status = DiskHealthVerdict::Caution;
                    disk.warnings.push(format!(
                        "UltraDMA CRC Errors ({crc}) — usually caused by a loose or damaged SATA cable."
                    ));
                }
            }
            0xAE => {
                let count = e.raw_value & 0xFFFF_FFFF;
                disk.unsafe_shutdowns = Some(count);
                display = format!("{count}");
            }
            0xE7 | 0xA9 | 0xCA | 0xE9 if is_ssd => {
                // SSD Remaining Life % (Kingston A400 uses 0xE7 current=remaining%; Crucial/WD/Intel use 0xCA/0xE9/0xA9)
                let pct = if e.current <= 100 { e.current } else { 100 };
                if disk.health_percent.is_none() || e.id == 0xE7 || e.id == 0xA9 {
                    disk.health_percent = Some(pct);
                }
                display = format!("{pct}%");
                if pct <= 10 {
                    row_status = DiskHealthVerdict::Critical;
                    disk.warnings
                        .push(format!("SSD remaining life is critical ({pct}% left)."));
                } else if pct <= 25 {
                    row_status = DiskHealthVerdict::Caution;
                    disk.warnings
                        .push(format!("SSD remaining life is low ({pct}% left)."));
                }
            }
            0xF1 if e.raw_value > 0 && e.raw_value < 2_000_000 => {
                // Total Host Writes (Kingston/Phison/SandForce report GiB directly when < 2_000_000)
                let gb = e.raw_value as f64;
                disk.total_written_gb = Some(gb);
                display = format_gb_tb(gb);
            }
            0xF2 if e.raw_value > 0 && e.raw_value < 2_000_000 => {
                let gb = e.raw_value as f64;
                disk.total_read_gb = Some(gb);
                display = format_gb_tb(gb);
            }
            _ => {}
        }

        // Check normalized threshold breach
        if let Some(th) = e.threshold {
            if th > 0 && e.current > 0 && e.current <= th && row_status == DiskHealthVerdict::Good {
                row_status = DiskHealthVerdict::Critical;
                disk.warnings.push(format!(
                    "SMART attribute 0x{:02X} ({}) reached its failure threshold.",
                    e.id,
                    ata_attribute_name(e.id)
                ));
            }
        }

        if row_status == DiskHealthVerdict::Critical {
            verdict = DiskHealthVerdict::Critical;
        } else if row_status == DiskHealthVerdict::Caution && verdict == DiskHealthVerdict::Good {
            verdict = DiskHealthVerdict::Caution;
        }

        attrs.push(SmartAttributeItem {
            id_hex: format!("{:02X}", e.id),
            name: ata_attribute_name(e.id).to_string(),
            current: Some(e.current),
            worst: Some(e.worst),
            threshold: e.threshold,
            raw_value: e.raw_value,
            display_value: display,
            status: row_status,
        });
    }

    disk.verdict = verdict;
    disk.attributes = attrs;
}

fn format_gb_tb(gb: f64) -> String {
    if gb >= 1000.0 {
        format!("{:.2} TB", gb / 1000.0)
    } else {
        format!("{:.1} GB", gb)
    }
}

/// Enumerates all physical drives on Windows and reads full NVMe / ATA S.M.A.R.T. health telemetry.
pub fn list_disk_health() -> DiskHealthReport {
    let started = Instant::now();
    let mut disks: Vec<PhysicalDiskHealth> = Vec::new();

    if let Ok(com) = COMLibrary::new() {
        if let Ok(wmi) = WMIConnection::with_namespace_path(r"root\Microsoft\Windows\Storage", com)
        {
            // Map DiskNumber -> mounted drive letters (`C:`, `D:`, `E:`)
            let mut letters_by_disk: HashMap<u32, Vec<String>> = HashMap::new();
            if let Ok(parts) = wmi.raw_query::<HashMap<String, Variant>>(
                "SELECT DiskNumber, DriveLetter FROM MSFT_Partition",
            ) {
                for row in parts {
                    let Some(dn) = wmi_u64(&row, "DiskNumber").and_then(|v| u32::try_from(v).ok())
                    else {
                        continue;
                    };
                    if let Some(ch_num) = wmi_u64(&row, "DriveLetter") {
                        if let Some(ch) = char::from_u32(ch_num as u32) {
                            if ch.is_ascii_alphabetic() {
                                let label = format!("{}:", ch.to_ascii_uppercase());
                                let entry = letters_by_disk.entry(dn).or_default();
                                if !entry.contains(&label) {
                                    entry.push(label);
                                }
                            }
                        }
                    } else if let Some(s) = wmi_string(&row, "DriveLetter") {
                        let first = s.chars().next().filter(|c| c.is_ascii_alphabetic());
                        if let Some(ch) = first {
                            let label = format!("{}:", ch.to_ascii_uppercase());
                            let entry = letters_by_disk.entry(dn).or_default();
                            if !entry.contains(&label) {
                                entry.push(label);
                            }
                        }
                    }
                }
            }
            for list in letters_by_disk.values_mut() {
                list.sort();
            }

            // Read reliability counters fallback map by DeviceId
            type ReliabilityTriple = (Option<i32>, Option<u8>, Option<u64>);
            let mut rel_by_id: HashMap<String, ReliabilityTriple> = HashMap::new();
            if let Ok(rels) = wmi.raw_query::<HashMap<String, Variant>>(
                "SELECT DeviceId, Temperature, Wear, PowerOnHours FROM MSFT_StorageReliabilityCounter",
            ) {
                for row in rels {
                    if let Some(id) = wmi_string(&row, "DeviceId") {
                        let temp = wmi_u64(&row, "Temperature")
                            .filter(|&t| t > 0 && t < 120)
                            .map(|t| t as i32);
                        let wear = wmi_u64(&row, "Wear")
                            .filter(|&w| w <= 100)
                            .map(|w| w as u8);
                        let hours = wmi_u64(&row, "PowerOnHours").filter(|&h| h > 0);
                        rel_by_id.insert(id, (temp, wear, hours));
                    }
                }
            }

            if let Ok(rows) = wmi.raw_query::<HashMap<String, Variant>>(
                "SELECT DeviceId, FriendlyName, SerialNumber, FirmwareVersion, MediaType, BusType, Size, HealthStatus FROM MSFT_PhysicalDisk",
            ) {
                for row in rows {
                    let Some(dev_id_str) = wmi_string(&row, "DeviceId") else {
                        continue;
                    };
                    let Ok(disk_num) = dev_id_str.parse::<u32>() else {
                        continue;
                    };
                    let model = wmi_string(&row, "FriendlyName")
                        .unwrap_or_else(|| format!("Physical Drive {disk_num}"));
                    let serial = wmi_string(&row, "SerialNumber");
                    let firmware = wmi_string(&row, "FirmwareVersion");
                    let media_code = wmi_u64(&row, "MediaType").unwrap_or(0);
                    let bus_code = wmi_u64(&row, "BusType").unwrap_or(0);
                    let size_bytes = wmi_u64(&row, "Size").unwrap_or(0);
                    let wmi_health = wmi_u64(&row, "HealthStatus").unwrap_or(0);
                    let is_ssd = media_code == 4 || bus_code == 17;

                    let initial_verdict = match wmi_health {
                        0 => DiskHealthVerdict::Good,
                        1 => DiskHealthVerdict::Caution,
                        2 => DiskHealthVerdict::Critical,
                        _ => DiskHealthVerdict::Unknown,
                    };

                    let mut disk = PhysicalDiskHealth {
                        id: format!("disk:{disk_num}"),
                        disk_number: disk_num,
                        model,
                        serial,
                        firmware,
                        media_type: media_type_label(media_code, bus_code),
                        bus_type: bus_type_label(bus_code),
                        size_bytes,
                        drive_letters: letters_by_disk.remove(&disk_num).unwrap_or_default(),
                        verdict: initial_verdict,
                        health_percent: None,
                        temperature_c: None,
                        power_on_hours: None,
                        power_cycles: None,
                        total_written_gb: None,
                        total_read_gb: None,
                        available_spare_pct: None,
                        reallocated_sectors: None,
                        pending_sectors: None,
                        unsafe_shutdowns: None,
                        media_errors: None,
                        smart_source: "Windows Storage WMI".to_string(),
                        warnings: Vec::new(),
                        attributes: Vec::new(),
                    };

                    // 1. Direct NVMe SMART Log Page (for NVMe PCIe drives)
                    if bus_code == 17 {
                        if let Some(nvme_log) = read_nvme_smart_log_native(disk_num) {
                            decode_nvme_smart_log(&nvme_log, &mut disk);
                        }
                    }

                    // 2. Direct ATA SMART Attributes (for SATA SSD/HDD drives)
                    if disk.attributes.is_empty() {
                        if let Some(ata_entries) = read_ata_smart_attributes_native(disk_num) {
                            decode_ata_smart_attributes(&ata_entries, is_ssd, &mut disk);
                        }
                    }

                    // 3. Fallback fill from MSFT_StorageReliabilityCounter if any metrics missing
                    if let Some(&(temp, wear, hours)) = rel_by_id.get(&dev_id_str) {
                        if disk.temperature_c.is_none() {
                            disk.temperature_c = temp;
                        }
                        if disk.health_percent.is_none() {
                            disk.health_percent = wear.map(|w| 100u8.saturating_sub(w));
                        }
                        if disk.power_on_hours.is_none() {
                            disk.power_on_hours = hours;
                        }
                    }

                    disks.push(disk);
                }
            }
        }
    }

    // Sort: C: drive first, then drives with letters, then disk number
    disks.sort_by(|a, b| {
        let has_c = |d: &PhysicalDiskHealth| d.drive_letters.iter().any(|l| l == "C:");
        has_c(b)
            .cmp(&has_c(a))
            .then_with(|| {
                b.drive_letters
                    .is_empty()
                    .cmp(&a.drive_letters.is_empty())
                    .reverse()
            })
            .then_with(|| a.disk_number.cmp(&b.disk_number))
    });

    let healthy_count = disks
        .iter()
        .filter(|d| d.verdict == DiskHealthVerdict::Good)
        .count();
    let caution_count = disks
        .iter()
        .filter(|d| d.verdict == DiskHealthVerdict::Caution)
        .count();
    let critical_count = disks
        .iter()
        .filter(|d| d.verdict == DiskHealthVerdict::Critical)
        .count();
    let hottest_temp_c = disks.iter().filter_map(|d| d.temperature_c).max();

    DiskHealthReport {
        scanned_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        total_disks: disks.len(),
        healthy_count,
        caution_count,
        critical_count,
        hottest_temp_c,
        disks,
    }
}

/// Safe 4 KiB-aligned buffer in pure safe Rust (`#[deny(unsafe_code)]`) for `FILE_FLAG_NO_BUFFERING`.
struct AlignedBuffer {
    raw: Vec<u8>,
    offset: usize,
    len: usize,
}

impl AlignedBuffer {
    fn new(len: usize, fill_random: bool) -> Self {
        let mut raw = vec![0u8; len + 4096];
        let addr = raw.as_ptr() as usize;
        let offset = (4096 - (addr % 4096)) % 4096;
        if fill_random {
            // Fast xorshift64 non-compressible pattern so SSD controllers cannot shortcut zero blocks
            let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
            for chunk in raw[offset..offset + len].as_chunks_mut::<8>().0 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                chunk.copy_from_slice(&state.to_le_bytes());
            }
        }
        Self { raw, offset, len }
    }

    fn as_slice(&self) -> &[u8] {
        &self.raw[self.offset..self.offset + self.len]
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.raw[self.offset..self.offset + self.len]
    }
}

/// RAII guard guaranteeing the temporary benchmark file is ALWAYS deleted on exit, cancel, or error.
struct BenchTempFileGuard(PathBuf);

impl Drop for BenchTempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn round1(val: f64) -> f64 {
    (val * 10.0).round() / 10.0
}

fn run_seq_write(path: &Path, total_bytes: u64, threads: usize) -> Result<(f64, u64), String> {
    const BLOCK: usize = 1024 * 1024; // 1 MiB
    let tcount = threads.max(1);
    let per_thread_bytes = ((total_bytes / tcount as u64) / BLOCK as u64).max(1) * BLOCK as u64;

    let started = Instant::now();
    std::thread::scope(|s| -> Result<(), String> {
        let mut handles = Vec::with_capacity(tcount);
        for tid in 0..tcount {
            let start_off = tid as u64 * per_thread_bytes;
            handles.push(s.spawn(move || -> Result<(), String> {
                let file = NativeDirectBenchFile::open(path, false, false)?;
                file.seek_to(start_off)?;
                let buf = AlignedBuffer::new(BLOCK, true);
                let blocks = (per_thread_bytes / BLOCK as u64) as usize;
                for _ in 0..blocks {
                    if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                    file.write_aligned(buf.as_slice())?;
                }
                Ok(())
            }));
        }
        for h in handles {
            h.join()
                .map_err(|_| "Benchmark worker panicked".to_string())??;
        }
        Ok(())
    })?;

    let secs = started.elapsed().as_secs_f64().max(0.001);
    let done_bytes = per_thread_bytes * tcount as u64;
    let mb_s = (done_bytes as f64) / (1024.0 * 1024.0) / secs;
    let iops = ((done_bytes / BLOCK as u64) as f64 / secs).round() as u64;
    Ok((round1(mb_s), iops))
}

fn run_seq_read(path: &Path, total_bytes: u64, threads: usize) -> Result<(f64, u64), String> {
    const BLOCK: usize = 1024 * 1024; // 1 MiB
    let tcount = threads.max(1);
    let per_thread_bytes = ((total_bytes / tcount as u64) / BLOCK as u64).max(1) * BLOCK as u64;

    let started = Instant::now();
    std::thread::scope(|s| -> Result<(), String> {
        let mut handles = Vec::with_capacity(tcount);
        for tid in 0..tcount {
            let start_off = tid as u64 * per_thread_bytes;
            handles.push(s.spawn(move || -> Result<(), String> {
                let file = NativeDirectBenchFile::open(path, false, false)?;
                file.seek_to(start_off)?;
                let mut buf = AlignedBuffer::new(BLOCK, false);
                let blocks = (per_thread_bytes / BLOCK as u64) as usize;
                for _ in 0..blocks {
                    if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                    let got = file.read_aligned(buf.as_mut_slice())?;
                    if got == 0 {
                        break;
                    }
                }
                Ok(())
            }));
        }
        for h in handles {
            h.join()
                .map_err(|_| "Benchmark worker panicked".to_string())??;
        }
        Ok(())
    })?;

    let secs = started.elapsed().as_secs_f64().max(0.001);
    let done_bytes = per_thread_bytes * tcount as u64;
    let mb_s = (done_bytes as f64) / (1024.0 * 1024.0) / secs;
    let iops = ((done_bytes / BLOCK as u64) as f64 / secs).round() as u64;
    Ok((round1(mb_s), iops))
}

fn run_rnd4k(
    path: &Path,
    total_bytes: u64,
    threads: usize,
    is_write: bool,
    run_duration: Duration,
) -> Result<(f64, u64), String> {
    const BLOCK: u64 = 4096;
    let total_blocks = (total_bytes / BLOCK).max(1);
    let tcount = threads.max(1);

    let started = Instant::now();
    let total_ops: u64 = std::thread::scope(|s| -> Result<u64, String> {
        let mut handles = Vec::with_capacity(tcount);
        for tid in 0..tcount {
            handles.push(s.spawn(move || -> Result<u64, String> {
                let file = NativeDirectBenchFile::open(path, false, true)?;
                let mut buf = AlignedBuffer::new(BLOCK as usize, is_write);
                let mut rng: u64 = 0xD1B5_4A32_D192_ED03u64.wrapping_add((tid as u64 + 1) * 9973);
                let deadline = Instant::now() + run_duration;
                let mut ops: u64 = 0;

                while Instant::now() < deadline {
                    if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
                        break;
                    }
                    // Run 32 I/Os between clock checks for minimal timing overhead
                    for _ in 0..32 {
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        let blk = rng % total_blocks;
                        file.seek_to(blk * BLOCK)?;
                        if is_write {
                            file.write_aligned(buf.as_slice())?;
                        } else {
                            file.read_aligned(buf.as_mut_slice())?;
                        }
                        ops += 1;
                    }
                }
                Ok(ops)
            }));
        }
        let mut sum = 0u64;
        for h in handles {
            sum += h
                .join()
                .map_err(|_| "Benchmark worker panicked".to_string())??;
        }
        Ok(sum)
    })?;

    let secs = started.elapsed().as_secs_f64().max(0.001);
    let done_bytes = total_ops.saturating_mul(BLOCK);
    let mb_s = (done_bytes as f64) / (1024.0 * 1024.0) / secs;
    let iops = (total_ops as f64 / secs).round() as u64;
    Ok((round1(mb_s), iops))
}

/// Runs a real unbuffered CrystalDiskMark-class 4-profile Read & Write benchmark on the target drive
/// using `FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH` (bypassing Windows RAM cache completely).
pub fn run_disk_benchmark<F>(
    drive_root: &str,
    test_size_mib: u32,
    on_progress: F,
) -> Result<DiskBenchmarkReport, AppError>
where
    F: Fn(DiskBenchmarkProgressEvent) + Sync + Send,
{
    BENCH_CANCEL_FLAG.store(false, Ordering::SeqCst);

    let trimmed = drive_root.trim();
    let norm_root = if trimmed.len() == 2 && trimmed.ends_with(':') {
        format!("{trimmed}\\")
    } else {
        trimmed.to_string()
    };

    let drives = enumerate_storage_drives_native();
    let Some(drv) = drives
        .iter()
        .find(|d| d.root_path.eq_ignore_ascii_case(&norm_root))
    else {
        return Err(AppError::InvalidPath(format!(
            "Drive not found: {norm_root}"
        )));
    };

    let clamped_mib = match test_size_mib {
        256 | 512 | 1024 => test_size_mib,
        _ => 512,
    };
    let total_bytes = u64::from(clamped_mib) * 1024 * 1024;
    let safety_margin = 2 * 1024 * 1024 * 1024u64; // Require >= test_size + 2 GiB free
    if drv.free_bytes < total_bytes.saturating_add(safety_margin) {
        return Err(AppError::Io(format!(
            "Not enough free space on {} (need at least {} GB free).",
            drv.device_id,
            (total_bytes + safety_margin) / (1024 * 1024 * 1024)
        )));
    }

    let drive_label = if drv.label.is_empty() {
        drv.device_id.clone()
    } else {
        format!("{} {}", drv.device_id, drv.label)
    };

    let started = Instant::now();
    let temp_path = PathBuf::from(&drv.root_path).join(".ghostsweep_bench.tmp");
    let _cleanup_guard = BenchTempFileGuard(temp_path.clone());

    // Step 0: Pre-allocate the unbuffered test file with random data
    on_progress(DiskBenchmarkProgressEvent {
        stage_id: "prepare".to_string(),
        stage_label: format!("Preparing {clamped_mib} MiB test file..."),
        progress_percent: 5,
        current_mb_s: None,
    });
    {
        let f = NativeDirectBenchFile::open(&temp_path, true, false).map_err(AppError::Io)?;
        let buf = AlignedBuffer::new(1024 * 1024, true);
        for _ in 0..clamped_mib {
            if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
                return Ok(DiskBenchmarkReport {
                    completed_at: Utc::now().to_rfc3339(),
                    drive_root: drv.root_path.clone(),
                    drive_label,
                    test_size_mib: clamped_mib,
                    duration_ms: started.elapsed().as_millis() as u64,
                    canceled: true,
                    profiles: Vec::new(),
                });
            }
            f.write_aligned(buf.as_slice()).map_err(AppError::Io)?;
        }
    }

    let mut profiles = Vec::with_capacity(4);

    // 1. SEQ1M Q8T1 (Peak Sequential 1 MiB — 4 parallel streams)
    on_progress(DiskBenchmarkProgressEvent {
        stage_id: "seq_q8_read".to_string(),
        stage_label: "SEQ1M Q8T1 · Read".to_string(),
        progress_percent: 16,
        current_mb_s: None,
    });
    let (seq8_r, seq8_riops) = run_seq_read(&temp_path, total_bytes, 4).map_err(AppError::Io)?;
    if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
        return Ok(build_canceled_report(
            drv,
            drive_label,
            clamped_mib,
            started,
            profiles,
        ));
    }

    on_progress(DiskBenchmarkProgressEvent {
        stage_id: "seq_q8_write".to_string(),
        stage_label: "SEQ1M Q8T1 · Write".to_string(),
        progress_percent: 28,
        current_mb_s: Some(seq8_r),
    });
    let (seq8_w, seq8_wiops) = run_seq_write(&temp_path, total_bytes, 4).map_err(AppError::Io)?;
    profiles.push(DiskBenchProfileResult {
        id: "seq1m_q8".to_string(),
        label: "SEQ1M Q8T1".to_string(),
        block_label: "1 MiB Multi-Queue".to_string(),
        read_mb_s: seq8_r,
        write_mb_s: seq8_w,
        read_iops: seq8_riops,
        write_iops: seq8_wiops,
    });
    if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
        return Ok(build_canceled_report(
            drv,
            drive_label,
            clamped_mib,
            started,
            profiles,
        ));
    }

    // 2. SEQ1M Q1T1 (Single-Queue Sequential 1 MiB)
    on_progress(DiskBenchmarkProgressEvent {
        stage_id: "seq_q1_read".to_string(),
        stage_label: "SEQ1M Q1T1 · Read".to_string(),
        progress_percent: 40,
        current_mb_s: Some(seq8_w),
    });
    let (seq1_r, seq1_riops) = run_seq_read(&temp_path, total_bytes, 1).map_err(AppError::Io)?;
    if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
        return Ok(build_canceled_report(
            drv,
            drive_label,
            clamped_mib,
            started,
            profiles,
        ));
    }

    on_progress(DiskBenchmarkProgressEvent {
        stage_id: "seq_q1_write".to_string(),
        stage_label: "SEQ1M Q1T1 · Write".to_string(),
        progress_percent: 52,
        current_mb_s: Some(seq1_r),
    });
    let (seq1_w, seq1_wiops) = run_seq_write(&temp_path, total_bytes, 1).map_err(AppError::Io)?;
    profiles.push(DiskBenchProfileResult {
        id: "seq1m_q1".to_string(),
        label: "SEQ1M Q1T1".to_string(),
        block_label: "1 MiB Single-Queue".to_string(),
        read_mb_s: seq1_r,
        write_mb_s: seq1_w,
        read_iops: seq1_riops,
        write_iops: seq1_wiops,
    });
    if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
        return Ok(build_canceled_report(
            drv,
            drive_label,
            clamped_mib,
            started,
            profiles,
        ));
    }

    // 3. RND4K Q32T1 (Random 4 KiB Multi-Queue — 4 parallel workers × 1.6s)
    on_progress(DiskBenchmarkProgressEvent {
        stage_id: "rnd4k_q32_read".to_string(),
        stage_label: "RND4K Q32T1 · Read".to_string(),
        progress_percent: 64,
        current_mb_s: Some(seq1_w),
    });
    let (rnd32_r, rnd32_riops) = run_rnd4k(
        &temp_path,
        total_bytes,
        4,
        false,
        Duration::from_millis(1600),
    )
    .map_err(AppError::Io)?;
    if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
        return Ok(build_canceled_report(
            drv,
            drive_label,
            clamped_mib,
            started,
            profiles,
        ));
    }

    on_progress(DiskBenchmarkProgressEvent {
        stage_id: "rnd4k_q32_write".to_string(),
        stage_label: "RND4K Q32T1 · Write".to_string(),
        progress_percent: 76,
        current_mb_s: Some(rnd32_r),
    });
    let (rnd32_w, rnd32_wiops) = run_rnd4k(
        &temp_path,
        total_bytes,
        4,
        true,
        Duration::from_millis(1600),
    )
    .map_err(AppError::Io)?;
    profiles.push(DiskBenchProfileResult {
        id: "rnd4k_q32".to_string(),
        label: "RND4K Q32T1".to_string(),
        block_label: "4 KiB Random Multi-Queue".to_string(),
        read_mb_s: rnd32_r,
        write_mb_s: rnd32_w,
        read_iops: rnd32_riops,
        write_iops: rnd32_wiops,
    });
    if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
        return Ok(build_canceled_report(
            drv,
            drive_label,
            clamped_mib,
            started,
            profiles,
        ));
    }

    // 4. RND4K Q1T1 (Random 4 KiB Single-Queue — Windows OS snappiness)
    on_progress(DiskBenchmarkProgressEvent {
        stage_id: "rnd4k_q1_read".to_string(),
        stage_label: "RND4K Q1T1 · Read".to_string(),
        progress_percent: 88,
        current_mb_s: Some(rnd32_w),
    });
    let (rnd1_r, rnd1_riops) = run_rnd4k(
        &temp_path,
        total_bytes,
        1,
        false,
        Duration::from_millis(1400),
    )
    .map_err(AppError::Io)?;
    if BENCH_CANCEL_FLAG.load(Ordering::Relaxed) {
        return Ok(build_canceled_report(
            drv,
            drive_label,
            clamped_mib,
            started,
            profiles,
        ));
    }

    on_progress(DiskBenchmarkProgressEvent {
        stage_id: "rnd4k_q1_write".to_string(),
        stage_label: "RND4K Q1T1 · Write".to_string(),
        progress_percent: 96,
        current_mb_s: Some(rnd1_r),
    });
    let (rnd1_w, rnd1_wiops) = run_rnd4k(
        &temp_path,
        total_bytes,
        1,
        true,
        Duration::from_millis(1400),
    )
    .map_err(AppError::Io)?;
    profiles.push(DiskBenchProfileResult {
        id: "rnd4k_q1".to_string(),
        label: "RND4K Q1T1".to_string(),
        block_label: "4 KiB Random Single-Queue".to_string(),
        read_mb_s: rnd1_r,
        write_mb_s: rnd1_w,
        read_iops: rnd1_riops,
        write_iops: rnd1_wiops,
    });

    on_progress(DiskBenchmarkProgressEvent {
        stage_id: "done".to_string(),
        stage_label: "Benchmark complete".to_string(),
        progress_percent: 100,
        current_mb_s: Some(rnd1_w),
    });

    Ok(DiskBenchmarkReport {
        completed_at: Utc::now().to_rfc3339(),
        drive_root: drv.root_path.clone(),
        drive_label,
        test_size_mib: clamped_mib,
        duration_ms: started.elapsed().as_millis() as u64,
        canceled: false,
        profiles,
    })
}

fn build_canceled_report(
    drv: &crate::native_win32::NativeStorageDrive,
    drive_label: String,
    test_size_mib: u32,
    started: Instant,
    profiles: Vec<DiskBenchProfileResult>,
) -> DiskBenchmarkReport {
    DiskBenchmarkReport {
        completed_at: Utc::now().to_rfc3339(),
        drive_root: drv.root_path.clone(),
        drive_label,
        test_size_mib,
        duration_ms: started.elapsed().as_millis() as u64,
        canceled: true,
        profiles,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_disk() -> PhysicalDiskHealth {
        PhysicalDiskHealth {
            id: "disk:0".to_string(),
            disk_number: 0,
            model: "Test SSD".to_string(),
            serial: None,
            firmware: None,
            media_type: "NVMe SSD".to_string(),
            bus_type: "NVMe PCIe".to_string(),
            size_bytes: 1_000_000_000_000,
            drive_letters: vec!["C:".to_string()],
            verdict: DiskHealthVerdict::Good,
            health_percent: None,
            temperature_c: None,
            power_on_hours: None,
            power_cycles: None,
            total_written_gb: None,
            total_read_gb: None,
            available_spare_pct: None,
            reallocated_sectors: None,
            pending_sectors: None,
            unsafe_shutdowns: None,
            media_errors: None,
            smart_source: String::new(),
            warnings: Vec::new(),
            attributes: Vec::new(),
        }
    }

    #[test]
    fn decodes_nvme_smart_log_health_and_tbw_accurately() {
        let mut disk = dummy_disk();
        let log = NativeNvmeSmartLog {
            critical_warning: 0,
            temperature_c: 42,
            available_spare_pct: 100,
            available_spare_threshold: 10,
            percentage_used: 4,
            data_units_read: 40_000_000,    // 20.48 TB
            data_units_written: 25_000_000, // 12.80 TB
            power_cycles: 420,
            power_on_hours: 1850,
            unsafe_shutdowns: 12,
            media_errors: 0,
        };
        decode_nvme_smart_log(&log, &mut disk);
        assert_eq!(disk.verdict, DiskHealthVerdict::Good);
        assert_eq!(disk.health_percent, Some(96));
        assert_eq!(disk.temperature_c, Some(42));
        assert_eq!(disk.power_on_hours, Some(1850));
        assert!(disk.total_written_gb.is_some_and(|w| w > 12_000.0));
        assert!(!disk.attributes.is_empty());
    }

    #[test]
    fn decodes_ata_smart_reallocated_and_ssd_life_left() {
        let mut disk = dummy_disk();
        let entries = vec![
            NativeAtaSmartEntry {
                id: 0x05,
                current: 99,
                worst: 99,
                threshold: Some(10),
                raw_value: 3,
            },
            NativeAtaSmartEntry {
                id: 0x09,
                current: 100,
                worst: 100,
                threshold: None,
                raw_value: 4512,
            },
            NativeAtaSmartEntry {
                id: 0xC2,
                current: 64,
                worst: 55,
                threshold: None,
                raw_value: 36,
            },
            NativeAtaSmartEntry {
                id: 0xE7,
                current: 93,
                worst: 93,
                threshold: Some(10),
                raw_value: 7,
            },
        ];
        decode_ata_smart_attributes(&entries, true, &mut disk);
        assert_eq!(disk.verdict, DiskHealthVerdict::Caution);
        assert_eq!(disk.reallocated_sectors, Some(3));
        assert_eq!(disk.temperature_c, Some(36));
        assert_eq!(disk.health_percent, Some(93));
        assert_eq!(disk.power_on_hours, Some(4512));
        assert!(!disk.warnings.is_empty());
    }

    #[test]
    fn creates_strictly_4kib_aligned_buffers_in_safe_rust() {
        let buf = AlignedBuffer::new(4096, true);
        let ptr = buf.as_slice().as_ptr() as usize;
        assert_eq!(ptr % 4096, 0);
        assert_eq!(buf.as_slice().len(), 4096);
    }

    #[test]
    fn live_windows_disk_health_enumerates_real_disks() {
        let report = list_disk_health();
        assert!(
            report.total_disks >= 1,
            "Expected at least one physical disk"
        );
    }
}
