//! Native Hardware Inspector (Plugged-class) — 100% safe Rust (`#[deny(unsafe_code)]`).
//!
//! Inspects real USB topology & port/cable speed bottlenecks, PCIe/NVMe link widths &
//! generations, physical RAM slots (DIMM by DIMM), and displays (physical connector,
//! GPU routing, refresh rate, color depth, and HDR) in strict read-only mode.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use chrono::Utc;
use wmi::{COMLibrary, Variant, WMIConnection};

use crate::models::{
    DisplayHardwareDevice, HardwareInspectorReport, HardwareLinkStatus, PcieHardwareDevice,
    RamSlotHardware, UsbHardwareDevice,
};
use crate::native_win32::{
    enumerate_detailed_displays_native, enumerate_pcie_devices_native,
    enumerate_usb_devices_native, NativeDetailedDisplay, NativePcieDevice, NativeUsbDevice,
};

fn wmi_string(row: &HashMap<String, Variant>, key: &str) -> Option<String> {
    match row.get(key) {
        Some(Variant::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        _ => None,
    }
}

fn wmi_u64(row: &HashMap<String, Variant>, key: &str) -> Option<u64> {
    match row.get(key) {
        Some(Variant::UI1(v)) => Some(u64::from(*v)),
        Some(Variant::UI2(v)) => Some(u64::from(*v)),
        Some(Variant::UI4(v)) => Some(u64::from(*v)),
        Some(Variant::UI8(v)) => Some(*v),
        Some(Variant::I2(v)) if *v >= 0 => Some(*v as u64),
        Some(Variant::I4(v)) if *v >= 0 => Some(*v as u64),
        Some(Variant::I8(v)) if *v >= 0 => Some(*v as u64),
        Some(Variant::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn format_bcd_usb(bcd: u16) -> String {
    let major = (bcd >> 8) & 0xFF;
    let minor = (bcd >> 4) & 0x0F;
    let sub = bcd & 0x0F;
    if major == 0 {
        return "USB".to_string();
    }
    if sub > 0 {
        format!("USB {major}.{minor}.{sub}")
    } else {
        format!("USB {major}.{minor}")
    }
}

/// Evaluates a native USB port connection for real speed/cable/port bottlenecks.
pub fn analyze_usb_device(raw: NativeUsbDevice) -> UsbHardwareDevice {
    let (current_speed, current_speed_mbps) = if raw.operating_superspeed_plus {
        ("USB 3.2 Gen 2 (10+ Gbps)".to_string(), 10_000)
    } else if raw.operating_superspeed || raw.speed_code >= 3 {
        ("USB 3.0 (5 Gbps)".to_string(), 5_000)
    } else {
        match raw.speed_code {
            0 => ("USB 1.1 Low (1.5 Mbps)".to_string(), 2),
            1 => ("USB 1.1 Full (12 Mbps)".to_string(), 12),
            _ => ("USB 2.0 High (480 Mbps)".to_string(), 480),
        }
    };

    let device_is_ss_plus = raw.capable_superspeed_plus || raw.bcd_usb >= 0x0310;
    let device_is_ss = raw.capable_superspeed || raw.bcd_usb >= 0x0300 || device_is_ss_plus;

    let max_device_speed = if device_is_ss_plus {
        "USB 3.2 Gen 2 (10+ Gbps)".to_string()
    } else if device_is_ss {
        "USB 3.0 (5 Gbps)".to_string()
    } else if raw.bcd_usb >= 0x0200 {
        "USB 2.0 (480 Mbps)".to_string()
    } else {
        "USB 1.1 (12 Mbps)".to_string()
    };

    let (status, status_note) = if device_is_ss && current_speed_mbps <= 480 {
        if raw.port_supports_usb3 {
            (
                HardwareLinkStatus::Bottleneck,
                Some(
                    "USB 3.x device running at USB 2.0 (480 Mbps) on a USB 3.x port — check your USB cable or adapter."
                        .to_string(),
                ),
            )
        } else {
            (
                HardwareLinkStatus::Bottleneck,
                Some(
                    "USB 3.x device plugged into a USB 2.0 port (480 Mbps) — move it to a blue/teal/red USB 3.x port for full speed."
                        .to_string(),
                ),
            )
        }
    } else if raw.capable_superspeed_plus
        && !raw.operating_superspeed_plus
        && current_speed_mbps == 5_000
    {
        (
            HardwareLinkStatus::Info,
            Some(
                "10 Gbps USB 3.2 Gen 2 device operating at 5 Gbps (USB 3.0 port or 5 Gbps cable)."
                    .to_string(),
            ),
        )
    } else {
        (HardwareLinkStatus::Optimal, None)
    };

    UsbHardwareDevice {
        id: format!(
            "usb:{}:{}:{:04x}:{:04x}",
            raw.hub_path.to_ascii_lowercase(),
            raw.port_number,
            raw.vendor_id,
            raw.product_id
        ),
        name: raw.name,
        manufacturer: raw.manufacturer,
        device_class: raw.device_class,
        hub_name: raw.hub_name,
        port_number: raw.port_number,
        vendor_id: format!("{:04X}", raw.vendor_id),
        product_id: format!("{:04X}", raw.product_id),
        usb_spec: format_bcd_usb(raw.bcd_usb),
        current_speed,
        current_speed_mbps,
        max_device_speed,
        port_supports_usb3: raw.port_supports_usb3,
        is_hub: raw.is_hub,
        status,
        status_note,
        pnp_id: raw.pnp_id,
    }
}

fn format_pcie_link(gen: Option<u32>, width: Option<u32>) -> String {
    match (gen, width) {
        (Some(g), Some(w)) if g > 0 && w > 0 => format!("Gen {g} x{w}"),
        (None, Some(w)) if w > 0 => format!("x{w}"),
        (Some(g), None) if g > 0 => format!("Gen {g}"),
        _ => "Unknown".to_string(),
    }
}

fn is_noise_pcie_bridge(raw: &NativePcieDevice) -> bool {
    let class_lower = raw.device_class.to_ascii_lowercase();
    let name_lower = raw.name.to_ascii_lowercase();
    class_lower == "system"
        && (name_lower == "amd pci"
            || name_lower.contains("root port")
            || name_lower.contains("bridge")
            || name_lower.contains("upstream")
            || name_lower.contains("downstream")
            || name_lower.contains("puente"))
}

/// Evaluates a PCIe device's live vs. maximum link width & generation without false-flagging
/// normal GPU idle PCIe ASPM power saving.
pub fn analyze_pcie_device(raw: NativePcieDevice) -> PcieHardwareDevice {
    let current_link_label = format_pcie_link(raw.current_gen, raw.current_width);
    let max_link_label = format_pcie_link(raw.max_gen, raw.max_width);

    let class_lower = raw.device_class.to_ascii_lowercase();
    let name_lower = raw.name.to_ascii_lowercase();
    let is_gpu = class_lower == "display"
        || name_lower.contains("geforce")
        || name_lower.contains("radeon")
        || name_lower.contains("rtx")
        || name_lower.contains("rx ");
    let is_nvme = name_lower.contains("nvme") || name_lower.contains("nvm express");

    let width_downgraded = matches!(
        (raw.current_width, raw.max_width),
        (Some(cur), Some(max)) if cur > 0 && max > 0 && cur < max
    );
    let gen_downgraded = matches!(
        (raw.current_gen, raw.max_gen),
        (Some(cur), Some(max)) if cur > 0 && max > 0 && cur < max
    );

    let (status, status_note) = if width_downgraded {
        let cur_w = raw.current_width.unwrap_or(0);
        let max_w = raw.max_width.unwrap_or(0);
        if is_gpu {
            (
                HardwareLinkStatus::Bottleneck,
                Some(format!(
                    "GPU running at x{cur_w} instead of x{max_w} — check motherboard slot, reseat the GPU, or verify M.2 lane sharing in BIOS."
                )),
            )
        } else if is_nvme {
            (
                HardwareLinkStatus::Bottleneck,
                Some(format!(
                    "NVMe drive running at x{cur_w} instead of x{max_w} — slot bandwidth is halved."
                )),
            )
        } else {
            (
                HardwareLinkStatus::Bottleneck,
                Some(format!(
                    "Running at x{cur_w} lanes instead of x{max_w} max supported lanes."
                )),
            )
        }
    } else if gen_downgraded {
        let cur_g = raw.current_gen.unwrap_or(0);
        let max_g = raw.max_gen.unwrap_or(0);
        if is_gpu {
            // GPUs drop Gen4/Gen5 -> Gen1/Gen2 at desktop idle via normal PCIe ASPM power saving.
            (
                HardwareLinkStatus::Info,
                Some(format!(
                    "PCIe idle power saving active (currently Gen {cur_g}, ramps up to Gen {max_g} under GPU load)."
                )),
            )
        } else if is_nvme && max_g >= 4 && cur_g <= 3 {
            (
                HardwareLinkStatus::Bottleneck,
                Some(format!(
                    "PCIe Gen {max_g} NVMe drive operating at Gen {cur_g} — likely installed in a Gen {cur_g} M.2 slot."
                )),
            )
        } else {
            (
                HardwareLinkStatus::Info,
                Some(format!(
                    "Operating at PCIe Gen {cur_g} (device supports up to Gen {max_g})."
                )),
            )
        }
    } else {
        (HardwareLinkStatus::Optimal, None)
    };

    PcieHardwareDevice {
        id: format!("pcie:{}", raw.pnp_id.to_ascii_lowercase()),
        name: raw.name,
        manufacturer: raw.manufacturer,
        device_class: raw.device_class,
        location: raw.location,
        pnp_id: raw.pnp_id,
        current_gen: raw.current_gen,
        max_gen: raw.max_gen,
        current_width: raw.current_width,
        max_width: raw.max_width,
        current_link_label,
        max_link_label,
        status,
        status_note,
    }
}

fn smbios_memory_type_label(code: u64) -> String {
    match code {
        20 => "DDR",
        21 => "DDR2",
        24 => "DDR3",
        26 => "DDR4",
        30 => "LPDDR4",
        34 => "DDR5",
        35 => "LPDDR5",
        _ => "DDR",
    }
    .to_string()
}

fn is_integrated_gpu_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    if l.contains("nvidia") || l.contains("geforce") || l.contains("quadro") {
        return false;
    }
    if l.contains("radeon rx") || l.contains("radeon pro") || l.contains("intel(r) arc") {
        return false;
    }
    l.contains("uhd graphics")
        || l.contains("iris")
        || l.contains("hd graphics")
        || l == "amd radeon(tm) graphics"
        || l == "amd radeon graphics"
        || l.contains("vega 8")
        || l.contains("vega 7")
        || l.contains("vega 11")
        || l.contains("microsoft basic")
}

/// Evaluates RAM slots (populated DIMMs + empty motherboard slots) for XMP/EXPO and channel bottlenecks.
fn inspect_ram_and_gpus(
    wmi: &WMIConnection,
) -> (
    Vec<RamSlotHardware>,
    u64,
    usize,
    String,
    Vec<(String, String)>,
) {
    // 1. Query total physical slots from Win32_PhysicalMemoryArray (Use == 3 means System Memory)
    let mut total_slots: usize = 0;
    if let Ok(arrays) = wmi.raw_query::<HashMap<String, Variant>>(
        "SELECT MemoryDevices, Use FROM Win32_PhysicalMemoryArray",
    ) {
        for row in arrays {
            let usage = wmi_u64(&row, "Use").unwrap_or(3);
            if usage == 3 {
                if let Some(count) = wmi_u64(&row, "MemoryDevices") {
                    total_slots = total_slots.saturating_add(count as usize);
                }
            }
        }
    }

    // 2. Query populated DIMMs
    let mut populated_slots = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut distinct_channels: HashSet<String> = HashSet::new();

    if let Ok(rows) = wmi.raw_query::<HashMap<String, Variant>>(
        "SELECT DeviceLocator, BankLabel, Manufacturer, PartNumber, Capacity, Speed, ConfiguredClockSpeed, ConfiguredVoltage, SMBIOSMemoryType FROM Win32_PhysicalMemory",
    ) {
        for (idx, row) in rows.into_iter().enumerate() {
            let cap = wmi_u64(&row, "Capacity").unwrap_or(0);
            if cap == 0 {
                continue;
            }
            total_bytes = total_bytes.saturating_add(cap);

            let slot_label = wmi_string(&row, "DeviceLocator")
                .unwrap_or_else(|| format!("DIMM {}", idx + 1));
            let bank_label = wmi_string(&row, "BankLabel");
            let manufacturer = wmi_string(&row, "Manufacturer")
                .filter(|m| !m.eq_ignore_ascii_case("unknown") && !m.starts_with("0000"));
            let part_number = wmi_string(&row, "PartNumber");
            let rated_mt_s = wmi_u64(&row, "Speed").filter(|&s| s > 0).map(|s| s as u32);
            let configured_mt_s = wmi_u64(&row, "ConfiguredClockSpeed")
                .filter(|&s| s > 0)
                .map(|s| s as u32)
                .or(rated_mt_s);
            let voltage_mv = wmi_u64(&row, "ConfiguredVoltage")
                .filter(|&v| v > 0)
                .map(|v| v as u32);
            let mem_type_code = wmi_u64(&row, "SMBIOSMemoryType").unwrap_or(0);
            let memory_type = if mem_type_code > 0 {
                smbios_memory_type_label(mem_type_code)
            } else if configured_mt_s.unwrap_or(0) >= 4800 {
                "DDR5".to_string()
            } else {
                "DDR4".to_string()
            };

            // Track channel identity for Dual-Channel detection
            let locator_upper = slot_label.to_ascii_uppercase();
            if locator_upper.contains('A') {
                distinct_channels.insert("A".to_string());
            } else if locator_upper.contains('B') {
                distinct_channels.insert("B".to_string());
            } else if let Some(ref b) = bank_label {
                distinct_channels.insert(b.to_ascii_uppercase());
            } else {
                distinct_channels.insert(format!("CH{idx}"));
            }

            let mut status = HardwareLinkStatus::Optimal;
            let mut status_note = None;

            if let (Some(cfg), Some(rated)) = (configured_mt_s, rated_mt_s) {
                if cfg + 100 < rated {
                    status = HardwareLinkStatus::Bottleneck;
                    status_note = Some(format!(
                        "Running at {cfg} MT/s below rated {rated} MT/s — enable XMP / DOCP / EXPO in BIOS."
                    ));
                }
            } else if let Some(cfg) = configured_mt_s {
                if memory_type == "DDR4" && cfg <= 2400 {
                    status = HardwareLinkStatus::Bottleneck;
                    status_note = Some(format!(
                        "Running at JEDEC base speed ({cfg} MT/s) — check if XMP / DOCP is enabled in BIOS."
                    ));
                } else if memory_type == "DDR5" && cfg <= 4800 {
                    status = HardwareLinkStatus::Info;
                    status_note = Some(format!(
                        "Running at JEDEC DDR5 base ({cfg} MT/s) — enable EXPO / XMP in BIOS if your kit is rated higher."
                    ));
                }
            }

            populated_slots.push(RamSlotHardware {
                id: format!("ram:{idx}:{}", slot_label.to_ascii_lowercase()),
                slot_label,
                bank_label,
                populated: true,
                capacity_bytes: cap,
                memory_type,
                configured_mt_s,
                rated_mt_s,
                manufacturer,
                part_number,
                voltage_mv,
                status,
                status_note,
            });
        }
    }

    let populated_count = populated_slots.len();
    let effective_total_slots = total_slots.max(populated_count);

    let channel_mode = if populated_count == 0 {
        "Unknown".to_string()
    } else if populated_count == 1 {
        "Single-Channel".to_string()
    } else if distinct_channels.len() >= 2 {
        "Dual-Channel".to_string()
    } else {
        "Single-Channel (Misplaced)".to_string()
    };

    // Flag single-channel bottleneck on multi-slot motherboards
    if effective_total_slots >= 2 && populated_count == 2 && distinct_channels.len() == 1 {
        for slot in &mut populated_slots {
            slot.status = HardwareLinkStatus::Bottleneck;
            slot.status_note = Some(
                "Both RAM sticks are in the same memory channel (Single-Channel) — move one stick to the matching alternating slot (e.g. A2 + B2)."
                    .to_string(),
            );
        }
    } else if effective_total_slots >= 2 && populated_count == 1 {
        if let Some(first) = populated_slots.first_mut() {
            if first.status == HardwareLinkStatus::Optimal {
                first.status = HardwareLinkStatus::Info;
                first.status_note = Some(
                    "Only 1 RAM stick installed (Single-Channel). Adding a second matching stick enables Dual-Channel bandwidth."
                        .to_string(),
                );
            }
        }
    }

    // Fill empty motherboard slots so the user sees the full physical slot layout
    let mut slots = populated_slots;
    if effective_total_slots > slots.len() {
        let missing = effective_total_slots - slots.len();
        for i in 0..missing {
            slots.push(RamSlotHardware {
                id: format!("ram:empty:{i}"),
                slot_label: format!("Empty Slot {}", i + 1),
                bank_label: None,
                populated: false,
                capacity_bytes: 0,
                memory_type: "—".to_string(),
                configured_mt_s: None,
                rated_mt_s: None,
                manufacturer: None,
                part_number: None,
                voltage_mv: None,
                status: HardwareLinkStatus::Optimal,
                status_note: None,
            });
        }
    }

    // 3. Query GPUs (`Win32_VideoController`) to map CCD adapter paths (`VEN_XXXX&DEV_YYYY`) to GPU names
    let mut gpus: Vec<(String, String)> = Vec::new();
    if let Ok(rows) = wmi.raw_query::<HashMap<String, Variant>>(
        "SELECT Name, PNPDeviceID FROM Win32_VideoController",
    ) {
        for row in rows {
            if let (Some(name), Some(pnp)) =
                (wmi_string(&row, "Name"), wmi_string(&row, "PNPDeviceID"))
            {
                gpus.push((pnp.to_ascii_uppercase(), name));
            }
        }
    }

    (
        slots,
        total_bytes,
        effective_total_slots,
        channel_mode,
        gpus,
    )
}

fn extract_ven_dev(text: &str) -> Option<String> {
    let upper = text.to_ascii_uppercase();
    let ven_idx = upper.find("VEN_")?;
    let after_ven = &upper[ven_idx..];
    let dev_idx = after_ven.find("DEV_")?;
    let end = (dev_idx + 8).min(after_ven.len());
    Some(after_ven[..end].to_string())
}

fn analyze_displays(
    raw_displays: Vec<NativeDetailedDisplay>,
    gpus: &[(String, String)],
) -> Vec<DisplayHardwareDevice> {
    let has_dedicated_gpu = gpus.iter().any(|(_, name)| !is_integrated_gpu_name(name));

    let mut out = Vec::with_capacity(raw_displays.len());
    for (idx, d) in raw_displays.into_iter().enumerate() {
        let adapter_ven_dev = extract_ven_dev(&d.adapter_path);
        let gpu_name = adapter_ven_dev
            .as_deref()
            .and_then(|vd| {
                gpus.iter()
                    .find(|(pnp, _)| pnp.contains(vd))
                    .map(|(_, name)| name.clone())
            })
            .or_else(|| gpus.first().map(|(_, name)| name.clone()))
            .unwrap_or_else(|| "Display Adapter".to_string());

        let gpu_is_integrated = is_integrated_gpu_name(&gpu_name);
        let is_internal_panel = d.connector.contains("Internal") || d.connector.contains("eDP");

        let mut status = HardwareLinkStatus::Optimal;
        let mut status_note = None;

        if has_dedicated_gpu && gpu_is_integrated && !is_internal_panel {
            status = HardwareLinkStatus::Bottleneck;
            status_note = Some(format!(
                "Monitor is plugged into integrated graphics ({gpu_name}) instead of your dedicated GPU — move the cable to your GPU's DisplayPort/HDMI port."
            ));
        } else if d.max_hz > d.current_hz + 1 {
            status = HardwareLinkStatus::Bottleneck;
            status_note = Some(format!(
                "Running at {} Hz even though this monitor supports {} Hz at {}×{} — change refresh rate in Windows Display Settings.",
                d.current_hz, d.max_hz, d.width, d.height
            ));
        }

        out.push(DisplayHardwareDevice {
            id: format!("display:{idx}:{}", d.gdi_name.to_ascii_lowercase()),
            name: d.friendly_name,
            gdi_name: d.gdi_name,
            primary: d.primary,
            connector: d.connector,
            gpu_name,
            gpu_is_integrated,
            width: d.width,
            height: d.height,
            current_hz: d.current_hz,
            max_hz: d.max_hz,
            bits_per_channel: d.bits_per_channel,
            hdr_supported: d.hdr_supported,
            hdr_enabled: d.hdr_enabled,
            status,
            status_note,
        });
    }

    // Primary display first
    out.sort_by(|a, b| b.primary.cmp(&a.primary).then_with(|| a.name.cmp(&b.name)));
    out
}

/// Runs a complete Plugged-class native hardware inspection (USB, PCIe, RAM slots, Displays).
pub fn inspect_hardware() -> HardwareInspectorReport {
    let started = Instant::now();

    // 1. USB topology & port/cable speed bottlenecks
    let mut usb_devices: Vec<UsbHardwareDevice> = enumerate_usb_devices_native()
        .into_iter()
        .filter(|d| !d.is_hub)
        .map(analyze_usb_device)
        .collect();
    // Deduplicate identical PNP IDs if reported on mirrored USB 2.0/3.0 companion hubs
    let mut seen_usb = HashSet::new();
    usb_devices.retain(|d| {
        let key = d
            .pnp_id
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| d.id.clone());
        seen_usb.insert(key)
    });
    usb_devices.sort_by(|a, b| {
        let rank = |s: HardwareLinkStatus| match s {
            HardwareLinkStatus::Bottleneck => 0u8,
            HardwareLinkStatus::Info => 1,
            HardwareLinkStatus::Optimal => 2,
        };
        rank(a.status)
            .cmp(&rank(b.status))
            .then_with(|| b.current_speed_mbps.cmp(&a.current_speed_mbps))
            .then_with(|| a.name.cmp(&b.name))
    });

    // 2. PCIe devices (GPUs, NVMe, NICs, Capture/Audio, USB controllers)
    let mut pcie_devices: Vec<PcieHardwareDevice> = enumerate_pcie_devices_native()
        .into_iter()
        .filter(|d| !is_noise_pcie_bridge(d))
        .map(analyze_pcie_device)
        .collect();
    pcie_devices.sort_by(|a, b| {
        let rank = |s: HardwareLinkStatus| match s {
            HardwareLinkStatus::Bottleneck => 0u8,
            HardwareLinkStatus::Info => 1,
            HardwareLinkStatus::Optimal => 2,
        };
        let prio = |d: &PcieHardwareDevice| {
            let c = d.device_class.to_ascii_lowercase();
            let n = d.name.to_ascii_lowercase();
            if c == "display" {
                0u8
            } else if n.contains("nvme") || c == "scsicontroller" {
                1
            } else if c == "net" {
                2
            } else {
                3
            }
        };
        rank(a.status)
            .cmp(&rank(b.status))
            .then_with(|| prio(a).cmp(&prio(b)))
            .then_with(|| b.max_width.unwrap_or(0).cmp(&a.max_width.unwrap_or(0)))
            .then_with(|| a.name.cmp(&b.name))
    });

    // 3. RAM slots + GPU name map via WMI
    let (ram_slots, ram_total_bytes, ram_total_slots, ram_channel_mode, gpus) =
        if let Ok(com) = COMLibrary::new() {
            if let Ok(wmi) = WMIConnection::new(com) {
                inspect_ram_and_gpus(&wmi)
            } else {
                (Vec::new(), 0, 0, "Unknown".to_string(), Vec::new())
            }
        } else {
            (Vec::new(), 0, 0, "Unknown".to_string(), Vec::new())
        };

    // 4. Displays with CCD connector, GPU routing, refresh rate, bit depth, HDR
    let displays = analyze_displays(enumerate_detailed_displays_native(), &gpus);

    let usb_bottlenecks = usb_devices
        .iter()
        .filter(|d| d.status == HardwareLinkStatus::Bottleneck)
        .count();
    let pcie_bottlenecks = pcie_devices
        .iter()
        .filter(|d| d.status == HardwareLinkStatus::Bottleneck)
        .count();
    let ram_bottlenecks = if ram_slots
        .iter()
        .any(|s| s.status == HardwareLinkStatus::Bottleneck)
    {
        1
    } else {
        0
    };
    let display_bottlenecks = displays
        .iter()
        .filter(|d| d.status == HardwareLinkStatus::Bottleneck)
        .count();
    let ram_populated_slots = ram_slots.iter().filter(|s| s.populated).count();

    HardwareInspectorReport {
        scanned_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        total_bottlenecks: usb_bottlenecks
            + pcie_bottlenecks
            + ram_bottlenecks
            + display_bottlenecks,
        usb_count: usb_devices.len(),
        usb_bottlenecks,
        pcie_count: pcie_devices.len(),
        pcie_bottlenecks,
        ram_total_bytes,
        ram_populated_slots,
        ram_total_slots,
        ram_channel_mode,
        ram_bottlenecks,
        display_count: displays.len(),
        display_bottlenecks,
        usb_devices,
        pcie_devices,
        ram_slots,
        displays,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_usb3_device_downgraded_to_usb2_on_usb3_port_and_usb2_port() {
        let on_usb2_port = analyze_usb_device(NativeUsbDevice {
            hub_name: "USB Root Hub (USB 3.0)".to_string(),
            hub_path: r"\\?\usb#root_hub30".to_string(),
            port_number: 2,
            name: "Samsung T7 Shield SSD".to_string(),
            manufacturer: Some("Samsung".to_string()),
            device_class: Some("USB".to_string()),
            pnp_id: Some("USB\\VID_04E8&PID_61F5\\DEMO1".to_string()),
            vendor_id: 0x04E8,
            product_id: 0x61F5,
            bcd_usb: 0x0320,
            speed_code: 2, // High Speed (480 Mbps)
            is_hub: false,
            port_supports_usb3: false,
            operating_superspeed: false,
            capable_superspeed: true,
            operating_superspeed_plus: false,
            capable_superspeed_plus: true,
        });
        assert_eq!(on_usb2_port.status, HardwareLinkStatus::Bottleneck);
        assert!(on_usb2_port
            .status_note
            .as_deref()
            .unwrap_or("")
            .contains("USB 2.0 port"));

        let bad_cable = analyze_usb_device(NativeUsbDevice {
            hub_name: "USB Root Hub (USB 3.0)".to_string(),
            hub_path: r"\\?\usb#root_hub30".to_string(),
            port_number: 4,
            name: "Elgato HD60 X".to_string(),
            manufacturer: Some("Elgato".to_string()),
            device_class: Some("USB".to_string()),
            pnp_id: Some("USB\\VID_0FD9&PID_0082\\DEMO2".to_string()),
            vendor_id: 0x0FD9,
            product_id: 0x0082,
            bcd_usb: 0x0300,
            speed_code: 2,
            is_hub: false,
            port_supports_usb3: true,
            operating_superspeed: false,
            capable_superspeed: true,
            operating_superspeed_plus: false,
            capable_superspeed_plus: false,
        });
        assert_eq!(bad_cable.status, HardwareLinkStatus::Bottleneck);
        assert!(bad_cable
            .status_note
            .as_deref()
            .unwrap_or("")
            .contains("cable"));
    }

    #[test]
    fn distinguishes_gpu_idle_aspm_from_real_pcie_lane_bottleneck() {
        let idle_gpu = analyze_pcie_device(NativePcieDevice {
            pnp_id: "PCI\\VEN_10DE&DEV_2484\\0".to_string(),
            name: "NVIDIA GeForce RTX 3070".to_string(),
            manufacturer: Some("NVIDIA".to_string()),
            device_class: "Display".to_string(),
            location: Some("PCI bus 1, device 0, function 0".to_string()),
            current_gen: Some(1),
            max_gen: Some(4),
            current_width: Some(16),
            max_width: Some(16),
        });
        // Idle Gen 1 x16 is normal ASPM power saving, NOT a bottleneck!
        assert_eq!(idle_gpu.status, HardwareLinkStatus::Info);

        let throttled_gpu = analyze_pcie_device(NativePcieDevice {
            pnp_id: "PCI\\VEN_10DE&DEV_2484\\1".to_string(),
            name: "NVIDIA GeForce RTX 3070".to_string(),
            manufacturer: Some("NVIDIA".to_string()),
            device_class: "Display".to_string(),
            location: Some("PCI bus 1, device 0, function 0".to_string()),
            current_gen: Some(4),
            max_gen: Some(4),
            current_width: Some(8),
            max_width: Some(16),
        });
        assert_eq!(throttled_gpu.status, HardwareLinkStatus::Bottleneck);
        assert!(throttled_gpu
            .status_note
            .as_deref()
            .unwrap_or("")
            .contains("x8 instead of x16"));
    }

    #[test]
    fn live_windows_hardware_inspector_enumerates_real_hardware() {
        let report = inspect_hardware();
        eprintln!(
            "LIVE HARDWARE: usb={} ({} bottlenecks), pcie={} ({} bottlenecks), ram={}GB ({}/{} slots, {}), displays={} ({} bottlenecks)",
            report.usb_count,
            report.usb_bottlenecks,
            report.pcie_count,
            report.pcie_bottlenecks,
            report.ram_total_bytes / (1024 * 1024 * 1024),
            report.ram_populated_slots,
            report.ram_total_slots,
            report.ram_channel_mode,
            report.display_count,
            report.display_bottlenecks
        );
        for d in report.usb_devices.iter().take(6) {
            eprintln!(
                "  USB: {} | {} ({:?}) | hub={} p{}",
                d.name, d.current_speed, d.status, d.hub_name, d.port_number
            );
        }
        for p in report.pcie_devices.iter().take(6) {
            eprintln!(
                "  PCIe: {} [{}] | cur={} max={} ({:?})",
                p.name, p.device_class, p.current_link_label, p.max_link_label, p.status
            );
        }
        for m in &report.displays {
            eprintln!(
                "  DISP: {} [{}] | {}x{} @ {}/{}Hz | GPU={} | {:?} | HDR={}/{}",
                m.name,
                m.connector,
                m.width,
                m.height,
                m.current_hz,
                m.max_hz,
                m.gpu_name,
                m.bits_per_channel,
                m.hdr_supported,
                m.hdr_enabled
            );
        }
        assert!(report.pcie_count > 0 || report.ram_total_bytes > 0 || report.display_count > 0);
    }
}
