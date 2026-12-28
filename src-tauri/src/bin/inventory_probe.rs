use std::path::PathBuf;

use ghostsweep_lib::inventory::ActiveInventory;
use ghostsweep_lib::models::InventorySource;

fn main() {
    println!("=== GhostSweep Forensic Inventory Probe (Read-Only) ===");
    let inv = ActiveInventory::build_live();
    let s = &inv.summary;

    println!("Scan duration       : {} ms", s.scan_duration_ms);
    println!("Read-only mode      : {}", s.read_only_mode);
    println!("Total active items  : {}", s.total_items);
    println!("  - HKLM 64-bit     : {}", s.hklm_programs);
    println!("  - HKLM WOW6432    : {}", s.wow6432_programs);
    println!("  - HKCU Uninstall  : {}", s.hkcu_programs);
    println!("  - Appx / MSIX     : {}", s.appx_packages);
    println!("  - Active Services : {}", s.active_services);
    println!("  - Steam/Epic Games: {}", s.steam_and_epic_games);
    println!("  - Custom/Other Drv: {}", s.custom_drive_apps);
    println!("Unique publishers   : {}", s.unique_publishers);
    println!("Tracked install dirs: {}", s.tracked_install_paths);
    println!(
        "Static whitelist    : {} folder rules",
        inv.whitelist().rule_count()
    );

    println!("\n--- Sample HKLM/HKCU Programs (first 8) ---");
    for item in inv
        .items
        .iter()
        .filter(|i| {
            matches!(
                i.source,
                InventorySource::HklmUninstall
                    | InventorySource::HklmWow6432Uninstall
                    | InventorySource::HkcuUninstall
            )
        })
        .take(8)
    {
        println!(
            "  * {} | Publisher: {} | Path: {}",
            item.display_name,
            item.publisher.as_deref().unwrap_or("-"),
            item.install_location
                .as_deref()
                .or_else(|| item.inferred_paths.first().map(|s| s.as_str()))
                .unwrap_or("-")
        );
    }

    println!("\n--- Sample Whitelist & Cross-Reference Checks ---");
    let probes = [
        ("Microsoft", Some(r"C:\ProgramData\Microsoft")),
        (
            "NVIDIA Corporation",
            Some(r"C:\Program Files\NVIDIA Corporation"),
        ),
        ("Steam", Some(r"C:\Program Files (x86)\Steam")),
        (
            "GhostSweepFakeUninstalledApp",
            Some(r"C:\Program Files\GhostSweepFakeUninstalledApp"),
        ),
    ];

    for (name, path) in probes {
        let p = path.map(PathBuf::from);
        let res = inv.match_candidate(name, p.as_deref());
        println!("  [{}] -> {:?}", name, res);
    }
}
