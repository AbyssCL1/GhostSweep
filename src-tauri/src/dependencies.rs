//! Pure-Rust Anti-Cheat Dependency Analyzer (`#[deny(unsafe_code)]`).
//!
//! Strictly focused on **Anti-Cheat software** (Anti-Cheat Expert / ACE, Riot Vanguard,
//! Easy Anti-Cheat, BattlEye, EA AntiCheat / Javelin, FACEIT AC, GameGuard, RICOCHET,
//! XIGNCODE3, PunkBuster) — intentionally ignores Visual C++ Redistributables and shared
//! system runtimes so users are never misled into uninstalling libraries that portable apps,
//! plugins, or future games may rely on.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use jwalk::WalkDir;
use rayon::prelude::*;

use crate::models::{
    ComponentDependencyInfo, DependentAppRef, InstalledProgram, SharedComponentKind,
    UninstallerCategory,
};

struct ClassifiedAntiCheat {
    key: &'static str,
    label: &'static str,
}

/// Identifies whether an installed program is a standalone Anti-Cheat package.
/// Deliberately excludes Visual C++, .NET, WebView2, PhysX, DirectX, and other shared runtimes.
fn classify_anti_cheat(program: &InstalledProgram) -> Option<ClassifiedAntiCheat> {
    let lower = program.name.to_ascii_lowercase();
    let pub_lower = program
        .publisher
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    if lower.contains("anti-cheat expert")
        || lower.contains("anticheatexpert")
        || lower.contains("ace-guard")
        || lower.contains("sguard")
        || (lower.contains("ace") && pub_lower.contains("tencent"))
    {
        return Some(ClassifiedAntiCheat {
            key: "ace",
            label: "Anti-Cheat Expert (ACE)",
        });
    }
    if lower.contains("riot vanguard") || (lower == "vanguard" && pub_lower.contains("riot")) {
        return Some(ClassifiedAntiCheat {
            key: "vanguard",
            label: "Riot Vanguard",
        });
    }
    if lower.contains("easy anti-cheat") || lower.contains("easyanticheat") {
        return Some(ClassifiedAntiCheat {
            key: "eac",
            label: "Easy Anti-Cheat (EAC)",
        });
    }
    if lower.contains("battleye") {
        return Some(ClassifiedAntiCheat {
            key: "battleye",
            label: "BattlEye",
        });
    }
    if lower.contains("ea anticheat") || lower.contains("ea javelin") || lower.contains("eaac") {
        return Some(ClassifiedAntiCheat {
            key: "eaac",
            label: "EA AntiCheat / Javelin",
        });
    }
    if lower.contains("faceit anti-cheat") || lower.contains("faceit ac") {
        return Some(ClassifiedAntiCheat {
            key: "faceit",
            label: "FACEIT Anti-Cheat",
        });
    }
    if lower.contains("gameguard") || lower.contains("nprotect") {
        return Some(ClassifiedAntiCheat {
            key: "gameguard",
            label: "nProtect GameGuard",
        });
    }
    if lower.contains("ricochet") && lower.contains("anti") {
        return Some(ClassifiedAntiCheat {
            key: "ricochet",
            label: "RICOCHET Anti-Cheat",
        });
    }
    if lower.contains("xigncode") || lower.contains("wellbia") {
        return Some(ClassifiedAntiCheat {
            key: "xigncode",
            label: "XIGNCODE3",
        });
    }
    if lower.contains("punkbuster") {
        return Some(ClassifiedAntiCheat {
            key: "punkbuster",
            label: "PunkBuster",
        });
    }

    None
}

fn is_skippable_game_asset_dir(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "content"
            | "paks"
            | "assets"
            | "textures"
            | "movies"
            | "videos"
            | "audio"
            | "sound"
            | "sounds"
            | "music"
            | "maps"
            | "levels"
            | "locales"
            | "locale"
            | "docs"
            | "logs"
            | "cache"
            | "shadercache"
            | "screenshots"
    )
}

fn scan_game_for_anticheats(program: &InstalledProgram) -> Vec<(&'static str, String)> {
    let mut found: HashMap<&'static str, String> = HashMap::new();
    let lower_name = program.name.to_ascii_lowercase();

    // 1. Curated title -> anti-cheat mappings (covers kernel anti-cheats installed outside game dirs)
    if lower_name == "valorant"
        || lower_name.contains("league of legends")
        || lower_name.contains("2xko")
    {
        found.insert(
            "vanguard",
            "Requires Riot Vanguard kernel anti-cheat".to_string(),
        );
    }
    if lower_name.contains("delta force")
        || lower_name.contains("arena breakout")
        || lower_name.contains("wuthering waves")
        || lower_name.contains("strinova")
        || lower_name.contains("infinity nikki")
        || lower_name.contains("goddess of victory")
    {
        found.insert("ace", "Uses Tencent Anti-Cheat Expert (ACE)".to_string());
    }
    if lower_name.contains("counter-strike 2") || lower_name == "cs2" {
        found.insert("faceit", "Used for competitive FACEIT matches".to_string());
    }
    if lower_name.contains("call of duty") {
        found.insert("ricochet", "Uses RICOCHET Anti-Cheat".to_string());
    }
    if lower_name.contains("helldivers 2") {
        found.insert("gameguard", "Uses nProtect GameGuard".to_string());
    }
    if lower_name.contains("rainbow six")
        || lower_name.contains("escape from tarkov")
        || lower_name.contains("dayz")
        || lower_name.contains("pubg")
        || lower_name.contains("destiny 2")
        || lower_name.contains("arma ")
        || lower_name.contains("grand theft auto v")
    {
        found.insert("battleye", "Uses BattlEye Anti-Cheat".to_string());
    }
    if lower_name.contains("battlefield 4")
        || lower_name.contains("battlefield 3")
        || lower_name.contains("battlefield hardline")
    {
        found.insert("punkbuster", "Uses PunkBuster Anti-Cheat".to_string());
    }

    let Some(ref loc) = program.install_location else {
        return found.into_iter().collect();
    };
    let root = Path::new(loc);
    if !root.is_dir() {
        return found.into_iter().collect();
    }

    // 2. Fast pruned folder/binary signature walk (depth <= 4, skips heavy media/paks trees)
    let mut entries_seen: usize = 0;
    for entry in WalkDir::new(root)
        .max_depth(4)
        .skip_hidden(false)
        .process_read_dir(|_depth, _path, _state, children| {
            children.retain(|res| match res {
                Ok(child) if child.file_type.is_dir() => {
                    let name = child.file_name.to_string_lossy().to_ascii_lowercase();
                    !is_skippable_game_asset_dir(&name)
                }
                _ => true,
            });
        })
        .into_iter()
        .flatten()
    {
        entries_seen += 1;
        if entries_seen > 500 {
            break;
        }
        let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();

        if fname.contains("anticheatexpert")
            || fname == "sguard"
            || fname.starts_with("ace-base")
            || fname.starts_with("ace_guard")
            || fname == "ace-tray.exe"
        {
            found
                .entry("ace")
                .or_insert_with(|| format!("Detected '{fname}' in game folder"));
        } else if fname.contains("easyanticheat") || fname == "start_protected_game.exe" {
            found
                .entry("eac")
                .or_insert_with(|| format!("Detected '{fname}' in game folder"));
        } else if fname == "battleye"
            || fname.starts_with("beclient")
            || fname.starts_with("beservice")
            || fname.ends_with("_be.exe")
        {
            found
                .entry("battleye")
                .or_insert_with(|| format!("Detected '{fname}' in game folder"));
        } else if fname.contains("eaanticheat") || fname.contains("eaac") {
            found
                .entry("eaac")
                .or_insert_with(|| format!("Detected '{fname}' in game folder"));
        } else if fname == "gameguard" || fname == "gamemon.des" || fname.contains("npggnt") {
            found
                .entry("gameguard")
                .or_insert_with(|| format!("Detected '{fname}' in game folder"));
        } else if fname.contains("xigncode") || fname == "x3.xem" {
            found
                .entry("xigncode")
                .or_insert_with(|| format!("Detected '{fname}' in game folder"));
        } else if fname.contains("randgrid") {
            found
                .entry("ricochet")
                .or_insert_with(|| format!("Detected '{fname}' in game folder"));
        } else if fname == "pb" || fname.contains("punkbuster") || fname.starts_with("pbsvc") {
            found
                .entry("punkbuster")
                .or_insert_with(|| format!("Detected '{fname}' in game folder"));
        }
    }

    found.into_iter().collect()
}

/// Analyzes installed Anti-Cheats against installed games in parallel and returns a map keyed
/// by each Anti-Cheat's `program.id`. System libraries (Visual C++, .NET, WebView2, etc.) are
/// deliberately excluded so they are never flagged as unused/removable.
pub fn analyze_component_dependencies(
    programs: &[InstalledProgram],
) -> HashMap<String, ComponentDependencyInfo> {
    let mut anti_cheats: Vec<(&InstalledProgram, ClassifiedAntiCheat)> = Vec::new();
    let mut ac_ids: HashSet<&str> = HashSet::new();

    for prog in programs {
        if let Some(ac) = classify_anti_cheat(prog) {
            ac_ids.insert(prog.id.as_str());
            anti_cheats.push((prog, ac));
        }
    }

    if anti_cheats.is_empty() {
        return HashMap::new();
    }

    // Only scan non-anticheat installed games/apps (games & desktop launchers)
    let candidates: Vec<&InstalledProgram> = programs
        .iter()
        .filter(|p| {
            !ac_ids.contains(p.id.as_str())
                && (p.category == UninstallerCategory::Game || p.install_location.is_some())
        })
        .collect();

    let scan_results: Vec<(&InstalledProgram, Vec<(&'static str, String)>)> = candidates
        .par_iter()
        .map(|&prog| (prog, scan_game_for_anticheats(prog)))
        .filter(|(_, reqs)| !reqs.is_empty())
        .collect();

    let mut by_key: HashMap<&'static str, Vec<DependentAppRef>> = HashMap::new();
    for (prog, reqs) in scan_results {
        for (key, evidence) in reqs {
            by_key.entry(key).or_default().push(DependentAppRef {
                program_id: prog.id.clone(),
                name: prog.name.clone(),
                category: prog.category,
                evidence,
            });
        }
    }

    let mut out = HashMap::with_capacity(anti_cheats.len());
    for (prog, ac) in anti_cheats {
        let mut dependents = by_key.get(ac.key).cloned().unwrap_or_default();

        let mut seen = HashSet::new();
        dependents.retain(|d| seen.insert(d.program_id.clone()));
        dependents.sort_by(|a, b| {
            let rank = |c: UninstallerCategory| match c {
                UninstallerCategory::Game => 0u8,
                UninstallerCategory::App => 1,
                UninstallerCategory::WindowsBloat => 2,
            };
            rank(a.category).cmp(&rank(b.category)).then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
        });

        let is_orphan = dependents.is_empty();
        out.insert(
            prog.id.clone(),
            ComponentDependencyInfo {
                program_id: prog.id.clone(),
                component_kind: SharedComponentKind::AntiCheat,
                component_label: ac.label.to_string(),
                dependents,
                is_orphan,
            },
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::UninstallerSource;

    fn mock_program(id: &str, name: &str, publisher: Option<&str>) -> InstalledProgram {
        InstalledProgram {
            id: id.to_string(),
            name: name.to_string(),
            publisher: publisher.map(str::to_string),
            version: None,
            install_date: None,
            install_location: None,
            estimated_size_bytes: 0,
            needs_size_scan: false,
            source: UninstallerSource::Win32,
            category: UninstallerCategory::App,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            package_full_name: None,
            steam_app_id: None,
            is_windows_installer: false,
            bloat_note: None,
            icon_source: None,
        }
    }

    #[test]
    fn classifies_anticheats_and_strictly_ignores_vcpp_and_runtimes() {
        assert!(matches!(
            classify_anti_cheat(&mock_program("ace", "Anti-Cheat Expert", Some("Tencent"))),
            Some(ClassifiedAntiCheat { key: "ace", .. })
        ));
        assert!(matches!(
            classify_anti_cheat(&mock_program("vgk", "Riot Vanguard", Some("Riot Games"))),
            Some(ClassifiedAntiCheat {
                key: "vanguard",
                ..
            })
        ));

        // Shared libraries & Visual C++ MUST be completely ignored
        assert!(classify_anti_cheat(&mock_program(
            "vc64",
            "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810",
            Some("Microsoft Corporation"),
        ))
        .is_none());
        assert!(classify_anti_cheat(&mock_program(
            "vc10",
            "Microsoft Visual C++ 2010 x86 Redistributable - 10.0.40219",
            Some("Microsoft Corporation"),
        ))
        .is_none());
        assert!(classify_anti_cheat(&mock_program(
            "dotnet",
            "Microsoft Windows Desktop Runtime - 8.0.10 (x64)",
            Some("Microsoft Corporation"),
        ))
        .is_none());
        assert!(classify_anti_cheat(&mock_program(
            "physx",
            "NVIDIA PhysX System Software 9.23.1019",
            Some("NVIDIA Corporation"),
        ))
        .is_none());
    }

    #[test]
    fn maps_delta_force_and_valorant_to_ace_and_vanguard() {
        let mut df = mock_program("steam:df", "Delta Force", Some("Team Jade"));
        df.category = UninstallerCategory::Game;
        let mut val = mock_program("win32:val", "VALORANT", Some("Riot Games"));
        val.category = UninstallerCategory::Game;

        let ace = mock_program("win32:ace", "Anti-Cheat Expert", Some("Tencent"));
        let vgk = mock_program("win32:vgk", "Riot Vanguard", Some("Riot Games"));
        let unused_be = mock_program("win32:be", "BattlEye Service", Some("BattlEye"));
        let vcpp = mock_program(
            "win32:vc10",
            "Microsoft Visual C++ 2010 x86 Redistributable",
            Some("Microsoft Corporation"),
        );

        let deps = analyze_component_dependencies(&[df, val, ace, vgk, unused_be, vcpp]);
        assert!(!deps.contains_key("win32:vc10"));

        assert!(deps.get("win32:ace").is_some_and(|info| !info.is_orphan
            && info
                .dependents
                .first()
                .is_some_and(|d| d.name == "Delta Force")));

        assert!(deps.get("win32:vgk").is_some_and(|info| !info.is_orphan
            && info
                .dependents
                .first()
                .is_some_and(|d| d.name == "VALORANT")));

        assert!(deps.get("win32:be").is_some_and(|info| info.is_orphan));
    }
}
