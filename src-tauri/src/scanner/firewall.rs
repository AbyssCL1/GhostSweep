use std::path::Path;

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::inventory::ActiveInventory;
use crate::models::{ConfidenceLevel, FindingCategory, InventoryMatch, ScanFinding};

const FIREWALL_RULES_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

#[derive(Debug, Default)]
struct ParsedFirewallRule {
    app: Option<String>,
    name: Option<String>,
    action: Option<String>,
    direction: Option<String>,
    active: Option<String>,
}

/// Scans Windows Firewall rules in HKLM (read-only) for rules whose `App=` target
/// points to an executable on a mounted local drive that no longer exists on disk,
/// strictly excluding rules belonging to games or programs that are STILL installed.
pub fn scan_orphan_firewall_rules(inventory: &ActiveInventory) -> Vec<ScanFinding> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(rules_key) = hklm.open_subkey_with_flags(FIREWALL_RULES_SUBKEY, KEY_READ) else {
        return Vec::new();
    };

    let mut findings = Vec::new();

    for (rule_id, reg_val) in rules_key.enum_values().flatten() {
        let raw_rule = reg_val.to_string();
        let parsed = parse_firewall_rule(&raw_rule);

        let Some(raw_app_path) = parsed.app else {
            continue;
        };

        let expanded_path = expand_firewall_path(&raw_app_path);
        let lower_path = expanded_path.to_lowercase();

        // Skip OS binaries, System pseudo-target, indirect resources, and WindowsApps
        if lower_path == "system"
            || lower_path.contains(r"\windows\")
            || lower_path.contains(r"\windowsapps\")
            || lower_path.starts_with(r"\\")
        {
            continue;
        }

        // Only evaluate paths on currently mounted local drives
        if !is_drive_mounted(&expanded_path) {
            continue;
        }

        let app_path = Path::new(&expanded_path);
        if app_path.exists() {
            continue;
        }

        // 1. Exclude if the missing binary resides inside an actively installed app/game directory
        // (verified via Uninstall, Steam appmanifest_*.acf, Epic manifests, or secondary-drive apps)
        if inventory.find_owning_program_by_path(app_path).is_some() {
            continue;
        }

        let display_name = parsed
            .name
            .filter(|n| !n.starts_with('@') && !n.trim().is_empty())
            .unwrap_or_else(|| {
                app_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&rule_id)
                    .to_string()
            });

        // 3. Exclude if the rule's program/game name matches an active installed app/game
        // (e.g. "Conan Exiles Enhanced" when "Conan Exiles" is installed)
        if inventory.match_candidate(&display_name, None) != InventoryMatch::Unmatched {
            continue;
        }

        // 4. Also check if the immediate game/app folder name in the path matches an active app
        if let Some(app_folder_hint) = extract_game_or_app_folder_name(&expanded_path) {
            if inventory.match_candidate(&app_folder_hint, None) != InventoryMatch::Unmatched {
                continue;
            }
        }

        let score: u8 = 96;
        let full_reg_path = format!(r"HKLM\{}\{}", FIREWALL_RULES_SUBKEY, rule_id);

        let mut evidence = vec![
            format!("Missing executable: {}", expanded_path),
            format!("Rule ID: {}", rule_id),
            "No match in installed programs or active Steam/Epic libraries".to_string(),
        ];

        if let (Some(dir), Some(action)) = (&parsed.direction, &parsed.action) {
            evidence.push(format!(
                "Direction: {} | Action: {} | Active: {}",
                dir,
                action,
                parsed.active.as_deref().unwrap_or("Unknown")
            ));
        }

        findings.push(ScanFinding {
            id: format!("fw:{}", rule_id.to_lowercase()),
            category: FindingCategory::Firewall,
            name: display_name.clone(),
            path: full_reg_path,
            display_subtitle: Some(format!("Deleted executable: {}", expanded_path)),
            size_bytes: 0,
            file_count: 1,
            reason: format!(
                "Orphan Windows Firewall rule pointing to deleted executable '{}'",
                expanded_path
            ),
            confidence_score: score,
            confidence_level: ConfidenceLevel::from_score(score),
            source_root: "Windows Firewall".to_string(),
            has_user_data: false,
            last_modified: None,
            evidence,
            identified_app: Some(display_name.clone()),
            identified_vendor: None,
            app_category: Some("Firewall".to_string()),
            knowledge_note: Some(
                "Windows Firewall rule whose target executable has been removed and does not belong to any installed app or game."
                    .to_string(),
            ),
            content_tags: Vec::new(),
        });
    }

    findings
}

/// Extracts the likely app/game folder name from a binary path for cross-referencing.
fn extract_game_or_app_folder_name(expanded_path: &str) -> Option<String> {
    let lower = expanded_path.to_lowercase();
    for marker in [
        r"\steamapps\common\",
        r"\program files\",
        r"\program files (x86)\",
        r"\programas\",
        r"\games\",
    ] {
        if let Some(pos) = lower.find(marker) {
            let after = &expanded_path[pos + marker.len()..];
            if let Some(seg) = after.split('\\').next() {
                if !seg.is_empty() {
                    return Some(seg.to_string());
                }
            }
        }
    }
    None
}

fn parse_firewall_rule(raw: &str) -> ParsedFirewallRule {
    let mut rule = ParsedFirewallRule::default();

    for field in raw.split('|') {
        if let Some((k, v)) = field.split_once('=') {
            match k {
                "App" => rule.app = Some(v.trim().to_string()),
                "Name" => rule.name = Some(v.trim().to_string()),
                "Action" => rule.action = Some(v.trim().to_string()),
                "Dir" => rule.direction = Some(v.trim().to_string()),
                "Active" => rule.active = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }

    rule
}

fn expand_firewall_path(raw: &str) -> String {
    let mut out = raw.trim().trim_matches('"').replace('/', "\\");
    for var in [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "LOCALAPPDATA",
        "APPDATA",
        "USERPROFILE",
    ] {
        let token = format!("%{}%", var);
        if out.to_lowercase().contains(&token.to_lowercase()) {
            if let Ok(val) = std::env::var(var) {
                let lower_out = out.to_lowercase();
                let lower_tok = token.to_lowercase();
                let mut rebuilt = String::with_capacity(out.len());
                let mut last = 0;
                for (idx, _) in lower_out.match_indices(&lower_tok) {
                    rebuilt.push_str(&out[last..idx]);
                    rebuilt.push_str(&val);
                    last = idx + token.len();
                }
                rebuilt.push_str(&out[last..]);
                out = rebuilt;
            }
        }
    }
    out
}

fn is_drive_mounted(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    let root = format!(r"{}:\", bytes[0] as char);
    Path::new(&root).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pipe_delimited_firewall_rules() {
        let sample = r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=C:\Games\OldGame\game.exe|Name=OldGame TCP|";
        let parsed = parse_firewall_rule(sample);
        assert_eq!(parsed.app.as_deref(), Some(r"C:\Games\OldGame\game.exe"));
        assert_eq!(parsed.name.as_deref(), Some("OldGame TCP"));
        assert_eq!(parsed.action.as_deref(), Some("Allow"));
        assert_eq!(parsed.direction.as_deref(), Some("In"));
    }

    #[test]
    fn extracts_steam_game_folder_name() {
        assert_eq!(
            extract_game_or_app_folder_name(
                r"E:\SteamLibrary\steamapps\common\Conan Exiles\Launcher\FuncomLauncher.exe"
            ),
            Some("Conan Exiles".to_string())
        );
    }
}
