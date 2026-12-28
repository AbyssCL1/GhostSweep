use std::collections::HashSet;
use std::path::Path;

use crate::models::WhitelistDecision;

/// Critical OS, driver, runtime, and platform folder names that must NEVER be
/// flagged as leftovers. All entries are stored lowercase for O(1) lookups.
const PROTECTED_FOLDER_NAMES: &[&str] = &[
    // Windows & Microsoft core
    "microsoft",
    "microsoft corporation",
    "microsoft shared",
    "windows",
    "windows nt",
    "windows defender",
    "windows defender advanced threat protection",
    "windows mail",
    "windows media player",
    "windows multimedia platform",
    "windows photo viewer",
    "windows portable devices",
    "windows security",
    "windows sidebar",
    "windowsapps",
    "windowspowershell",
    "powershell",
    "modifiablewindowsapps",
    "internet explorer",
    "microsoft edge",
    "edge",
    "edgewebview",
    "webview2",
    "cef",
    "onedrive",
    "common files",
    "reference assemblies",
    "msbuild",
    "dotnet",
    ".dotnet",
    "nuget",
    "directx",
    "speech",
    "packages",
    "package cache",
    "packagemanagement",
    "application verifier",
    "softwaredistribution",
    "windows app certification kit",
    "microsoft devdiv",
    "microsoft office",
    "microsoft office 15",
    "microsoft sql server",
    "microsoft sdks",
    "microsoft.net",
    "whesvc",
    "programs",
    "uninstall information",
    "usoprivate",
    "usoshared",
    "windowsholographicdevices",
    "regid.1991-06.com.microsoft",
    "ssh",
    ".ssh",
    // Standard AppData / User profile internals
    "temp",
    "tmp",
    "cache",
    "crashdumps",
    "d3dscache",
    "elevateddiagnostics",
    "fontcache",
    "iconcache",
    "connecteddevicesplatform",
    "comms",
    "diagnostics",
    "history",
    "inetcache",
    "inethistory",
    "nethood",
    "printhood",
    "recent",
    "sendto",
    "start menu",
    "templates",
    "themes",
    "virtualstore",
    "wincache",
    "assembly",
    "cryptneturlcache",
    "identities",
    "systemcertificates",
    "credentials",
    "protect",
    "vault",
    "crypto",
    "publishers",
    "peerdistrepub",
    "tiledatalayer",
    "toastnotifications",
    "immersivecontrolpanel",
    // Hardware vendors, GPU, Chipset, Drivers & OEMs
    "amd",
    "ati",
    "ati technologies",
    "nvidia",
    "nvidia corporation",
    "nv_cache",
    "nvcompute",
    "physx",
    "cuda",
    "intel",
    "intel corporation",
    "realtek",
    "qualcomm",
    "broadcom",
    "mediatek",
    "marvell",
    "asmedia",
    "synaptics",
    "elantech",
    "dell",
    "hp",
    "hewlett-packard",
    "lenovo",
    "asus",
    "asustek",
    "msi",
    "gigabyte",
    "acer",
    "drivers",
    "driverstore",
    "vulkan",
    "khronos",
    "opencl",
    "opengl",
    "dxvk",
    // Major gaming platforms & anti-cheat infrastructure
    "steam",
    "valve",
    "epic games",
    "epicgameslauncher",
    "riot games",
    "battle.net",
    "blizzard",
    "blizzard entertainment",
    "ubisoft",
    "ubisoft game launcher",
    "ea",
    "electronic arts",
    "origin",
    "gog.com",
    "gog galaxy",
    "xbox",
    "xboxgames",
    "easyanticheat",
    "easyanticheat_eos",
    "battleye",
    "riot vanguard",
    // Core developer toolchains & runtimes
    "java",
    "oracle",
    "python",
    "nodejs",
    "npm",
    "npm-cache",
    "pnpm",
    "yarn",
    "cargo",
    ".cargo",
    "rustup",
    ".rustup",
    "git",
    "docker",
    "wsl",
    "winget",
    "chocolatey",
    "scoop",
    "visual studio",
    "vscode",
    "antigravity",
    "antigravity-updater",
    "ghostsweep",
    "com.ghostsweep.forensics",
    "logishrd",
    "logidownloadassistant",
    ".gemini",
    // Standard Documents subfolders (protect user personal folders)
    "my music",
    "my pictures",
    "my videos",
    "my games",
    "downloads",
    "desktop",
    "favorites",
    "links",
    "saved games",
    "searches",
    "contacts",
    "dropbox",
    "google drive",
    "icloud",
    "custom office templates",
    "iisexpress",
    "feedbackhub",
    "fax",
    "scanned documents",
    "default",
    "public",
    "all users",
];

/// Relative path prefixes (lowercase, backslash-separated, without drive letter)
/// that are strictly off-limits for scanning or deletion.
const HARD_PROTECTED_RELATIVE_PREFIXES: &[&str] = &[
    r"\windows",
    r"\$recycle.bin",
    r"\system volume information",
    r"\recovery",
    r"\boot",
    r"\perflogs",
    r"\msocache",
    r"\program files\windowsapps",
    r"\program files\windows defender",
    r"\program files\windows nt",
    r"\program files\windows security",
    r"\program files\windowspowershell",
    r"\program files\packagemanagement",
    r"\program files\application verifier",
    r"\program files\modifiablewindowsapps",
    r"\program files\common files\microsoft shared",
    r"\program files\common files\system",
    r"\program files (x86)\windows defender",
    r"\program files (x86)\application verifier",
    r"\program files (x86)\windows nt",
    r"\program files (x86)\windows media player",
    r"\program files (x86)\internet explorer",
    r"\program files (x86)\common files\microsoft shared",
    r"\program files (x86)\common files\system",
    r"\programdata\microsoft",
    r"\programdata\microsoft devdiv",
    r"\programdata\softwaredistribution",
    r"\programdata\windows app certification kit",
    r"\programdata\package cache",
    r"\programdata\windowsholographicdevices",
    r"\programdata\usoprivate",
    r"\programdata\usoshared",
];

/// Top-level scan roots (lowercase, without drive letter) that must never be
/// targeted directly as a single deletable item.
const HARD_PROTECTED_EXACT_RELATIVE_ROOTS: &[&str] = &[
    r"",
    r"\",
    r"\users",
    r"\program files",
    r"\program files (x86)",
    r"\programdata",
];

/// Strict, immutable safety whitelist that guards Windows OS internals,
/// hardware vendor directories, core runtimes, and user profile roots.
#[derive(Debug, Clone)]
pub struct SystemWhitelist {
    protected_names: HashSet<String>,
    user_protected_prefixes: Vec<String>,
    user_exact_roots: HashSet<String>,
}

impl Default for SystemWhitelist {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemWhitelist {
    pub fn new() -> Self {
        let protected_names: HashSet<String> = PROTECTED_FOLDER_NAMES
            .iter()
            .map(|s| s.to_lowercase())
            .collect();

        let mut user_protected_prefixes = Vec::new();
        let mut user_exact_roots = HashSet::new();

        if let Ok(user_profile) = std::env::var("USERPROFILE") {
            let norm_profile = normalize_windows_path(&user_profile);
            user_exact_roots.insert(norm_profile.clone());
            user_exact_roots.insert(format!(r"{}\appdata", norm_profile));
            user_exact_roots.insert(format!(r"{}\appdata\local", norm_profile));
            user_exact_roots.insert(format!(r"{}\appdata\roaming", norm_profile));
            user_exact_roots.insert(format!(r"{}\appdata\locallow", norm_profile));
            user_exact_roots.insert(format!(r"{}\documents", norm_profile));
            user_exact_roots.insert(format!(r"{}\desktop", norm_profile));
            user_exact_roots.insert(format!(r"{}\downloads", norm_profile));
            user_exact_roots.insert(format!(r"{}\appdata\local\temp", norm_profile));
            user_exact_roots.insert(format!(r"{}\appdata\local\crashdumps", norm_profile));

            user_protected_prefixes.push(format!(r"{}\appdata\local\microsoft", norm_profile));
            user_protected_prefixes.push(format!(r"{}\appdata\roaming\microsoft", norm_profile));
            user_protected_prefixes.push(format!(r"{}\appdata\locallow\microsoft", norm_profile));
            user_protected_prefixes.push(format!(r"{}\appdata\local\packages", norm_profile));
        }

        Self {
            protected_names,
            user_protected_prefixes,
            user_exact_roots,
        }
    }

    /// Evaluates a full path against hard OS boundaries and static exclusions.
    pub fn check_path(&self, path: &Path) -> WhitelistDecision {
        let raw = path.to_string_lossy();
        let norm = normalize_windows_path(&raw);

        if norm.is_empty() {
            return WhitelistDecision::HardProtected {
                reason: "Empty path is not allowed".to_string(),
            };
        }

        // Guard drive roots like "c:" or "c:\"
        if is_drive_root(&norm) {
            return WhitelistDecision::HardProtected {
                reason: format!("Protected drive root: {}", raw),
            };
        }

        // Guard exact user profile & scan root directories
        if self.user_exact_roots.contains(&norm) {
            return WhitelistDecision::HardProtected {
                reason: format!("Protected user profile root: {}", raw),
            };
        }

        // Allow individual broken `.lnk` shortcut files strictly inside Start Menu\Programs
        // (excluding built-in Windows/Administrative folders) so GhostSweep can reveal or send
        // orphaned shortcuts to the Recycle Bin while keeping Start Menu folders strictly HardProtected.
        let is_start_menu_lnk = norm.ends_with(".lnk")
            && norm.contains(r"\microsoft\windows\start menu\programs\")
            && !norm.contains(r"\administrative tools\")
            && !norm.contains(r"\system tools\")
            && !norm.contains(r"\windows accessories\")
            && !norm.contains(r"\windows administrative tools\")
            && !norm.contains(r"\windows ease of access\")
            && !norm.contains(r"\windows powershell\")
            && !norm.contains(r"\windows system\")
            && !norm.contains(r"\accessibility\")
            && !norm.contains(r"\maintenance\")
            && !norm.contains(r"\startup\");

        if is_start_menu_lnk {
            return WhitelistDecision::Allowed;
        }

        // Guard user-specific protected prefixes (AppData\*\Microsoft, Packages, Temp)
        for prefix in &self.user_protected_prefixes {
            if path_matches_prefix(&norm, prefix) {
                return WhitelistDecision::HardProtected {
                    reason: format!("Critical Windows profile directory: {}", prefix),
                };
            }
        }

        // Strip drive letter (e.g., "c:") for drive-agnostic OS prefix checks
        let rel = strip_drive_letter(&norm);

        if HARD_PROTECTED_EXACT_RELATIVE_ROOTS.contains(&rel) || rel == r"\windows\temp" {
            return WhitelistDecision::HardProtected {
                reason: format!("Protected system root directory: {}", raw),
            };
        }

        // Allow strict children inside \Windows\Temp (the Temp root itself is blocked above),
        // while keeping every other path under \Windows strictly HardProtected.
        let is_windows_temp_child = rel.starts_with(r"\windows\temp\");

        if !is_windows_temp_child {
            for prefix in HARD_PROTECTED_RELATIVE_PREFIXES {
                if path_matches_prefix(rel, prefix) {
                    return WhitelistDecision::HardProtected {
                        reason: format!("Critical operating system path: {}", prefix),
                    };
                }
            }
        }

        // Evaluate the leaf directory name against static protected names
        if let Some(leaf) = path.file_name().and_then(|n| n.to_str()) {
            let leaf_decision = self.check_folder_name(leaf);
            if leaf_decision != WhitelistDecision::Allowed {
                return leaf_decision;
            }
        }

        WhitelistDecision::Allowed
    }

    /// Evaluates a standalone folder name (e.g. direct child of AppData/Program Files)
    /// against protected OS, vendor, runtime, and gaming platform exclusions.
    pub fn check_folder_name(&self, folder_name: &str) -> WhitelistDecision {
        let lower = folder_name.trim().to_lowercase();
        if lower.is_empty() {
            return WhitelistDecision::HardProtected {
                reason: "Empty folder name".to_string(),
            };
        }

        if self.protected_names.contains(&lower) {
            return WhitelistDecision::SystemProtected {
                matched_rule: lower,
            };
        }

        // Protect Windows UWP/Microsoft/DotNet prefixed directories
        const PROTECTED_PREFIXES: &[&str] = &[
            "microsoft.",
            "windows.",
            "windowsapp",
            "nvidia ",
            "intel ",
            "amd ",
            "realtek ",
        ];
        for prefix in PROTECTED_PREFIXES {
            if lower.starts_with(prefix) {
                return WhitelistDecision::SystemProtected {
                    matched_rule: format!("prefix:{}", prefix.trim()),
                };
            }
        }

        WhitelistDecision::Allowed
    }

    /// Returns total count of static protected folder rules.
    pub fn rule_count(&self) -> usize {
        self.protected_names.len()
    }
}

/// Normalizes a Windows path string into lowercase, trimmed, backslash-separated form
/// without trailing slashes (except bare drive root like `c:\`).
pub fn normalize_windows_path(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').replace('/', "\\");

    // Strip extended-length prefix \\?\ if present
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped.to_string();
    }

    // Collapse duplicate backslashes (preserving leading UNC \\ if any)
    let is_unc = s.starts_with(r"\\");
    while s.contains(r"\\") {
        s = s.replace(r"\\", r"\");
    }
    if is_unc {
        s = format!(r"\{}", s);
    }

    // Remove trailing backslash unless it is a drive root like "C:\"
    while s.ends_with('\\') && s.len() > 3 {
        s.pop();
    }
    if s.len() == 3 && s.ends_with('\\') && s.as_bytes()[1] == b':' {
        s.pop(); // normalize "c:\" -> "c:"
    }

    s.to_lowercase()
}

fn is_drive_root(norm_lower: &str) -> bool {
    let bytes = norm_lower.as_bytes();
    (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\')
}

fn strip_drive_letter(norm_lower: &str) -> &str {
    let bytes = norm_lower.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &norm_lower[2..]
    } else {
        norm_lower
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        return rest.starts_with('\\');
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn protects_critical_windows_paths() {
        let wl = SystemWhitelist::new();

        assert!(matches!(
            wl.check_path(&PathBuf::from(r"C:\")),
            WhitelistDecision::HardProtected { .. }
        ));
        assert!(matches!(
            wl.check_path(&PathBuf::from(r"C:\Windows\System32")),
            WhitelistDecision::HardProtected { .. }
        ));
        assert!(matches!(
            wl.check_path(&PathBuf::from(r"C:\Program Files")),
            WhitelistDecision::HardProtected { .. }
        ));
        assert!(matches!(
            wl.check_path(&PathBuf::from(r"C:\Program Files\WindowsApps\Foo")),
            WhitelistDecision::HardProtected { .. }
        ));
        assert!(matches!(
            wl.check_path(&PathBuf::from(r"C:\ProgramData\Microsoft\Crypto")),
            WhitelistDecision::HardProtected { .. }
        ));
        assert!(matches!(
            wl.check_path(&PathBuf::from(r"C:\Windows\Temp")),
            WhitelistDecision::HardProtected { .. }
        ));
        assert_eq!(
            wl.check_path(&PathBuf::from(r"C:\Windows\Temp\stale_installer_123.tmp")),
            WhitelistDecision::Allowed
        );
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let temp_root = PathBuf::from(&profile).join(r"AppData\Local\Temp");
            let temp_child = temp_root.join("orphan_temp_artifact.tmp");
            assert!(matches!(
                wl.check_path(&temp_root),
                WhitelistDecision::HardProtected { .. }
            ));
            assert_eq!(wl.check_path(&temp_child), WhitelistDecision::Allowed);
        }
    }

    #[test]
    fn protects_vendors_and_game_platforms() {
        let wl = SystemWhitelist::new();

        for name in [
            "Microsoft",
            "NVIDIA Corporation",
            "AMD",
            "Intel",
            "Steam",
            "Valve",
            "Riot Games",
            "Drivers",
            "My Games",
            "Microsoft.WindowsTerminal",
        ] {
            assert!(
                !matches!(wl.check_folder_name(name), WhitelistDecision::Allowed),
                "Expected '{}' to be protected",
                name
            );
        }
    }

    #[test]
    fn allows_non_system_third_party_candidates() {
        let wl = SystemWhitelist::new();

        assert_eq!(
            wl.check_path(&PathBuf::from(r"C:\Program Files\OldUninstalledGame")),
            WhitelistDecision::Allowed
        );
        assert_eq!(
            wl.check_folder_name("ObsoleteStudioApp"),
            WhitelistDecision::Allowed
        );
    }

    #[test]
    fn normalizes_windows_paths_consistently() {
        assert_eq!(
            normalize_windows_path(r#"  "C:/Program Files//Foo Bar/"  "#),
            r"c:\program files\foo bar"
        );
        assert_eq!(normalize_windows_path(r"\\?\D:\Games\"), r"d:\games");
    }
}
