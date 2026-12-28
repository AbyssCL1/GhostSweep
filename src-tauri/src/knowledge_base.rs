use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::inventory::{canonicalize_name, ActiveInventory};
use crate::models::InventoryMatch;

const EMBEDDED_SIGNATURES_JSON: &str = include_str!("../data/app_signatures.json");

/// A single curated forensic signature mapping non-obvious Windows folder names
/// (e.g. `Statespace`, `CarX Technologies`, `df_launcher`, `com.adobe.dunamis`)
/// back to the exact software/game that created them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSignature {
    pub id: String,
    pub app_name: String,
    pub vendor: String,
    pub category: String,
    pub description: String,
    pub folder_names: Vec<String>,
    pub active_aliases: Vec<String>,
    pub contains_user_saves: bool,
    pub safe_when_empty: bool,
}

/// Result of consulting the Forensic Brain for a candidate folder name.
#[derive(Debug, Clone)]
pub enum BrainResolution {
    /// The Brain identified the owning software AND confirmed it IS currently installed
    /// (prevents false positives on non-obvious vendor/codename folders like `Statespace` -> `Aimlabs`).
    ActiveOwned {
        signature: AppSignature,
        matched_program: String,
    },
    /// The Brain identified the owning software AND confirmed it is NOT installed on this PC.
    ConfirmedUninstalled { signature: AppSignature },
    /// No signature in the Brain matches this folder name.
    Unknown,
}

/// Extensible Forensic Brain ("Cerebro Forense") loaded from the embedded curated
/// signature database plus optional user overrides in `%APPDATA%\GhostSweep\custom_signatures.json`.
#[derive(Debug, Clone)]
pub struct KnowledgeBase {
    signatures: Vec<AppSignature>,
    /// Lowercase exact & canonical folder name -> index in `signatures`
    folder_lookup: HashMap<String, usize>,
}

impl Default for KnowledgeBase {
    fn default() -> Self {
        Self::load()
    }
}

impl KnowledgeBase {
    /// Loads embedded signatures and merges any optional user-added signatures from
    /// `%APPDATA%\GhostSweep\custom_signatures.json`.
    pub fn load() -> Self {
        let mut signatures: Vec<AppSignature> =
            serde_json::from_str(EMBEDDED_SIGNATURES_JSON).unwrap_or_default();

        // Optional extensible user brain file
        if let Ok(appdata) = std::env::var("APPDATA") {
            let custom_path = PathBuf::from(appdata)
                .join("GhostSweep")
                .join("custom_signatures.json");
            if let Ok(raw) = fs::read_to_string(&custom_path) {
                if let Ok(extra) = serde_json::from_str::<Vec<AppSignature>>(&raw) {
                    signatures.extend(extra);
                }
            }
        }

        Self::from_signatures(signatures)
    }

    pub fn from_signatures(signatures: Vec<AppSignature>) -> Self {
        let mut folder_lookup = HashMap::new();

        for (idx, sig) in signatures.iter().enumerate() {
            for fname in &sig.folder_names {
                let exact_lower = fname.trim().to_lowercase();
                if !exact_lower.is_empty() {
                    folder_lookup.insert(exact_lower, idx);
                }
                let canon = canonicalize_name(fname);
                if canon.len() >= 2 {
                    folder_lookup.entry(canon).or_insert(idx);
                }
            }
        }

        Self {
            signatures,
            folder_lookup,
        }
    }

    /// Total number of software/game signatures loaded in the Forensic Brain.
    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// Returns all loaded signatures sorted alphabetically by app name (read-only).
    pub fn list_signatures(&self) -> Vec<AppSignature> {
        let mut list = self.signatures.clone();
        list.sort_by_key(|a| a.app_name.to_lowercase());
        list
    }

    /// Looks up a folder name in the Brain (checking exact lowercase, canonical name,
    /// and reverse-DNS tail segment).
    pub fn lookup_folder(&self, folder_name: &str) -> Option<&AppSignature> {
        let lower = folder_name.trim().to_lowercase();
        if let Some(&idx) = self.folder_lookup.get(&lower) {
            return self.signatures.get(idx);
        }

        let canon = canonicalize_name(folder_name);
        if let Some(&idx) = self.folder_lookup.get(&canon) {
            return self.signatures.get(idx);
        }

        if lower.contains('.') {
            if let Some(tail) = lower.rsplit('.').next() {
                if tail.len() >= 4 {
                    if let Some(&idx) = self.folder_lookup.get(tail) {
                        return self.signatures.get(idx);
                    }
                }
            }
        }

        None
    }

    /// Resolves a candidate folder against BOTH the Brain and the live `ActiveInventory`:
    /// - If the Brain recognizes the folder and ANY of its `active_aliases` exists in
    ///   `ActiveInventory`, returns `ActiveOwned` (so it is protected from false positives).
    /// - If the Brain recognizes the folder and NONE of its `active_aliases` are installed,
    ///   returns `ConfirmedUninstalled` with full attribution metadata.
    pub fn resolve(&self, folder_name: &str, inventory: &ActiveInventory) -> BrainResolution {
        let Some(sig) = self.lookup_folder(folder_name) else {
            return BrainResolution::Unknown;
        };

        // Check if any known alias of this program/game is currently installed
        for alias in &sig.active_aliases {
            match inventory.match_candidate(alias, None) {
                InventoryMatch::ActiveByName { program_name, .. }
                | InventoryMatch::ActiveByPath { program_name, .. } => {
                    return BrainResolution::ActiveOwned {
                        signature: sig.clone(),
                        matched_program: program_name,
                    };
                }
                InventoryMatch::ActiveByPublisher { publisher_name } => {
                    return BrainResolution::ActiveOwned {
                        signature: sig.clone(),
                        matched_program: publisher_name,
                    };
                }
                _ => {}
            }
        }

        BrainResolution::ConfirmedUninstalled {
            signature: sig.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{InstalledItem, InventorySource};
    use crate::whitelist::SystemWhitelist;

    #[test]
    fn loads_embedded_signatures_without_error() {
        let kb = KnowledgeBase::load();
        assert!(
            kb.signature_count() >= 80,
            "Expected curated embedded signatures to load"
        );
        assert!(kb.lookup_folder("Statespace").is_some());
        assert!(kb.lookup_folder("com.adobe.dunamis").is_some());
        assert!(kb.lookup_folder("BeamNG").is_some());
    }

    #[test]
    fn protects_active_non_obvious_folders_and_attributes_uninstalled_ones() {
        let kb = KnowledgeBase::load();
        let inv = ActiveInventory::from_items(
            vec![InstalledItem {
                display_name: "Aimlabs".to_string(),
                publisher: Some("Steam".to_string()),
                install_location: Some(r"E:\SteamLibrary\steamapps\common\Aim Lab".to_string()),
                version: None,
                source: InventorySource::SteamGame,
                registry_key: "steam:aimlabs".to_string(),
                inferred_paths: Vec::new(),
            }],
            SystemWhitelist::new(),
            5,
        );

        // Statespace belongs to Aimlabs (which IS installed) -> ActiveOwned!
        assert!(matches!(
            kb.resolve("Statespace", &inv),
            BrainResolution::ActiveOwned { .. }
        ));

        // BeamNG belongs to BeamNG.drive (which is NOT installed) -> ConfirmedUninstalled!
        let resolved = kb.resolve("BeamNG", &inv);
        assert!(matches!(
            resolved,
            BrainResolution::ConfirmedUninstalled { .. }
        ));
        if let BrainResolution::ConfirmedUninstalled { signature } = resolved {
            assert_eq!(signature.app_name, "BeamNG.drive");
            assert_eq!(signature.category, "Game");
        }
    }
}
