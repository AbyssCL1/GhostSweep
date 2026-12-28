use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::models::{FindingCategory, UserExclusion};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ExclusionsFile {
    items: Vec<UserExclusion>,
}

/// Normalizes a finding path or registry key into a stable lowercase exclusion key.
pub fn normalize_exclusion_key(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('\\')
        .replace('/', "\\")
        .to_lowercase()
}

fn exclusions_file_path() -> Result<PathBuf, AppError> {
    let appdata = std::env::var("APPDATA")
        .map_err(|_| AppError::Io("APPDATA environment variable was not found.".to_string()))?;
    Ok(PathBuf::from(appdata)
        .join("GhostSweep")
        .join("exclusions.json"))
}

fn read_store_from(path: &PathBuf) -> ExclusionsFile {
    let Ok(raw) = fs::read_to_string(path) else {
        return ExclusionsFile::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn write_store_to(path: &PathBuf, store: &ExclusionsFile) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(store)
        .map_err(|e| AppError::Io(format!("Failed to serialize exclusions: {e}")))?;
    fs::write(path, json)?;
    Ok(())
}

/// Returns all user-defined exclusions sorted newest first.
pub fn list_exclusions() -> Vec<UserExclusion> {
    let Ok(path) = exclusions_file_path() else {
        return Vec::new();
    };
    let mut items = read_store_from(&path).items;
    items.sort_by(|a, b| b.added_at.cmp(&a.added_at));
    items
}

/// Returns a fast O(1) lookup set of normalized excluded paths/keys.
pub fn excluded_key_set() -> HashSet<String> {
    list_exclusions()
        .into_iter()
        .map(|item| normalize_exclusion_key(&item.path))
        .collect()
}

/// Adds a finding path/key to the persistent user exclusion list (idempotent).
pub fn add_exclusion(
    path: String,
    name: String,
    category: FindingCategory,
) -> Result<Vec<UserExclusion>, AppError> {
    let norm = normalize_exclusion_key(&path);
    if norm.is_empty() {
        return Err(AppError::InvalidPath(
            "Cannot exclude an empty path.".to_string(),
        ));
    }

    let store_path = exclusions_file_path()?;
    let mut store = read_store_from(&store_path);

    if !store
        .items
        .iter()
        .any(|existing| normalize_exclusion_key(&existing.path) == norm)
    {
        store.items.push(UserExclusion {
            id: format!("excl:{norm}"),
            path: path.trim().to_string(),
            name: name.trim().to_string(),
            category,
            added_at: Utc::now().to_rfc3339(),
        });
        write_store_to(&store_path, &store)?;
    }

    store.items.sort_by(|a, b| b.added_at.cmp(&a.added_at));
    Ok(store.items)
}

/// Removes an exclusion entry by id and returns the updated list.
pub fn remove_exclusion(id: &str) -> Result<Vec<UserExclusion>, AppError> {
    let store_path = exclusions_file_path()?;
    let mut store = read_store_from(&store_path);
    let before = store.items.len();
    store.items.retain(|item| item.id != id);
    if store.items.len() != before {
        write_store_to(&store_path, &store)?;
    }
    store.items.sort_by(|a, b| b.added_at.cmp(&a.added_at));
    Ok(store.items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths_and_registry_keys_consistently() {
        assert_eq!(
            normalize_exclusion_key(r"  C:/Users/Abyss/AppData/Local/Demo\  "),
            r"c:\users\abyss\appdata\local\demo"
        );
        assert_eq!(
            normalize_exclusion_key(r"HKCU\Software\BraveSoftware\"),
            r"hkcu\software\bravesoftware"
        );
    }

    #[test]
    fn roundtrips_exclusions_file_cleanly() {
        let tmp =
            std::env::temp_dir().join(format!("ghostsweep_excl_test_{}.json", std::process::id()));
        let mut store = ExclusionsFile::default();
        store.items.push(UserExclusion {
            id: "excl:c:\\demo".to_string(),
            path: r"C:\Demo".to_string(),
            name: "Demo".to_string(),
            category: FindingCategory::Folder,
            added_at: "2026-12-19T00:00:00Z".to_string(),
        });
        let write_res = write_store_to(&tmp, &store);
        assert!(write_res.is_ok());

        let loaded = read_store_from(&tmp);
        assert_eq!(loaded.items.len(), 1);
        assert_eq!(loaded.items[0].name, "Demo");
        let _ = fs::remove_file(&tmp);
    }
}
