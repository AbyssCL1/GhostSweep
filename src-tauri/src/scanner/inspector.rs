use std::path::Path;

use chrono::{DateTime, Utc};
use jwalk::WalkDir;

use crate::error::{validate_safe_existing_path, AppError};
use crate::models::{FolderInspection, InspectedEntry};
use crate::scanner::folders::is_user_data_extension;

const MAX_INSPECTED_ENTRIES: usize = 250;

/// Performs a read-only inspection of a candidate folder's contents so the user
/// can audit every file and subfolder in the side inspector before marking it for cleanup.
pub fn inspect_folder(target: &Path) -> Result<FolderInspection, AppError> {
    let safe_target = validate_safe_existing_path(&target.to_string_lossy())?;
    if !safe_target.is_dir() {
        return Err(AppError::NotADirectory);
    }
    let target = safe_target.as_path();

    let mut entries = Vec::new();
    let mut total_size_bytes = 0u64;
    let mut total_files = 0usize;
    let mut total_dirs = 0usize;
    let mut user_data_files = 0usize;
    let mut truncated = false;

    for entry in WalkDir::new(target)
        .parallelism(jwalk::Parallelism::Serial)
        .follow_links(false)
        .skip_hidden(false)
        .max_depth(8)
        .into_iter()
        .flatten()
    {
        if entry.depth() == 0 {
            continue;
        }
        let ft = entry.file_type();
        if ft.is_symlink() {
            continue;
        }

        let is_dir = ft.is_dir();
        let mut size_bytes = 0u64;
        let mut last_modified = None;

        if let Ok(meta) = entry.metadata() {
            if !is_dir {
                size_bytes = meta.len();
                total_size_bytes = total_size_bytes.saturating_add(size_bytes);
            }
            if let Ok(mtime) = meta.modified() {
                last_modified = Some(DateTime::<Utc>::from(mtime).to_rfc3339());
            }
        }

        let extension = if is_dir {
            total_dirs += 1;
            None
        } else {
            total_files += 1;
            entry
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_lowercase())
        };

        let is_user_data = extension
            .as_deref()
            .map(is_user_data_extension)
            .unwrap_or(false);

        if is_user_data {
            user_data_files += 1;
        }

        if entries.len() < MAX_INSPECTED_ENTRIES {
            let rel = entry
                .path()
                .strip_prefix(target)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| entry.file_name().to_string_lossy().to_string());

            entries.push(InspectedEntry {
                name: entry.file_name().to_string_lossy().to_string(),
                relative_path: rel,
                is_dir,
                size_bytes,
                extension,
                is_user_data,
                last_modified,
            });
        } else {
            truncated = true;
        }
    }

    // Sort user-data files & largest files to the top for rapid forensic review
    entries.sort_by(|a, b| {
        b.is_user_data
            .cmp(&a.is_user_data)
            .then_with(|| a.is_dir.cmp(&b.is_dir))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| {
                a.relative_path
                    .to_lowercase()
                    .cmp(&b.relative_path.to_lowercase())
            })
    });

    Ok(FolderInspection {
        root_path: target.to_string_lossy().to_string(),
        total_size_bytes,
        total_files,
        total_dirs,
        user_data_files,
        truncated,
        entries,
    })
}
