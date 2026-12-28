use std::path::{Component, Path, PathBuf};

use serde::Serialize;

use crate::models::WhitelistDecision;
use crate::whitelist::SystemWhitelist;

/// Typed, serializable application error returned across the Tauri IPC boundary.
/// Matches the `ultimate-app-builder` zero-panic & structured-error contract.
#[derive(Debug, thiserror::Error, Serialize)]
#[serde(tag = "code", content = "message", rename_all = "snake_case")]
pub enum AppError {
    #[error("Invalid or malformed path: {0}")]
    InvalidPath(String),
    #[error("Directory traversal ('..') sequences are not allowed")]
    PathTraversal,
    #[error("Blocked by critical system whitelist: {0}")]
    ProtectedSystemPath(String),
    #[error("Path no longer exists on disk: {0}")]
    NotFound(String),
    #[error("Specified path is not a valid directory")]
    NotADirectory,
    #[error("Failed to open Windows Explorer: {0}")]
    ExplorerLaunch(String),
    #[error("Background task error: {0}")]
    TaskJoin(String),
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// Sanitizes, validates against path traversal (`..`), canonicalizes via `dunce`
/// (avoiding verbatim `\\?\` prefixes on Windows), and enforces the hard system whitelist.
pub fn validate_safe_existing_path(raw: &str) -> Result<PathBuf, AppError> {
    let clean = raw.trim().replace('/', "\\");
    if clean.is_empty() || clean.contains('"') || clean.contains('\0') {
        return Err(AppError::InvalidPath(
            "Path is empty or contains disallowed characters.".to_string(),
        ));
    }

    let path = Path::new(&clean);
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(AppError::PathTraversal);
        }
    }

    if !path.exists() {
        return Err(AppError::NotFound(clean));
    }

    let canonical = dunce::canonicalize(path)?;
    let whitelist = SystemWhitelist::new();
    if let WhitelistDecision::HardProtected { reason } = whitelist.check_path(&canonical) {
        return Err(AppError::ProtectedSystemPath(reason));
    }

    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_and_invalid_inputs() {
        assert!(matches!(
            validate_safe_existing_path(r"C:\Users\..\Windows\System32"),
            Err(AppError::PathTraversal)
        ));
        assert!(matches!(
            validate_safe_existing_path(""),
            Err(AppError::InvalidPath(_))
        ));
        assert!(matches!(
            validate_safe_existing_path(r#"C:\bad"quote"#),
            Err(AppError::InvalidPath(_))
        ));
    }

    #[test]
    fn blocks_hard_protected_windows_directory() {
        assert!(matches!(
            validate_safe_existing_path(r"C:\Windows"),
            Err(AppError::ProtectedSystemPath(_))
        ));
    }
}
