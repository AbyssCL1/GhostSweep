//! Native Portable GitHub Releases Auto-Updater (`#[deny(unsafe_code)]`).
//!
//! Connects directly to `https://api.github.com/repos/AbyssCL1/GhostSweep/releases/latest`
//! via Windows' built-in `winhttp.dll`, verifies PE header + SHA-256 checksum (when published),
//! and performs an atomic zero-script portable self-replacement (`GhostSweep.exe` -> `.old` ->
//! move `.new` -> relaunch -> new instance removes `.old` on startup).

use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::AppError;
use crate::models::{UpdateCheckResult, UpdateDownloadProgressEvent};
use crate::native_win32::{
    spawn_detached_exe_native, winhttp_download_https_native,
    winhttp_download_https_with_progress_native,
};

pub const GITHUB_OWNER: &str = "AbyssCL1";
pub const GITHUB_REPO: &str = "GhostSweep";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_API_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 256 * 1024;
const MAX_EXE_BYTES: usize = 150 * 1024 * 1024;
const MAX_BOOT_WAIT_MS: u64 = 1_500;

struct BootCheckState {
    started: bool,
    done: bool,
    result: Option<UpdateCheckResult>,
}

static BOOT_CHECK: OnceLock<(Mutex<BootCheckState>, Condvar)> = OnceLock::new();

fn boot_check_slot() -> &'static (Mutex<BootCheckState>, Condvar) {
    BOOT_CHECK.get_or_init(|| {
        (
            Mutex::new(BootCheckState {
                started: false,
                done: false,
                result: None,
            }),
            Condvar::new(),
        )
    })
}

fn auto_update_opt_out_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|base| base.join("GhostSweep").join("auto_update_disabled"))
}

/// Returns `true` unless the user explicitly disabled automatic startup update checks.
pub fn is_auto_update_enabled() -> bool {
    auto_update_opt_out_path()
        .map(|p| !p.is_file())
        .unwrap_or(true)
}

/// Persists the user's automatic update check preference so future boots respect it at `t = 0ms`.
pub fn set_auto_update_enabled(enabled: bool) {
    let Some(path) = auto_update_opt_out_path() else {
        return;
    };
    if enabled {
        if path.is_file() {
            let _ = fs::remove_file(&path);
        }
    } else {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&path, b"1");
    }
}

fn record_boot_result(result: Option<UpdateCheckResult>) {
    let (lock, cvar) = boot_check_slot();
    if let Ok(mut guard) = lock.lock() {
        guard.started = true;
        guard.done = true;
        if let Some(res) = result {
            guard.result = Some(res);
        }
        cvar.notify_all();
    }
}

/// Launches the GitHub Releases check on a background thread at process boot (in parallel
/// with WebView2 initialization) so the frontend can paint the topbar update pill on frame 1.
pub fn start_boot_update_check<F>(on_result: F)
where
    F: FnOnce(&UpdateCheckResult) + Send + 'static,
{
    if !is_auto_update_enabled() {
        record_boot_result(None);
        return;
    }

    let (lock, _) = boot_check_slot();
    let should_spawn = match lock.lock() {
        Ok(mut guard) => {
            if guard.started {
                false
            } else {
                guard.started = true;
                true
            }
        }
        Err(_) => false,
    };

    if !should_spawn {
        return;
    }

    std::thread::spawn(move || {
        let outcome = check_for_updates().ok();
        if let Some(ref res) = outcome {
            record_boot_result(Some(res.clone()));
            on_result(res);
        } else {
            record_boot_result(None);
        }
    });
}

/// Returns the pre-warmed boot update result if already ready, or waits up to `max_wait_ms`
/// (capped at 1500ms) so the window reveal stays instantaneous while still catching fast checks.
pub fn await_boot_update_check(max_wait_ms: u64) -> Option<UpdateCheckResult> {
    if !is_auto_update_enabled() {
        return None;
    }
    let clamped = max_wait_ms.min(MAX_BOOT_WAIT_MS);
    let (lock, cvar) = boot_check_slot();
    let Ok(mut guard) = lock.lock() else {
        return None;
    };

    if !guard.done && clamped > 0 {
        let deadline = Instant::now() + Duration::from_millis(clamped);
        while !guard.done {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            match cvar.wait_timeout(guard, remaining) {
                Ok((next_guard, timeout_res)) => {
                    guard = next_guard;
                    if timeout_res.timed_out() {
                        break;
                    }
                }
                Err(_) => return None,
            }
        }
    }

    guard.result.clone()
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// Parses a semantic version string (`"v0.2.1"`, `"0.2.1-beta"`) into `(major, minor, patch)`.
pub fn parse_semver(raw: &str) -> Option<(u32, u32, u32)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` strictly when `latest` is a higher semver than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Extracts the expected lowercase hex SHA-256 hash for `asset_name` from a standard
/// `SHA256SUMS.txt` file (`<64-hex>  GhostSweep.exe`).
pub fn parse_sha256_for_asset(sums_text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim().to_ascii_lowercase();
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let file_part = parts
            .next()
            .unwrap_or("")
            .trim_start_matches('*')
            .to_ascii_lowercase();
        if file_part == target || file_part.ends_with(&format!("/{target}")) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Cleans up the leftover `GhostSweep.exe.old` file created by a prior self-update.
/// Safe to invoke on every app startup; ignores missing files or transient locks.
pub fn cleanup_previous_update_artifact() {
    let Ok(cur_exe) = std::env::current_exe() else {
        return;
    };
    let old_path = PathBuf::from(format!("{}.old", cur_exe.to_string_lossy()));
    if old_path.is_file() {
        for _ in 0..5 {
            if fs::remove_file(&old_path).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
    let stale_new = PathBuf::from(format!("{}.new", cur_exe.to_string_lossy()));
    if stale_new.is_file() {
        let _ = fs::remove_file(&stale_new);
    }
}

/// Queries GitHub Releases (`AbyssCL1/GhostSweep`) to check whether a newer portable build exists.
pub fn check_for_updates() -> Result<UpdateCheckResult, AppError> {
    let api_url =
        format!("https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}/releases/latest");
    let repo_releases_url = format!("https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases");

    let bytes = match winhttp_download_https_native(&api_url, MAX_API_JSON_BYTES) {
        Ok(b) => b,
        Err(err) if err.contains("HTTP 404") => {
            return Ok(UpdateCheckResult {
                current_version: CURRENT_VERSION.to_string(),
                latest_version: CURRENT_VERSION.to_string(),
                update_available: false,
                no_releases_yet: true,
                release_name: format!("v{CURRENT_VERSION}"),
                release_notes: String::new(),
                published_at: None,
                html_url: repo_releases_url,
                download_url: None,
                sha256_url: None,
                asset_name: None,
                asset_size_bytes: None,
            });
        }
        Err(err) => return Err(AppError::Io(err)),
    };

    let release: GithubRelease = serde_json::from_slice(&bytes)
        .map_err(|e| AppError::Io(format!("Invalid GitHub release payload: {e}")))?;

    let latest_clean = release
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();

    // Prefer exact `GhostSweep.exe`, otherwise first portable `.exe` asset (ignoring setup/installer if portable exists)
    let exe_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("GhostSweep.exe"))
        .or_else(|| {
            release.assets.iter().find(|a| {
                let lower = a.name.to_ascii_lowercase();
                lower.ends_with(".exe") && !lower.contains("setup")
            })
        })
        .or_else(|| {
            release
                .assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".exe"))
        });

    let sha_asset = release.assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower == "sha256sums.txt" || lower.ends_with(".sha256") || lower.contains("sha256")
    });

    let update_available = is_newer_version(CURRENT_VERSION, &latest_clean) && exe_asset.is_some();

    let result = UpdateCheckResult {
        current_version: CURRENT_VERSION.to_string(),
        latest_version: latest_clean,
        update_available,
        no_releases_yet: false,
        release_name: release
            .name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| release.tag_name.clone()),
        release_notes: release.body.unwrap_or_default().trim().to_string(),
        published_at: release.published_at,
        html_url: release.html_url.unwrap_or(repo_releases_url),
        download_url: exe_asset.map(|a| a.browser_download_url.clone()),
        sha256_url: sha_asset.map(|a| a.browser_download_url.clone()),
        asset_name: exe_asset.map(|a| a.name.clone()),
        asset_size_bytes: exe_asset.map(|a| a.size),
    };
    record_boot_result(Some(result.clone()));
    Ok(result)
}

fn is_allowed_release_download_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let expected_prefix = format!(
        "https://github.com/{}/{}/releases/download/",
        GITHUB_OWNER.to_ascii_lowercase(),
        GITHUB_REPO.to_ascii_lowercase()
    );
    lower.starts_with(&expected_prefix)
        || lower.starts_with("https://objects.githubusercontent.com/")
        || lower.starts_with("https://release-assets.githubusercontent.com/")
}

/// Downloads the verified portable `GhostSweep.exe` from GitHub Releases, validates PE header
/// and SHA-256 (when provided), atomically swaps the running binary without any scripts, and
/// launches the updated executable.
pub fn download_and_apply_portable_update<F>(
    download_url: &str,
    sha256_url: Option<&str>,
    asset_name: Option<&str>,
    mut emit_progress: F,
) -> Result<(), AppError>
where
    F: FnMut(UpdateDownloadProgressEvent),
{
    if !is_allowed_release_download_url(download_url) {
        return Err(AppError::InvalidPath(
            "Download URL does not match AbyssCL1/GhostSweep GitHub Releases.".to_string(),
        ));
    }

    emit_progress(UpdateDownloadProgressEvent {
        stage: "downloading".to_string(),
        downloaded_bytes: 0,
        total_bytes: None,
        percent: 0,
    });

    let mut last_pct: u8 = 0;
    let exe_bytes =
        winhttp_download_https_with_progress_native(download_url, MAX_EXE_BYTES, |got, total| {
            let pct = match total {
                Some(t) if t > 0 => ((got.saturating_mul(90)) / t).min(90) as u8,
                _ => 25,
            };
            if pct != last_pct || got == total.unwrap_or(0) {
                last_pct = pct;
                emit_progress(UpdateDownloadProgressEvent {
                    stage: "downloading".to_string(),
                    downloaded_bytes: got,
                    total_bytes: total,
                    percent: pct,
                });
            }
        })
        .map_err(AppError::Io)?;

    // 1. Validate downloaded binary is a real Windows PE executable (at least 1 MB)
    emit_progress(UpdateDownloadProgressEvent {
        stage: "verifying".to_string(),
        downloaded_bytes: exe_bytes.len() as u64,
        total_bytes: Some(exe_bytes.len() as u64),
        percent: 93,
    });

    if exe_bytes.len() < 1_000_000 || !exe_bytes.starts_with(b"MZ") {
        return Err(AppError::Io(
            "Downloaded update file is not a valid Windows executable.".to_string(),
        ));
    }

    // 2. Verify SHA-256 against SHA256SUMS.txt if present in the GitHub Release
    if let Some(sum_url) = sha256_url {
        if is_allowed_release_download_url(sum_url) {
            if let Ok(sum_bytes) = winhttp_download_https_native(sum_url, MAX_CHECKSUM_BYTES) {
                if let Ok(sum_text) = std::str::from_utf8(&sum_bytes) {
                    let target_name = asset_name.unwrap_or("GhostSweep.exe");
                    if let Some(expected_hex) = parse_sha256_for_asset(sum_text, target_name) {
                        let actual_hex = format!("{:x}", Sha256::digest(&exe_bytes));
                        if actual_hex != expected_hex {
                            return Err(AppError::Io(format!(
                                "SHA-256 integrity mismatch (expected {expected_hex}, got {actual_hex}). Update aborted."
                            )));
                        }
                    }
                }
            }
        }
    }

    // 3. Atomic zero-script self-replacement in current executable's folder
    emit_progress(UpdateDownloadProgressEvent {
        stage: "applying".to_string(),
        downloaded_bytes: exe_bytes.len() as u64,
        total_bytes: Some(exe_bytes.len() as u64),
        percent: 97,
    });

    let cur_exe = std::env::current_exe()
        .map_err(|e| AppError::Io(format!("Could not locate current GhostSweep.exe: {e}")))?;
    let new_path = PathBuf::from(format!("{}.new", cur_exe.to_string_lossy()));
    let old_path = PathBuf::from(format!("{}.old", cur_exe.to_string_lossy()));

    {
        let mut f = File::create(&new_path)
            .map_err(|e| AppError::Io(format!("Could not write staged update file: {e}")))?;
        f.write_all(&exe_bytes)
            .map_err(|e| AppError::Io(format!("Failed writing update payload: {e}")))?;
        f.sync_all()
            .map_err(|e| AppError::Io(format!("Failed flushing update file: {e}")))?;
    }

    if old_path.exists() {
        let _ = fs::remove_file(&old_path);
    }

    // Windows allows renaming a currently running `.exe` in place!
    fs::rename(&cur_exe, &old_path).map_err(|e| {
        let _ = fs::remove_file(&new_path);
        AppError::Io(format!(
            "Could not stage running executable for swap (check folder write permissions): {e}"
        ))
    })?;

    if let Err(e) = fs::rename(&new_path, &cur_exe) {
        // Automatic rollback if final rename fails
        let _ = fs::rename(&old_path, &cur_exe);
        let _ = fs::remove_file(&new_path);
        return Err(AppError::Io(format!(
            "Could not finalize updated executable: {e}"
        )));
    }

    emit_progress(UpdateDownloadProgressEvent {
        stage: "restarting".to_string(),
        downloaded_bytes: exe_bytes.len() as u64,
        total_bytes: Some(exe_bytes.len() as u64),
        percent: 100,
    });

    spawn_detached_exe_native(&cur_exe).map_err(AppError::Io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_tags_accurately() {
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.9.9", "1.0.0"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.2.0", "v0.1.9"));
        assert!(!is_newer_version("1.0.0", "0.9.9"));
    }

    #[test]
    fn parses_sha256sums_lines_cleanly() {
        let sample = "\
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  GhostSweep.exe
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *Other.zip
";
        assert_eq!(
            parse_sha256_for_asset(sample, "GhostSweep.exe").as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert!(parse_sha256_for_asset(sample, "Missing.exe").is_none());
    }

    #[test]
    fn enforces_strict_github_release_url_allowlist() {
        assert!(is_allowed_release_download_url(
            "https://github.com/AbyssCL1/GhostSweep/releases/download/v0.2.0/GhostSweep.exe"
        ));
        assert!(!is_allowed_release_download_url(
            "https://github.com/OtherUser/GhostSweep/releases/download/v0.2.0/GhostSweep.exe"
        ));
        assert!(!is_allowed_release_download_url(
            "https://evil.example.com/GhostSweep.exe"
        ));
    }

    #[test]
    fn boot_update_slot_records_and_returns_cached_result_immediately() {
        let sample = UpdateCheckResult {
            current_version: "0.1.0".to_string(),
            latest_version: "0.1.1".to_string(),
            update_available: true,
            no_releases_yet: false,
            release_name: "GhostSweep v0.1.1".to_string(),
            release_notes: String::new(),
            published_at: None,
            html_url: "https://github.com/AbyssCL1/GhostSweep/releases/tag/v0.1.1".to_string(),
            download_url: None,
            sha256_url: None,
            asset_name: Some("GhostSweep.exe".to_string()),
            asset_size_bytes: Some(14_000_000),
        };
        record_boot_result(Some(sample));
        let got = await_boot_update_check(50);
        if is_auto_update_enabled() {
            assert_eq!(
                got.as_ref().map(|r| r.latest_version.as_str()),
                Some("0.1.1")
            );
            assert_eq!(got.as_ref().map(|r| r.update_available), Some(true));
        }
    }
}
