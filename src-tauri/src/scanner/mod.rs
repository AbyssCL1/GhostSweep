pub mod firewall;
pub mod folders;
pub mod inspector;
pub mod registry;
pub mod shortcuts;
pub mod temp_and_old;

use std::collections::HashSet;
use std::time::Instant;

use chrono::Utc;

use crate::exclusions;
use crate::inventory::{canonicalize_name, ActiveInventory};
use crate::knowledge_base::KnowledgeBase;
use crate::models::{
    CategoryCounts, ConfidenceCounts, ConfidenceLevel, FindingCategory, ScanFinding,
    ScanProgressEvent, ScanReport,
};

/// Executes a full, strictly read-only deep forensic scan across:
/// 1. Active Windows Inventory (dynamic whitelist) + Forensic Brain Knowledge Base
/// 2. Orphan directories (AppData, ProgramData, Program Files, Documents)
/// 3. Stale Temporary files/folders & unused `.old` artifacts
/// 4. Broken Windows Registry keys (HKCU/HKLM\Software)
/// 5. Orphan Windows Firewall rules
/// 6. Cross-correlation scoring & deterministic sorting
pub fn run_deep_scan<F>(on_progress: F) -> ScanReport
where
    F: Fn(ScanProgressEvent) + Sync,
{
    let started = Instant::now();

    on_progress(ScanProgressEvent {
        phase: "inventory".to_string(),
        message: "Indexing installed apps, Steam/Epic games, and Windows services...".to_string(),
        progress_percent: 12,
        findings_so_far: 0,
        reclaimable_bytes_so_far: 0,
    });

    let kb = KnowledgeBase::load();
    let brain_signatures_count = kb.signature_count();
    let inventory = ActiveInventory::build_live();

    on_progress(ScanProgressEvent {
        phase: "folders".to_string(),
        message: "Scanning orphaned folders and uninstalled game saves...".to_string(),
        progress_percent: 32,
        findings_so_far: 0,
        reclaimable_bytes_so_far: 0,
    });

    let mut folder_findings = folders::scan_orphan_folders(&inventory, &kb);
    let mut running_bytes: u64 = folder_findings.iter().map(|f| f.size_bytes).sum();

    on_progress(ScanProgressEvent {
        phase: "temp".to_string(),
        message: "Scanning stale temporary files, broken shortcuts, and unused .old files..."
            .to_string(),
        progress_percent: 58,
        findings_so_far: folder_findings.len(),
        reclaimable_bytes_so_far: running_bytes,
    });

    let (mut temp_findings, shortcut_findings) = rayon::join(
        || temp_and_old::scan_temp_and_old(&kb),
        shortcuts::scan_broken_shortcuts,
    );
    temp_findings.extend(shortcut_findings);
    running_bytes =
        running_bytes.saturating_add(temp_findings.iter().map(|f| f.size_bytes).sum::<u64>());

    on_progress(ScanProgressEvent {
        phase: "registry".to_string(),
        message: "Scanning orphaned Windows Registry keys and broken startup entries..."
            .to_string(),
        progress_percent: 78,
        findings_so_far: folder_findings.len() + temp_findings.len(),
        reclaimable_bytes_so_far: running_bytes,
    });

    let registry_findings = registry::scan_broken_registry(&inventory, &kb);

    on_progress(ScanProgressEvent {
        phase: "firewall".to_string(),
        message: "Scanning orphaned Windows Firewall rules...".to_string(),
        progress_percent: 90,
        findings_so_far: folder_findings.len() + temp_findings.len() + registry_findings.len(),
        reclaimable_bytes_so_far: running_bytes,
    });

    let firewall_findings = firewall::scan_orphan_firewall_rules(&inventory);

    on_progress(ScanProgressEvent {
        phase: "correlate".to_string(),
        message: "Correlating leftover findings...".to_string(),
        progress_percent: 96,
        findings_so_far: folder_findings.len()
            + temp_findings.len()
            + registry_findings.len()
            + firewall_findings.len(),
        reclaimable_bytes_so_far: running_bytes,
    });

    cross_correlate_findings(&mut folder_findings, &registry_findings, &firewall_findings);

    let mut findings = Vec::with_capacity(
        folder_findings.len()
            + temp_findings.len()
            + registry_findings.len()
            + firewall_findings.len(),
    );
    findings.extend(folder_findings);
    findings.extend(temp_findings);
    findings.extend(registry_findings);
    findings.extend(firewall_findings);

    // Filter out any user-ignored exclusions ("Ignore permanently")
    let excluded = exclusions::excluded_key_set();
    if !excluded.is_empty() {
        findings.retain(|f| !excluded.contains(&exclusions::normalize_exclusion_key(&f.path)));
    }

    // Sort largest reclaimable size first, then name
    findings.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let mut counts_by_category = CategoryCounts::default();
    let mut counts_by_confidence = ConfidenceCounts::default();
    let mut total_reclaimable_bytes = 0u64;

    for finding in &findings {
        total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(finding.size_bytes);
        match finding.category {
            FindingCategory::Folder => counts_by_category.folders += 1,
            FindingCategory::Saves => counts_by_category.saves += 1,
            FindingCategory::Registry => counts_by_category.registry += 1,
            FindingCategory::Firewall => counts_by_category.firewall += 1,
            FindingCategory::Temp => counts_by_category.temp += 1,
        }
        match finding.confidence_level {
            ConfidenceLevel::High => counts_by_confidence.high += 1,
            ConfidenceLevel::Medium => counts_by_confidence.medium += 1,
            ConfidenceLevel::Low => counts_by_confidence.low += 1,
        }
    }

    on_progress(ScanProgressEvent {
        phase: "complete".to_string(),
        message: "Scan complete.".to_string(),
        progress_percent: 100,
        findings_so_far: findings.len(),
        reclaimable_bytes_so_far: total_reclaimable_bytes,
    });

    ScanReport {
        scanned_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        read_only_mode: true,
        brain_signatures_count,
        inventory_summary: inventory.summary,
        total_findings: findings.len(),
        total_reclaimable_bytes,
        counts_by_category,
        counts_by_confidence,
        findings,
    }
}

/// Boosts confidence of unmatched folders when a broken registry key or orphan
/// firewall rule references the exact same uninstalled application name.
fn cross_correlate_findings(
    folders: &mut [ScanFinding],
    registry_findings: &[ScanFinding],
    firewall_findings: &[ScanFinding],
) {
    let mut broken_identities: HashSet<String> = HashSet::new();

    for finding in registry_findings.iter().chain(firewall_findings.iter()) {
        let canon = canonicalize_name(&finding.name);
        if canon.len() >= 4 {
            broken_identities.insert(canon);
        }
    }

    if broken_identities.is_empty() {
        return;
    }

    for folder in folders.iter_mut() {
        let canon = canonicalize_name(&folder.name);
        if canon.len() >= 4 && broken_identities.contains(&canon) {
            folder.evidence.push(
                "Cross-confirmed with a broken Registry key or orphan Firewall rule for the same software"
                    .to_string(),
            );
            let boosted = if folder.has_user_data {
                folder.confidence_score.saturating_add(8).min(88)
            } else {
                folder.confidence_score.clamp(95, 99)
            };
            folder.confidence_score = boosted;
            folder.confidence_level = ConfidenceLevel::from_score(boosted);
            if !folder.has_user_data {
                folder.reason =
                    "Confirmed leftover: unmatched directory corroborated by broken Registry/Firewall entries"
                        .to_string();
            }
        }
    }
}
