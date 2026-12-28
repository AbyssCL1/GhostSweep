use ghostsweep_lib::models::{ConfidenceLevel, FindingCategory};
use ghostsweep_lib::scanner::run_deep_scan;

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

fn main() {
    println!("=== GhostSweep Deep Forensic Scan Probe (Read-Only) ===");
    let report = run_deep_scan(|p| {
        println!("  [{:3}%] [{}] {}", p.progress_percent, p.phase, p.message);
    });

    println!("\n=== Scan Report Summary ===");
    println!("Duration            : {} ms", report.duration_ms);
    println!("Read-only mode      : {}", report.read_only_mode);
    println!("Total findings      : {}", report.total_findings);
    println!(
        "Total reclaimable   : {}",
        format_bytes(report.total_reclaimable_bytes)
    );
    println!(
        "By category         : JunkFolders={} | Saves/Configs={} | Temp/.old={} | Registry={} | Firewall={}",
        report.counts_by_category.folders,
        report.counts_by_category.saves,
        report.counts_by_category.temp,
        report.counts_by_category.registry,
        report.counts_by_category.firewall
    );
    println!("Brain signatures    : {}", report.brain_signatures_count);
    println!(
        "By confidence       : High(90-99%)={} | Medium(60-89%)={} | Low(<60%)={}",
        report.counts_by_confidence.high,
        report.counts_by_confidence.medium,
        report.counts_by_confidence.low
    );

    println!("\n--- Top 12 High-Confidence Findings ---");
    for f in report
        .findings
        .iter()
        .filter(|f| f.confidence_level == ConfidenceLevel::High)
        .take(12)
    {
        let cat = match f.category {
            FindingCategory::Folder => "JUNK_DIR",
            FindingCategory::Saves => "SAVES   ",
            FindingCategory::Temp => "TEMP/OLD",
            FindingCategory::Registry => "REGISTRY",
            FindingCategory::Firewall => "FIREWALL",
        };
        println!(
            "  [{} | {:2}%] {:28} | {:>9} | {}",
            cat,
            f.confidence_score,
            f.name.chars().take(28).collect::<String>(),
            format_bytes(f.size_bytes),
            f.path
        );
    }

    println!("\n--- Sample Medium/Low Folder Findings (top 8 by size) ---");
    let mut non_high_folders: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.category == FindingCategory::Folder && f.confidence_level != ConfidenceLevel::High
        })
        .collect();
    non_high_folders.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    for f in non_high_folders.into_iter().take(8) {
        println!(
            "  [{:2}% | {:?}] {:28} | {:>9} | {} ({})",
            f.confidence_score,
            f.confidence_level,
            f.name.chars().take(28).collect::<String>(),
            format_bytes(f.size_bytes),
            f.path,
            f.reason
        );
    }
}
