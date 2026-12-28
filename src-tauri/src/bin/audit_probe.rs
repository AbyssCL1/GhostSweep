use ghostsweep_lib::audit::run_system_audit;

fn main() {
    println!("=== GhostSweep System Audit Probe (Read-Only) ===");
    let report = run_system_audit();
    println!("Duration        : {} ms", report.duration_ms);
    println!("Total checks    : {}", report.total_checks);
    println!(
        "Summary         : NeedsAttention={} | Optional={} | Optimal={} | AutoFixable={}",
        report.needs_attention_count,
        report.optional_count,
        report.optimal_count,
        report.auto_fixable_count
    );
    println!();
    for c in &report.checks {
        println!(
            "  [{:14?}] [{:10?}] {:42} | {} -> {}",
            c.status, c.action_kind, c.title, c.current_value, c.recommended_value
        );
    }
}
