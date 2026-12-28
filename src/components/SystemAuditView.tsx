import { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  ExternalLink,
  Gauge,
  HardDrive,
  Info,
  Loader2,
  Monitor,
  Radar,
  RefreshCw,
  RotateCcw,
  Search,
  SlidersHorizontal,
  Wrench,
} from "lucide-react";
import { cn } from "../lib/hooks";
import {
  localizeAuditSummary,
  localizeAuditTitle,
  t,
} from "../lib/i18n";
import type { ResolvedLanguage } from "../lib/i18n";
import {
  localizeBackendAuditDetail,
  localizeBackendAuditStep,
  localizeBackendAuditValue,
} from "../lib/localizeBackend";
import { backdropVariants, SPRINGS } from "../lib/motion";
import { playSound } from "../lib/sound";
import { useUiStore } from "../stores/uiStore";
import type {
  AuditCategory,
  AuditCheck,
  AuditImpact,
  AuditReport,
} from "../types/forensics";
import { formatDuration } from "../utils/format";
import { Button } from "./ui/Button";
import {
  InspectorEmptyState,
  InspectorPropertyList,
  InspectorPropertyRow,
  InspectorSection,
  InspectorShell,
} from "./ui/InspectorLayout";

type AuditTabFilter = "all" | AuditCategory;

interface SystemAuditViewProps {
  report: AuditReport | null;
  auditing: boolean;
  applyingId: string | null;
  applyingAll: boolean;
  inTauri: boolean;
  onRunAudit: () => void;
  onApplyFix: (checkId: string) => void;
  onApplyAllFixes: () => void;
  onRevertFix: (checkId: string) => void;
  onOpenSettings: (uri: string) => void;
  onAnalyzeDism: () => void;
  onRunDismCleanup: () => void;
  onGoToScanner: () => void;
}

function getAuditCategoryLabel(
  cat: AuditCategory,
  lang: ResolvedLanguage,
): string {
  switch (cat) {
    case "hardware":
      return t(lang, "auditCatHardware");
    case "display":
      return t(lang, "auditCatDisplay");
    case "windows":
      return t(lang, "auditCatWindows");
    case "storage_network":
      return t(lang, "auditCatStorage");
  }
}

function getAuditCategoryIcon(cat: AuditCategory) {
  switch (cat) {
    case "hardware":
      return Cpu;
    case "display":
      return Monitor;
    case "windows":
      return SlidersHorizontal;
    case "storage_network":
      return HardDrive;
  }
}

function getImpactLabel(impact: AuditImpact, lang: ResolvedLanguage): string {
  switch (impact) {
    case "high":
      return t(lang, "auditImpactHigh");
    case "medium":
      return t(lang, "auditImpactMedium");
    case "stability":
      return t(lang, "auditImpactStability");
  }
}

function getActionBadge(
  check: AuditCheck,
  lang: ResolvedLanguage,
): {
  label: string;
  className: string;
} {
  if (check.status === "optimal") {
    return {
      label: check.canRevert
        ? t(lang, "auditBadgeApplied")
        : t(lang, "auditBadgeOptimal"),
      className: "bg-success-soft text-success",
    };
  }
  switch (check.actionKind) {
    case "auto_fix":
      return {
        label: t(lang, "auditBadgeAutoFix"),
        className:
          check.status === "optional"
            ? "bg-chip text-ink-soft"
            : "bg-warning-soft text-warning",
      };
    case "open_settings":
      return {
        label: t(lang, "auditBadgeSettings"),
        className:
          check.status === "optional"
            ? "bg-chip text-ink-soft"
            : "bg-warning-soft text-warning",
      };
    case "open_scanner":
      return {
        label: t(lang, "auditBadgeScanner"),
        className: "bg-warning-soft text-warning",
      };
    case "bios_guide":
      return {
        label: t(lang, "auditBadgeBiosManual"),
        className:
          check.status === "optional"
            ? "bg-chip text-ink-soft"
            : "bg-warning-soft text-warning",
      };
    case "analyze_dism":
      return {
        label: t(lang, "auditBadgeAnalyze"),
        className: "bg-chip text-ink-soft",
      };
    case "run_dism_cleanup":
      return {
        label: t(lang, "auditBadgeDismCleanup"),
        className: "bg-warning-soft text-warning",
      };
    default:
      return {
        label: t(lang, "auditBadgeOptimal"),
        className: "bg-success-soft text-success",
      };
  }
}

interface AuditInspectorProps {
  check: AuditCheck | null;
  busy: boolean;
  lang: ResolvedLanguage;
  onApplyFix: (checkId: string) => void;
  onRevertFix: (checkId: string) => void;
  onOpenSettings: (uri: string) => void;
  onAnalyzeDism: () => void;
  onRunDismCleanup: () => void;
  onGoToScanner: () => void;
  onClose: () => void;
}

function AuditInspector({
  check,
  busy,
  lang,
  onApplyFix,
  onRevertFix,
  onOpenSettings,
  onAnalyzeDism,
  onRunDismCleanup,
  onGoToScanner,
  onClose,
}: AuditInspectorProps) {
  const [busyElapsedSec, setBusyElapsedSec] = useState(0);

  useEffect(() => {
    if (!busy) {
      setBusyElapsedSec(0);
      return;
    }
    const startedAt = Date.now();
    const timer = window.setInterval(() => {
      setBusyElapsedSec(Math.floor((Date.now() - startedAt) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [busy]);

  if (!check) {
    return (
      <InspectorEmptyState
        icon={<Gauge className="size-4" />}
        title={t(lang, "inspectorDetailsTitle")}
        description={t(lang, "auditInspectorEmpty")}
      />
    );
  }

  const CatIcon = getAuditCategoryIcon(check.category);

  return (
    <InspectorShell
      itemKey={check.id}
      icon={<CatIcon className="size-3.5" />}
      title={localizeAuditTitle(lang, check.id, check.title)}
      closeLabel={t(lang, "auditCloseInspector")}
      onClose={onClose}
      footer={
        <div className="flex items-center gap-2">
          {check.canRevert && (
            <Button
              variant="secondary"
              size="md"
              disabled={busy}
              className={check.status === "optimal" ? "flex-1" : undefined}
              onClick={() => onRevertFix(check.id)}
            >
              {busy ? (
                <Loader2 className="size-4 animate-spin" />
              ) : (
                <RotateCcw className="size-4" />
              )}
              {t(lang, "auditRevert")}
            </Button>
          )}

          {check.status !== "optimal" && check.actionKind === "auto_fix" && (
            <Button
              variant="primary"
              size="md"
              disabled={busy}
              className="flex-1"
              onClick={() => onApplyFix(check.id)}
            >
              {busy ? (
                <>
                  <Loader2 className="size-4 animate-spin" />
                  {t(lang, "auditApplying")}
                </>
              ) : (
                <>
                  <Wrench className="size-4" />
                  {t(lang, "auditApplyFix")}
                </>
              )}
            </Button>
          )}

          {check.status !== "optimal" &&
            check.actionKind === "open_settings" &&
            check.settingsUri && (
              <Button
                variant="primary"
                size="md"
                className="flex-1"
                onClick={() => onOpenSettings(check.settingsUri!)}
              >
                <ExternalLink className="size-4" />
                {t(lang, "auditOpenWinSettings")}
              </Button>
            )}

          {check.status !== "optimal" && check.actionKind === "open_scanner" && (
            <Button
              variant="primary"
              size="md"
              className="flex-1"
              onClick={onGoToScanner}
            >
              <Radar className="size-4" />
              {t(lang, "goToScanner")}
            </Button>
          )}

          {check.actionKind === "analyze_dism" && (
            <Button
              variant="primary"
              size="md"
              disabled={busy}
              className="flex-1"
              onClick={onAnalyzeDism}
            >
              {busy ? (
                <>
                  <Loader2 className="size-4 animate-spin" />
                  {busyElapsedSec > 0
                    ? `${t(lang, "auditAnalyzingWinSxs")} (${busyElapsedSec}s)`
                    : t(lang, "auditAnalyzingWinSxs")}
                </>
              ) : (
                <>
                  <Search className="size-4" />
                  {t(lang, "auditAnalyzeWinSxs")}
                </>
              )}
            </Button>
          )}

          {check.actionKind === "run_dism_cleanup" && (
            <Button
              variant="primary"
              size="md"
              disabled={busy}
              className="flex-1"
              onClick={onRunDismCleanup}
            >
              {busy ? (
                <>
                  <Loader2 className="size-4 animate-spin" />
                  {busyElapsedSec > 0
                    ? `${t(lang, "auditCleaningWinSxs")} (${busyElapsedSec}s)`
                    : t(lang, "auditCleaningWinSxs")}
                </>
              ) : (
                <>
                  <Wrench className="size-4" />
                  {t(lang, "auditRunDismCleanup")}
                </>
              )}
            </Button>
          )}

          {check.status === "optimal" && !check.canRevert && (
            <div className="flex flex-1 items-center justify-center gap-1.5 text-xs font-medium text-success">
              <CheckCircle2 className="size-4" />
              <span>{t(lang, "auditConfiguredOptimally")}</span>
            </div>
          )}

          {check.status !== "optimal" && check.actionKind === "bios_guide" && (
            <div className="flex flex-1 items-center justify-center gap-1.5 text-xs text-ink-muted">
              <Info className="size-3.5" />
              <span>{t(lang, "auditManualSettingNote")}</span>
            </div>
          )}
        </div>
      }
    >
      {/* 1. Unified Properties */}
      <InspectorSection title={t(lang, "inspectorProperties")}>
        <InspectorPropertyList>
          <InspectorPropertyRow
            label={t(lang, "auditPropCategory")}
            value={getAuditCategoryLabel(check.category, lang)}
          />
          <InspectorPropertyRow
            label={t(lang, "auditPropCurrent")}
            value={localizeBackendAuditValue(lang, check.currentValue)}
            valueClassName={
              check.status === "needs_attention"
                ? "text-warning"
                : check.status === "optimal"
                  ? "text-success"
                  : "text-ink"
            }
          />
          <InspectorPropertyRow
            label={t(lang, "auditPropRecommended")}
            value={localizeBackendAuditValue(lang, check.recommendedValue)}
          />
          <InspectorPropertyRow
            label={t(lang, "auditPropImpact")}
            value={getImpactLabel(check.impact, lang)}
            valueClassName={check.impact === "high" ? "text-warning" : "text-ink"}
          />
          {check.requiresReboot && check.status !== "optimal" && (
            <InspectorPropertyRow
              label={t(lang, "auditPropRestart")}
              value={t(lang, "auditPropRequired")}
            />
          )}
        </InspectorPropertyList>

        <p className="mt-3 text-xs leading-relaxed text-ink-soft">
          {localizeAuditSummary(lang, check.id, check.summary)}
        </p>
      </InspectorSection>

      {/* 2. Live System Telemetry */}
      {check.details.length > 0 && (
        <InspectorSection title={t(lang, "auditTelemetry")}>
          <ul className="space-y-1.5">
            {check.details.map((line, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 font-mono text-[11px] leading-relaxed text-ink-soft [overflow-wrap:anywhere]"
              >
                <span className="mt-2 size-1 shrink-0 rounded-full bg-ink-muted" />
                <span className="min-w-0">
                  {localizeBackendAuditDetail(lang, line)}
                </span>
              </li>
            ))}
          </ul>
        </InspectorSection>
      )}

      {/* 3. How to Fix / BIOS Steps */}
      {check.steps.length > 0 && (
        <InspectorSection
          title={
            check.actionKind === "bios_guide"
              ? t(lang, "auditHowToEnable")
              : t(lang, "auditConfiguration")
          }
        >
          <ol className="space-y-1.5">
            {check.steps.map((step, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 text-xs leading-relaxed text-ink-soft"
              >
                <span className="shrink-0 font-mono text-[11px] text-ink-muted">
                  {idx + 1}.
                </span>
                <span>
                  {localizeBackendAuditStep(lang, check.id, idx, step)}
                </span>
              </li>
            ))}
          </ol>
        </InspectorSection>
      )}
    </InspectorShell>
  );
}

export function SystemAuditView({
  report,
  auditing,
  applyingId,
  applyingAll,
  inTauri,
  onRunAudit,
  onApplyFix,
  onApplyAllFixes,
  onRevertFix,
  onOpenSettings,
  onAnalyzeDism,
  onRunDismCleanup,
  onGoToScanner,
}: SystemAuditViewProps) {
  const [tab, setTab] = useState<AuditTabFilter>("all");
  const [search, setSearch] = useState("");
  const [issuesOnly, setIssuesOnly] = useState(false);
  const [activeId, setActiveId] = useState<string | null>(null);
  const lang = useUiStore((s) => s.resolvedLanguage);
  const lastAuditedAtRef = useRef<string | null>(null);

  // Auto-select the first check ONCE when a new audit finishes, so clicking X
  // cleanly clears selection (`setActiveId(null)`) without snapping back to item 0.
  useEffect(() => {
    if (!report) {
      setActiveId(null);
      lastAuditedAtRef.current = null;
      return;
    }
    if (lastAuditedAtRef.current !== report.auditedAt) {
      lastAuditedAtRef.current = report.auditedAt;
      setActiveId((prev) =>
        prev && report.checks.some((c) => c.id === prev)
          ? prev
          : (report.checks[0]?.id ?? null),
      );
    } else if (activeId && !report.checks.some((c) => c.id === activeId)) {
      setActiveId(null);
    }
  }, [report, activeId]);

  const tabs = useMemo(() => {
    if (!report) return [];
    const countCat = (c: AuditCategory) =>
      report.checks.filter((x) => x.category === c).length;
    return [
      { id: "all" as const, label: t(lang, "catAll"), count: report.totalChecks },
      {
        id: "hardware" as const,
        label: t(lang, "auditCatHardware"),
        count: countCat("hardware"),
      },
      {
        id: "display" as const,
        label: t(lang, "auditCatDisplay"),
        count: countCat("display"),
      },
      {
        id: "windows" as const,
        label: t(lang, "auditCatWindows"),
        count: countCat("windows"),
      },
      {
        id: "storage_network" as const,
        label: t(lang, "auditCatStorage"),
        count: countCat("storage_network"),
      },
    ];
  }, [report, lang]);

  const filteredChecks = useMemo(() => {
    if (!report) return [];
    const q = search.trim().toLowerCase();
    return report.checks.filter((c) => {
      if (tab !== "all" && c.category !== tab) return false;
      if (issuesOnly && c.status === "optimal") return false;
      if (q) {
        const hay =
          `${c.title} ${localizeAuditTitle(lang, c.id, c.title)} ${c.currentValue} ${c.recommendedValue} ${c.summary} ${c.details.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report, tab, issuesOnly, search, lang]);

  const activeCheck = useMemo(() => {
    if (!report || !activeId) return null;
    return report.checks.find((c) => c.id === activeId) ?? null;
  }, [report, activeId]);

  const manualIssuesCount = report
    ? Math.max(0, report.needsAttentionCount - report.autoFixableCount)
    : 0;

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden animate-view">
      {/* Top Metrics & Action Strip */}
      <section className="shrink-0 border-b border-line px-4 py-3.5 md:px-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="grid grid-cols-2 gap-x-6 gap-y-2 sm:flex sm:items-center sm:gap-7">
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "auditMetricAttention")}
              </div>
              <div
                className={cn(
                  "text-base font-semibold tabular-nums",
                  report && report.needsAttentionCount > 0
                    ? "text-warning"
                    : "text-ink",
                )}
              >
                {report ? report.needsAttentionCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "auditMetricAutoFix")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.autoFixableCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "auditMetricManual")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? manualIssuesCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "auditMetricOptimal")}
              </div>
              <div className="text-base font-semibold tabular-nums text-success">
                {report ? `${report.optimalCount}/${report.totalChecks}` : "—"}
              </div>
            </div>
          </div>

          {(report || auditing) && (
            <div className="flex items-center gap-2 shrink-0">
              {report && !auditing && (
                <span className="hidden lg:inline text-xs text-ink-muted tabular-nums mr-1">
                  {formatDuration(report.durationMs)}
                </span>
              )}
              <Button
                variant="primary"
                size="md"
                onClick={onRunAudit}
                disabled={auditing || applyingAll}
              >
                {auditing ? (
                  <>
                    <RefreshCw className="size-4 animate-spin" />
                    {t(lang, "auditing")}
                  </>
                ) : (
                  <>
                    <Gauge className="size-4 akn-icon-pop" />
                    {t(lang, "auditAgain")}
                  </>
                )}
              </Button>
            </div>
          )}
        </div>
      </section>

      {!report ? (
        <div className="flex min-h-0 flex-1 items-center justify-center overflow-y-auto p-6">
          <div className="flex max-w-md flex-col items-center rounded-lg border border-dashed border-line-strong bg-sunken/50 px-8 py-10 text-center">
            <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink">
              <Gauge className="size-5" />
            </div>
            <h2 className="mt-4 text-sm font-semibold text-ink">
              {t(lang, "auditEmptyTitle")}
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
              {t(lang, "auditEmptyDesc")}
            </p>
            {!inTauri && (
              <p className="mt-3 rounded-md bg-warning-soft px-3 py-1.5 text-xs text-warning">
                {t(lang, "browserPreviewAudit")}
              </p>
            )}
            <Button
              variant="primary"
              size="md"
              className="mt-5"
              onClick={onRunAudit}
              disabled={auditing}
            >
              {auditing ? (
                <>
                  <RefreshCw className="size-4 animate-spin" />
                  {t(lang, "auditing")}
                </>
              ) : (
                <>
                  <Gauge className="size-4" />
                  {t(lang, "runAudit")}
                </>
              )}
            </Button>
          </div>
        </div>
      ) : (
        <>
          {/* Horizontal Category Tabs */}
          <div
            role="tablist"
            aria-label="System audit categories"
            className="flex shrink-0 items-center gap-1 overflow-x-auto border-b border-line bg-sunken/50 px-4 md:px-5"
          >
            {tabs.map((t) => {
              const active = tab === t.id;
              return (
                <button
                  key={t.id}
                  role="tab"
                  type="button"
                  aria-selected={active}
                  onClick={() => {
                    playSound("select");
                    setTab(t.id);
                  }}
                  className={cn(
                    "relative inline-flex h-10 shrink-0 items-center gap-2 px-3 text-xs font-medium transition cursor-pointer",
                    active ? "text-ink" : "text-ink-muted hover:text-ink-soft",
                  )}
                >
                  <span>{t.label}</span>
                  <span className="rounded-full bg-raised px-1.5 py-0.5 font-mono text-[11px] leading-none text-ink-muted tabular-nums">
                    {t.count}
                  </span>
                  {active && (
                    <motion.span
                      layoutId="akn-audit-tab"
                      transition={SPRINGS.snappy}
                      className="absolute right-2 bottom-0 left-2 h-[2px] rounded-full bg-accent"
                    />
                  )}
                </button>
              );
            })}
          </div>

          {/* Filter & Batch Fix Toolbar */}
          <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-4 py-2.5 md:px-5">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-muted" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t(lang, "auditFilterPlaceholder")}
                aria-label={t(lang, "auditFilterAria")}
                className="h-8 w-full rounded-md border border-line-strong bg-sunken pr-3 pl-9 text-base sm:text-sm text-ink placeholder:text-ink-muted transition hover:border-white/20 focus:border-accent focus:outline-none coarse:h-10"
              />
            </div>

            <Button
              variant={issuesOnly ? "primary" : "secondary"}
              size="sm"
              onClick={() => {
                playSound("tick");
                setIssuesOnly((v) => !v);
              }}
            >
              {t(lang, "auditIssuesOnly")}
            </Button>

            {report.autoFixableCount > 0 && (
              <Button
                variant="secondary"
                size="sm"
                disabled={applyingAll || applyingId !== null}
                onClick={onApplyAllFixes}
              >
                {applyingAll ? (
                  <>
                    <Loader2 className="size-3.5 animate-spin" />
                    {t(lang, "auditApplying")}
                  </>
                ) : (
                  <>
                    <Wrench className="size-3.5" />
                    {t(lang, "auditFixAll")} ({report.autoFixableCount})
                  </>
                )}
              </Button>
            )}
          </div>

          {/* Scrollable Split View */}
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <div className="min-h-0 min-w-0 flex-1 overflow-y-auto divide-y divide-line">
              {filteredChecks.length === 0 ? (
                <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
                  <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink-muted">
                    <CheckCircle2 className="size-5 text-success" />
                  </div>
                  <h3 className="mt-3 text-sm font-semibold text-ink">
                    {t(lang, "auditNoMatchTitle")}
                  </h3>
                  <p className="mt-1 text-xs text-ink-muted">
                    {t(lang, "auditNoMatchDescPrefix")} {report.totalChecks}{" "}
                    {t(lang, "auditNoMatchDescSuffix")}
                  </p>
                </div>
              ) : (
                filteredChecks.map((check) => {
                  const isActive = activeId === check.id;
                  const badge = getActionBadge(check, lang);
                  return (
                    <div
                      key={check.id}
                      onClick={() => {
                        playSound("tick");
                        setActiveId(check.id);
                      }}
                      className={cn(
                        "flex items-center gap-3 px-4 py-3 transition-colors duration-100 cursor-pointer md:px-5",
                        isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                      )}
                    >
                      <div className="flex size-8 shrink-0 items-center justify-center rounded-md border border-line bg-sunken">
                        {check.status === "optimal" ? (
                          <CheckCircle2 className="size-4 text-success" />
                        ) : check.status === "needs_attention" ? (
                          <AlertTriangle className="size-4 text-warning" />
                        ) : (
                          <Info className="size-4 text-ink-soft" />
                        )}
                      </div>

                      <div className="min-w-0 flex-1">
                        <div className="truncate text-sm font-medium text-ink">
                          {localizeAuditTitle(lang, check.id, check.title)}
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-xs text-ink-muted">
                          <span
                            className={cn(
                              check.status === "needs_attention" &&
                                "text-warning",
                              check.status === "optimal" && "text-ink-soft",
                            )}
                          >
                            {localizeBackendAuditValue(lang, check.currentValue)}
                          </span>
                          {check.status !== "optimal" && (
                            <>
                              <ArrowRight className="size-3 shrink-0 text-ink-muted" />
                              <span className="text-ink-soft">
                                {localizeBackendAuditValue(
                                  lang,
                                  check.recommendedValue,
                                )}
                              </span>
                            </>
                          )}
                        </div>
                      </div>

                      <span
                        className={cn(
                          "hidden sm:inline-flex h-6 shrink-0 items-center rounded-full px-2.5 text-xs font-medium",
                          badge.className,
                        )}
                      >
                        {badge.label}
                      </span>
                    </div>
                  );
                })
              )}
            </div>

            {/* Desktop Bento Inspector (>= 1024px) */}
            <div className="hidden lg:flex h-full min-h-0 w-[360px] shrink-0 border-l border-line overflow-hidden">
              <AuditInspector
                check={activeCheck}
                busy={applyingAll || applyingId === activeCheck?.id}
                lang={lang}
                onApplyFix={onApplyFix}
                onRevertFix={onRevertFix}
                onOpenSettings={onOpenSettings}
                onAnalyzeDism={onAnalyzeDism}
                onRunDismCleanup={onRunDismCleanup}
                onGoToScanner={onGoToScanner}
                onClose={() => setActiveId(null)}
              />
            </div>
          </div>

          {/* Narrow / Mobile Slide-Over Inspector (< 1024px) */}
          <AnimatePresence>
            {activeId && activeCheck && (
              <div className="lg:hidden fixed inset-0 z-40 flex justify-end">
                <motion.div
                  variants={backdropVariants}
                  initial="initial"
                  animate="animate"
                  exit="exit"
                  onClick={() => setActiveId(null)}
                  className="fixed inset-0 bg-overlay"
                />
                <motion.div
                  initial={{ x: "100%" }}
                  animate={{ x: 0 }}
                  exit={{ x: "100%" }}
                  transition={SPRINGS.smooth}
                  className="relative z-10 h-full w-[min(25rem,100vw)] border-l border-line bg-panel shadow-[var(--shadow-pop)]"
                >
                  <AuditInspector
                    check={activeCheck}
                    busy={applyingAll || applyingId === activeCheck.id}
                    lang={lang}
                    onApplyFix={onApplyFix}
                    onRevertFix={onRevertFix}
                    onOpenSettings={onOpenSettings}
                    onAnalyzeDism={onAnalyzeDism}
                    onRunDismCleanup={onRunDismCleanup}
                    onGoToScanner={onGoToScanner}
                    onClose={() => setActiveId(null)}
                  />
                </motion.div>
              </div>
            )}
          </AnimatePresence>
        </>
      )}
    </div>
  );
}
