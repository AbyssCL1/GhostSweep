import { useEffect, useMemo, useRef, useState } from "react";
import * as ContextMenu from "@radix-ui/react-context-menu";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { AnimatePresence, motion } from "motion/react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Copy,
  Disc3,
  Gauge,
  HardDrive,
  Loader2,
  Play,
  RefreshCw,
  Square,
  Thermometer,
} from "lucide-react";
import { cn, useSavedFlash } from "../lib/hooks";
import { t } from "../lib/i18n";
import type { ResolvedLanguage } from "../lib/i18n";
import { SPRINGS } from "../lib/motion";
import { playSound } from "../lib/sound";
import { useUiStore } from "../stores/uiStore";
import type {
  DiskBenchProfileResult,
  DiskBenchmarkProgressEvent,
  DiskBenchmarkReport,
  DiskHealthReport,
  DiskHealthVerdict,
  PhysicalDiskHealth,
  StorageDriveInfo,
} from "../types/forensics";
import { formatBytes, formatDuration } from "../utils/format";
import { Button } from "./ui/Button";
import {
  InspectorEmptyState,
  InspectorPropertyList,
  InspectorPropertyRow,
  InspectorSection,
  InspectorShell,
} from "./ui/InspectorLayout";

type DisksTab = "health" | "benchmark";
const TEST_SIZE_OPTIONS = [256, 512, 1024] as const;

interface DiskHealthViewProps {
  report: DiskHealthReport | null;
  loading: boolean;
  drives: StorageDriveInfo[];
  benchmarkReport: DiskBenchmarkReport | null;
  benchmarking: boolean;
  benchmarkProgress: DiskBenchmarkProgressEvent | null;
  inTauri: boolean;
  onRefreshHealth: () => void;
  onRunBenchmark: (driveRoot: string, testSizeMib: number) => void;
  onCancelBenchmark: () => void;
  onCopyText: (text: string, toastMessage: string) => void;
}

function verdictLabel(lang: ResolvedLanguage, verdict: DiskHealthVerdict): string {
  switch (verdict) {
    case "good":
      return t(lang, "disksVerdictGood");
    case "caution":
      return t(lang, "disksVerdictCaution");
    case "critical":
      return t(lang, "disksVerdictCritical");
    default:
      return t(lang, "disksVerdictUnknown");
  }
}

function verdictColorClass(verdict: DiskHealthVerdict): string {
  switch (verdict) {
    case "good":
      return "text-success";
    case "caution":
      return "text-warning";
    case "critical":
      return "text-danger";
    default:
      return "text-ink-muted";
  }
}

function tempColorClass(tempC: number | null): string {
  if (tempC === null) return "text-ink-muted";
  if (tempC >= 65) return "text-danger";
  if (tempC >= 55) return "text-warning";
  return "text-ink-soft";
}

function formatGbTb(gb: number): string {
  if (gb >= 1000) {
    return `${(gb / 1000).toFixed(2)} TB`;
  }
  return `${gb.toFixed(0)} GB`;
}

function formatHours(hours: number, lang: ResolvedLanguage): string {
  const days = Math.floor(hours / 24);
  const locale = lang === "es" ? "es-ES" : "en-US";
  if (days >= 1) {
    return `${hours.toLocaleString(locale)} ${t(lang, "disksHoursUnit")} (${days.toLocaleString(locale)} ${t(lang, "disksDaysUnit")})`;
  }
  return `${hours.toLocaleString(locale)} ${t(lang, "disksHoursUnit")}`;
}

function formatMbS(val: number): string {
  if (val >= 1000) return val.toFixed(1);
  if (val >= 100) return val.toFixed(1);
  return val.toFixed(2);
}

function formatIops(val: number, lang: ResolvedLanguage): string {
  if (val >= 1000) {
    return `${(val / 1000).toFixed(1)}k IOPS`;
  }
  return `${val.toLocaleString(lang === "es" ? "es-ES" : "en-US")} IOPS`;
}

function profileDescription(lang: ResolvedLanguage, profileId: string): string {
  switch (profileId) {
    case "seq1m_q8t1":
      return t(lang, "benchSeqPeakDesc");
    case "seq1m_q1t1":
      return t(lang, "benchSeqSingleDesc");
    case "rnd4k_q32t1":
      return t(lang, "benchRndQueueDesc");
    case "rnd4k_q1t1":
      return t(lang, "benchRndSingleDesc");
    default:
      return "";
  }
}

function buildDiskSummaryMarkdown(
  disk: PhysicalDiskHealth,
  lang: ResolvedLanguage,
): string {
  const lines = [
    `**${disk.model}** (${disk.mediaType} · ${disk.busType} · ${formatBytes(disk.sizeBytes)})`,
    `- Health: ${verdictLabel(lang, disk.verdict)}${disk.healthPercent !== null ? ` (${disk.healthPercent}%)` : ""}`,
  ];
  if (disk.temperatureC !== null) {
    lines.push(`- Temperature: ${disk.temperatureC} °C`);
  }
  if (disk.powerOnHours !== null) {
    lines.push(`- Power-On Hours: ${formatHours(disk.powerOnHours, lang)}`);
  }
  if (disk.totalWrittenGb !== null) {
    lines.push(`- Total Host Writes: ${formatGbTb(disk.totalWrittenGb)}`);
  }
  if (disk.driveLetters.length > 0) {
    lines.push(`- Volumes: ${disk.driveLetters.join(", ")}`);
  }
  if (disk.warnings.length > 0) {
    lines.push(`- Warnings: ${disk.warnings.join(" | ")}`);
  }
  return lines.join("\n");
}

function buildBenchmarkMarkdown(report: DiskBenchmarkReport): string {
  const header = `**GhostSweep Disk Benchmark — ${report.driveLabel} (${report.testSizeMib} MiB Direct I/O)**`;
  const rows = [
    "```",
    "Profile        | Read (MB/s) | Write (MB/s) | Read IOPS  | Write IOPS",
    "---------------+-------------+--------------+------------+-----------",
    ...report.profiles.map((p) => {
      const name = p.label.padEnd(14);
      const r = formatMbS(p.readMbS).padStart(11);
      const w = formatMbS(p.writeMbS).padStart(12);
      const ri = p.readIops.toString().padStart(10);
      const wi = p.writeIops.toString().padStart(10);
      return `${name} | ${r} | ${w} | ${ri} | ${wi}`;
    }),
    "```",
  ];
  return `${header}\n${rows.join("\n")}`;
}

function DiskHealthInspector({
  disk,
  lang,
  onJumpToBenchmark,
  onCopySummary,
  onClose,
}: {
  disk: PhysicalDiskHealth | null;
  lang: ResolvedLanguage;
  onJumpToBenchmark: (driveLetter: string) => void;
  onCopySummary: (disk: PhysicalDiskHealth) => void;
  onClose: () => void;
}) {
  const copyFlash = useSavedFlash(1500);

  if (!disk) {
    return (
      <InspectorEmptyState
        icon={<Disc3 className="size-4" />}
        title={t(lang, "inspectorDetailsTitle")}
        description={t(lang, "disksInspectorEmpty")}
      />
    );
  }

  const primaryLetter = disk.driveLetters[0] ?? null;
  const locale = lang === "es" ? "es-ES" : "en-US";

  return (
    <InspectorShell
      itemKey={disk.id}
      icon={<HardDrive className="size-4 text-ink-muted" />}
      title={disk.model}
      closeLabel={t(lang, "disksCloseInspector")}
      onClose={onClose}
      footer={
        <div className="flex items-center gap-2">
          {primaryLetter && (
            <Button
              variant="primary"
              size="md"
              className="flex-1"
              onClick={() => onJumpToBenchmark(primaryLetter)}
            >
              <Gauge className="size-4" />
              <span>
                {t(lang, "disksBenchmarkThisDrive")} {primaryLetter}
              </span>
            </Button>
          )}
          <Button
            variant="secondary"
            size="md"
            className={primaryLetter ? "" : "flex-1"}
            onClick={() => {
              onCopySummary(disk);
              copyFlash.trigger();
            }}
          >
            {copyFlash.saved ? (
              <Check className="size-4 text-success" />
            ) : (
              <Copy className="size-4" />
            )}
            <span>
              {copyFlash.saved
                ? t(lang, "inspectorCopied")
                : t(lang, "disksCopySummary")}
            </span>
          </Button>
        </div>
      }
    >
      {/* 1. Core Telemetry Properties */}
      <InspectorSection title={t(lang, "inspectorProperties")}>
        <InspectorPropertyList>
          <InspectorPropertyRow
            label={t(lang, "disksPropStatus")}
            value={verdictLabel(lang, disk.verdict)}
            valueClassName={cn("font-semibold", verdictColorClass(disk.verdict))}
          />
          {disk.healthPercent !== null && (
            <InspectorPropertyRow
              label={t(lang, "disksPropLife")}
              mono
              value={`${disk.healthPercent}%`}
              valueClassName={
                disk.healthPercent <= 15
                  ? "text-danger"
                  : disk.healthPercent <= 30
                    ? "text-warning"
                    : "text-success"
              }
            />
          )}
          {disk.temperatureC !== null && (
            <InspectorPropertyRow
              label={t(lang, "disksPropTemp")}
              mono
              value={`${disk.temperatureC} °C`}
              valueClassName={tempColorClass(disk.temperatureC)}
            />
          )}
          <InspectorPropertyRow
            label={t(lang, "disksPropInterface")}
            value={disk.busType}
          />
          <InspectorPropertyRow
            label={t(lang, "disksPropMedia")}
            value={disk.mediaType}
          />
          <InspectorPropertyRow
            label={t(lang, "disksPropCapacity")}
            mono
            value={formatBytes(disk.sizeBytes)}
          />
          {disk.driveLetters.length > 0 && (
            <InspectorPropertyRow
              label={t(lang, "disksPropVolumes")}
              mono
              value={disk.driveLetters.join(", ")}
            />
          )}
          {disk.powerOnHours !== null && (
            <InspectorPropertyRow
              label={t(lang, "disksPropHours")}
              mono
              value={formatHours(disk.powerOnHours, lang)}
            />
          )}
          {disk.powerCycles !== null && (
            <InspectorPropertyRow
              label={t(lang, "disksPropCycles")}
              mono
              value={disk.powerCycles.toLocaleString(locale)}
            />
          )}
          {disk.totalWrittenGb !== null && (
            <InspectorPropertyRow
              label={t(lang, "disksPropWritten")}
              mono
              value={formatGbTb(disk.totalWrittenGb)}
            />
          )}
          {disk.totalReadGb !== null && (
            <InspectorPropertyRow
              label={t(lang, "disksPropRead")}
              mono
              value={formatGbTb(disk.totalReadGb)}
            />
          )}
          {disk.availableSparePct !== null && (
            <InspectorPropertyRow
              label={t(lang, "disksPropSpare")}
              mono
              value={`${disk.availableSparePct}%`}
            />
          )}
          {disk.reallocatedSectors !== null && (
            <InspectorPropertyRow
              label={t(lang, "disksPropReallocated")}
              mono
              value={disk.reallocatedSectors.toLocaleString(locale)}
              valueClassName={
                disk.reallocatedSectors > 0 ? "text-warning" : "text-ink"
              }
            />
          )}
          {disk.pendingSectors !== null && (
            <InspectorPropertyRow
              label={t(lang, "disksPropPending")}
              mono
              value={disk.pendingSectors.toLocaleString(locale)}
              valueClassName={
                disk.pendingSectors > 0 ? "text-warning" : "text-ink"
              }
            />
          )}
          {disk.mediaErrors !== null && (
            <InspectorPropertyRow
              label={t(lang, "disksPropMediaErrors")}
              mono
              value={disk.mediaErrors.toLocaleString(locale)}
              valueClassName={disk.mediaErrors > 0 ? "text-danger" : "text-ink"}
            />
          )}
          {disk.firmware && (
            <InspectorPropertyRow
              label={t(lang, "disksPropFirmware")}
              mono
              value={disk.firmware}
            />
          )}
          {disk.serial && (
            <InspectorPropertyRow
              label={t(lang, "disksPropSerial")}
              mono
              value={disk.serial}
            />
          )}
          <InspectorPropertyRow
            label={t(lang, "disksPropSource")}
            value={disk.smartSource}
          />
        </InspectorPropertyList>

        {disk.warnings.length > 0 && (
          <div className="mt-3 space-y-1.5 rounded-md bg-warning-soft/70 px-3 py-2.5 text-xs leading-relaxed text-warning">
            {disk.warnings.map((w, idx) => (
              <div key={idx} className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                <span>{w}</span>
              </div>
            ))}
          </div>
        )}
      </InspectorSection>

      {/* 2. Raw S.M.A.R.T. Attributes Table */}
      <InspectorSection title={t(lang, "disksSmartSection")}>
        {disk.attributes.length === 0 ? (
          <p className="text-xs leading-relaxed text-ink-muted">
            {t(lang, "disksSmartUnavailable")}
          </p>
        ) : (
          <div className="overflow-hidden rounded-md border border-line bg-sunken/50">
            <div className="grid grid-cols-[40px_1fr_auto] gap-2 border-b border-line px-2.5 py-1.5 text-[11px] font-medium uppercase tracking-wider text-ink-muted">
              <span>{t(lang, "disksSmartColId")}</span>
              <span>{t(lang, "disksSmartColName")}</span>
              <span className="text-right">{t(lang, "disksSmartColValue")}</span>
            </div>
            <div className="divide-y divide-line">
              {disk.attributes.map((attr) => (
                <div
                  key={`${attr.idHex}-${attr.name}`}
                  className="grid grid-cols-[40px_1fr_auto] items-center gap-2 px-2.5 py-1.5 text-xs"
                >
                  <span className="font-mono text-[11px] text-ink-muted tabular-nums">
                    {attr.idHex}
                  </span>
                  <span
                    className="truncate text-ink-soft"
                    title={attr.name}
                  >
                    {attr.name}
                  </span>
                  <span
                    className={cn(
                      "shrink-0 font-mono text-[11px] tabular-nums text-right",
                      attr.status === "critical"
                        ? "font-semibold text-danger"
                        : attr.status === "caution"
                          ? "font-semibold text-warning"
                          : "text-ink",
                    )}
                  >
                    {attr.displayValue}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </InspectorSection>
    </InspectorShell>
  );
}

export function DiskHealthView({
  report,
  loading,
  drives,
  benchmarkReport,
  benchmarking,
  benchmarkProgress,
  inTauri,
  onRefreshHealth,
  onRunBenchmark,
  onCancelBenchmark,
  onCopyText,
}: DiskHealthViewProps) {
  const lang = useUiStore((s) => s.resolvedLanguage);
  const [activeTab, setActiveTab] = useState<DisksTab>("health");
  const [selectedDiskId, setSelectedDiskId] = useState<string | null>(null);
  const userDismissedRef = useRef(false);
  const [benchDriveRoot, setBenchDriveRoot] = useState<string>("");
  const [testSizeMib, setTestSizeMib] = useState<number>(512);
  const copyBenchFlash = useSavedFlash(1600);

  // Sync default benchmark drive root from available drives
  useEffect(() => {
    if (!benchDriveRoot && drives.length > 0) {
      setBenchDriveRoot(drives[0]!.rootPath);
    }
  }, [drives, benchDriveRoot]);

  // Select first disk automatically unless user explicitly clicked X
  useEffect(() => {
    if (!report || report.disks.length === 0) {
      setSelectedDiskId(null);
      return;
    }
    if (
      selectedDiskId &&
      report.disks.some((d) => d.id === selectedDiskId)
    ) {
      return;
    }
    if (userDismissedRef.current) return;
    setSelectedDiskId(report.disks[0]!.id);
  }, [report, selectedDiskId]);

  const activeDisk = useMemo(() => {
    if (!report || !selectedDiskId) return null;
    return report.disks.find((d) => d.id === selectedDiskId) ?? null;
  }, [report, selectedDiskId]);

  const selectedDriveInfo = useMemo(
    () =>
      drives.find(
        (d) => d.rootPath.toLowerCase() === benchDriveRoot.toLowerCase(),
      ) ??
      drives[0] ??
      null,
    [drives, benchDriveRoot],
  );

  const handleJumpToBenchmark = (driveLetter: string) => {
    playSound("select");
    const targetRoot = driveLetter.endsWith("\\")
      ? driveLetter
      : `${driveLetter}\\`;
    const matched = drives.find(
      (d) =>
        d.rootPath.toLowerCase() === targetRoot.toLowerCase() ||
        d.deviceId.toLowerCase() === driveLetter.toLowerCase(),
    );
    if (matched) {
      setBenchDriveRoot(matched.rootPath);
    } else {
      setBenchDriveRoot(targetRoot);
    }
    setActiveTab("benchmark");
  };

  const maxBenchSpeed = useMemo(() => {
    if (!benchmarkReport || benchmarkReport.profiles.length === 0) return 1;
    let peak = 1;
    for (const p of benchmarkReport.profiles) {
      if (p.readMbS > peak) peak = p.readMbS;
      if (p.writeMbS > peak) peak = p.writeMbS;
    }
    return peak;
  }, [benchmarkReport]);

  const warningsTotal = report
    ? report.cautionCount + report.criticalCount
    : 0;

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Top Metric Strip (unified GhostSweep AKN UI) */}
      <section className="shrink-0 border-b border-line px-4 py-3.5 md:px-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="grid grid-cols-2 gap-x-6 gap-y-2 sm:flex sm:items-center sm:gap-7">
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "disksMetricDrives")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.totalDisks : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "disksMetricHealthy")}
              </div>
              <div className="text-base font-semibold tabular-nums text-success">
                {report ? report.healthyCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "disksMetricWarnings")}
              </div>
              <div
                className={cn(
                  "text-base font-semibold tabular-nums",
                  warningsTotal > 0 ? "text-warning" : "text-ink",
                )}
              >
                {report ? warningsTotal : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "disksMetricHottest")}
              </div>
              <div
                className={cn(
                  "text-base font-semibold tabular-nums",
                  report ? tempColorClass(report.hottestTempC) : "text-ink",
                )}
              >
                {report && report.hottestTempC !== null
                  ? `${report.hottestTempC} °C`
                  : "—"}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {report && !loading && (
              <span className="hidden lg:inline text-xs text-ink-muted tabular-nums mr-1">
                {formatDuration(report.durationMs)}
              </span>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={onRefreshHealth}
              disabled={loading}
            >
              <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
              <span>{t(lang, "refresh")}</span>
            </Button>
          </div>
        </div>
      </section>

      {/* Horizontal Underline Tabs */}
      <div
        role="tablist"
        aria-label={t(lang, "disksTabsAria")}
        className="flex shrink-0 items-center gap-1 overflow-x-auto border-b border-line bg-sunken/50 px-4 md:px-5"
      >
        {(
          [
            {
              id: "health" as const,
              label: t(lang, "disksTabHealth"),
              count: report ? report.totalDisks : null,
            },
            {
              id: "benchmark" as const,
              label: t(lang, "disksTabBenchmark"),
              count: null,
            },
          ] as const
        ).map((tab) => {
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              role="tab"
              type="button"
              aria-selected={active}
              onClick={() => {
                playSound("select");
                setActiveTab(tab.id);
              }}
              className={cn(
                "relative inline-flex h-10 shrink-0 items-center gap-2 px-3 text-xs font-medium transition cursor-pointer",
                active ? "text-ink" : "text-ink-muted hover:text-ink-soft",
              )}
            >
              <span>{tab.label}</span>
              {tab.count !== null && (
                <span className="rounded-full bg-raised px-1.5 py-0.5 font-mono text-[11px] leading-none text-ink-muted tabular-nums">
                  {tab.count}
                </span>
              )}
              {active && (
                <motion.span
                  layoutId="akn-disks-tab"
                  transition={SPRINGS.snappy}
                  className="absolute right-2 bottom-0 left-2 h-[2px] rounded-full bg-accent"
                />
              )}
            </button>
          );
        })}
      </div>

      {/* ================= TAB 1: HEALTH & S.M.A.R.T. ================= */}
      {activeTab === "health" ? (
        loading && !report ? (
          <div className="flex min-h-0 flex-1 items-center justify-center p-6">
            <div className="flex items-center gap-2.5 text-xs text-ink-muted">
              <Loader2 className="size-4 animate-spin" />
              <span>{t(lang, "disksLoadingTitle")}</span>
            </div>
          </div>
        ) : !report || report.disks.length === 0 ? (
          <div className="flex min-h-0 flex-1 items-center justify-center overflow-y-auto p-6">
            <div className="flex max-w-md flex-col items-center rounded-lg border border-dashed border-line-strong bg-sunken/50 px-8 py-10 text-center">
              <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink-muted">
                <Disc3 className="size-5" />
              </div>
              <h2 className="mt-4 text-sm font-semibold text-ink">
                {t(lang, "disksEmptyTitle")}
              </h2>
              <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
                {t(lang, "disksEmptyDesc")}
              </p>
              <Button
                variant="primary"
                size="md"
                className="mt-5"
                onClick={onRefreshHealth}
              >
                <RefreshCw className="size-4" />
                {t(lang, "refresh")}
              </Button>
            </div>
          </div>
        ) : (
          <div className="flex min-h-0 flex-1 overflow-hidden">
            {/* Left: Physical Drives List */}
            <div className="min-h-0 min-w-0 flex-1 overflow-y-auto divide-y divide-line">
              {report.disks.map((disk) => {
                const isActive = selectedDiskId === disk.id;
                const primaryLetter = disk.driveLetters[0] ?? null;

                return (
                  <ContextMenu.Root key={disk.id}>
                    <ContextMenu.Trigger asChild>
                      <div
                        onClick={() => {
                          playSound("tick");
                          userDismissedRef.current = false;
                          setSelectedDiskId(disk.id);
                        }}
                        className={cn(
                          "group flex items-center gap-3.5 px-4 py-3 transition-colors duration-100 cursor-pointer md:px-5",
                          isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                        )}
                      >
                        <div className="flex size-9 shrink-0 items-center justify-center rounded-md border border-line bg-sunken text-ink-soft">
                          <HardDrive className="size-4" />
                        </div>

                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="truncate text-sm font-medium text-ink">
                              {disk.model}
                            </span>
                            {disk.driveLetters.map((letter) => (
                              <span
                                key={letter}
                                className="inline-flex h-5 items-center rounded-sm border border-line bg-raised px-1.5 font-mono text-[11px] font-medium text-ink-soft"
                              >
                                {letter}
                              </span>
                            ))}
                          </div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-ink-muted">
                            <span>{disk.mediaType}</span>
                            <span>·</span>
                            <span>{disk.busType}</span>
                            <span>·</span>
                            <span className="font-mono tabular-nums">
                              {formatBytes(disk.sizeBytes)}
                            </span>
                            {disk.powerOnHours !== null && (
                              <>
                                <span className="hidden md:inline">·</span>
                                <span className="hidden md:inline font-mono tabular-nums">
                                  {disk.powerOnHours.toLocaleString(
                                    lang === "es" ? "es-ES" : "en-US",
                                  )}{" "}
                                  {t(lang, "disksHoursUnit")}
                                </span>
                              </>
                            )}
                          </div>
                        </div>

                        {/* Temperature */}
                        <div className="hidden sm:flex w-16 shrink-0 items-center justify-end gap-1 font-mono text-xs tabular-nums">
                          {disk.temperatureC !== null ? (
                            <span
                              className={cn(
                                "inline-flex items-center gap-1",
                                tempColorClass(disk.temperatureC),
                              )}
                            >
                              <Thermometer className="size-3.5 opacity-70" />
                              {disk.temperatureC}°C
                            </span>
                          ) : (
                            <span className="text-ink-muted">—</span>
                          )}
                        </div>

                        {/* Health Verdict / Remaining Life */}
                        <div className="w-24 shrink-0 text-right tabular-nums">
                          <div
                            className={cn(
                              "text-xs font-semibold",
                              verdictColorClass(disk.verdict),
                            )}
                          >
                            {verdictLabel(lang, disk.verdict)}
                          </div>
                          {disk.healthPercent !== null && (
                            <div className="font-mono text-[11px] text-ink-muted">
                              {disk.healthPercent}%
                            </div>
                          )}
                        </div>
                      </div>
                    </ContextMenu.Trigger>

                    <ContextMenu.Portal>
                      <ContextMenu.Content className="z-50 min-w-48 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in">
                        {primaryLetter && (
                          <ContextMenu.Item
                            onSelect={() => handleJumpToBenchmark(primaryLetter)}
                            className="flex h-8 items-center gap-2 rounded-sm px-2.5 text-sm text-ink-soft outline-none hover:bg-hover hover:text-ink cursor-pointer"
                          >
                            <Gauge className="size-3.5 text-ink-muted" />
                            <span>
                              {t(lang, "disksBenchmarkThisDrive")} {primaryLetter}
                            </span>
                          </ContextMenu.Item>
                        )}
                        <ContextMenu.Item
                          onSelect={() =>
                            onCopyText(
                              buildDiskSummaryMarkdown(disk, lang),
                              t(lang, "disksCopiedSummary"),
                            )
                          }
                          className="flex h-8 items-center gap-2 rounded-sm px-2.5 text-sm text-ink-soft outline-none hover:bg-hover hover:text-ink cursor-pointer"
                        >
                          <Copy className="size-3.5 text-ink-muted" />
                          <span>{t(lang, "disksCopySummary")}</span>
                        </ContextMenu.Item>
                      </ContextMenu.Content>
                    </ContextMenu.Portal>
                  </ContextMenu.Root>
                );
              })}
            </div>

            {/* Right: 360px Unified Inspector */}
            <aside className="hidden lg:flex w-[360px] shrink-0 flex-col border-l border-line bg-panel">
              <DiskHealthInspector
                disk={activeDisk}
                lang={lang}
                onJumpToBenchmark={handleJumpToBenchmark}
                onCopySummary={(disk) =>
                  onCopyText(
                    buildDiskSummaryMarkdown(disk, lang),
                    t(lang, "disksCopiedSummary"),
                  )
                }
                onClose={() => {
                  userDismissedRef.current = true;
                  setSelectedDiskId(null);
                }}
              />
            </aside>
          </div>
        )
      ) : (
        /* ================= TAB 2: SPEED BENCHMARK (CrystalDiskMark-class) ================= */
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          {/* Unified Benchmark Toolbar */}
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2.5 md:px-5">
            <div className="flex flex-wrap items-center gap-2">
              {/* Target Drive Dropdown */}
              <DropdownMenu.Root>
                <DropdownMenu.Trigger asChild>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={benchmarking || drives.length === 0}
                  >
                    <HardDrive className="size-3.5 text-ink-muted" />
                    <span className="font-mono">
                      {selectedDriveInfo
                        ? `${selectedDriveInfo.deviceId}${selectedDriveInfo.label ? ` (${selectedDriveInfo.label})` : ""}`
                        : benchDriveRoot || "—"}
                    </span>
                    {selectedDriveInfo && (
                      <span className="hidden sm:inline text-ink-muted font-normal">
                        · {formatBytes(selectedDriveInfo.freeBytes)}{" "}
                        {t(lang, "benchFreeSuffix")}
                      </span>
                    )}
                    <ChevronDown className="size-3.5 text-ink-muted" />
                  </Button>
                </DropdownMenu.Trigger>
                <DropdownMenu.Portal>
                  <DropdownMenu.Content
                    align="start"
                    sideOffset={6}
                    className="z-50 min-w-60 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in"
                  >
                    {drives.map((drive) => {
                      const active =
                        selectedDriveInfo?.rootPath.toLowerCase() ===
                        drive.rootPath.toLowerCase();
                      return (
                        <DropdownMenu.Item
                          key={drive.rootPath}
                          onSelect={() => {
                            playSound("tick");
                            setBenchDriveRoot(drive.rootPath);
                          }}
                          className="flex h-8 items-center justify-between gap-4 rounded-sm px-2.5 text-sm text-ink-soft outline-none hover:bg-hover hover:text-ink cursor-pointer"
                        >
                          <span className="flex items-center gap-2 min-w-0">
                            <span className="font-mono font-medium text-ink">
                              {drive.deviceId}
                            </span>
                            {drive.label && (
                              <span className="truncate text-xs text-ink-muted">
                                {drive.label}
                              </span>
                            )}
                          </span>
                          <span className="flex items-center gap-2 shrink-0 font-mono text-xs text-ink-muted tabular-nums">
                            <span>{formatBytes(drive.freeBytes)}</span>
                            {active && <Check className="size-3.5 text-ink" />}
                          </span>
                        </DropdownMenu.Item>
                      );
                    })}
                  </DropdownMenu.Content>
                </DropdownMenu.Portal>
              </DropdownMenu.Root>

              {/* Test Size Dropdown */}
              <DropdownMenu.Root>
                <DropdownMenu.Trigger asChild>
                  <Button variant="secondary" size="sm" disabled={benchmarking}>
                    <span className="text-ink-muted">
                      {t(lang, "benchSizeLabel")}:
                    </span>
                    <span className="font-mono tabular-nums">
                      {testSizeMib >= 1024 ? "1 GiB" : `${testSizeMib} MiB`}
                    </span>
                    <ChevronDown className="size-3.5 text-ink-muted" />
                  </Button>
                </DropdownMenu.Trigger>
                <DropdownMenu.Portal>
                  <DropdownMenu.Content
                    align="start"
                    sideOffset={6}
                    className="z-50 min-w-36 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in"
                  >
                    {TEST_SIZE_OPTIONS.map((sz) => (
                      <DropdownMenu.Item
                        key={sz}
                        onSelect={() => {
                          playSound("tick");
                          setTestSizeMib(sz);
                        }}
                        className="flex h-8 items-center justify-between gap-4 rounded-sm px-2.5 text-sm text-ink-soft outline-none hover:bg-hover hover:text-ink cursor-pointer"
                      >
                        <span className="font-mono tabular-nums">
                          {sz >= 1024 ? "1 GiB" : `${sz} MiB`}
                        </span>
                        {testSizeMib === sz && (
                          <Check className="size-3.5 text-ink" />
                        )}
                      </DropdownMenu.Item>
                    ))}
                  </DropdownMenu.Content>
                </DropdownMenu.Portal>
              </DropdownMenu.Root>
            </div>

            <div className="flex items-center gap-2">
              {benchmarkReport && !benchmarking && (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    onCopyText(
                      buildBenchmarkMarkdown(benchmarkReport),
                      t(lang, "benchCopiedResults"),
                    );
                    copyBenchFlash.trigger();
                  }}
                >
                  {copyBenchFlash.saved ? (
                    <Check className="size-3.5 text-success" />
                  ) : (
                    <Copy className="size-3.5 text-ink-muted" />
                  )}
                  <span>
                    {copyBenchFlash.saved
                      ? t(lang, "inspectorCopied")
                      : t(lang, "benchCopyResults")}
                  </span>
                </Button>
              )}

              {benchmarking ? (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={onCancelBenchmark}
                >
                  <Square className="size-3.5 text-danger" />
                  <span>{t(lang, "benchStopBtn")}</span>
                </Button>
              ) : (
                <Button
                  variant="primary"
                  size="sm"
                  disabled={!selectedDriveInfo}
                  onClick={() => {
                    if (selectedDriveInfo) {
                      onRunBenchmark(selectedDriveInfo.rootPath, testSizeMib);
                    }
                  }}
                >
                  <Play className="size-3.5" />
                  <span>{t(lang, "benchRunBtn")}</span>
                </Button>
              )}
            </div>
          </div>

          {/* Live Benchmark Progress Strip */}
          <AnimatePresence>
            {benchmarking && (
              <motion.div
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: "auto" }}
                exit={{ opacity: 0, height: 0 }}
                transition={SPRINGS.smooth}
                className="shrink-0 overflow-hidden border-b border-line bg-sunken/50 px-4 py-3 md:px-5"
              >
                <div className="flex items-center justify-between gap-3 text-xs">
                  <span className="flex items-center gap-2 text-ink-soft">
                    <Loader2 className="size-3.5 animate-spin text-ink-muted" />
                    <span>
                      {benchmarkProgress?.stageLabel ??
                        t(lang, "benchRunningBtn")}
                    </span>
                  </span>
                  <div className="flex items-center gap-3 font-mono tabular-nums">
                    {benchmarkProgress?.currentMbS != null && (
                      <span className="text-ink-soft">
                        {formatMbS(benchmarkProgress.currentMbS)} MB/s
                      </span>
                    )}
                    <span className="text-ink">
                      {benchmarkProgress?.progressPercent ?? 0}%
                    </span>
                  </div>
                </div>
                <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-raised">
                  <div
                    data-essential-motion
                    className="h-full w-full origin-left rounded-full bg-accent transition-transform duration-200 ease-out"
                    style={{
                      transform: `scaleX(${(benchmarkProgress?.progressPercent ?? 4) / 100})`,
                    }}
                  />
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          {/* Benchmark Body */}
          <div className="min-h-0 flex-1 overflow-y-auto p-4 md:p-6">
            {!benchmarkReport ? (
              <div className="flex h-full items-center justify-center">
                <div className="flex max-w-md flex-col items-center rounded-lg border border-dashed border-line-strong bg-sunken/50 px-8 py-10 text-center">
                  <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink">
                    <Gauge className="size-5" />
                  </div>
                  <h2 className="mt-4 text-sm font-semibold text-ink">
                    {t(lang, "benchEmptyTitle")}
                  </h2>
                  <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
                    {t(lang, "benchEmptyDesc")}
                  </p>
                  {!inTauri && (
                    <p className="mt-3 rounded-md bg-warning-soft px-3 py-1.5 text-xs text-warning">
                      {t(lang, "benchBrowserPreview")}
                    </p>
                  )}
                  <Button
                    variant="primary"
                    size="md"
                    className="mt-5"
                    disabled={benchmarking || !selectedDriveInfo}
                    onClick={() => {
                      if (selectedDriveInfo) {
                        onRunBenchmark(selectedDriveInfo.rootPath, testSizeMib);
                      }
                    }}
                  >
                    <Play className="size-4" />
                    {t(lang, "benchRunBtn")}
                  </Button>
                </div>
              </div>
            ) : (
              <div className="mx-auto max-w-4xl space-y-4">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-semibold text-ink">
                      {benchmarkReport.driveLabel}
                    </h2>
                    <p className="mt-0.5 text-xs text-ink-muted">
                      {benchmarkReport.testSizeMib >= 1024
                        ? "1 GiB"
                        : `${benchmarkReport.testSizeMib} MiB`}{" "}
                      · Direct I/O · {formatDuration(benchmarkReport.durationMs)}
                    </p>
                  </div>
                </div>

                {/* CrystalDiskMark-class 4-Profile Scoreboard */}
                <div className="overflow-hidden rounded-lg border border-line bg-panel">
                  <div className="grid grid-cols-[minmax(130px,1.25fr)_1fr_1fr] gap-4 border-b border-line bg-sunken/60 px-4 py-2.5 text-[11px] font-medium uppercase tracking-wider text-ink-muted">
                    <span>{t(lang, "benchProfileCol")}</span>
                    <span className="text-right">
                      {t(lang, "benchReadCol")} (MB/s)
                    </span>
                    <span className="text-right">
                      {t(lang, "benchWriteCol")} (MB/s)
                    </span>
                  </div>

                  <div className="divide-y divide-line">
                    {benchmarkReport.profiles.map(
                      (profile: DiskBenchProfileResult) => {
                        const readRatio = Math.min(
                          1,
                          Math.max(0.02, profile.readMbS / maxBenchSpeed),
                        );
                        const writeRatio = Math.min(
                          1,
                          Math.max(0.02, profile.writeMbS / maxBenchSpeed),
                        );
                        return (
                          <div
                            key={profile.id}
                            className="grid grid-cols-[minmax(130px,1.25fr)_1fr_1fr] items-center gap-4 px-4 py-4"
                          >
                            <div className="min-w-0">
                              <div className="font-mono text-sm font-semibold text-ink">
                                {profile.label}
                              </div>
                              <div className="mt-0.5 text-xs text-ink-muted">
                                {profileDescription(lang, profile.id)}
                              </div>
                            </div>

                            {/* Read Column */}
                            <div className="space-y-1.5 text-right">
                              <div className="font-mono text-lg font-semibold text-ink tabular-nums">
                                {formatMbS(profile.readMbS)}
                              </div>
                              <div className="font-mono text-[11px] text-ink-muted tabular-nums">
                                {formatIops(profile.readIops, lang)}
                              </div>
                              <div className="h-1 w-full overflow-hidden rounded-full bg-sunken">
                                <div
                                  className="ml-auto h-full rounded-full bg-accent/80"
                                  style={{ width: `${Math.round(readRatio * 100)}%` }}
                                />
                              </div>
                            </div>

                            {/* Write Column */}
                            <div className="space-y-1.5 text-right">
                              <div className="font-mono text-lg font-semibold text-ink tabular-nums">
                                {formatMbS(profile.writeMbS)}
                              </div>
                              <div className="font-mono text-[11px] text-ink-muted tabular-nums">
                                {formatIops(profile.writeIops, lang)}
                              </div>
                              <div className="h-1 w-full overflow-hidden rounded-full bg-sunken">
                                <div
                                  className="ml-auto h-full rounded-full bg-ink-soft/60"
                                  style={{
                                    width: `${Math.round(writeRatio * 100)}%`,
                                  }}
                                />
                              </div>
                            </div>
                          </div>
                        );
                      },
                    )}
                  </div>
                </div>

                <p className="text-xs leading-relaxed text-ink-muted">
                  {t(lang, "benchDirectIoNote")}
                </p>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
