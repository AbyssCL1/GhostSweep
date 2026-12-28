import { useEffect, useMemo, useRef, useState } from "react";
import * as ContextMenu from "@radix-ui/react-context-menu";
import { motion } from "motion/react";
import {
  Activity,
  AlertTriangle,
  Bug,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  FolderOpen,
  Loader2,
  MonitorX,
  RefreshCw,
  Search,
  Zap,
} from "lucide-react";
import { cn, useSavedFlash } from "../lib/hooks";
import { t } from "../lib/i18n";
import type { ResolvedLanguage } from "../lib/i18n";
import { SPRINGS } from "../lib/motion";
import { playSound } from "../lib/sound";
import { useUiStore } from "../stores/uiStore";
import type {
  CrashCategory,
  CrashEvent,
  CrashReport,
  CrashSeverity,
} from "../types/forensics";
import { formatDuration, formatShortDate } from "../utils/format";
import { Button } from "./ui/Button";
import {
  InspectorEmptyState,
  InspectorPropertyList,
  InspectorPropertyRow,
  InspectorSection,
  InspectorShell,
} from "./ui/InspectorLayout";

type CrashTab = "all" | "hardware" | "gpu" | "apps";

interface CrashDecoderViewProps {
  report: CrashReport | null;
  loading: boolean;
  inTauri: boolean;
  onRefresh: () => void;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
  onCopyText: (text: string, label?: string) => void;
}

function categoryLabel(lang: ResolvedLanguage, cat: CrashCategory): string {
  switch (cat) {
    case "bsod":
      return t(lang, "crashCatBsod");
    case "whea":
      return t(lang, "crashCatWhea");
    case "gpu_tdr":
      return t(lang, "crashCatGpuTdr");
    case "power_loss":
      return t(lang, "crashCatPowerLoss");
    case "app_crash":
      return t(lang, "crashCatAppCrash");
  }
}

function severityLabel(lang: ResolvedLanguage, sev: CrashSeverity): string {
  switch (sev) {
    case "critical":
      return t(lang, "crashSevCritical");
    case "warning":
      return t(lang, "crashSevWarning");
    case "info":
      return t(lang, "crashSevInfo");
  }
}

function stabilityLabel(
  lang: ResolvedLanguage,
  status: CrashReport["stabilityStatus"],
): string {
  switch (status) {
    case "stable":
      return t(lang, "crashStatusStable");
    case "minor_issues":
      return t(lang, "crashStatusMinor");
    case "unstable":
      return t(lang, "crashStatusUnstable");
  }
}

function localizeCrashSummary(lang: ResolvedLanguage, ev: CrashEvent): string {
  if (lang === "en") return ev.summary;
  const s = ev.summary;
  if (s.includes("Fatal CPU Cache Hierarchy")) {
    return "Error fatal de hardware en la caché/interconexión de la CPU (WHEA). Casi siempre ocurre por un undervolt demasiado agresivo (AMD Curve Optimizer / PBO) o voltaje inestable de CPU/RAM.";
  }
  if (s.includes("Corrected hardware error logged by WHEA")) {
    return "Error de hardware corregido por WHEA (suele indicar RAM XMP/EXPO o FCLK al límite, o pérdida de señal en el enlace PCIe antes de un crasheo completo).";
  }
  if (s.includes("Hardware error reported directly by the CPU")) {
    return "Error de hardware reportado directamente por la CPU o placa base mediante WHEA-Logger.";
  }
  if (s.includes("graphics driver stopped responding")) {
    return "El driver de video dejó de responder y Windows reinició la GPU (TDR), causando un pantallazo negro momentáneo o cierre inmediato del juego.";
  }
  if (s.includes("GPU driver failed to reset in time")) {
    return "El driver de la GPU no logró reiniciarse a tiempo y provocó un pantallazo azul (VIDEO_TDR_FAILURE).";
  }
  if (s.includes("Fatal CPU, cache, memory controller")) {
    return "Un error fatal de CPU, caché, controlador de memoria o PCIe provocó un pantallazo azul (WHEA_UNCORRECTABLE_ERROR).";
  }
  if (s.includes("Severe memory management error")) {
    return "Error grave de gestión de memoria — casi siempre ligado a RAM/XMP inestable o fallo de paginación en disco.";
  }
  if (s.includes("kernel driver hung at high priority")) {
    return "Un driver del kernel se quedó bloqueado demasiado tiempo y congeló Windows (DPC_WATCHDOG_VIOLATION).";
  }
  if (s.includes("restarted abruptly without a clean shutdown")) {
    return "Windows se reinició de golpe sin apagarse correctamente (BugcheckCode = 0). Revisa si hay un error WHEA en la misma fecha/hora o si falló la fuente de poder/temperaturas.";
  }
  if (s.includes("powered off manually by holding")) {
    return "El PC se apagó manteniendo pulsado el botón físico de encendido (habitualmente tras un congelamiento total).";
  }
  if (s.includes("tried to read or write invalid memory")) {
    return "La aplicación intentó leer o escribir memoria inválida (error interno de la app, conflicto de mod o RAM/driver de GPU inestable).";
  }
  if (s.includes("Memory heap corruption")) {
    return "Corrupción del heap de memoria dentro de la aplicación (suele deberse a un bug del programa, plugin/códec defectuoso o RAM inestable).";
  }
  if (s.includes("Fast-fail security crash")) {
    return "Cierre inmediato de seguridad por desbordamiento de pila o fallo de verificación interna.";
  }
  if (s.includes("DirectX GPU hang")) {
    return "Bloqueo de GPU en DirectX — la tarjeta gráfica dejó de responder mientras renderizaba este juego o aplicación.";
  }
  if (s.includes("GPU driver reset or disconnected")) {
    return "El driver de la GPU se reinició o desconectó mientras se ejecutaba esta aplicación.";
  }
  if (s.includes("froze and stopped responding")) {
    return `${ev.culprit} se congeló y dejó de responder a Windows (bloqueo interno, fallo de GPU o lectura bloqueada).`;
  }
  if (s.includes("Blue Screen crash dump file was saved")) {
    return "Windows guardó un archivo de volcado de pantallazo azul en C:\\Windows\\Minidump.";
  }
  return s;
}

function formatCrashDateTime(iso: string, lang: ResolvedLanguage): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const datePart = formatShortDate(iso, lang);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${datePart} · ${hh}:${mm}`;
}

function buildDiscordEventSnippet(ev: CrashEvent): string {
  const lines = [
    `**GhostSweep Crash Decoder**`,
    `- **Event:** ${ev.title}${ev.occurrences > 1 ? ` (×${ev.occurrences})` : ""}`,
    `- **Time:** ${ev.timestamp}`,
    `- **Culprit:** ${ev.culprit}`,
  ];
  if (ev.stopCode) {
    lines.push(
      `- **Code:** ${ev.stopCode}${ev.stopCodeName ? ` (${ev.stopCodeName})` : ""}`,
    );
  }
  lines.push(`- **Diagnosis:** ${ev.summary}`);
  if (ev.technicalDetails.length > 0) {
    lines.push(`- **Telemetry:** ${ev.technicalDetails.join(" | ")}`);
  }
  return lines.join("\n");
}

function buildDiscordSummarySnippet(report: CrashReport): string {
  const lines = [
    `**GhostSweep Stability Snapshot (last ${report.windowDays} days)**`,
    `- **Status:** ${report.stabilityStatus.toUpperCase()}`,
    `- **Hardware / BSOD / Power:** ${report.hardwareBsodCount}`,
    `- **GPU Driver Resets (TDR):** ${report.gpuTdrCount}`,
    `- **App / Game Crashes:** ${report.appCrashCount}`,
    `- **Minidumps:** ${report.minidumpCount}`,
  ];
  const top = report.events.slice(0, 5);
  if (top.length > 0) {
    lines.push("", "**Recent Events:**");
    for (const ev of top) {
      const code = ev.stopCode ? ` [${ev.stopCode}]` : "";
      lines.push(
        `- ${ev.timestamp.slice(0, 10)} · **${ev.title}**${code} — ${ev.culprit}`,
      );
    }
  }
  return lines.join("\n");
}

function CrashCategoryIcon({
  category,
  severity,
}: {
  category: CrashCategory;
  severity: CrashSeverity;
}) {
  const tone =
    severity === "critical"
      ? "text-danger"
      : severity === "warning"
        ? "text-warning"
        : "text-ink-muted";
  switch (category) {
    case "whea":
      return <Cpu className={cn("size-4 shrink-0", tone)} />;
    case "bsod":
      return <MonitorX className={cn("size-4 shrink-0", tone)} />;
    case "power_loss":
      return <Zap className={cn("size-4 shrink-0", tone)} />;
    case "gpu_tdr":
      return <AlertTriangle className={cn("size-4 shrink-0", tone)} />;
    case "app_crash":
      return <Bug className={cn("size-4 shrink-0", tone)} />;
  }
}

function CrashInspector({
  event,
  lang,
  onOpenInExplorer,
  onCopyText,
  onClose,
}: {
  event: CrashEvent | null;
  lang: ResolvedLanguage;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
  onCopyText: (text: string, label?: string) => void;
  onClose: () => void;
}) {
  const copyFlash = useSavedFlash(1500);

  if (!event) {
    return (
      <InspectorEmptyState
        icon={<Activity className="size-4" />}
        title={t(lang, "inspectorDetailsTitle")}
        description={t(lang, "crashInspectorEmpty")}
      />
    );
  }

  return (
    <InspectorShell
      itemKey={event.id}
      icon={
        <CrashCategoryIcon
          category={event.category}
          severity={event.severity}
        />
      }
      title={event.title}
      closeLabel={t(lang, "crashCloseInspector")}
      onClose={onClose}
      footer={
        <div className="flex items-center gap-2">
          {event.relatedPath && (
            <Button
              variant="secondary"
              size="md"
              className="flex-1"
              onClick={() => onOpenInExplorer(event.relatedPath!, true)}
            >
              <FolderOpen className="size-4" />
              <span>{t(lang, "explorerBtn")}</span>
            </Button>
          )}
          <Button
            variant="primary"
            size="md"
            className="flex-1"
            onClick={() => {
              onCopyText(
                buildDiscordEventSnippet(event),
                t(lang, "crashCopiedReport"),
              );
              copyFlash.trigger();
            }}
          >
            {copyFlash.saved ? (
              <>
                <Check className="size-4" />
                <span>{t(lang, "inspectorCopied")}</span>
              </>
            ) : (
              <>
                <Copy className="size-4" />
                <span>{t(lang, "crashCopyReport")}</span>
              </>
            )}
          </Button>
        </div>
      }
    >
      {/* 1. Properties */}
      <InspectorSection title={t(lang, "inspectorProperties")}>
        <InspectorPropertyList>
          <InspectorPropertyRow
            label={t(lang, "auditPropCategory")}
            value={categoryLabel(lang, event.category)}
          />
          <InspectorPropertyRow
            label={t(lang, "crashPropSeverity")}
            value={severityLabel(lang, event.severity)}
            valueClassName={
              event.severity === "critical"
                ? "text-danger"
                : event.severity === "warning"
                  ? "text-warning"
                  : "text-ink"
            }
          />
          <InspectorPropertyRow
            label={t(lang, "crashPropCulprit")}
            value={event.culprit}
          />
          {event.stopCode && (
            <InspectorPropertyRow
              label={t(lang, "crashPropCode")}
              mono
              value={event.stopCode}
            />
          )}
          {event.eventId !== null && (
            <InspectorPropertyRow
              label="Event ID"
              mono
              value={`${event.eventId}`}
            />
          )}
          <InspectorPropertyRow
            label={t(lang, "crashPropOccurred")}
            value={formatCrashDateTime(event.timestamp, lang)}
          />
        </InspectorPropertyList>

        <p className="mt-3 text-xs leading-relaxed text-ink-soft">
          {localizeCrashSummary(lang, event)}
        </p>
      </InspectorSection>

      {/* 2. Likely Causes */}
      {event.likelyCauses.length > 0 && (
        <InspectorSection title={t(lang, "crashLikelyCauses")}>
          <ul className="space-y-1.5">
            {event.likelyCauses.map((cause, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 text-xs leading-relaxed text-ink-soft"
              >
                <span className="mt-1.5 size-1 shrink-0 rounded-full bg-ink-muted" />
                <span>{cause}</span>
              </li>
            ))}
          </ul>
        </InspectorSection>
      )}

      {/* 3. Recommended Fix Steps */}
      {event.steps.length > 0 && (
        <InspectorSection title={t(lang, "crashRecommendedSteps")}>
          <ol className="space-y-1.5">
            {event.steps.map((step, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 text-xs leading-relaxed text-ink-soft"
              >
                <span className="shrink-0 font-mono text-[11px] text-ink-muted">
                  {idx + 1}.
                </span>
                <span>{step}</span>
              </li>
            ))}
          </ol>
        </InspectorSection>
      )}

      {/* 4. Technical Telemetry */}
      {event.technicalDetails.length > 0 && (
        <InspectorSection title={t(lang, "auditTelemetry")}>
          <ul className="space-y-1.5">
            {event.technicalDetails.map((line, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 font-mono text-[11px] leading-relaxed text-ink-soft [overflow-wrap:anywhere]"
              >
                <span className="mt-2 size-1 shrink-0 rounded-full bg-ink-muted" />
                <span className="min-w-0">{line}</span>
              </li>
            ))}
          </ul>
        </InspectorSection>
      )}
    </InspectorShell>
  );
}

export function CrashDecoderView({
  report,
  loading,
  inTauri,
  onRefresh,
  onOpenInExplorer,
  onCopyText,
}: CrashDecoderViewProps) {
  const [tab, setTab] = useState<CrashTab>("all");
  const [search, setSearch] = useState("");
  const [activeId, setActiveId] = useState<string | null>(null);
  const copySummaryFlash = useSavedFlash(1500);
  const lang = useUiStore((s) => s.resolvedLanguage);
  const lastReportKeyRef = useRef<string | null>(null);

  useEffect(() => {
    if (!report) {
      setActiveId(null);
      lastReportKeyRef.current = null;
      return;
    }
    if (lastReportKeyRef.current === null) {
      lastReportKeyRef.current = report.scannedAt;
      setActiveId(report.events[0]?.id ?? null);
    } else if (activeId && !report.events.some((e) => e.id === activeId)) {
      setActiveId(null);
    }
  }, [report, activeId]);

  const tabs: { id: CrashTab; label: string; count: number }[] = report
    ? [
        { id: "all", label: t(lang, "catAll"), count: report.totalEvents },
        {
          id: "hardware",
          label: t(lang, "crashTabHardware"),
          count: report.hardwareBsodCount,
        },
        {
          id: "gpu",
          label: t(lang, "crashTabGpu"),
          count: report.gpuTdrCount,
        },
        {
          id: "apps",
          label: t(lang, "crashTabApps"),
          count: report.appCrashCount,
        },
      ]
    : [];

  const filteredEvents = useMemo(() => {
    if (!report) return [];
    const q = search.trim().toLowerCase();
    return report.events.filter((ev) => {
      if (
        tab === "hardware" &&
        ev.category !== "bsod" &&
        ev.category !== "whea" &&
        ev.category !== "power_loss"
      ) {
        return false;
      }
      if (tab === "gpu" && ev.category !== "gpu_tdr") return false;
      if (tab === "apps" && ev.category !== "app_crash") return false;
      if (q) {
        const hay =
          `${ev.title} ${ev.culprit} ${ev.stopCode ?? ""} ${ev.stopCodeName ?? ""} ${ev.provider} ${ev.technicalDetails.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report, tab, search]);

  const activeEvent = useMemo(() => {
    if (!activeId || !report) return null;
    return report.events.find((e) => e.id === activeId) ?? null;
  }, [activeId, report]);

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden animate-view">
      {/* 1. Top Metric Strip — Identical anatomy to all GhostSweep modules */}
      <section className="shrink-0 border-b border-line px-4 py-3 md:px-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "crashMetricStability")}
              </div>
              <div
                className={cn(
                  "text-base font-semibold",
                  !report
                    ? "text-ink"
                    : report.stabilityStatus === "unstable"
                      ? "text-danger"
                      : report.stabilityStatus === "minor_issues"
                        ? "text-warning"
                        : "text-success",
                )}
              >
                {report ? stabilityLabel(lang, report.stabilityStatus) : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "crashMetricHardware")}
              </div>
              <div
                className={cn(
                  "text-base font-semibold tabular-nums",
                  report && report.hardwareBsodCount > 0
                    ? "text-danger"
                    : "text-ink",
                )}
              >
                {report ? report.hardwareBsodCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "crashMetricGpu")}
              </div>
              <div
                className={cn(
                  "text-base font-semibold tabular-nums",
                  report && report.gpuTdrCount > 0
                    ? "text-warning"
                    : "text-ink",
                )}
              >
                {report ? report.gpuTdrCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "crashMetricApps")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.appCrashCount : "—"}
              </div>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {report && !loading && (
              <span className="hidden lg:inline text-xs text-ink-muted tabular-nums mr-1">
                {formatDuration(report.durationMs)}
              </span>
            )}
            {report && (
              <Button
                variant="secondary"
                size="md"
                aria-label={t(lang, "crashCopySummary")}
                title={t(lang, "crashCopySummary")}
                onClick={() => {
                  onCopyText(
                    buildDiscordSummarySnippet(report),
                    t(lang, "crashCopiedSummary"),
                  );
                  copySummaryFlash.trigger();
                }}
              >
                {copySummaryFlash.saved ? (
                  <>
                    <Check className="size-3.5 text-success" />
                    <span>{t(lang, "inspectorCopied")}</span>
                  </>
                ) : (
                  <>
                    <Copy className="size-3.5 text-ink-muted" />
                    <span className="hidden sm:inline">
                      {t(lang, "crashCopySummary")}
                    </span>
                  </>
                )}
              </Button>
            )}
            <Button
              variant="secondary"
              size="md"
              onClick={onRefresh}
              disabled={loading}
            >
              <RefreshCw className={cn("size-4", loading && "animate-spin")} />
              <span>
                {loading ? t(lang, "uninstallerLoading") : t(lang, "refresh")}
              </span>
            </Button>
          </div>
        </div>
      </section>

      {/* 2. Body */}
      {!report ? (
        <div className="flex min-h-0 flex-1 items-center justify-center p-6">
          <div className="flex max-w-md flex-col items-center rounded-lg border border-dashed border-line-strong bg-sunken/50 px-8 py-10 text-center">
            <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink">
              {loading ? (
                <Loader2 className="size-5 animate-spin" />
              ) : (
                <Activity className="size-5" />
              )}
            </div>
            <h2 className="mt-4 text-sm font-semibold text-ink">
              {loading ? t(lang, "crashLoadingTitle") : t(lang, "crashTitle")}
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
              {t(lang, "crashEmptyDesc")}
            </p>
            {!inTauri && !loading && (
              <p className="mt-3 rounded-md bg-warning-soft px-3 py-1.5 text-xs text-warning">
                {t(lang, "crashBrowserPreview")}
              </p>
            )}
          </div>
        </div>
      ) : (
        <>
          {/* Underline Category Tabs */}
          <div
            role="tablist"
            aria-label={t(lang, "crashTabsAria")}
            className="flex shrink-0 items-center gap-0.5 sm:gap-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden border-b border-line bg-sunken/50 px-3 sm:px-4 md:px-5"
          >
            {tabs.map((item) => {
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  role="tab"
                  type="button"
                  aria-selected={active}
                  onClick={() => {
                    playSound("select");
                    setTab(item.id);
                  }}
                  className={cn(
                    "relative inline-flex h-10 shrink-0 items-center gap-1.5 sm:gap-2 px-2 sm:px-3 text-xs font-medium transition cursor-pointer",
                    active ? "text-ink" : "text-ink-muted hover:text-ink-soft",
                  )}
                >
                  <span>{item.label}</span>
                  <span className="rounded-full bg-raised px-1.5 py-0.5 font-mono text-[11px] leading-none text-ink-muted tabular-nums">
                    {item.count}
                  </span>
                  {active && (
                    <motion.span
                      layoutId="akn-crash-tab"
                      transition={SPRINGS.snappy}
                      className="absolute right-2 bottom-0 left-2 h-[2px] rounded-full bg-accent"
                    />
                  )}
                </button>
              );
            })}
          </div>

          {/* Search Toolbar */}
          <div className="flex shrink-0 items-center gap-2 border-b border-line px-4 py-2.5 md:px-5">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-muted" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t(lang, "crashSearchPlaceholder")}
                aria-label={t(lang, "crashSearchAria")}
                className="h-8 w-full rounded-md border border-line-strong bg-sunken pr-3 pl-9 text-base sm:text-sm text-ink placeholder:text-ink-muted transition hover:border-white/20 focus:border-accent focus:outline-none coarse:h-10"
              />
            </div>
          </div>

          {/* Split View: Scrollable Crash Timeline + 360px Desktop Inspector */}
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <div className="min-h-0 min-w-0 flex-1 overflow-y-auto divide-y divide-line">
              {filteredEvents.length === 0 ? (
                <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
                  <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-success">
                    {report.totalEvents === 0 ? (
                      <CheckCircle2 className="size-5" />
                    ) : (
                      <Search className="size-5 text-ink-muted" />
                    )}
                  </div>
                  <h3 className="mt-3 text-sm font-semibold text-ink">
                    {report.totalEvents === 0
                      ? t(lang, "crashAllCleanTitle")
                      : t(lang, "crashNoMatchTitle")}
                  </h3>
                  <p className="mt-1 max-w-sm text-xs text-ink-muted">
                    {report.totalEvents === 0
                      ? t(lang, "crashAllCleanDesc")
                      : t(lang, "crashNoMatchDesc")}
                  </p>
                </div>
              ) : (
                filteredEvents.map((ev) => {
                  const isActive = activeId === ev.id;
                  const subtitle = [
                    ev.culprit,
                    ev.stopCode,
                  ]
                    .filter(Boolean)
                    .join(" · ");

                  return (
                    <ContextMenu.Root key={ev.id}>
                      <ContextMenu.Trigger asChild>
                        <div
                          onClick={() => {
                            playSound("tick");
                            setActiveId(ev.id);
                          }}
                          className={cn(
                            "group flex items-center gap-3 px-4 py-2.5 transition-colors duration-100 cursor-pointer md:px-5",
                            isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                          )}
                        >
                          <CrashCategoryIcon
                            category={ev.category}
                            severity={ev.severity}
                          />

                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <span
                                className="truncate text-sm font-medium text-ink"
                                title={ev.title}
                              >
                                {ev.title}
                              </span>
                              {ev.occurrences > 1 && (
                                <span className="shrink-0 rounded-full bg-raised px-1.5 py-0.5 font-mono text-[11px] leading-none text-ink-muted tabular-nums">
                                  ×{ev.occurrences}
                                </span>
                              )}
                            </div>
                            <div
                              className="truncate font-mono text-xs text-ink-muted"
                              title={subtitle}
                            >
                              {subtitle}
                            </div>
                          </div>

                          <div className="shrink-0 text-right text-xs text-ink-muted tabular-nums">
                            {formatCrashDateTime(ev.timestamp, lang)}
                          </div>
                        </div>
                      </ContextMenu.Trigger>

                      <ContextMenu.Portal>
                        <ContextMenu.Content className="z-50 min-w-52 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in">
                          <ContextMenu.Item
                            onSelect={() =>
                              onCopyText(
                                buildDiscordEventSnippet(ev),
                                t(lang, "crashCopiedReport"),
                              )
                            }
                            className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                          >
                            <span>{t(lang, "crashCopyReport")}</span>
                            <Copy className="size-4 text-ink-muted" />
                          </ContextMenu.Item>
                          {ev.relatedPath && (
                            <ContextMenu.Item
                              onSelect={() =>
                                onOpenInExplorer(ev.relatedPath!, true)
                              }
                              className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                            >
                              <span>{t(lang, "openFileLocation")}</span>
                              <FolderOpen className="size-4 text-ink-muted" />
                            </ContextMenu.Item>
                          )}
                        </ContextMenu.Content>
                      </ContextMenu.Portal>
                    </ContextMenu.Root>
                  );
                })
              )}
            </div>

            {/* Desktop Side Inspector — Exact w-[360px] match */}
            <div className="hidden lg:flex h-full min-h-0 w-[360px] shrink-0 border-l border-line overflow-hidden">
              <CrashInspector
                event={activeEvent}
                lang={lang}
                onOpenInExplorer={onOpenInExplorer}
                onCopyText={onCopyText}
                onClose={() => setActiveId(null)}
              />
            </div>
          </div>
        </>
      )}
    </div>
  );
}
