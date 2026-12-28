import { useEffect, useMemo, useRef, useState } from "react";
import * as ContextMenu from "@radix-ui/react-context-menu";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { motion } from "motion/react";
import {
  AlertTriangle,
  ArrowUpDown,
  Check,
  Clock,
  Copy,
  FolderOpen,
  Loader2,
  Lock,
  Power,
  RefreshCw,
  Search,
  Shield,
  Terminal,
} from "lucide-react";
import { cn, useSavedFlash } from "../lib/hooks";
import { t } from "../lib/i18n";
import type { ResolvedLanguage, TranslationKey } from "../lib/i18n";
import { SPRINGS } from "../lib/motion";
import { playSound } from "../lib/sound";
import { useUiStore } from "../stores/uiStore";
import type {
  StartupImpact,
  StartupItem,
  StartupReport,
  StartupSafety,
  StartupSource,
} from "../types/forensics";
import { formatDuration } from "../utils/format";
import { Button } from "./ui/Button";
import {
  InspectorEmptyState,
  InspectorPathBlock,
  InspectorPropertyList,
  InspectorPropertyRow,
  InspectorSection,
  InspectorShell,
} from "./ui/InspectorLayout";

type StartupTab = "all" | "apps" | "tasks" | "disabled";
type StartupSort = "impact" | "name" | "enabled";

const SORT_LABEL_KEYS: Record<StartupSort, TranslationKey> = {
  impact: "startupSortImpact",
  enabled: "startupSortEnabled",
  name: "sortNameAZ",
};

interface StartupViewProps {
  report: StartupReport | null;
  icons: Record<string, string>;
  loading: boolean;
  togglingId: string | null;
  inTauri: boolean;
  onRefresh: () => void;
  onToggleItem: (item: StartupItem, nextEnabled: boolean) => void;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
  onCopyPath: (path: string) => void;
}

function sourceLabel(lang: ResolvedLanguage, source: StartupSource): string {
  switch (source) {
    case "registry_user":
      return t(lang, "startupSourceRegUser");
    case "registry_machine":
      return t(lang, "startupSourceRegMachine");
    case "startup_folder":
      return t(lang, "startupSourceFolder");
    case "scheduled_task":
      return t(lang, "startupSourceTask");
  }
}

function impactLabel(lang: ResolvedLanguage, impact: StartupImpact): string {
  switch (impact) {
    case "high":
      return t(lang, "startupImpactHigh");
    case "medium":
      return t(lang, "startupImpactMedium");
    case "low":
      return t(lang, "startupImpactLow");
  }
}

function safetyLabel(lang: ResolvedLanguage, safety: StartupSafety): string {
  switch (safety) {
    case "safe":
      return t(lang, "startupSafetySafe");
    case "caution":
      return t(lang, "startupSafetyCaution");
    case "protected":
      return t(lang, "startupSafetyProtected");
  }
}

function localizeTrigger(lang: ResolvedLanguage, raw: string | null): string {
  if (!raw) return "—";
  if (lang === "en") return raw;
  return raw
    .replaceAll("At startup", "Al iniciar Windows")
    .replaceAll("At logon", "Al iniciar sesión")
    .replaceAll("Daily", "Diario")
    .replaceAll("Weekly", "Semanal")
    .replaceAll("Monthly", "Mensual")
    .replaceAll("When idle", "En reposo")
    .replaceAll("On event", "Por evento")
    .replaceAll("On session change", "Al cambiar sesión")
    .replaceAll("On registration", "Al registrarse")
    .replaceAll("Scheduled", "Programado");
}

function localizeStartupDescription(
  lang: ResolvedLanguage,
  item: StartupItem,
): string {
  if (lang === "en") return item.description;
  const d = item.description;
  if (d.includes("Windows Security system tray")) {
    return "Monitor de Seguridad de Windows en la bandeja del sistema. Protegido para mantener tu PC seguro.";
  }
  if (d.includes("Riot Vanguard kernel anti-cheat")) {
    return "Bandeja del anti-cheat Riot Vanguard. Protegido porque desactivarlo impide abrir Valorant y League of Legends.";
  }
  if (d.includes("Core hardware driver or anti-cheat")) {
    return "Driver esencial de hardware o componente anti-cheat. Protegido para evitar fallos del sistema o juegos.";
  }
  if (d.includes("Starts Discord automatically")) {
    return "Abre Discord automáticamente al iniciar Windows. Desactivarlo acelera el arranque; podrás abrir Discord normalmente cuando quieras.";
  }
  if (d.includes("Launches Spotify in the background")) {
    return "Abre Spotify en segundo plano en cada inicio, consumiendo RAM y CPU antes de que pongas música.";
  }
  if (d.includes("EA App / EA Desktop")) {
    return "Abre EA App en segundo plano al iniciar Windows. Seguro desactivar hasta que vayas a jugar un título de EA.";
  }
  if (d.includes("Starts Riot Client in background")) {
    return "Inicia Riot Client en segundo plano al arrancar. Seguro desactivar (Vanguard no se ve afectado).";
  }
  if (d.includes("Launches Steam automatically")) {
    return "Inicia Steam automáticamente con Windows. Seguro desactivar si prefieres abrir Steam manualmente.";
  }
  if (d.includes("Epic Games Launcher")) {
    return "Inicia Epic Games Launcher al arrancar. Seguro desactivar para ahorrar RAM en el inicio.";
  }
  if (d.includes("Ubisoft Connect")) {
    return "Actualizador o arranque en segundo plano de Ubisoft Connect. Seguro desactivar; Ubisoft se actualiza al abrirlo.";
  }
  if (d.includes("Battle.net Agent")) {
    return "Inicia Battle.net Agent al arrancar Windows. Seguro desactivar.";
  }
  if (d.includes("Microsoft Teams")) {
    return "Inicia Microsoft Teams al arrancar, consumiendo bastante RAM en segundo plano.";
  }
  if (d.includes("Heavy Adobe background")) {
    return "Actualizador o servicio pesado de Adobe Creative Cloud al inicio. Seguro desactivar.";
  }
  if (d.includes("Microsoft OneDrive")) {
    return "Inicia la sincronización de OneDrive al arrancar. Seguro desactivar si no sincronizas archivos en la nube.";
  }
  if (d.includes("Medal clip recorder")) {
    return "Inicia el grabador de clips Medal al arrancar. Seguro desactivar si no grabas siempre.";
  }
  if (d.includes("Overwolf overlay")) {
    return "Inicia la capa de Overwolf al arrancar Windows. Seguro desactivar para reducir uso de RAM.";
  }
  if (d.includes("Logitech G HUB")) {
    return "Bandeja de Logitech G HUB para perfiles de DPI, macros y RGB. Desactívalo solo si usas memoria integrada en el mouse.";
  }
  if (d.includes("Razer Synapse")) {
    return "Gestor de periféricos Razer Synapse para DPI y macros. Desactívalo solo si usas perfiles en memoria integrada.";
  }
  if (d.includes("Corsair iCUE")) {
    return "Controlador de periféricos, ventiladores y RGB Corsair iCUE. Desactívalo solo si usas perfiles guardados en hardware.";
  }
  if (d.includes("SteelSeries GG")) {
    return "Gestor de audio Sonar y periféricos SteelSeries GG. Desactívalo solo si no usas perfiles personalizados.";
  }
  if (d.includes("Raycast command launcher")) {
    return "Inicia el lanzador Raycast al iniciar sesión para que tu atajo global responda al instante.";
  }
  if (d.includes("Microsoft PowerToys")) {
    return "Inicia las utilidades de Microsoft PowerToys al iniciar sesión.";
  }
  if (d.includes("animated desktop wallpapers")) {
    return "Inicia los fondos animados de Wallpaper Engine al iniciar sesión.";
  }
  if (d.includes("Background Microsoft Office")) {
    return "Tarea programada de mantenimiento, telemetría o actualización de Microsoft Office. Seguro desactivar; Office sigue actualizándose manualmente.";
  }
  if (d.includes("NVIDIA driver or NVIDIA App")) {
    return "Tarea programada que busca actualizaciones de drivers o NVIDIA App en segundo plano. Seguro desactivar si actualizas manualmente.";
  }
  if (d.includes("Hidden browser background updater")) {
    return "Tarea oculta de actualización o verificación de navegador predeterminado. Seguro desactivar; el navegador igual se actualiza al abrirlo.";
  }
  if (d.includes("Hidden background scheduled task")) {
    return "Tarea programada oculta fuera del Administrador de Tareas de Windows. Seguro desactivar de forma reversible si no la necesitas.";
  }
  if (d.includes("Windows Startup folder")) {
    return "Acceso directo en la carpeta Inicio de Windows que se ejecuta automáticamente al iniciar sesión.";
  }
  if (d.includes("Windows Registry Run")) {
    return "Aplicación registrada en el Registro de Windows para iniciarse automáticamente al arrancar.";
  }
  return item.description;
}

function StartupItemIcon({
  item,
  icons,
  sizeClass = "size-5",
}: {
  item: StartupItem;
  icons: Record<string, string>;
  sizeClass?: string;
}) {
  const src = icons[item.id];
  if (src) {
    return (
      <img
        src={src}
        alt=""
        draggable={false}
        className={cn(sizeClass, "shrink-0 object-contain select-none")}
      />
    );
  }
  if (item.safety === "protected") {
    return <Shield className="size-4 shrink-0 text-ink-muted" />;
  }
  if (item.source === "scheduled_task") {
    return <Clock className="size-4 shrink-0 text-ink-muted" />;
  }
  return <Terminal className="size-4 shrink-0 text-ink-muted" />;
}

function StartupSwitch({
  checked,
  disabled,
  busy,
  ariaLabel,
  onToggle,
}: {
  checked: boolean;
  disabled: boolean;
  busy: boolean;
  ariaLabel: string;
  onToggle: () => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled || busy}
      onClick={(e) => {
        e.stopPropagation();
        if (!disabled && !busy) {
          onToggle();
        }
      }}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/40",
        disabled
          ? checked
            ? "cursor-not-allowed border-line-strong bg-hover opacity-75"
            : "cursor-not-allowed border-line bg-sunken opacity-50"
          : checked
            ? "cursor-pointer border-accent bg-accent"
            : "cursor-pointer border-line-strong bg-sunken hover:border-ink-muted",
      )}
    >
      <span
        className={cn(
          "pointer-events-none flex size-3.5 items-center justify-center rounded-full shadow-sm transition-transform duration-150",
          checked
            ? disabled
              ? "translate-x-[18px] bg-ink-soft"
              : "translate-x-[18px] bg-accent-ink"
            : "translate-x-[2px] bg-ink-muted",
        )}
      >
        {busy && <Loader2 className="size-2.5 animate-spin text-current" />}
      </span>
    </button>
  );
}

function StartupInspector({
  item,
  icons,
  toggling,
  lang,
  onToggleItem,
  onOpenInExplorer,
  onCopyPath,
  onClose,
}: {
  item: StartupItem | null;
  icons: Record<string, string>;
  toggling: boolean;
  lang: ResolvedLanguage;
  onToggleItem: (item: StartupItem, nextEnabled: boolean) => void;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
  onCopyPath: (path: string) => void;
  onClose: () => void;
}) {
  const copyLocationFlash = useSavedFlash(1500);
  const copyCmdFlash = useSavedFlash(1500);

  if (!item) {
    return (
      <InspectorEmptyState
        icon={<Power className="size-4" />}
        title={t(lang, "inspectorDetailsTitle")}
        description={t(lang, "startupInspectorEmpty")}
      />
    );
  }

  return (
    <InspectorShell
      itemKey={item.id}
      icon={<StartupItemIcon item={item} icons={icons} sizeClass="size-4" />}
      title={item.name}
      closeLabel={t(lang, "startupCloseInspector")}
      onClose={onClose}
      footer={
        <div className="flex items-center gap-2">
          {item.executablePath && item.fileExists && (
            <Button
              variant="secondary"
              size="md"
              className="flex-1"
              onClick={() => onOpenInExplorer(item.executablePath!, true)}
            >
              <FolderOpen className="size-4" />
              <span>{t(lang, "explorerBtn")}</span>
            </Button>
          )}
          {item.canToggle ? (
            <Button
              variant={item.enabled ? "danger" : "primary"}
              size="md"
              disabled={toggling}
              className="flex-1"
              onClick={() => onToggleItem(item, !item.enabled)}
            >
              {toggling ? (
                <>
                  <Loader2 className="size-3.5 animate-spin" />
                  <span>{t(lang, "startupUpdating")}</span>
                </>
              ) : item.enabled ? (
                <>
                  <Power className="size-3.5" />
                  <span>{t(lang, "startupDisableBtn")}</span>
                </>
              ) : (
                <>
                  <Power className="size-3.5" />
                  <span>{t(lang, "startupEnableBtn")}</span>
                </>
              )}
            </Button>
          ) : (
            <div className="flex flex-1 items-center justify-center gap-1.5 text-xs text-ink-muted">
              <Lock className="size-3.5" />
              <span>{t(lang, "startupProtectedFooter")}</span>
            </div>
          )}
        </div>
      }
    >
      {/* 1. Properties */}
      <InspectorSection title={t(lang, "inspectorProperties")}>
        <InspectorPropertyList>
          <InspectorPropertyRow
            label={t(lang, "startupPropStatus")}
            value={
              item.enabled
                ? t(lang, "startupStatusEnabled")
                : t(lang, "startupStatusDisabled")
            }
            valueClassName={item.enabled ? "text-ink" : "text-ink-muted"}
          />
          <InspectorPropertyRow
            label={t(lang, "startupPropSource")}
            value={sourceLabel(lang, item.source)}
          />
          {item.triggerSummary && (
            <InspectorPropertyRow
              label={t(lang, "startupPropTrigger")}
              value={localizeTrigger(lang, item.triggerSummary)}
            />
          )}
          <InspectorPropertyRow
            label={t(lang, "auditPropImpact")}
            value={impactLabel(lang, item.impact)}
            valueClassName={
              item.impact === "high"
                ? "text-warning"
                : item.impact === "medium"
                  ? "text-ink"
                  : "text-ink-muted"
            }
          />
          <InspectorPropertyRow
            label={t(lang, "startupPropSafety")}
            value={safetyLabel(lang, item.safety)}
            valueClassName={
              item.safety === "protected"
                ? "text-warning"
                : item.safety === "caution"
                  ? "text-ink"
                  : "text-success"
            }
          />
          {item.publisher && (
            <InspectorPropertyRow
              label={t(lang, "inspectorPublisher")}
              value={item.publisher}
            />
          )}
        </InspectorPropertyList>

        <p className="mt-3 text-xs leading-relaxed text-ink-soft">
          {localizeStartupDescription(lang, item)}
        </p>

        {!item.fileExists && (
          <div className="mt-3 flex items-start gap-2 rounded-md bg-warning-soft/70 px-3 py-2 text-xs text-warning">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
            <span>{t(lang, "startupMissingTargetNote")}</span>
          </div>
        )}
      </InspectorSection>

      {/* 2. Location (Registry / Startup Folder / Task Scheduler path) */}
      <InspectorSection
        title={t(lang, "inspectorLocation")}
        action={
          <button
            type="button"
            onClick={() => {
              onCopyPath(item.location);
              copyLocationFlash.trigger();
            }}
            className="inline-flex items-center gap-1 rounded-sm px-1.5 py-0.5 text-[11px] text-ink-muted transition hover:bg-hover hover:text-ink cursor-pointer"
          >
            {copyLocationFlash.saved ? (
              <>
                <Check className="size-3 text-success" />
                <span className="text-success">
                  {t(lang, "inspectorCopied")}
                </span>
              </>
            ) : (
              <>
                <Copy className="size-3" />
                <span>{t(lang, "inspectorCopy")}</span>
              </>
            )}
          </button>
        }
      >
        <InspectorPathBlock path={item.location} />
      </InspectorSection>

      {/* 3. Command Line */}
      <InspectorSection
        title={t(lang, "startupCommandLabel")}
        action={
          <button
            type="button"
            onClick={() => {
              onCopyPath(item.command);
              copyCmdFlash.trigger();
            }}
            className="inline-flex items-center gap-1 rounded-sm px-1.5 py-0.5 text-[11px] text-ink-muted transition hover:bg-hover hover:text-ink cursor-pointer"
          >
            {copyCmdFlash.saved ? (
              <>
                <Check className="size-3 text-success" />
                <span className="text-success">
                  {t(lang, "inspectorCopied")}
                </span>
              </>
            ) : (
              <>
                <Copy className="size-3" />
                <span>{t(lang, "inspectorCopy")}</span>
              </>
            )}
          </button>
        }
      >
        <InspectorPathBlock path={item.command} />
      </InspectorSection>
    </InspectorShell>
  );
}

export function StartupView({
  report,
  icons,
  loading,
  togglingId,
  inTauri,
  onRefresh,
  onToggleItem,
  onOpenInExplorer,
  onCopyPath,
}: StartupViewProps) {
  const [tab, setTab] = useState<StartupTab>("all");
  const [search, setSearch] = useState("");
  const [sortMode, setSortMode] = useState<StartupSort>("impact");
  const [activeId, setActiveId] = useState<string | null>(null);
  const lang = useUiStore((s) => s.resolvedLanguage);
  const lastReportKeyRef = useRef<string | null>(null);

  // Auto-select first item once per fresh load while keeping X cleanly deselected
  useEffect(() => {
    if (!report) {
      setActiveId(null);
      lastReportKeyRef.current = null;
      return;
    }
    if (lastReportKeyRef.current === null) {
      lastReportKeyRef.current = report.loadedAt;
      setActiveId(report.items[0]?.id ?? null);
    } else if (activeId && !report.items.some((i) => i.id === activeId)) {
      setActiveId(null);
    }
  }, [report, activeId]);

  const tabs: { id: StartupTab; label: string; count: number }[] = report
    ? [
        {
          id: "all",
          label: t(lang, "catAll"),
          count: report.totalCount,
        },
        {
          id: "apps",
          label: t(lang, "startupTabApps"),
          count: report.startupAppsCount,
        },
        {
          id: "tasks",
          label: t(lang, "startupTabTasks"),
          count: report.scheduledTasksCount,
        },
        {
          id: "disabled",
          label: t(lang, "startupTabDisabled"),
          count: report.disabledCount,
        },
      ]
    : [];

  const filteredItems = useMemo(() => {
    if (!report) return [];
    const q = search.trim().toLowerCase();
    const list = report.items.filter((item) => {
      if (tab === "apps" && item.source === "scheduled_task") return false;
      if (tab === "tasks" && item.source !== "scheduled_task") return false;
      if (tab === "disabled" && item.enabled) return false;
      if (q) {
        const hay =
          `${item.name} ${item.rawName} ${item.publisher ?? ""} ${item.location} ${item.command}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const impactRank = (i: StartupImpact) =>
      i === "high" ? 0 : i === "medium" ? 1 : 2;

    return [...list].sort((a, b) => {
      if (sortMode === "name") {
        return a.name.localeCompare(b.name);
      }
      if (sortMode === "enabled") {
        return Number(b.enabled) - Number(a.enabled) || a.name.localeCompare(b.name);
      }
      return (
        Number(b.enabled) - Number(a.enabled) ||
        impactRank(a.impact) - impactRank(b.impact) ||
        a.name.localeCompare(b.name)
      );
    });
  }, [report, tab, search, sortMode]);

  const activeItem = useMemo(() => {
    if (!activeId || !report) return null;
    return report.items.find((i) => i.id === activeId) ?? null;
  }, [activeId, report]);

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden animate-view">
      {/* 1. Top Metric Strip — Identical anatomy to Scanner, Uninstaller & Large Files */}
      <section className="shrink-0 border-b border-line px-4 py-3 md:px-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "startupMetricActive")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.enabledCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "startupMetricTasks")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.scheduledTasksCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "startupMetricHighImpact")}
              </div>
              <div
                className={cn(
                  "text-base font-semibold tabular-nums",
                  report && report.highImpactCount > 0
                    ? "text-warning"
                    : "text-ink",
                )}
              >
                {report ? report.highImpactCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "startupMetricDisabled")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.disabledCount : "—"}
              </div>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {report && !loading && (
              <span className="hidden lg:inline text-xs text-ink-muted tabular-nums mr-1">
                {formatDuration(report.durationMs)}
              </span>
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
                <Power className="size-5" />
              )}
            </div>
            <h2 className="mt-4 text-sm font-semibold text-ink">
              {loading
                ? t(lang, "startupLoadingTitle")
                : t(lang, "startupTitle")}
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
              {t(lang, "startupEmptyDesc")}
            </p>
            {!inTauri && !loading && (
              <p className="mt-3 rounded-md bg-warning-soft px-3 py-1.5 text-xs text-warning">
                {t(lang, "startupBrowserPreview")}
              </p>
            )}
          </div>
        </div>
      ) : (
        <>
          {/* Horizontal Underline Tabs */}
          <div
            role="tablist"
            aria-label={t(lang, "startupTabsAria")}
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
                      layoutId="akn-startup-tab"
                      transition={SPRINGS.snappy}
                      className="absolute right-2 bottom-0 left-2 h-[2px] rounded-full bg-accent"
                    />
                  )}
                </button>
              );
            })}
          </div>

          {/* Search & Sort Toolbar */}
          <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-4 py-2.5 md:px-5">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-muted" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t(lang, "startupSearchPlaceholder")}
                aria-label={t(lang, "startupSearchAria")}
                className="h-8 w-full rounded-md border border-line-strong bg-sunken pr-3 pl-9 text-base sm:text-sm text-ink placeholder:text-ink-muted transition hover:border-white/20 focus:border-accent focus:outline-none coarse:h-10"
              />
            </div>

            <DropdownMenu.Root>
              <DropdownMenu.Trigger asChild>
                <Button
                  variant="secondary"
                  size="sm"
                  aria-label={t(lang, "sortResultsAria")}
                >
                  <ArrowUpDown className="size-3.5 text-ink-muted" />
                  <span className="hidden sm:inline">
                    {t(lang, SORT_LABEL_KEYS[sortMode])}
                  </span>
                </Button>
              </DropdownMenu.Trigger>
              <DropdownMenu.Portal>
                <DropdownMenu.Content
                  align="end"
                  sideOffset={6}
                  className="z-50 min-w-44 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in"
                >
                  {(["impact", "enabled", "name"] as const).map((mode) => (
                    <DropdownMenu.Item
                      key={mode}
                      onSelect={() => {
                        playSound("tick");
                        setSortMode(mode);
                      }}
                      className="flex h-8 items-center justify-between gap-4 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                    >
                      <span>{t(lang, SORT_LABEL_KEYS[mode])}</span>
                      {sortMode === mode && (
                        <Check className="size-4 text-ink" />
                      )}
                    </DropdownMenu.Item>
                  ))}
                </DropdownMenu.Content>
              </DropdownMenu.Portal>
            </DropdownMenu.Root>
          </div>

          {/* Split View: Scrollable List + 360px Desktop Inspector */}
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <div className="min-h-0 min-w-0 flex-1 overflow-y-auto divide-y divide-line">
              {filteredItems.length === 0 ? (
                <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
                  <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink-muted">
                    <Search className="size-5" />
                  </div>
                  <h3 className="mt-3 text-sm font-semibold text-ink">
                    {t(lang, "startupNoMatchTitle")}
                  </h3>
                  <p className="mt-1 text-xs text-ink-muted">
                    {t(lang, "startupNoMatchDesc")}
                  </p>
                </div>
              ) : (
                filteredItems.map((item) => {
                  const isActive = activeId === item.id;
                  const isBusy = togglingId === item.id;
                  const subtitleParts = [
                    item.publisher,
                    sourceLabel(lang, item.source),
                    item.source === "scheduled_task" && item.triggerSummary
                      ? localizeTrigger(lang, item.triggerSummary)
                      : null,
                  ].filter(Boolean);

                  return (
                    <ContextMenu.Root key={item.id}>
                      <ContextMenu.Trigger asChild>
                        <div
                          onClick={() => {
                            playSound("tick");
                            setActiveId(item.id);
                          }}
                          className={cn(
                            "group flex items-center gap-3 px-4 py-2.5 transition-colors duration-100 cursor-pointer md:px-5",
                            isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                            !item.enabled && "opacity-70",
                          )}
                        >
                          {/* Unboxed real Windows app icon */}
                          <StartupItemIcon
                            item={item}
                            icons={icons}
                            sizeClass="size-5"
                          />

                          {/* Name + Publisher / Source */}
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <span
                                className="truncate text-sm font-medium text-ink"
                                title={item.name}
                              >
                                {item.name}
                              </span>
                              {item.safety === "protected" && (
                                <Lock
                                  className="size-3 shrink-0 text-ink-muted"
                                  aria-label={t(lang, "startupSafetyProtected")}
                                />
                              )}
                              {!item.fileExists && (
                                <AlertTriangle
                                  className="size-3 shrink-0 text-warning"
                                  aria-label={t(lang, "startupMissingTargetShort")}
                                />
                              )}
                            </div>
                            <div className="truncate text-xs text-ink-muted">
                              {subtitleParts.join(" · ")}
                            </div>
                          </div>

                          {/* Right: Impact label (md+) + Reversible Toggle Switch */}
                          <div className="flex shrink-0 items-center gap-4">
                            {item.impact === "high" && item.enabled && (
                              <span className="hidden text-xs font-medium text-warning sm:inline">
                                {t(lang, "startupImpactHigh")}
                              </span>
                            )}
                            <StartupSwitch
                              checked={item.enabled}
                              disabled={!item.canToggle}
                              busy={isBusy}
                              ariaLabel={`${item.enabled ? t(lang, "startupDisableBtn") : t(lang, "startupEnableBtn")} ${item.name}`}
                              onToggle={() => onToggleItem(item, !item.enabled)}
                            />
                          </div>
                        </div>
                      </ContextMenu.Trigger>

                      <ContextMenu.Portal>
                        <ContextMenu.Content className="z-50 min-w-52 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in">
                          {item.canToggle && (
                            <ContextMenu.Item
                              disabled={isBusy}
                              onSelect={() => onToggleItem(item, !item.enabled)}
                              className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                            >
                              <span>
                                {item.enabled
                                  ? t(lang, "startupDisableBtn")
                                  : t(lang, "startupEnableBtn")}
                              </span>
                              <Power className="size-4 text-ink-muted" />
                            </ContextMenu.Item>
                          )}
                          {item.executablePath && item.fileExists && (
                            <ContextMenu.Item
                              onSelect={() =>
                                onOpenInExplorer(item.executablePath!, true)
                              }
                              className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                            >
                              <span>{t(lang, "openFileLocation")}</span>
                              <FolderOpen className="size-4 text-ink-muted" />
                            </ContextMenu.Item>
                          )}
                          <ContextMenu.Item
                            onSelect={() => onCopyPath(item.command)}
                            className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                          >
                            <span>{t(lang, "startupCopyCommand")}</span>
                            <Copy className="size-4 text-ink-muted" />
                          </ContextMenu.Item>
                        </ContextMenu.Content>
                      </ContextMenu.Portal>
                    </ContextMenu.Root>
                  );
                })
              )}
            </div>

            {/* Desktop Side Inspector — Exact w-[360px] match */}
            <div className="hidden lg:flex h-full min-h-0 w-[360px] shrink-0 border-l border-line overflow-hidden">
              <StartupInspector
                item={activeItem}
                icons={icons}
                toggling={Boolean(activeItem && togglingId === activeItem.id)}
                lang={lang}
                onToggleItem={onToggleItem}
                onOpenInExplorer={onOpenInExplorer}
                onCopyPath={onCopyPath}
                onClose={() => setActiveId(null)}
              />
            </div>
          </div>
        </>
      )}
    </div>
  );
}
